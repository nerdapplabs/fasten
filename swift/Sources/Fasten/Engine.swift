import Foundation
import CFastenCore

/// Holds all SDK state. The Fasten enum forwards to a shared instance.
final class Engine: @unchecked Sendable {

    var serviceID:  String = ""
    var nodeID:     String = ""
    var tenantID:   String?

    private(set) var store:     (any AuditStore)?
    private(set) var transport: StdoutTransport = StdoutTransport()
    private(set) var redactor:  Redactor = Redactor()
    private var drainer:        QueueDrainer?
    private var retiring:       [QueueDrainer] = []   // old queues a re-init without one is stopping
    private var strategy:       FailureStrategy = .queue

    // Internal so tests can shorten them.
    var installFlushTimeout: TimeInterval = 5.0
    var stopTimeout:         TimeInterval = 1.0
    var queueTuning:         [String: Any] = [:]

    private let lock        = Lock()

    func configure(
        serviceID: String,
        nodeID: String,
        tenantID: String? = nil,
        store: (any AuditStore)? = nil,
        extraRedactKeys: [String] = [],
        redactReplacement: String = "***",
        redactNumbers: Bool = false,
        strategy: FailureStrategy = .queue,
        queueCapacity: Int = 500,
        output: (@Sendable (String) -> Void)? = nil
    ) throws {
        // Spec §10: build the new queue and swap it in under the lock, so no
        // emit sees the slot empty. A new queue retires the one it replaces
        // in fasten-core, and its flush and close cover the old one.
        let current = lock.withLock { drainer }
        var next: QueueDrainer? = nil
        if strategy == .queue, let s = store {
            next = try QueueDrainer(
                store:          s,
                capacity:       queueCapacity,
                tuning:         queueTuning,
                replacing:      current,
                sysLog: { [weak self] level, event, fields in
                    self?.log(level: level, event: event, fields: fields)
                },
                onStored: { [weak self] row in self?.writeSealed(row) },
                onInsertError: { [weak self] row, error in self?.reportInsertError(row, error) },
                onStoredLineError: { [weak self] id, error in self?.reportStoredLineError(id, error) },
                onFlushError: { [weak self] error in self?.reportFlushError(error) },
                onPumpError: { [weak self] error in self?.reportPumpError(error) }
            )
        }
        let (old, unstoredBefore): (QueueDrainer?, Int) = lock.withLock {
            self.serviceID = serviceID
            self.nodeID    = nodeID
            self.tenantID  = tenantID
            self.store     = store
            self.strategy  = strategy
            self.redactor  = Redactor(extraKeys: extraRedactKeys, replacement: redactReplacement,
                                      checkNumbers: redactNumbers)
            let old = drainer
            drainer = next
            // Left to stop here: no new queue, or a re-init on another
            // thread swapped in a queue this one did not replace.
            guard let old, next == nil || old !== current else { return (nil, 0) }
            retiring.append(old)
            return (old, old.unstoredTotal ?? 0)
        }
        // After the swap: setting it waits for a line being written to
        // stdout, which holds the transport lock and may be waiting for the
        // swap.
        transport.setOutput(output)
        if store?.seals != true {
            log(level: "error", event: "audit_chain_unavailable", fields: [
                "store":  store.map { "\(type(of: $0))" } ?? "none",
                "reason": store == nil
                    ? "no audit store; rows are written to stdout unsealed (spec 8.1)"
                    : "the store does not seal rows (spec 2.1); rows are stored unsealed",
            ])
        }
        if let old { retire(old, unstoredBefore: unstoredBefore) }
    }

    // Give the old queue up to 5 s to drain so rows already emitted reach
    // the old store; rows it then loses are reported lost at stop. A queue
    // that replaces it gets audit_drain_install_incomplete from fasten-core,
    // so this covers a re-init that drops the queue (spec §10 step 3).
    private func retire(_ old: QueueDrainer, unstoredBefore: Int) {
        let flushed = old.flush(timeout: installFlushTimeout)
        // Read while the queue is open: its stats are gone once it closes.
        let deadLettered = max(0, (old.unstoredTotal ?? unstoredBefore) - unstoredBefore)
        old.close(timeout: stopTimeout)
        let unstored = deadLettered + old.lostAtClose
        if !flushed || unstored > 0 {
            log(level: "warn", event: "audit_drain_install_incomplete",
                fields: ["flushed": flushed, "unstored": unstored])
        }
        lock.withLock { retiring.removeAll { $0 === old } }
    }

    func emit(
        code: Code,
        target: String,
        actor: String,
        actorKind: ActorKind = .user,
        detail: [String: Any] = [:],
        method: Method = .sdk,
        severity: Severity? = nil
    ) throws {
        let row = try makeRow(code: code, target: target, actor: actor,
                              actorKind: actorKind, detail: detail, method: method,
                              severity: severity)

        let (d, strategy, store) = lock.withLock { (drainer, self.strategy, self.store) }
        if let d {
            transport.emit(row)
            switch d.submit(row) {
            case .queued:
                break
            case .inline(let token):
                // fasten-core sends the event for the outcome. Settled
                // before the sealed line is written (spec §11).
                do {
                    let stored = try d.store.storeOriginated(row)
                    d.settle(token, nil)
                    writeSealed(stored)
                } catch {
                    reportInsertError(row, error)
                    d.settle(token, error)
                }
            case .stopped:
                storeInline(row, in: d.store)
            }
        } else if strategy == .raise, let s = store {
            transport.emit(row)
            writeSealed(try s.storeOriginated(row))
        } else if let s = store {
            // Queue mode after close().
            transport.emit(row)
            storeInline(row, in: s)
        } else {
            transport.emit(row)
        }
    }

    // The store's message, which drainer events leave out (spec §4), to
    // stderr, redacted as a log line is: it can carry row values or a DSN.
    private func reportFlushError(_ error: Error) {
        let redactor = lock.withLock { self.redactor }
        transport.warn("fasten: audit queue flush failed: \(redactor.redactText(describeError(error)))")
    }

    private func reportPumpError(_ error: Error) {
        let redactor = lock.withLock { self.redactor }
        transport.warn("fasten: audit queue pump failed: \(redactor.redactText(describeError(error)))")
    }

    private func reportInsertError(_ row: AuditRow, _ error: Error) {
        let redactor = lock.withLock { self.redactor }
        transport.warn("fasten: audit row \(row.id) not stored: \(redactor.redactText(describeError(error)))")
    }

    private func reportStoredLineError(_ id: String, _ error: Error) {
        let redactor = lock.withLock { self.redactor }
        transport.warn("fasten: audit row \(id) stored, but its sealed line was not written: "
                       + redactor.redactText(describeError(error)))
    }

    /// The sealed row as stored, written again (spec 8 phase 2). A row the
    /// store did not seal has no second line.
    func writeSealed(_ stored: AuditRow) {
        if !stored.hash.isEmpty { transport.emit(stored) }
    }

    // No queue is left to send this event: spec §11 has the SDK store a row
    // a closed queue refuses.
    private func storeInline(_ row: AuditRow, in store: any AuditStore) {
        do {
            writeSealed(try store.storeOriginated(row))
        } catch {
            // The event names the error's type; its message, which can
            // quote a row value, goes to stderr redacted, as a queued
            // insert's does.
            reportInsertError(row, error)
            log(level: "error", event: "audit_sync_fallback_failed",
                fields: ["error_type": "\(type(of: error))", "row_id": row.id])
        }
    }

    // fasten-core builds the row: the code's meta from its registry, ids,
    // timestamp, defaults from the meta, the PII passthrough and markers,
    // and the redacted detail under the size cap. seq and the chain fields
    // come from the store (spec 2.1), so the row has seq 0 and no hash.
    private func makeRow(
        code: Code, target: String, actor: String, actorKind: ActorKind,
        detail: [String: Any], method: Method, severity: Severity?
    ) throws -> AuditRow {
        let (serviceID, nodeID, tenantID, redactor) =
            lock.withLock { (self.serviceID, self.nodeID, self.tenantID, self.redactor) }
        var fields: [String: Any] = [
            "code": code, "target": target, "actor": actor, "actor_kind": actorKind.rawValue,
            "method": method.rawValue, "service_id": serviceID, "source_node_id": nodeID,
        ]
        if let severity { fields["severity"] = severity.rawValue }
        if let tenantID { fields["tenant_id"] = tenantID }
        if let requestID = _currentRequestID() { fields["request_id"] = requestID }
        let input = jsonText(fields).dropLast() + ",\"redact\":" + redactor.rowOptions()
            + ",\"detail\":" + jsonText(detail) + "}"
        do {
            return try AuditRow.fromCore(coreText { out, err in fasten_row_build(input, out, err) })
        } catch let e as CoreError {
            // fasten-core's message names its "meta" input, which Swift has no
            // way to pass; looked up only once the build has failed.
            if CodeRegistry.shared.metaJSON(code) == nil {
                throw FastenError("unknown code \(code); call Fasten.register() first")
            }
            throw FastenError(e.message)
        }
    }

    static let redactionCode: Code = "AUDIT_ROW_REDACTED"

    /// Redacts detail on PII rows older than `before` (spec 7). For each row it
    /// first writes an AUDIT_ROW_REDACTED record straight to the store, then
    /// redacts that row, so a failure never leaves destroyed data unrecorded.
    /// Returns the redacted ids. `codes` defaults to the registry's PII codes.
    func redactExpired(before: Date, reason: String, codes: [Code]? = nil) throws -> [String] {
        guard let store = lock.withLock({ self.store }) else {
            throw FastenError("redactExpired needs an audit store")
        }
        if CodeRegistry.shared.metaJSON(Self.redactionCode) == nil {
            // Another thread may register it first; the lookup below decides.
            try? CodeRegistry.shared.register("fasten", [Self.redactionCode: Meta(
                id: Self.redactionCode, domain: "fasten", category: "retention",
                action: "redact", severity: .warn,
                description: "Audit row detail destroyed under a retention policy",
                emitter: "fasten", retentionClass: .long_)])
        }
        guard CodeRegistry.shared.metaJSON(Self.redactionCode) != nil else {
            throw FastenError("cannot register \(Self.redactionCode)")
        }
        let codes = codes ?? CodeRegistry.shared.piiCodes()
        if codes.isEmpty {
            log(level: "warn", event: "pii_redaction_no_codes", fields: [
                "reason": "no PII codes registered in this process and none passed; nothing redacted",
            ])
            return []
        }
        let refused = try store.countRefusedLegacyRows(before: before, codes: codes)
        if refused > 0 {
            log(level: "warn", event: "pii_redaction_skipped_legacy_form", fields: [
                "rows": refused,
                "reason": "canonical_form_id != 2; redacting would break the chain. The "
                    + "personal data in these rows still exists.",
            ])
        }
        let candidates = try store.listRedactionCandidates(before: before, codes: codes)
        var redacted: [String] = []
        for c in candidates {
            let record = try makeRow(
                code: Self.redactionCode, target: c.id, actor: "system",
                actorKind: .service,
                detail: ["redacted_seq": c.monotonicSeq, "reason": reason, "redacted_id": c.id],
                method: .sdk, severity: nil)
            transport.emit(record)
            writeSealed(try store.storeOriginated(record))
            redacted += try store.redactRows(ids: [c.id])
        }
        return redacted
    }

    func log(level: String, event: String, fields: [String: Any]) {
        let requestID = _currentRequestID()
        let (serviceID, nodeID, tenantID, redactor) =
            lock.withLock { (self.serviceID, self.nodeID, self.tenantID, self.redactor) }
        transport.log(level: level, event: event,
                      serviceID: serviceID.isEmpty ? nil : serviceID,
                      nodeID: nodeID.isEmpty ? nil : nodeID,
                      tenantID: tenantID?.isEmpty == false ? tenantID : nil,
                      requestID: requestID, fields: fields,
                      // The whole line, as Go and Python do: a secret can be in the event.
                      redact: redactor.redactLine)
    }

    /// The queue's stats; nil in raise mode, with no store, or once closed.
    func queueStats() throws -> QueueStats? {
        guard let d = lock.withLock({ drainer }) else { return nil }
        return try d.stats()
    }

    /// Also waits for old queues a concurrent re-init is still stopping.
    func flush(timeout: TimeInterval) -> Bool {
        let all = lock.withLock { retiring + (drainer.map { [$0] } ?? []) }
        let deadline = Date().addingTimeInterval(timeout)
        var ok = true
        for d in all {
            ok = d.flush(timeout: max(0, deadline.timeIntervalSinceNow)) && ok
        }
        return ok
    }

    /// Flushes for up to half of `timeout`, then closes the queue and any
    /// old ones (spec §10), all within `timeout`. Returns false if any of
    /// them lost a row. Later emits in queue mode write to the store inline.
    func close(timeout: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        // A row dead-lettered from here on is not stored either (spec §11).
        let before = lock.withLock { retiring + (drainer.map { [$0] } ?? []) }
        let deadBefore = before.reduce(0) { $0 + $1.deadLettered }
        _ = flush(timeout: timeout / 2)
        let all = lock.withLock { () -> [QueueDrainer] in
            let d = drainer
            drainer = nil
            return retiring + (d.map { [$0] } ?? [])
        }
        let results = Lock()
        var ok = true
        // Side by side, each from the deadline: with few cores they can run
        // one after another.
        DispatchQueue.concurrentPerform(iterations: all.count) { i in
            let closed = all[i].close(timeout: max(0, deadline.timeIntervalSinceNow))
            results.withLock { ok = ok && closed }
        }
        return ok && before.reduce(0) { $0 + $1.deadLettered } == deadBefore
    }

    func reset() {
        _ = close(timeout: stopTimeout)
        CodeRegistry.shared.clear()
        lock.withLock {
            serviceID = ""; nodeID = ""; tenantID = nil
            store = nil; strategy = .queue
            redactor = Redactor()
        }
        transport.setOutput(nil)
    }
}

/// The engine behind the static Fasten API.
let _defaultEngine = Engine()

/// Error thrown by fasten itself (unknown code, a refused code batch, an
/// emit fasten-core cannot build a row from, bad table name, a closed
/// store). fasten-core store failures throw `CoreError` or
/// `RowRejectedError`. Its localizedDescription is the message.
public struct FastenError: Error, LocalizedError, CustomStringConvertible {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { "FastenError: \(message)" }
    public var errorDescription: String? { message }
}
