import Foundation
import CFastenCore

/// How emit() writes to the store: `.queue` hands rows to a background
/// QueueDrainer, `.raise` inserts inline and rethrows store errors.
public enum FailureStrategy { case queue, raise }

/// "<Type>: <message>", the error format of the SDK's own sys events;
/// "CoreError(<code>): <message>" for a CoreError, so the code is kept.
func describeError(_ error: Error) -> String {
    if let e = error as? CoreError { return e.description }
    return "\(type(of: error)): \(error.localizedDescription)"
}

/// fasten-core's drainer (spec/drainer-conformance.md) in front of an
/// `AuditStore`: a bounded queue and a drain thread that retries with
/// backoff. `enqueue()` blocks while the queue is full ("block"
/// capacity_semantics). The drain thread calls back into the store through
/// a callback store; sys events go to `sysLog(level, event, fields)`, rows
/// the store returns to `onStored` and each failed insert's error to
/// `onInsertError`, all on fasten-core's threads. The drainer's events name
/// no error message (spec §4), so `onInsertError` is the only place a
/// store's message is seen.
final class QueueDrainer: @unchecked Sendable {

    let store:            any AuditStore
    private let sysLog:   (String, String, [String: Any]) -> Void
    private let onStored: (AuditRow) -> Void
    private let onInsertError: (AuditRow, Error) -> Void

    private let cond = NSCondition()
    private var handle: OpaquePointer?
    private var calls = 0                  // calls on the handle in progress
    private var closing = false
    private var closed = false
    private var closeResult = true
    private var deadLetteredTotal = 0
    private var lostTotal = 0
    // Rows close() reported lost; one whose insert was still running may
    // be stored after all.
    private var reportedLost: Set<String> = []

    init(
        store:          any AuditStore,
        capacity:       Int    = 500,
        retryInitialMs: Double = 100,
        retryMaxMs:     Double = 60_000,
        retryJitter:    Bool   = true,
        maxAttempts:    Int    = 50,
        sysLog: @escaping (String, String, [String: Any]) -> Void = { _, _, _ in },
        onStored: @escaping (AuditRow) -> Void = { _ in },
        onInsertError: @escaping (AuditRow, Error) -> Void = { _, _ in }
    ) {
        self.store    = store
        self.sysLog   = sysLog
        self.onStored = onStored
        self.onInsertError = onInsertError
        let ms = { (x: Double) in max(1, Int(x.rounded(.up))) }
        let config = jsonText([
            // 0 or less is no limit.
            "capacity": capacity > 0 ? capacity : Int(Int32.max),
            "retry_initial_ms": ms(retryInitialMs),
            "retry_max_ms": ms(retryMaxMs),
            "retry_jitter": retryJitter,
            "max_attempts": max(1, maxAttempts),
        ] as [String: Any])
        // fasten-core holds this until close(): its threads call back into
        // the drainer through it.
        let ud = Unmanaged.passRetained(self).toOpaque()
        var err: UnsafeMutablePointer<CChar>?
        guard let h = fasten_store_from_callback(drainerInsert, ud, &err) else {
            fail(ud, err)
            return
        }
        let rc = fasten_drainer_start(h, config, drainerSysLog, ud, nil, nil, &err)
        guard rc.rawValue == 0 else {
            fasten_store_close(h)
            fail(ud, err)
            return
        }
        handle = h
    }

    // Unreachable with the config built above; rows are then stored inline.
    private func fail(_ ud: UnsafeMutableRawPointer, _ err: UnsafeMutablePointer<CChar>?) {
        let msg = err.map { String(cString: $0) } ?? "unknown"
        fasten_store_free_str(err)
        fputs("fasten: the audit queue did not start: \(msg)\n", stderr)
        closed = true
        Unmanaged<QueueDrainer>.fromOpaque(ud).release()
    }

    // The handle, counted as in use, or nil once close() has begun.
    private func acquire() -> OpaquePointer? {
        cond.lock()
        defer { cond.unlock() }
        guard !closing, let h = handle else { return nil }
        calls += 1
        return h
    }

    private func releaseHandle() {
        cond.lock()
        calls -= 1
        cond.broadcast()
        cond.unlock()
    }

    /// Queues the row. Returns false, after audit_drain_abandoned is
    /// logged, when the drainer has stopped; the caller then stores the row
    /// itself.
    @discardableResult
    func enqueue(_ row: AuditRow) -> Bool {
        guard let h = acquire() else {
            sysLog("error", "audit_drain_abandoned", ["reason": "drainer_stopped", "row_id": row.id])
            return false
        }
        defer { releaseHandle() }
        guard let json = try? SQLiteStore.rowJSON(row) else { return false }
        var err: UnsafeMutablePointer<CChar>?
        let rc = Int32(fasten_drainer_enqueue(h, json, &err).rawValue)
        fasten_store_free_str(err)
        // fasten-core logged audit_drain_abandoned for a stopped drainer.
        return rc == 0
    }

    /// Waits for the rows pending at call time to be stored, dead-lettered
    /// or lost at stop (spec §6).
    @discardableResult
    func flush(timeout: TimeInterval) -> Bool {
        guard let h = acquire() else { return true }
        defer { releaseHandle() }
        // In slices, so a close() on another thread is not kept waiting for
        // the whole timeout.
        let deadline = Date().addingTimeInterval(timeout)
        while true {
            let left = min(0.05, deadline.timeIntervalSinceNow)
            // At least 1 ms: fasten-core reads 0 as no timeout.
            let ms = UInt64(max(1, (left * 1000).rounded(.up)))
            var drained: Int32 = 0
            var err: UnsafeMutablePointer<CChar>?
            _ = fasten_drainer_flush(h, ms, &drained, &err)
            fasten_store_free_str(err)
            if drained != 0 { return true }
            cond.lock()
            let stopping = closing
            cond.unlock()
            if stopping || Date() >= deadline { return false }
        }
    }

    /// Stops the drainer (spec §10): queued rows get one insert attempt each,
    /// and an insert in progress is waited for, up to `timeout`. Rows not
    /// stored are reported with audit_drain_lost_at_stop and close returns
    /// false. If an insert left running at the deadline later stores its
    /// row, audit_drain_recovered_at_stop follows. A second call waits for
    /// the first, up to its own timeout.
    @discardableResult
    func close(timeout: TimeInterval = 5.0) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        cond.lock()
        if closing || closed {
            while !closed && Date() < deadline {
                cond.wait(until: min(deadline, Date().addingTimeInterval(0.05)))
            }
            let r = closed && closeResult
            cond.unlock()
            return r
        }
        closing = true
        let h = handle
        cond.unlock()
        guard let h else { return true }

        let ms = timeout <= 0 ? 0 : UInt64(max(1, (timeout * 1000).rounded(.up)))
        let report = (try? coreText { out, err in fasten_drainer_close_within(h, ms, out, err) })
            .flatMap { try? JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any] }
        let lost = report?["lost_row_ids"] as? [String] ?? []
        let stopped = report?["stopped"] as? Bool ?? false

        cond.lock()
        lostTotal += lost.count
        reportedLost.formUnion(lost)
        // Calls already on the handle return once the drainer has stopped,
        // a flush within one slice.
        let idleBy = Date().addingTimeInterval(max(0.2, deadline.timeIntervalSinceNow))
        while calls > 0 && Date() < idleBy {
            cond.wait(until: min(idleBy, Date().addingTimeInterval(0.05)))
        }
        let idle = calls == 0
        handle = nil
        closed = true
        closeResult = lost.isEmpty && stopped
        cond.broadcast()
        cond.unlock()
        // A call still on the handle would reach freed memory: keep it.
        if idle { fasten_store_close(h) }
        // A drain thread left in a store call calls back once more.
        if stopped && idle { Unmanaged.passUnretained(self).release() }
        return closeResult
    }

    /// Rows dead-lettered or lost at stop, over the drainer's lifetime.
    var unstoredTotal: Int {
        cond.lock()
        defer { cond.unlock() }
        return deadLetteredTotal + lostTotal
    }

    /// Rows lost at stop, over the drainer's lifetime.
    var lostCount: Int {
        cond.lock()
        defer { cond.unlock() }
        return lostTotal
    }

    /// fasten-core's drainer stats, "null" once closed.
    var statsJSON: String {
        guard let h = acquire() else { return "null" }
        defer { releaseHandle() }
        return (try? coreText { out, err in fasten_drainer_stats_json(h, out, err) }) ?? "null"
    }

    // The drain thread's insert, through the store. 0 when stored,
    // FASTEN_INSERT_REJECTED when the store refused the row itself (no
    // retry), 1 to retry.
    fileprivate func insert(_ text: String) -> Int32 {
        guard let row = try? AuditRow.fromCore(text) else { return FASTEN_INSERT_REJECTED }
        do {
            onStored(try store.insert(row))
        } catch {
            onInsertError(row, error)
            return error is RowRejectedError ? FASTEN_INSERT_REJECTED : 1
        }
        cond.lock()
        let recovered = reportedLost.remove(row.id) != nil
        cond.unlock()
        if recovered {
            sysLog("info", "audit_drain_recovered_at_stop", ["row_ids": [row.id]])
        }
        return 0
    }

    fileprivate func sysEvent(_ text: String) {
        guard var fields = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any],
              let event = fields["event"] as? String
        else { return }
        let level = fields["level"] as? String ?? "info"
        for k in ["shape", "level", "event", "timestamp"] { fields[k] = nil }
        sysLog(level, event, fields)
        // Counted once logged, as a row settles after its event.
        if event == "audit_drain_dead_letter" {
            cond.lock()
            deadLetteredTotal += 1
            cond.unlock()
        }
    }
}

private let drainerInsert: FastenInsertCallbackFn = { row, ud in
    guard let row, let ud else { return 1 }
    return Unmanaged<QueueDrainer>.fromOpaque(ud).takeUnretainedValue().insert(String(cString: row))
}

private let drainerSysLog: FastenSysLogFn = { event, ud in
    guard let event, let ud else { return }
    Unmanaged<QueueDrainer>.fromOpaque(ud).takeUnretainedValue().sysEvent(String(cString: event))
}
