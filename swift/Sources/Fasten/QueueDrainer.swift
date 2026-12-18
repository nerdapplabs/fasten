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

/// A fasten-core pull-mode queue (spec/drainer-conformance.md section 11)
/// in front of an `AuditStore`. fasten-core keeps the queue, retries,
/// dead-letters and sends the events; a pump thread takes its items and
/// logs the sys events, and an insert thread calls the store for each
/// insert and settles it, so a store that hangs holds up no event. Sys
/// events go to `sysLog(level, event, fields)`, each row the store returns
/// to `onStored` (on a serial queue of its own, after the settle) and each
/// failed insert's error to `onInsertError`, the
/// only place a store's message is seen (spec §4).
final class QueueDrainer: @unchecked Sendable {

    enum Submission {
        case queued
        /// Refused while closing, or full on the pump thread: the caller
        /// stores the row and settles the token.
        case inline(UInt64)
        /// The queue is gone; the caller stores the row.
        case stopped
    }

    let store: any AuditStore
    private let pump: Pump
    private let lock = Lock()
    private var replaced = false
    private var closeResult: Bool?
    private var lost = 0
    // Queues this one replaced: their pumps still write events that a
    // flush or close here waits for.
    private var retiring: [QueueDrainer] = []
    private let onFlushError: (Error) -> Void
    private let coreFlush: CoreFlush

    typealias CoreFlush = (UInt64, UInt64, UnsafeMutablePointer<Int32>?, CoreOut) -> FastenErrorCode
    typealias CoreNext = (UInt64, UInt64, CoreOut, CoreOut) -> FastenErrorCode

    /// A capacity of 0 or less is no limit. `tuning` holds more of
    /// fasten-core's queue settings, for tests; unset ones take its defaults.
    /// Throws when fasten-core cannot open the queue. A flush that fasten-core
    /// fails goes to `onFlushError`, and a failed take to `onPumpError`, at
    /// most once every 10 s. A stored row whose sealed line cannot be written
    /// goes to `onStoredLineError` with its id, every time. `coreFlush` and
    /// `coreNext` stand in for
    /// fasten_queue_flush and fasten_queue_next in tests.
    init(
        store:          any AuditStore,
        capacity:       Int     = 500,
        tuning:         [String: Any] = [:],
        replacing old:  QueueDrainer? = nil,
        sysLog: @escaping (String, String, [String: Any]) -> Void = { _, _, _ in },
        onStored: @escaping (AuditRow) -> Void = { _ in },
        onInsertError: @escaping (AuditRow, Error) -> Void = { _, _ in },
        onStoredLineError: @escaping (String, Error) -> Void = { id, e in
            fputs("fasten: audit row \(id) stored, but its sealed line was not written: \(type(of: e))\n", stderr)
        },
        onFlushError: @escaping (Error) -> Void = { fputs("fasten: audit queue flush failed: \(describeError($0))\n", stderr) },
        // The code only: the message can quote a row.
        onPumpError: @escaping (Error) -> Void = { e in
            fputs("fasten: audit queue pump failed: \((e as? CoreError).map { "fasten-core error \($0.code)" } ?? "\(type(of: e))")\n", stderr)
        },
        coreFlush: @escaping CoreFlush = { fasten_queue_flush($0, $1, $2, $3) },
        coreNext: @escaping CoreNext = { fasten_queue_next($0, $1, $2, $3) }
    ) throws {
        self.store = store
        self.onFlushError = onFlushError
        self.coreFlush = coreFlush
        var config = tuning
        config["capacity"] = capacity > 0 ? capacity : Int(Int32.max)
        var id: UInt64 = 0
        var err: UnsafeMutablePointer<CChar>?
        let rc = fasten_queue_open_pull(jsonText(config), old?.id ?? 0, &id, &err)
        do {
            try coreCheck(rc, err)
        } catch {
            throw FastenError("the audit queue did not start: \(error.localizedDescription)")
        }
        pump = Pump(id: id, store: store, sysLog: sysLog, onStored: onStored, onInsertError: onInsertError,
                    onStoredLineError: onStoredLineError, onPumpError: onPumpError, coreNext: coreNext)
        if let old {
            old.lock.withLock { old.replaced = true }
            retiring = [old]
        }
        pump.start()
    }

    // Without this, a drainer dropped before close() would leave its queue
    // and pump running. A replaced queue is fasten-core's to retire.
    deinit {
        let id = pump.id
        guard !replaced, closeResult == nil else { return }
        DispatchQueue.global().async { _ = fasten_queue_close(id, 1000, nil, nil) }
    }

    var id: UInt64 { pump.id }

    func submit(_ row: AuditRow) -> Submission {
        guard let json = try? SQLiteStore.rowJSON(row) else { return .stopped }
        var out: UnsafeMutablePointer<CChar>?
        var err: UnsafeMutablePointer<CChar>?
        let rc = fasten_queue_submit(pump.id, json, &out, &err)
        defer { fasten_store_free_str(out) }
        fasten_store_free_str(err)
        guard rc.rawValue == 0 else { return .stopped }
        let result = out.map { String(cString: $0) } ?? ""
        if let token = memberText("insert_token", in: result).flatMap({ UInt64($0) }) {
            return .inline(token)
        }
        return .queued
    }

    /// Reports the outcome of an insert token: nil for stored.
    func settle(_ token: UInt64, _ error: Error?) {
        pump.settle(token, error)
    }

    /// Waits for the rows pending at call time, and those of a queue this
    /// one replaced, to be stored or dead-lettered (spec §6), then writes
    /// the events they sent.
    @discardableResult
    func flush(timeout: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        var drained: Int32 = 0
        var err: UnsafeMutablePointer<CChar>?
        // 0 is no limit to fasten-core.
        let rc = coreFlush(pump.id, max(1, Self.millis(timeout)), &drained, &err)
        var gone = false
        do {
            try coreCheck(rc, err)
        } catch let e as CoreError where e.code == FASTEN_ERR_DRAINER_STOPPED {
            // A queue already gone has nothing pending.
            gone = true
        } catch {
            onFlushError(error)
            return false
        }
        let written = drainEvents(until: deadline)
        return (gone || drained != 0) && written
    }

    /// Closes the queue within `timeout` (spec §10): queued rows get one
    /// insert attempt each, rows not stored are reported with
    /// audit_drain_lost_at_stop and close returns false. A queue this one
    /// replaced is closed within the same deadline. A later call returns
    /// the first one's result.
    @discardableResult
    func close(timeout: TimeInterval = 5.0) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        var out: UnsafeMutablePointer<CChar>?
        var err: UnsafeMutablePointer<CChar>?
        let rc = fasten_queue_close(pump.id, timeout <= 0 ? 0 : Self.millis(timeout), &out, &err)
        defer { fasten_store_free_str(out) }
        fasten_store_free_str(err)
        guard rc.rawValue == 0 else {
            return lock.withLock { closeResult ?? true }
        }
        let report = out.flatMap { parseJSON(String(cString: $0)) as? [String: Any] } ?? [:]
        let lost = report["lost_row_ids"] as? [Any] ?? []
        let ok = lost.isEmpty && report["stopped"] as? Bool == true
        // So the lost_at_stop events are written before close returns.
        drainEvents(until: deadline)
        return lock.withLock {
            if closeResult == nil {
                closeResult = ok
                self.lost = lost.count
            }
            return closeResult ?? ok
        }
    }

    /// fasten-core's snapshot; throws when it cannot be read, so a live queue never reads
    /// as no queue.
    func stats() throws -> QueueStats {
        let text = try coreText { out, err in fasten_queue_stats_json(pump.id, out, err) }
        return try JSONDecoder().decode(QueueStats.self, from: Data(text.utf8))
    }

    /// fasten-core's queue stats, "null" once the queue is gone.
    var statsJSON: String {
        (try? coreText { out, err in fasten_queue_stats_json(pump.id, out, err) }) ?? "null"
    }

    /// Rows dead-lettered or lost at stop so far; nil once the queue is gone.
    var unstoredTotal: Int? {
        (parseJSON(statsJSON) as? [String: Any])?["unstored_total"] as? Int
    }

    /// Rows the first close reported lost.
    var lostAtClose: Int { lock.withLock { lost } }
    /// The audit_drain_dead_letter events its pump passed on.
    var deadLettered: Int { pump.deadLettered }

    // False when a sealed line is still being written at the deadline.
    private func drainEvents(until deadline: Date) -> Bool {
        pump.drain(until: deadline)
        var written = pump.awaitSealed(until: deadline)
        let old = lock.withLock { () -> [QueueDrainer] in
            retiring.removeAll { $0.pump.idle }
            return retiring
        }
        for d in old { written = d.drainEvents(until: deadline) && written }
        return written
    }

    private static func millis(_ t: TimeInterval) -> UInt64 {
        // Capped at 30 days, so an infinite timeout converts.
        UInt64(min(max(0, (t * 1000).rounded(.up)), 30 * 24 * 3600 * 1000))
    }
}

/// Takes a queue's items. The pump thread waits long on
/// fasten_queue_next, which returns early for every item (spec §11,
/// Wakes); a flush or close wakes it to take the gate and takes the items
/// already waiting on its own thread, so the events it waited for are
/// written before it returns. The gate lets one thread take items at a
/// time, as fasten-core refuses a second concurrent next. Inserts go to
/// their own serial queue, one at a time as fasten-core hands them out, so
/// no thread taking items waits on the store; the pump waits for nothing
/// but the gate, which a flush or close holds while it writes the events
/// already waiting. While the queue is open a failed take is retried after
/// 100 ms (spec §11, Pump).
private final class Pump: @unchecked Sendable {
    static let retryWait: TimeInterval = 0.1
    static let reportEvery: TimeInterval = 10
    static let waitMs: UInt64 = 60_000

    let id: UInt64
    private let store: any AuditStore
    private let sysLog: (String, String, [String: Any]) -> Void
    private let onStored: (AuditRow) -> Void
    private let onInsertError: (AuditRow, Error) -> Void
    private let onStoredLineError: (String, Error) -> Void
    private let onPumpError: (Error) -> Void
    private let coreNext: QueueDrainer.CoreNext
    private var lastReport: Date?

    private let inserts = DispatchQueue(label: "fasten-queue-insert")
    private let cond = NSCondition()
    private var holder: Thread?
    private var waiting = 0
    private var done = false
    private let sealedLines = DispatchQueue(label: "fasten-queue-sealed")
    private var unsealed = 0           // stored rows whose sealed line is not written yet
    private var sealer: Thread?        // the thread writing one
    private var deadLetters = 0        // audit_drain_dead_letter events passed on

    init(id: UInt64, store: any AuditStore,
         sysLog: @escaping (String, String, [String: Any]) -> Void,
         onStored: @escaping (AuditRow) -> Void,
         onInsertError: @escaping (AuditRow, Error) -> Void,
         onStoredLineError: @escaping (String, Error) -> Void,
         onPumpError: @escaping (Error) -> Void,
         coreNext: @escaping QueueDrainer.CoreNext) {
        self.id = id
        self.store = store
        self.sysLog = sysLog
        self.onStored = onStored
        self.onInsertError = onInsertError
        self.onStoredLineError = onStoredLineError
        self.onPumpError = onPumpError
        self.coreNext = coreNext
    }

    var finished: Bool { guarded { done } }
    var deadLettered: Int { guarded { deadLetters } }
    /// Gone from fasten-core, with every sealed line written.
    var idle: Bool { guarded { done && unsealed == 0 } }

    func start() {
        let thread = Thread { [self] in run() }
        thread.name = "fasten-queue-pump"
        thread.start()
    }

    private func run() {
        while true {
            // The pump gives way to a flush or close waiting for the gate.
            guard acquire(until: .distantFuture, yielding: true) else { continue }
            let item = take(waitMs: Self.waitMs)
            let more = handle(item)
            release()
            if !more { return }
            // Off the gate, so a flush or close is not held up by the wait.
            if case .failed = item { Thread.sleep(forTimeInterval: Self.retryWait) }
        }
    }

    func drain(until deadline: Date) {
        if finished { return }
        // A flush from a sys line's output, on the thread holding the gate.
        let reentrant = guarded { holder === Thread.current }
        guard reentrant || acquire(until: deadline, yielding: false) else { return }
        defer { if !reentrant { release() } }
        while Date() < deadline {
            let item = take(waitMs: 0)
            switch item {
            case .timeout, .failed: return
            default: if !handle(item) { return }
            }
        }
    }

    /// Waits for the sealed lines of the rows already settled, unless
    /// called from one's output. False when one is still pending.
    func awaitSealed(until deadline: Date) -> Bool {
        cond.lock()
        defer { cond.unlock() }
        while unsealed > 0, sealer !== Thread.current, Date() < deadline {
            _ = cond.wait(until: min(deadline, Date().addingTimeInterval(0.1)))
        }
        return unsealed == 0 || sealer === Thread.current
    }

    private func acquire(until deadline: Date, yielding: Bool) -> Bool {
        cond.lock()
        defer { cond.unlock() }
        if !yielding {
            waiting += 1
            if holder != nil { _ = fasten_queue_wake(id, nil) }
        }
        defer { if !yielding { waiting -= 1 } }
        while holder != nil || (yielding && waiting > 0) {
            if Date() >= deadline { return false }
            // In slices: Foundation on Linux traps on a wait until distantFuture.
            _ = cond.wait(until: min(deadline, Date().addingTimeInterval(0.1)))
        }
        holder = Thread.current
        return true
    }

    private func release() {
        cond.lock()
        holder = nil
        cond.broadcast()
        cond.unlock()
    }

    private func guarded<T>(_ body: () -> T) -> T {
        cond.lock()
        defer { cond.unlock() }
        return body()
    }

    private enum Item {
        case insert(UInt64, String)
        case sys(String)
        case stored(String)
        case timeout
        case failed
        case closed
    }

    private func take(waitMs: UInt64) -> Item {
        let text: String
        do {
            text = try coreText { out, err in coreNext(id, waitMs, out, err) }
        } catch let e as CoreError where e.code == FASTEN_ERR_DRAINER_STOPPED {
            return .closed
        } catch {
            reportFailure(error)
            return .failed
        }
        switch memberText("kind", in: text) {
        case "\"insert\"":
            guard let token = memberText("token", in: text).flatMap({ UInt64($0) }),
                  let row = memberText("row", in: text) else { return .timeout }
            return .insert(token, row)
        case "\"sys\"": return memberText("line", in: text).map { .sys($0) } ?? .timeout
        case "\"stored\"": return memberText("row", in: text).map { .stored($0) } ?? .timeout
        case "\"closed\"": return .closed
        default: return .timeout
        }
    }

    // False once the queue is gone. Called holding the gate.
    private func handle(_ item: Item) -> Bool {
        switch item {
        case .insert(let token, let text):
            inserts.async { [self] in insert(token, text) }
        case .sys(let text):
            guard var fields = parseJSON(text) as? [String: Any],
                  let event = fields["event"] as? String else { break }
            let level = fields["level"] as? String ?? "info"
            for k in ["shape", "level", "event", "timestamp"] { fields[k] = nil }
            if event == "audit_drain_dead_letter" { guarded { deadLetters += 1 } }
            sysLog(level, event, fields)
        case .stored(let text):
            do {
                onStored(try AuditRow.fromCore(text))
            } catch {
                // The row is stored; only its sealed line is missing.
                let id = (parseJSON(text) as? [String: Any])?["id"] as? String ?? "(unknown id)"
                onStoredLineError(id, error)
            }
        case .timeout, .failed:
            break
        case .closed:
            guarded { done = true }
            return false
        }
        return true
    }

    private func reportFailure(_ error: Error) {
        let now = Date()
        let due = guarded { () -> Bool in
            if let last = lastReport, now.timeIntervalSince(last) < Self.reportEvery { return false }
            lastReport = now
            return true
        }
        if due { onPumpError(error) }
    }

    private func insert(_ token: UInt64, _ text: String) {
        guard let row = try? AuditRow.fromCore(text) else {
            settle(token, RowRejectedError("fasten-core handed over a row the SDK cannot read"))
            return
        }
        let stored: AuditRow
        do {
            stored = try store.storeOriginated(row)
        } catch {
            onInsertError(row, error)
            settle(token, error)
            return
        }
        // The row holds a queue slot until it is settled, and an emit from
        // the sealed line's output waits for a slot while the queue is
        // full, so the line is written after the settle, off this thread.
        // Counted first, so a flush that sees the row settled waits for it.
        guarded { unsealed += 1 }
        settle(token, nil)
        sealedLines.async { [self] in
            guarded { sealer = Thread.current }
            onStored(stored)
            cond.lock()
            unsealed -= 1
            sealer = nil
            cond.broadcast()
            cond.unlock()
        }
    }

    func settle(_ token: UInt64, _ error: Error?) {
        let result = error.map {
            jsonText(["ok": false, "error_type": "\(type(of: $0))", "rejected": $0 is RowRejectedError] as [String: Any])
        } ?? #"{"ok":true}"#
        var err: UnsafeMutablePointer<CChar>?
        let rc = fasten_queue_settle(id, token, result, &err)
        fasten_store_free_str(err)
        if rc.rawValue != 0 {
            fputs("fasten: audit queue settle failed: fasten-core error \(rc.rawValue)\n", stderr)
        }
    }
}
