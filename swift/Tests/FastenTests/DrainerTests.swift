import XCTest
import CFastenCore
@testable import Fasten

// spec/drainer-conformance.md

private let codes: [Code: Meta] = [
    "USER_CREATED": Meta(id: "USER_CREATED", domain: "user", category: "account",
                         action: "create", description: "Test", emitter: "test"),
]

private final class SysLog: @unchecked Sendable {
    private let lock = Lock()
    private var lines: [[String: Any]] = []

    func add(_ level: String, _ event: String, _ fields: [String: Any]) {
        var obj = fields
        obj["level"] = level
        obj["event"] = event
        lock.withLock { lines.append(obj) }
    }

    func capture(_ engine: Engine) {
        engine.transport.write = { [self] line in add(line) }
    }

    func add(_ line: String) {
        if let obj = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any] {
            lock.withLock { lines.append(obj) }
        }
    }

    var all: [[String: Any]] { lock.withLock { lines } }
    var events: [String] { all.compactMap { $0["event"] as? String } }
    func named(_ event: String) -> [[String: Any]] {
        all.filter { $0["event"] as? String == event }
    }
}

/// Fails the first `failures` inserts, and any insert before `downUntil`,
/// then stores rows. Inserts wait while the gate is closed.
private final class TestStore: AuditStore, @unchecked Sendable {
    private let lock = Lock()
    private var rows: [AuditRow] = []
    private var failuresLeft: Int
    private var gateOpen: Bool
    private var calls = 0
    private let downUntil: Date

    init(failures: Int = 0, gateOpen: Bool = true, downFor: TimeInterval = 0) {
        self.failuresLeft = failures
        self.gateOpen = gateOpen
        self.downUntil = Date().addingTimeInterval(downFor)
    }

    func insert(_ row: AuditRow) throws -> AuditRow {
        lock.withLock { calls += 1 }
        while !lock.withLock({ gateOpen }) { Thread.sleep(forTimeInterval: 0.005) }
        try lock.withLock {
            if failuresLeft > 0 {
                failuresLeft -= 1
                throw FastenError("insert failed")
            }
            if Date() < downUntil { throw FastenError("store down") }
            rows.append(row)
        }
        return row
    }
    func ping() throws {}
    func maxMonotonicSeq(sourceNodeID: String?) -> Int { 0 }

    func setGate(_ open: Bool) { lock.withLock { gateOpen = open } }
    var stored: [String] { lock.withLock { rows.map(\.id) } }
    var insertCalls: Int { lock.withLock { calls } }
}

private struct LeakyStoreError: Error {
    let message: String
}

/// Fails every insert with an error whose message carries a credential.
private final class FailingStore: AuditStore, @unchecked Sendable {
    private let message: String
    init(_ message: String) { self.message = message }
    func insert(_ row: AuditRow) throws -> AuditRow { throw LeakyStoreError(message: message) }
    func ping() throws {}
    func maxMonotonicSeq(sourceNodeID: String?) -> Int { 0 }
}

private final class SlowStore: AuditStore, @unchecked Sendable {
    private let delay: TimeInterval
    init(delay: TimeInterval) { self.delay = delay }
    func insert(_ row: AuditRow) throws -> AuditRow {
        Thread.sleep(forTimeInterval: delay)
        return row
    }
    func ping() throws {}
    func maxMonotonicSeq(sourceNodeID: String?) -> Int { 0 }
}

private func waitUntil(_ timeout: TimeInterval = 5, _ cond: () -> Bool) -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
        if cond() { return true }
        Thread.sleep(forTimeInterval: 0.01)
    }
    return cond()
}

extension QueueDrainer {
    /// Submits the row; true when it was queued.
    @discardableResult
    func enqueue(_ row: AuditRow) -> Bool {
        if case .queued = submit(row) { return true }
        return false
    }
}

/// Holds the insert of the row with target `holding` until `release()`;
/// stores every other row at once.
private final class HoldingStore: AuditStore, @unchecked Sendable {
    private let lock = Lock()
    private var rows: [String] = []
    private var held = true
    private let holding: String
    private let failing: String?

    init(holding: String, failing: String? = nil) {
        self.holding = holding
        self.failing = failing
    }

    func insert(_ row: AuditRow) throws -> AuditRow {
        if row.target == failing { throw FastenError("inline insert refused") }
        if row.target == holding {
            let deadline = Date().addingTimeInterval(10)
            while lock.withLock({ held }) && Date() < deadline { Thread.sleep(forTimeInterval: 0.005) }
        }
        lock.withLock { rows.append(row.target) }
        return row
    }
    func ping() throws {}
    func maxMonotonicSeq(sourceNodeID: String?) -> Int { 0 }

    func release() { lock.withLock { held = false } }
    var stored: [String] { lock.withLock { rows } }
}

private final class Once: @unchecked Sendable {
    private let lock = Lock()
    private var done = false

    func first() -> Bool {
        lock.withLock {
            defer { done = true }
            return !done
        }
    }
}

private final class Flag: @unchecked Sendable {
    private let lock = Lock()
    private var value = false
    func set() { lock.withLock { value = true } }
    var isSet: Bool { lock.withLock { value } }
}

/// Holds whoever waits until open() or their own deadline.
private final class Gate: @unchecked Sendable {
    private let flag = Flag()
    func open() { flag.set() }
    func wait(_ timeout: TimeInterval) {
        let deadline = Date().addingTimeInterval(timeout)
        while !flag.isSet && Date() < deadline { Thread.sleep(forTimeInterval: 0.005) }
    }
}

private func row(_ id: String) -> AuditRow {
    AuditRow(wireVersion: "1", id: id, originID: id, monotonicSeq: 0,
             timestamp: canonicalTS(Date()), code: "USER_CREATED", action: "create", severity: "info",
             serviceID: "svc", sourceNodeID: "node", tenantID: nil, actor: "a",
             actorKind: "user", target: "t", category: "account", domain: "user",
             method: "sdk", requestID: "req", detail: [:], shippedAt: nil,
             prevHash: "", hash: "")
}

final class DrainerConformanceTests: FastenTestCase {
    override func setUpWithError() throws {
        Fasten._resetForTests()
        try Fasten.register("user", codes: codes)
    }

    // §10: a re-init returns without waiting for the old queue, which
    // fasten-core retires; rows emitted before it reach the old store, and
    // flush waits for them.
    func testReinitLeavesTheOldQueueToDrainIntoItsStore() throws {
        let old = TestStore(gateOpen: false)
        let engine = Engine()
        try engine.configure(serviceID: "svc", nodeID: "node", store: old)
        let log = SysLog()
        log.capture(engine)
        try engine.emit(code: "USER_CREATED", target: "a", actor: "x")
        try engine.emit(code: "USER_CREATED", target: "b", actor: "x")
        XCTAssertTrue(waitUntil { old.insertCalls == 1 })

        let start = Date()
        let next = MemoryStore()
        try engine.configure(serviceID: "svc", nodeID: "node", store: next)
        XCTAssertLessThan(Date().timeIntervalSince(start), 1.0)
        try engine.emit(code: "USER_CREATED", target: "c", actor: "x")
        XCTAssertFalse(engine.flush(timeout: 0.2))
        old.setGate(true)
        XCTAssertTrue(engine.flush(timeout: 5))
        XCTAssertEqual(old.stored.count, 2)
        XCTAssertEqual(next.all().map(\.target), ["c"])
        XCTAssertTrue(engine.close(timeout: 1))
        XCTAssertEqual(log.named("audit_drain_install_incomplete").count, 0, "\(log.events)")
    }

    // §5: queueStats is nil with no queue (raise mode, after close) and
    // otherwise fasten-core's snapshot, including a dead letter.
    func testQueueStatsSnapshot() throws {
        XCTAssertNil(try Fasten.queueStats())
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: MemoryStore(), strategy: .raise)
        XCTAssertNil(try Fasten.queueStats())

        try Fasten.configure(serviceID: "svc", nodeID: "node", store: MemoryStore(), queueCapacity: 64)
        for t in ["a", "b", "c"] { try Fasten.emit("USER_CREATED", target: t, actor: "x") }
        XCTAssertTrue(Fasten.flush(timeout: 5))
        let s = try XCTUnwrap(try Fasten.queueStats())
        XCTAssertEqual(s.capacity, 64)
        XCTAssertEqual(s.depth, 0)
        XCTAssertEqual(s.drainedTotal, 3)
        XCTAssertEqual(s.finishedTotal, 3)
        XCTAssertGreaterThanOrEqual(s.highWater, 1)
        XCTAssertEqual(s.deadLetteredTotal, 0)
        XCTAssertEqual(s.retryCountActive, 0)
        XCTAssertNil(s.lastError)
        XCTAssertTrue(Fasten.close(timeout: 1))
        XCTAssertNil(try Fasten.queueStats())

        let engine = Engine()
        engine.transport.write = { _ in }
        engine.queueTuning["retry_initial_ms"] = 1
        engine.queueTuning["max_attempts"] = 2
        try engine.configure(serviceID: "svc", nodeID: "node", store: TestStore(failures: 2))
        try engine.emit(code: "USER_CREATED", target: "a", actor: "x")
        XCTAssertTrue(engine.flush(timeout: 2))
        let dead = try XCTUnwrap(try engine.queueStats())
        XCTAssertEqual(dead.deadLetteredTotal, 1)
        XCTAssertEqual(dead.unstoredTotal, 1)
        XCTAssertEqual(dead.deadLetterDepth, 1)
        XCTAssertTrue(engine.close(timeout: 1))
    }

    // A re-init after an earlier dead letter, with every pending row stored,
    // is complete.
    func testReinitIgnoresEarlierDeadLetters() throws {
        let store = TestStore(failures: 2)
        let engine = Engine()
        engine.queueTuning["retry_initial_ms"] = 1
        engine.queueTuning["max_attempts"] = 2
        try engine.configure(serviceID: "svc", nodeID: "node", store: store)
        let log = SysLog()
        log.capture(engine)
        try engine.emit(code: "USER_CREATED", target: "a", actor: "x")
        XCTAssertTrue(engine.flush(timeout: 2))
        XCTAssertEqual(log.named("audit_drain_dead_letter").count, 1)
        try engine.emit(code: "USER_CREATED", target: "b", actor: "x")
        try engine.configure(serviceID: "svc", nodeID: "node", store: MemoryStore())
        XCTAssertTrue(engine.flush(timeout: 2))
        XCTAssertEqual(store.stored.count, 1)
        XCTAssertTrue(engine.close(timeout: 1))
        XCTAssertEqual(log.named("audit_drain_install_incomplete").count, 0, "\(log.events)")
    }

    // §10: close() covers a drainer a re-init is still retiring, and every
    // drainer shares the one deadline.
    func testEngineCloseCoversRetiringDrainers() throws {
        let first = TestStore(gateOpen: false)
        let second = TestStore(gateOpen: false)
        let engine = Engine()
        try engine.configure(serviceID: "svc", nodeID: "node", store: first)
        let log = SysLog()
        log.capture(engine)
        try engine.emit(code: "USER_CREATED", target: "a", actor: "x")
        XCTAssertTrue(waitUntil { first.insertCalls == 1 })

        let reinit = expectation(description: "re-init returns")
        DispatchQueue.global().async {
            do {
                try engine.configure(serviceID: "svc", nodeID: "node", store: second)
            } catch {
                XCTFail("\(error)")
            }
            reinit.fulfill()
        }
        // Logged after the swap, before the old drainer is retired.
        XCTAssertTrue(waitUntil { !log.named("audit_chain_unavailable").isEmpty })
        try engine.emit(code: "USER_CREATED", target: "b", actor: "x")
        XCTAssertTrue(waitUntil { second.insertCalls == 1 })

        let start = Date()
        XCTAssertFalse(engine.close(timeout: 1))
        XCTAssertLessThan(Date().timeIntervalSince(start), 1.6)
        first.setGate(true)
        second.setGate(true)
        wait(for: [reinit], timeout: 15)
    }

    // §10: close() flushes for half the timeout first, so a store back
    // within that time gets the row.
    func testCloseFlushesBeforeStopping() throws {
        let store = TestStore(downFor: 0.3)
        let engine = Engine()
        try engine.configure(serviceID: "svc", nodeID: "node", store: store)
        let log = SysLog()
        log.capture(engine)
        try engine.emit(code: "USER_CREATED", target: "a", actor: "x")
        Thread.sleep(forTimeInterval: 0.05)
        XCTAssertTrue(engine.close(timeout: 2))
        XCTAssertEqual(store.stored.count, 1)
        XCTAssertTrue(log.named("audit_drain_lost_at_stop").isEmpty, "\(log.events)")
    }

    func testCloseWithTheStoreDownReturnsFalseWithinTheTimeout() throws {
        let store = TestStore(failures: 1_000)
        let engine = Engine()
        try engine.configure(serviceID: "svc", nodeID: "node", store: store)
        try engine.emit(code: "USER_CREATED", target: "a", actor: "x")
        let start = Date()
        XCTAssertFalse(engine.close(timeout: 1))
        XCTAssertLessThan(Date().timeIntervalSince(start), 1.5)
    }

    // §10: a row the new drainer loses while close() waits on a slow insert
    // in the retiring one still makes close() return false.
    func testCloseCountsALossWhileWaitingOnARetiringDrainer() throws {
        let first = TestStore(gateOpen: false)
        let second = TestStore(failures: 1_000)
        let engine = Engine()
        try engine.configure(serviceID: "svc", nodeID: "node", store: first)
        let log = SysLog()
        log.capture(engine)
        try engine.emit(code: "USER_CREATED", target: "a", actor: "x")
        XCTAssertTrue(waitUntil { first.insertCalls == 1 })

        let reinit = expectation(description: "re-init returns")
        DispatchQueue.global().async {
            do {
                try engine.configure(serviceID: "svc", nodeID: "node", store: second)
            } catch {
                XCTFail("\(error)")
            }
            reinit.fulfill()
        }
        XCTAssertTrue(waitUntil { !log.named("audit_chain_unavailable").isEmpty })
        try engine.emit(code: "USER_CREATED", target: "b", actor: "x")
        XCTAssertTrue(waitUntil { second.insertCalls >= 1 })

        // The slow insert finishes after the flush, well inside the timeout.
        DispatchQueue.global().asyncAfter(deadline: .now() + 1.3) { first.setGate(true) }
        XCTAssertFalse(engine.close(timeout: 2))
        XCTAssertEqual(first.stored.count, 1)
        XCTAssertEqual(log.named("audit_drain_lost_at_stop").count, 1, "\(log.events)")
        wait(for: [reinit], timeout: 15)
    }

    // §6: flush() returns only after the event that settled the row.
    func testFlushWaitsForTheSettlingEvent() throws {
        for (failures, event) in [(1, "audit_drain_recovered"), (1_000, "audit_drain_dead_letter")] {
            let log = SysLog()
            let drainer = try QueueDrainer(
                store: TestStore(failures: failures), tuning: ["retry_initial_ms": 1, "retry_max_ms": 1, "retry_jitter": false, "max_attempts": 2],
                sysLog: { level, name, fields in
                    if name == event { Thread.sleep(forTimeInterval: 0.2) }
                    log.add(level, name, fields)
                })
            drainer.enqueue(row("r1"))
            XCTAssertTrue(drainer.flush(timeout: 2))
            XCTAssertEqual(log.named(event).count, 1, event)
            XCTAssertTrue(drainer.statsJSON.contains("\"depth\":0"), drainer.statsJSON)
            drainer.close()
        }
    }

    // §4: a row stored straight after a dead letter reports recovery, and
    // each failing row reports its own first failure.
    func testRecoveryIsReportedAfterADeadLetter() throws {
        let cases: [(Int, [String])] = [
            (2, ["audit_drain_failed", "audit_drain_dead_letter", "audit_drain_recovered"]),
            (3, ["audit_drain_failed", "audit_drain_dead_letter", "audit_drain_failed",
                 "audit_drain_recovered"]),
        ]
        for (failures, want) in cases {
            let log = SysLog()
            let drainer = try QueueDrainer(
                store: TestStore(failures: failures), tuning: ["retry_initial_ms": 1, "retry_max_ms": 1, "retry_jitter": false, "max_attempts": 2],
                sysLog: { level, name, fields in log.add(level, name, fields) })
            drainer.enqueue(row("a"))
            drainer.enqueue(row("b"))
            XCTAssertTrue(drainer.flush(timeout: 5))
            XCTAssertEqual(log.events.filter { $0.hasPrefix("audit_drain_") }, want, "failures=\(failures)")
            drainer.close()
        }
    }

    // §10: a row whose one shutdown attempt fails is reported.
    func testRowFailingItsStopAttemptIsReportedLost() throws {
        let store = TestStore(failures: 1_000)
        let engine = Engine()
        try engine.configure(serviceID: "svc", nodeID: "node", store: store)
        let log = SysLog()
        log.capture(engine)
        try engine.emit(code: "USER_CREATED", target: "a", actor: "x")
        XCTAssertTrue(waitUntil { store.insertCalls >= 1 })
        engine.reset()

        let lost = log.named("audit_drain_lost_at_stop")
        XCTAssertEqual(lost.count, 1, "\(log.events)")
        XCTAssertEqual(lost.first?["error_type"] as? String, "FastenError")
        XCTAssertNotNil(lost.first?["row_id"] as? String)
    }

    // §6: rows emitted after flush() is called do not move its target.
    func testFlushIgnoresRowsQueuedAfterTheCall() throws {
        let drainer = try QueueDrainer(store: SlowStore(delay: 0.01), capacity: 10_000)
        defer { drainer.close(timeout: 0.5) }
        let lock = Lock()
        var queued = 0
        var stopped = false
        let producer = expectation(description: "producer stops")
        // Faster than the store drains, so a target retaken later is never met.
        DispatchQueue.global().async {
            let deadline = Date().addingTimeInterval(5)
            while !lock.withLock({ stopped }) && Date() < deadline {
                drainer.enqueue(row("r\(lock.withLock { queued })"))
                lock.withLock { queued += 1 }
                Thread.sleep(forTimeInterval: 0.002)
            }
            producer.fulfill()
        }
        XCTAssertTrue(waitUntil { lock.withLock { queued } >= 30 })
        XCTAssertTrue(drainer.flush(timeout: 1.5), drainer.statsJSON)
        lock.withLock { stopped = true }
        wait(for: [producer], timeout: 10)
    }

    // §6: a dead-lettered row counts toward flush().
    func testFlushReturnsOnceAPendingRowIsDeadLettered() throws {
        let drainer = try QueueDrainer(store: TestStore(failures: 1_000), tuning: ["retry_initial_ms": 1, "retry_max_ms": 5, "retry_jitter": false, "max_attempts": 3])
        defer { drainer.close() }
        drainer.enqueue(row("r1"))
        XCTAssertTrue(drainer.flush(timeout: 2))
        XCTAssertTrue(drainer.statsJSON.contains("\"dead_lettered_total\":1"), drainer.statsJSON)
        XCTAssertTrue(drainer.statsJSON.contains("\"depth\":0"), drainer.statsJSON)
    }

    // §4 capacity thresholds: once per crossing, re-armed below 50 %.
    func testCapacityThresholdEvents() throws {
        let store = TestStore(gateOpen: false)
        let engine = Engine()
        try engine.configure(serviceID: "svc", nodeID: "node", store: store, queueCapacity: 4)
        let log = SysLog()
        log.capture(engine)
        for i in 0..<4 { try engine.emit(code: "USER_CREATED", target: "t\(i)", actor: "x") }
        // Written by the pump while the store holds the first row.
        XCTAssertTrue(waitUntil { !log.named("audit_queue_near_full").isEmpty }, "\(log.events)")

        let high = log.named("audit_queue_high_water")
        let full = log.named("audit_queue_near_full")
        XCTAssertEqual(high.count, 1)
        XCTAssertEqual(high.first?["level"] as? String, "warn")
        XCTAssertEqual(high.first?["depth"] as? Int, 2)
        XCTAssertEqual(high.first?["capacity"] as? Int, 4)
        XCTAssertEqual(full.count, 1)
        XCTAssertEqual(full.first?["level"] as? String, "error")
        XCTAssertEqual(full.first?["depth"] as? Int, 4)

        store.setGate(true)
        XCTAssertTrue(engine.flush(timeout: 5))
        store.setGate(false)
        for i in 4..<6 { try engine.emit(code: "USER_CREATED", target: "t\(i)", actor: "x") }
        XCTAssertTrue(waitUntil { log.named("audit_queue_high_water").count == 2 }, "\(log.events)")
        XCTAssertEqual(log.named("audit_queue_near_full").count, 1)
        store.setGate(true)
        XCTAssertTrue(engine.flush(timeout: 5))
    }

    // V-11 on the engine's default backoff (about 3 s).
    func testDrainStateEventsFireInOrder() throws {
        let store = TestStore(failures: 5)
        let engine = Engine()
        try engine.configure(serviceID: "svc", nodeID: "node", store: store)
        let log = SysLog()
        log.capture(engine)
        try engine.emit(code: "USER_CREATED", target: "a", actor: "x")
        XCTAssertTrue(engine.flush(timeout: 10))

        let drain = log.events.filter { $0.hasPrefix("audit_drain_") }
        XCTAssertEqual(drain, ["audit_drain_failed", "audit_drain_degraded", "audit_drain_recovered"])
        XCTAssertEqual(log.named("audit_drain_failed").first?["error"] as? String,
                       "FastenError")
        let degraded = log.named("audit_drain_degraded").first
        XCTAssertEqual(degraded?["retry_count"] as? Int, 5)
        XCTAssertEqual(degraded?["last_error"] as? String, "FastenError")
        XCTAssertNotNil(degraded?["in_backoff_seconds"] as? Double)
        let after = log.named("audit_drain_recovered").first?["recovery_after_seconds"] as? Double
        XCTAssertGreaterThan(after ?? 0, 0)
    }
}

final class DrainerStopTests: FastenTestCase {
    override func setUpWithError() throws {
        Fasten._resetForTests()
        try Fasten.register("user", codes: codes)
    }

    // V-10
    func testDeadLetterEvent() throws {
        let log = SysLog()
        let drainer = try QueueDrainer(store: TestStore(failures: 1_000), tuning: ["retry_initial_ms": 1, "retry_max_ms": 5, "retry_jitter": false, "max_attempts": 3],
                                   sysLog: log.add)
        defer { drainer.close() }
        drainer.enqueue(row("r1"))
        XCTAssertTrue(drainer.flush(timeout: 2))
        let dead = log.named("audit_drain_dead_letter")
        XCTAssertEqual(dead.count, 1)
        XCTAssertEqual(dead.first?["row_id"] as? String, "r1")
        XCTAssertEqual(dead.first?["attempt_count"] as? Int, 3)
        XCTAssertEqual(dead.first?["last_error"] as? String, "FastenError")
    }

    // A settle fasten-core refuses is reported on stderr by its code.
    func testSettleFailureIsReported() throws {
        let drainer = try QueueDrainer(store: MemoryStore())
        defer { drainer.close() }
        fflush(stderr)
        let pipe = Pipe()
        let saved = dup(STDERR_FILENO)
        dup2(pipe.fileHandleForWriting.fileDescriptor, STDERR_FILENO)
        drainer.settle(1 << 40, nil)
        fflush(stderr)
        dup2(saved, STDERR_FILENO)
        close(saved)
        pipe.fileHandleForWriting.closeFile()
        let err = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        XCTAssertTrue(err.contains("fasten: audit queue settle failed: fasten-core error 4"), err)
    }

    func testDrainEventErrorsNameTheTypeNeverTheMessage() throws {
        let secret = "insert failed: bearer eyJhbGciOiJIUzI1NiJ9.c2VjcmV0"
        let log = SysLog()
        let drainer = try QueueDrainer(store: FailingStore(secret),
                                       tuning: ["retry_initial_ms": 1, "retry_max_ms": 5, "retry_jitter": false, "max_attempts": 6],
                                       sysLog: log.add)
        defer { drainer.close() }
        drainer.enqueue(row("r1"))
        XCTAssertTrue(drainer.flush(timeout: 5))
        var errors: [String: String] = [:]
        for line in log.all {
            for key in ["error", "last_error"] {
                if let v = line[key] as? String { errors["\(line["event"] ?? "")." + key] = v }
            }
            let text = String(data: try JSONSerialization.data(withJSONObject: line), encoding: .utf8) ?? ""
            XCTAssertFalse(text.contains("bearer"), text)
        }
        XCTAssertEqual(errors, [
            "audit_drain_failed.error": "LeakyStoreError",
            "audit_drain_degraded.last_error": "LeakyStoreError",
            "audit_drain_dead_letter.last_error": "LeakyStoreError",
        ])
    }

    // §11: once the close has finished the queue is gone: a submit is
    // refused with no event, and the caller stores the row.
    func testSubmitAfterCloseIsRefused() throws {
        let log = SysLog()
        let drainer = try QueueDrainer(store: MemoryStore(), sysLog: log.add)
        XCTAssertTrue(drainer.close())
        XCTAssertTrue(waitUntil { drainer.statsJSON == "null" })
        guard case .stopped = drainer.submit(row("late")) else { return XCTFail("queued after close") }
        XCTAssertTrue(log.named("audit_drain_abandoned").isEmpty, "\(log.events)")
        XCTAssertTrue(drainer.flush(timeout: 1))
        XCTAssertTrue(drainer.close(), "a second close returns the first one's result")
    }

    // A queue whose engine is dropped before close() is closed in the
    // background: its rows still get their attempt.
    func testADroppedEngineStillStoresItsQueuedRows() throws {
        let store = TestStore(gateOpen: false)
        var engine: Engine? = Engine()
        engine?.transport.write = { _ in }
        try engine?.configure(serviceID: "svc", nodeID: "node", store: store)
        for t in ["a", "b", "c"] { try engine?.emit(code: "USER_CREATED", target: t, actor: "x") }
        XCTAssertTrue(waitUntil { store.insertCalls == 1 })
        weak var gone = engine
        engine = nil
        XCTAssertNil(gone)
        store.setGate(true)
        XCTAssertTrue(waitUntil { store.stored.count == 3 }, "\(store.stored)")
    }

    // §11: an emit from the output on the pump thread, with the queue full,
    // is refused and stored inline rather than waiting on the pump itself.
    func testEmitOnThePumpThreadWithTheQueueFullIsStoredInline() throws {
        let store = HoldingStore(holding: "a")
        let engine = Engine()
        let log = SysLog()
        let once = Once()
        try engine.configure(serviceID: "svc", nodeID: "node", store: store, queueCapacity: 1, output: { line in
            log.add(line)
            if line.contains("audit_queue_near_full") && once.first() {
                try? engine.emit(code: "USER_CREATED", target: "inline", actor: "x")
            }
        })
        try engine.emit(code: "USER_CREATED", target: "a", actor: "x")
        XCTAssertTrue(waitUntil { store.stored.contains("inline") }, "\(log.events)")
        XCTAssertTrue(waitUntil { !log.named("audit_drain_stored_inline").isEmpty }, "\(log.events)")
        XCTAssertEqual(log.named("audit_drain_abandoned").first?["reason"] as? String,
                       "queue_full_on_pump_thread", "\(log.events)")
        store.release()
        XCTAssertTrue(engine.close(timeout: 2))
        XCTAssertEqual(store.stored.sorted(), ["a", "inline"])
    }

    func testCloseReturnsFalseWhenARowIsLost() throws {
        let log = SysLog()
        let drainer = try QueueDrainer(store: TestStore(failures: 1_000), sysLog: log.add)
        drainer.enqueue(row("r1"))
        XCTAssertTrue(waitUntil { log.events.contains("audit_drain_failed") })
        XCTAssertFalse(drainer.close(timeout: 2))
        XCTAssertEqual(log.named("audit_drain_lost_at_stop").first?["row_id"] as? String, "r1")
    }

    // close() waits for an insert in progress.
    func testCloseWaitsForAnInsertInProgress() throws {
        let store = TestStore(gateOpen: false)
        let drainer = try QueueDrainer(store: store)
        drainer.enqueue(row("r1"))
        XCTAssertTrue(waitUntil { store.insertCalls == 1 })
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) { store.setGate(true) }
        XCTAssertTrue(drainer.close(timeout: 2))
        XCTAssertEqual(store.stored, ["r1"])
    }

    func testCloseTimeoutReportsTheRowsStillHeld() throws {
        let log = SysLog()
        let store = TestStore(gateOpen: false)
        let drainer = try QueueDrainer(store: store, sysLog: log.add)
        drainer.enqueue(row("r1"))
        drainer.enqueue(row("r2"))
        XCTAssertTrue(waitUntil { store.insertCalls == 1 })
        XCTAssertFalse(drainer.close(timeout: 0.1))
        XCTAssertTrue(waitUntil { log.named("audit_drain_lost_at_stop").count == 2 }, "\(log.events)")
        XCTAssertEqual(log.named("audit_drain_lost_at_stop").compactMap { $0["row_id"] as? String },
                       ["r1", "r2"])
        store.setGate(true)
    }

    // An insert left running at the close deadline keeps the drainer alive,
    // and releasing the drainer does not wait for it.
    func testDrainerOutlivesACloseTimeout() throws {
        let log = SysLog()
        let store = TestStore(gateOpen: false)
        var drainer: QueueDrainer? = try QueueDrainer(store: store, sysLog: log.add)
        drainer?.enqueue(row("r1"))
        XCTAssertTrue(waitUntil { store.insertCalls == 1 })

        let start = Date()
        let closed = drainer!.close(timeout: 0.2)
        drainer = nil
        let elapsed = Date().timeIntervalSince(start)
        XCTAssertFalse(closed)
        XCTAssertLessThan(elapsed, 1.0)

        // The insert returns after the drainer was released.
        store.setGate(true)
        XCTAssertTrue(waitUntil { !log.named("audit_drain_recovered_at_stop").isEmpty })
        XCTAssertEqual(store.stored, ["r1"])
        XCTAssertEqual(log.named("audit_drain_lost_at_stop").compactMap { $0["row_id"] as? String }, ["r1"])
        XCTAssertEqual(log.named("audit_drain_recovered_at_stop").first?["row_ids"] as? [String], ["r1"])
    }

    func testEngineCloseReportsLossAndLaterEmitsStoreInline() throws {
        let failing = TestStore(failures: 1_000)
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: failing)
        try Fasten.emit("USER_CREATED", target: "a", actor: "x")
        XCTAssertTrue(waitUntil { failing.insertCalls >= 1 })
        XCTAssertFalse(Fasten.close(timeout: 2))

        let store = MemoryStore()
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: store)
        XCTAssertTrue(Fasten.close())
        try Fasten.emit("USER_CREATED", target: "b", actor: "x")
        XCTAssertEqual(store.all().map(\.target), ["b"])
    }

    // A row dead-lettered while close runs is not stored, so close is false.
    func testCloseIsFalseForARowDeadLetteredWhileItRuns() throws {
        let engine = Engine()
        engine.transport.write = { _ in }
        engine.transport.warn = { _ in }
        // The second, last attempt comes once close has begun.
        engine.queueTuning["retry_initial_ms"] = 200
        engine.queueTuning["retry_max_ms"] = 200
        engine.queueTuning["retry_jitter"] = false
        engine.queueTuning["max_attempts"] = 2
        let store = TestStore(failures: 1_000)
        try engine.configure(serviceID: "svc", nodeID: "node", store: store)
        try engine.emit(code: "USER_CREATED", target: "a", actor: "x")
        XCTAssertFalse(engine.close(timeout: 2))
        XCTAssertEqual(store.insertCalls, 2)
    }

    // A row stored inline after close whose insert fails: the event names
    // the error's type, never its message.
    func testInlineFallbackEventNamesTheErrorType() throws {
        let engine = Engine()
        let log = SysLog()
        log.capture(engine)
        engine.transport.warn = { _ in }
        try engine.configure(serviceID: "svc", nodeID: "node", store: FailingStore("bearer secret-token"))
        XCTAssertTrue(engine.close(timeout: 2))
        try engine.emit(code: "USER_CREATED", target: "b", actor: "x")
        let failed = log.named("audit_sync_fallback_failed")
        XCTAssertEqual(failed.count, 1, "\(log.events)")
        XCTAssertEqual(failed.first?["error_type"] as? String, "LeakyStoreError")
        XCTAssertNil(failed.first?["error"])
        XCTAssertFalse(log.all.contains { "\($0)".contains("secret-token") }, "\(log.all)")
    }

    // §10 step 3: a re-init that drops the queue (raise, or no store)
    // reports an old queue it could not drain.
    func testReinitDroppingTheQueueReportsInstallIncomplete() throws {
        for drop in ["raise", "no store"] {
            let store = TestStore(failures: 1_000)
            let engine = Engine()
            engine.installFlushTimeout = 0.2
            engine.stopTimeout = 0.2
            try engine.configure(serviceID: "svc", nodeID: "node", store: store)
            let log = SysLog()
            log.capture(engine)
            try engine.emit(code: "USER_CREATED", target: "a", actor: "x")
            XCTAssertTrue(waitUntil { store.insertCalls >= 1 })
            if drop == "raise" {
                try engine.configure(serviceID: "svc", nodeID: "node", store: MemoryStore(), strategy: .raise)
            } else {
                try engine.configure(serviceID: "svc", nodeID: "node")
            }
            let incomplete = log.named("audit_drain_install_incomplete")
            XCTAssertEqual(incomplete.count, 1, "\(drop): \(log.events)")
            XCTAssertEqual(incomplete.first?["flushed"] as? Bool, false, drop)
            XCTAssertEqual(incomplete.first?["unstored"] as? Int, 1, drop)
            XCTAssertTrue(waitUntil { log.named("audit_drain_lost_at_stop").count == 1 }, "\(drop): \(log.events)")
        }
    }

    // A dropping re-init whose old queue stored every row is complete.
    func testReinitDroppingADrainedQueueIsComplete() throws {
        let engine = Engine()
        try engine.configure(serviceID: "svc", nodeID: "node", store: MemoryStore())
        let log = SysLog()
        log.capture(engine)
        try engine.emit(code: "USER_CREATED", target: "a", actor: "x")
        try engine.configure(serviceID: "svc", nodeID: "node", store: MemoryStore(), strategy: .raise)
        XCTAssertTrue(log.named("audit_drain_install_incomplete").isEmpty, "\(log.events)")
    }

    // A flush fasten-core fails is false and reported; a queue already
    // gone has nothing pending.
    func testFlushIsFalseWhenFastenCoreFailsIt() throws {
        let failures = Lock()
        var reported: [String] = []
        let failing = try QueueDrainer(store: MemoryStore(),
                                       onFlushError: { e in failures.withLock { reported.append(describeError(e)) } },
                                       coreFlush: { _, _, _, _ in FASTEN_ERR_UNKNOWN })
        defer { failing.close() }
        XCTAssertFalse(failing.flush(timeout: 1))
        XCTAssertEqual(failures.withLock { reported }, ["CoreError(99): fasten-core error 99"])

        let gone = try QueueDrainer(store: MemoryStore(),
                                    onFlushError: { e in XCTFail("reported \(e)") },
                                    coreFlush: { _, _, _, _ in FastenErrorCode(rawValue: UInt32(FASTEN_ERR_DRAINER_STOPPED)) })
        defer { gone.close() }
        XCTAssertTrue(gone.flush(timeout: 1))
    }

    // §11 Pump: after a failed take the pump waits 100 ms and takes again,
    // reporting a run of failures once, so the rows behind it are stored.
    func testThePumpKeepsTakingAfterAFailedTake() throws {
        let state = Lock()
        var calls = 0, reports = 0, stored = 0
        var firstFailure = Date(), firstTake = Date()
        let drainer = try QueueDrainer(
            store: MemoryStore(),
            onStored: { _ in state.withLock { stored += 1 } },
            onPumpError: { _ in state.withLock { reports += 1 } },
            coreNext: { id, wait, out, err in
                let n = state.withLock { () -> Int in
                    calls += 1
                    if calls == 1 { firstFailure = Date() }
                    if calls == 5 { firstTake = Date() }
                    return calls
                }
                if n <= 4 { return FASTEN_ERR_UNKNOWN }
                return fasten_queue_next(id, wait, out, err)
            })
        defer { drainer.close() }
        XCTAssertTrue(drainer.enqueue(row("r1")))
        XCTAssertTrue(drainer.flush(timeout: 5), drainer.statsJSON)
        XCTAssertTrue(waitUntil { state.withLock { stored } == 1 })
        XCTAssertEqual(state.withLock { reports }, 1, "reported once in 10 s")
        // Four failed takes, each followed by a 100 ms wait.
        XCTAssertGreaterThanOrEqual(state.withLock { firstTake.timeIntervalSince(firstFailure) }, 0.4)
    }

    // While every take fails, flush and close still return by their deadlines.
    func testFlushAndCloseKeepTheirDeadlinesWhileTakesFail() throws {
        let healthy = Flag()
        let drainer = try QueueDrainer(
            store: MemoryStore(),
            onPumpError: { _ in },
            coreNext: { id, wait, out, err in
                if !healthy.isSet { return FASTEN_ERR_UNKNOWN }
                return fasten_queue_next(id, wait, out, err)
            })
        // So the pump sees the queue closed and ends.
        defer { healthy.set() }
        XCTAssertTrue(drainer.enqueue(row("r1")))
        var start = Date()
        XCTAssertFalse(drainer.flush(timeout: 0.3))
        XCTAssertLessThan(Date().timeIntervalSince(start), 1.0)
        start = Date()
        XCTAssertFalse(drainer.close(timeout: 0.3))
        XCTAssertLessThan(Date().timeIntervalSince(start), 1.0)
    }

    // A queue fasten-core will not open fails configure, which leaves the
    // last configuration and its queue in place.
    func testConfigureThrowsWhenTheQueueDoesNotOpen() throws {
        let engine = Engine()
        let first = MemoryStore()
        try engine.configure(serviceID: "svc", nodeID: "node", store: first)
        engine.queueTuning = ["no_such_option": 1]
        let second = MemoryStore()
        XCTAssertThrowsError(try engine.configure(serviceID: "other", nodeID: "node", store: second)) { error in
            XCTAssertTrue("\(error)".contains("the audit queue did not start"), "\(error)")
        }
        try engine.emit(code: "USER_CREATED", target: "a", actor: "x")
        XCTAssertTrue(engine.flush(timeout: 2))
        XCTAssertEqual(first.maxMonotonicSeq(), 1)
        XCTAssertEqual(second.maxMonotonicSeq(), 0)
        XCTAssertEqual(engine.serviceID, "svc")
        XCTAssertTrue(engine.close(timeout: 2))
    }

    // §6: flush promises the events are written, sealed lines included.
    func testFlushIsFalseWhileASealedLineIsStillBeingWritten() throws {
        let entered = Flag()
        let gate = Gate()
        let drainer = try QueueDrainer(store: MemoryStore(), onStored: { _ in
            entered.set()
            gate.wait(10)
        })
        defer { gate.open(); drainer.close(timeout: 2) }
        drainer.enqueue(row("r1"))
        XCTAssertTrue(waitUntil { entered.isSet })
        XCTAssertFalse(drainer.flush(timeout: 0.2))
        gate.open()
        XCTAssertTrue(drainer.flush(timeout: 3))
    }

    // A queue a re-init replaced counts until its sealed lines are written,
    // even once fasten-core has retired it.
    func testFlushWaitsForTheSealedLinesOfARetiredQueue() throws {
        let entered = Flag()
        let gate = Gate()
        let lines = Lock()
        var written: [String] = []
        let old = try QueueDrainer(store: MemoryStore(), onStored: { row in
            entered.set()
            gate.wait(10)
            lines.withLock { written.append(row.id) }
        })
        old.enqueue(row("r1"))
        XCTAssertTrue(waitUntil { entered.isSet })
        let next = try QueueDrainer(store: MemoryStore(), replacing: old)
        defer { gate.open(); next.close(timeout: 2) }
        XCTAssertTrue(waitUntil { old.statsJSON == "null" })
        XCTAssertFalse(next.flush(timeout: 0.3))
        gate.open()
        XCTAssertTrue(next.flush(timeout: 3))
        XCTAssertEqual(lines.withLock { written }, ["r1"])
    }

    // §10: close returns within its timeout with a sealed line pending.
    func testCloseKeepsItsBoundWithASealedLinePending() throws {
        let entered = Flag()
        let gate = Gate()
        let drainer = try QueueDrainer(store: MemoryStore(), onStored: { _ in
            entered.set()
            gate.wait(10)
        })
        defer { gate.open() }
        drainer.enqueue(row("r1"))
        XCTAssertTrue(waitUntil { entered.isSet })
        let start = Date()
        drainer.close(timeout: 0.05)
        XCTAssertLessThan(Date().timeIntervalSince(start), 0.3)
    }

    // An inline insert that fails writes the store's message to stderr, as
    // a queued one does.
    func testInlineInsertFailureReportsTheStoreMessage() throws {
        let store = HoldingStore(holding: "a", failing: "inline")
        let engine = Engine()
        let log = SysLog()
        let once = Once()
        let warnings = Lock()
        var warned: [String] = []
        engine.transport.warn = { w in warnings.withLock { warned.append(w) } }
        try engine.configure(serviceID: "svc", nodeID: "node", store: store, queueCapacity: 1, output: { line in
            log.add(line)
            if line.contains("audit_queue_near_full") && once.first() {
                try? engine.emit(code: "USER_CREATED", target: "inline", actor: "x")
            }
        })
        try engine.emit(code: "USER_CREATED", target: "a", actor: "x")
        XCTAssertTrue(waitUntil { !log.named("audit_sync_fallback_failed").isEmpty }, "\(log.events)")
        let w = warnings.withLock { warned }
        XCTAssertTrue(w.contains { $0.hasSuffix(" not stored: FastenError: inline insert refused") }, "\(w)")
        store.release()
        _ = engine.close(timeout: 2)
    }
}
