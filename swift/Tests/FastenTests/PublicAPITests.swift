import Foundation
import XCTest
import Fasten

// No @testable import: these tests compile only against the public API, as
// an app's code would.

private final class RefusingStore: AuditStore, @unchecked Sendable {
    private let lock = NSLock()
    private var calls = 0

    func insert(_ row: AuditRow) throws -> AuditRow {
        lock.lock(); calls += 1; lock.unlock()
        throw RowRejectedError("refused by the custom store")
    }
    func ping() throws {}
    func maxMonotonicSeq(sourceNodeID: String?) -> Int { 0 }

    var insertCalls: Int { lock.lock(); defer { lock.unlock() }; return calls }
}

private final class SealingStore: AuditStore, @unchecked Sendable {
    private let lock = NSLock()
    private(set) var last: AuditRow?

    var seals: Bool { true }
    func insert(_ row: AuditRow) throws -> AuditRow { row }
    func allocateAndInsertOriginated(_ row: AuditRow, seal: Sealer) throws -> AuditRow {
        lock.lock(); defer { lock.unlock() }
        let sealed = try seal.seal(prevHash: last?.hash ?? "genesis", monotonicSeq: (last?.monotonicSeq ?? 0) + 1)
        last = sealed
        return sealed
    }
    func ping() throws {}
    func maxMonotonicSeq(sourceNodeID: String?) -> Int { last?.monotonicSeq ?? 0 }
}

private final class Lines: @unchecked Sendable {
    private let lock = NSLock()
    private var lines: [[String: Any]] = []

    func add(_ line: String) {
        guard let obj = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any] else { return }
        lock.lock(); lines.append(obj); lock.unlock()
    }
    func named(_ event: String) -> [[String: Any]] {
        lock.lock(); defer { lock.unlock() }
        return lines.filter { $0["event"] as? String == event }
    }
}

final class PublicAPITests: FastenTestCase {
    override func setUp() { Fasten._resetForTests() }
    override func tearDown() { Fasten._resetForTests() }

    // spec/drainer-conformance.md 3: a custom store's refusal is dead-lettered
    // on the first attempt, not retried up to max attempts.
    func testCustomStoreThrowingRowRejectedErrorIsDeadLetteredAtOnce() throws {
        try Fasten.register("user", codes: [
            "USER_CREATED": Meta(id: "USER_CREATED", domain: "user", category: "account",
                                 action: "create", description: "Test", emitter: "test"),
        ])
        let store = RefusingStore()
        let lines = Lines()
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: store,
                             output: { lines.add($0) })
        try Fasten.emit("USER_CREATED", target: "a", actor: "x")
        XCTAssertTrue(Fasten.flush(timeout: 5))

        XCTAssertEqual(store.insertCalls, 1)
        XCTAssertEqual(lines.named("audit_drain_failed").count, 0)
        let dead = lines.named("audit_drain_dead_letter")
        XCTAssertEqual(dead.count, 1)
        XCTAssertEqual(dead.first?["attempt_count"] as? Int, 1)
        XCTAssertEqual(dead.first?["last_error"] as? String, "RowRejectedError", "\(dead)")
    }

    func testACustomStoreSealsThroughTheSealer() throws {
        try Fasten.register("user", codes: [
            "USER_CREATED": Meta(id: "USER_CREATED", domain: "user", category: "account",
                                 action: "create", description: "Test", emitter: "test"),
        ])
        let store = SealingStore()
        let lines = Lines()
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: store, strategy: .raise,
                             output: { lines.add($0) })
        try Fasten.emit("USER_CREATED", target: "a", actor: "x")
        let row = try XCTUnwrap(store.last)
        XCTAssertEqual(row.monotonicSeq, 1)
        XCTAssertEqual(row.prevHash, "genesis")
        XCTAssertEqual(row.hash.count, 64)
        XCTAssertEqual(row.canonicalFormID, "2")
        XCTAssertEqual(lines.named("audit_chain_unavailable").count, 0)
    }

    // The enum values generated from spec/row-schema.json reach the line as
    // the spec spells them, and fasten-core accepts the row.
    func testGeneratedEnumValuesReachTheRow() throws {
        try Fasten.register("agent", codes: [
            "AGENT_TOOL_CALLED": Meta(id: "AGENT_TOOL_CALLED", domain: "agent", category: "tool",
                                      action: "call", severity: .critical, description: "Test",
                                      emitter: "test"),
        ])
        let store = SealingStore()
        let lines = Lines()
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: store, strategy: .raise,
                             output: { lines.add($0) })
        try Fasten.emit("AGENT_TOOL_CALLED", target: "a", actor: "x",
                        actorKind: .agent, method: .agentTool)
        XCTAssertTrue(Fasten.flush(timeout: 5))

        let row = try XCTUnwrap(store.last)
        XCTAssertEqual(row.severity, "critical")
        XCTAssertEqual(row.actorKind, "agent")
        XCTAssertEqual(row.method, "agent_tool")
        XCTAssertEqual(lines.named("audit_drain_dead_letter").count, 0)
    }
}
