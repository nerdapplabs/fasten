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
        Fasten.register("user", codes: [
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
        XCTAssertTrue((dead.first?["last_error"] as? String ?? "").contains("refused by the custom store"), "\(dead)")
    }
}
