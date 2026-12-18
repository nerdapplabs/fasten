import XCTest
@testable import Fasten

// An AuditStore of your own seals its rows through fasten-core: its
// allocateAndInsertOriginated gets a Sealer bound to the row the engine
// built, and a change the store makes to that row is not sealed.
final class CustomStoreSealTests: FastenTestCase {
    override func setUp() { Fasten._resetForTests() }
    override func tearDown() { Fasten._resetForTests() }

    /// Numbers and seals each row as spec 2.1 has a store do it, after
    /// `edit` has had the row the engine handed over.
    private final class SealingStore: AuditStore, @unchecked Sendable {
        private let lock = Lock()
        private var held: [AuditRow] = []
        private var editedRows: [AuditRow] = []
        private let edit: ((AuditRow) -> AuditRow)?

        init(edit: ((AuditRow) -> AuditRow)? = nil) { self.edit = edit }

        var seals: Bool { true }
        var rows: [AuditRow] { lock.withLock { held } }
        var edited: [AuditRow] { lock.withLock { editedRows } }

        func insert(_ row: AuditRow) throws -> AuditRow {
            lock.withLock { held.append(row) }
            return row
        }

        func allocateAndInsertOriginated(_ row: AuditRow, seal: Sealer) throws -> AuditRow {
            try lock.withLock {
                if let stored = held.first(where: { $0.id == row.id }) { return stored }
                if let edit { editedRows.append(edit(row)) }
                let sealed = try seal.seal(prevHash: held.last?.hash ?? "genesis",
                                           monotonicSeq: held.count + 1)
                held.append(sealed)
                return sealed
            }
        }

        func ping() throws {}
        func maxMonotonicSeq(sourceNodeID: String?) -> Int { lock.withLock { held.count } }
    }

    private final class Lines: @unchecked Sendable {
        private let lock = Lock()
        private var raw: [String] = []
        func add(_ line: String) { lock.withLock { raw.append(line) } }
        var sealed: [String] {
            lock.withLock { raw }.filter {
                $0.contains(#""shape":"audit""#) && (memberText("hash", in: $0).map { $0.count == 66 } ?? false)
            }
        }
    }

    private func configure(_ store: SealingStore, _ strategy: FailureStrategy) throws -> Lines {
        Fasten.register("user", codes: ["USER_CREATED": Meta(
            id: "USER_CREATED", domain: "user", category: "account", action: "create",
            description: "Test", emitter: "test")])
        let lines = Lines()
        try Fasten.configure(serviceID: "svc", nodeID: "node-c", store: store, strategy: strategy,
                             output: { lines.add($0) })
        return lines
    }

    private func verify(_ rows: [AuditRow]) throws -> [String: Any] {
        try CoreChain.verify(rowsJSON: "[" + rows.map(SQLiteStore.rowJSON).joined(separator: ",") + "]")
    }

    func testQueuedRowsAreSealedAndVerify() throws {
        let store = SealingStore()
        let lines = try configure(store, .queue)
        for i in 0..<3 {
            try Fasten.emit("USER_CREATED", target: "u-\(i)", actor: "a",
                            detail: ["n": i, "nested": ["l": [1, 2.5]]])
        }
        XCTAssertTrue(Fasten.flush(timeout: 5))
        let rows = store.rows
        XCTAssertEqual(rows.map(\.monotonicSeq), [1, 2, 3])
        XCTAssertEqual(rows[0].prevHash, "genesis")
        XCTAssertEqual(rows[1].prevHash, rows[0].hash)
        XCTAssertEqual(rows[2].canonicalFormID, "2")
        let v = try verify(rows)
        XCTAssertEqual(v["ok"] as? Bool, true, "\(v)")
        XCTAssertEqual(v["sealed_rows"] as? Int, 3)
        XCTAssertEqual(lines.sealed.count, 3)
        XCTAssertEqual(try CoreChain.verify(lines: lines.sealed)["ok"] as? Bool, true)
    }

    // A sealed row read back as an AuditRow and written with JSONEncoder
    // verifies, the redacted one with its detail null and no salt.
    func testRowsReadBackAndEncodedVerify() throws {
        let store = SealingStore()
        let lines = try configure(store, .raise)
        for i in 0..<3 {
            try Fasten.emit("USER_CREATED", target: "u-\(i)", actor: "a", detail: ["n": i, "s": "x"])
        }
        var sealed = lines.sealed
        XCTAssertEqual(sealed.count, 3)
        let salt = try XCTUnwrap(memberText("detail_salt", in: sealed[1]))
        let detail = try XCTUnwrap(memberText("detail", in: sealed[1]))
        sealed[1] = sealed[1]
            .replacingOccurrences(of: #""detail":"# + detail, with: #""detail":null"#)
            .replacingOccurrences(of: #""detail_salt":"# + salt, with: #""detail_salt":null"#)
        let encoded = try sealed.map { line -> String in
            let row = try JSONDecoder().decode(AuditRow.self, from: Data(line.utf8))
            return String(decoding: try JSONEncoder().encode(row), as: UTF8.self)
        }
        XCTAssertEqual(memberText("detail", in: encoded[1]), "null", encoded[1])
        XCTAssertEqual(memberText("tenant_id", in: encoded[0]), "null", encoded[0])
        let v = try CoreChain.verify(lines: encoded)
        XCTAssertEqual(v["ok"] as? Bool, true, "\(v)")
        XCTAssertEqual(v["sealed_rows"] as? Int, 3)
    }

    func testAChangeBeforeSealIsNotSealed() throws {
        let store = SealingStore(edit: { row in
            row.withDetail(["n": AnyCodable(99), "nested": AnyCodable(["l": [AnyCodable(0)]])])
        })
        _ = try configure(store, .raise)
        try Fasten.emit("USER_CREATED", target: "u-1", actor: "a", detail: ["n": 1, "nested": ["l": [1, 2.5]]])
        let edited = try XCTUnwrap(store.edited.first)
        XCTAssertEqual(edited.detail["n"]?.value as? Int, 99)
        let sealed = try XCTUnwrap(store.rows.first)
        XCTAssertEqual(sealed.id, edited.id)
        XCTAssertEqual(sealed.storedDetailJSON, #"{"n":1,"nested":{"l":[1.0,2.5]}}"#)
        XCTAssertEqual(try verify([sealed])["ok"] as? Bool, true)
        let changed = sealed.withDetail(["n": AnyCodable(1), "nested": AnyCodable(["l": [AnyCodable(0)]])])
        XCTAssertEqual(try verify([changed])["ok"] as? Bool, false)
    }

    func testSealRefusesAnEmptyPrevHash() throws {
        let row = try AuditRow.fromCore(
            #"{"wire_version":"1","id":"evt-1","origin_id":"evt-1","monotonic_seq":0,"#
            + #""timestamp":"2026-01-01T00:00:00.000000Z","code":"C","action":"a","severity":"info","#
            + #""service_id":"s","source_node_id":"n","tenant_id":null,"actor":"a","actor_kind":"user","#
            + #""target":"t","category":"c","domain":"d","method":"sdk","request_id":"r","detail":{}}"#)
        XCTAssertThrowsError(try Sealer(row).seal(prevHash: "", monotonicSeq: 1))
        let sealed = try Sealer(row).seal(prevHash: "genesis", monotonicSeq: 1)
        XCTAssertEqual(sealed.monotonicSeq, 1)
        XCTAssertEqual(sealed.prevHash, "genesis")
        XCTAssertEqual(sealed.hash.count, 64)
    }
}
