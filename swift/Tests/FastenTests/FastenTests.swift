import XCTest
@testable import Fasten

// MARK: - Codes + Registry

final class CodesTests: FastenTestCase {
    override func setUp() { Fasten._resetForTests() }

    func testRegisterAndEmitKnownCode() throws {
        try Fasten.register("user", codes: [
            "USER_CREATED": Meta(id: "USER_CREATED", domain: "user",
                                 category: "account", action: "create",
                                 severity: .info, description: "Test code",
                                 emitter: "test", retentionClass: .short_),
        ])
        let store = MemoryStore()
        try Fasten.configure(serviceID: "svc", nodeID: "node",
                              store: store, strategy: .raise)
        XCTAssertNoThrow(
            try Fasten.emit("USER_CREATED", target: "res-1", actor: "admin")
        )
        XCTAssertEqual(store.all().count, 1)
    }

    /// highVolume and declaredUnused reach fasten-core and come back from it.
    func testMetaFlagsRoundTripThroughCore() throws {
        try Fasten.register("flag", codes: [
            "FLAG_UNUSED": Meta(id: "FLAG_UNUSED", domain: "flag", category: "c", action: "a",
                                description: "d", emitter: "t", highVolume: true, declaredUnused: true),
            "FLAG_USED": Meta(id: "FLAG_USED", domain: "flag", category: "c", action: "a",
                              description: "d", emitter: "t"),
        ])
        let unused = CodeRegistry.shared.meta("FLAG_UNUSED")
        XCTAssertEqual(unused?.highVolume, true)
        XCTAssertEqual(unused?.declaredUnused, true)
        let used = CodeRegistry.shared.meta("FLAG_USED")
        XCTAssertEqual(used?.highVolume, false)
        XCTAssertEqual(used?.declaredUnused, false)
        XCTAssertNil(CodeRegistry.shared.meta("FLAG_NONE"))
    }

    func testUnknownCodeThrows() throws {
        let store = MemoryStore()
        try Fasten.configure(serviceID: "svc", nodeID: "node",
                              store: store, strategy: .raise)
        XCTAssertThrowsError(
            try Fasten.emit("UNKNOWN_CODE", target: "res", actor: "admin")
        ) {
            XCTAssertEqual(($0 as? FastenError)?.message, "unknown code UNKNOWN_CODE; call Fasten.register() first")
        }
    }
}

// MARK: - Redactor

final class RedactorTests: FastenTestCase {

    func testApiKeyRedacted() {
        let r = Redactor()
        let out = r.redact(["api_key": "sk-secret"])
        XCTAssertEqual(out["api_key"] as? String, "***")
    }

    func testPasswordRedacted() {
        let r = Redactor()
        let out = r.redact(["password": "hunter2"])
        XCTAssertEqual(out["password"] as? String, "***")
    }

    func testSafeKeyPreserved() {
        let r = Redactor()
        let out = r.redact(["user_id": "u-42"])
        XCTAssertEqual(out["user_id"] as? String, "u-42")
    }

    func testRedactEnvConfig() {
        setenv("FASTEN_REDACT_KEYS", "badge_no, employee_ref", 1)
        setenv("FASTEN_REDACT_REPLACEMENT", "[X]", 1)
        defer {
            unsetenv("FASTEN_REDACT_KEYS")
            unsetenv("FASTEN_REDACT_REPLACEMENT")
        }
        XCTAssertEqual(Fasten.envRedactKeys(), ["badge_no", "employee_ref"])
        XCTAssertEqual(Fasten.envRedactReplacement(), "[X]")
        // configure() defaults to the env values; a Redactor built from them
        // redacts the env extra key AND the built-ins with the custom token.
        let r = Redactor(extraKeys: Fasten.envRedactKeys(),
                         replacement: Fasten.envRedactReplacement())
        let out = r.redact(["badge_no": "b", "password": "p", "ok": "v"])
        XCTAssertEqual(out["badge_no"] as? String, "[X]")
        XCTAssertEqual(out["password"] as? String, "[X]")
        XCTAssertEqual(out["ok"] as? String, "v")
    }

    func testRedactEnvDefaultsWhenUnset() {
        unsetenv("FASTEN_REDACT_KEYS")
        unsetenv("FASTEN_REDACT_REPLACEMENT")
        unsetenv("FASTEN_REDACT_NUMBERS")
        XCTAssertEqual(Fasten.envRedactKeys(), [])
        XCTAssertEqual(Fasten.envRedactReplacement(), "***")
        XCTAssertFalse(Fasten.envRedactNumbers())
    }

    func testRedactNumbersFromEnv() {
        defer { unsetenv("FASTEN_REDACT_NUMBERS") }
        for (raw, want) in [(" YES ", true), ("on", true), ("1", true), ("0", false), ("nope", false)] {
            setenv("FASTEN_REDACT_NUMBERS", raw, 1)
            XCTAssertEqual(Fasten.envRedactNumbers(), want, raw)
        }
    }

    // fasten-core refuses the whole environment config for one bad value;
    // configure must not go on without the keys it names.
    func testRefusedEnvRedactionFailsConfigureAndKeepsPatterns() throws {
        setenv("FASTEN_REDACT_KEYS", "customer", 1)
        let bad: [CChar] = [CChar(bitPattern: 0xFF), CChar(bitPattern: 0xFE), 0]
        setenv("FASTEN_REDACT_REPLACEMENT", bad, 1)
        defer {
            unsetenv("FASTEN_REDACT_KEYS")
            unsetenv("FASTEN_REDACT_REPLACEMENT")
            Fasten._resetForTests()
        }
        XCTAssertThrowsError(try Fasten.configure(serviceID: "svc", nodeID: "node")) { error in
            let message = (error as? FastenError)?.message ?? "\(error)"
            XCTAssertTrue(message.contains("FASTEN_REDACT_REPLACEMENT"), message)
        }
        let r = Redactor(extraValuePatterns: [("ord", #"ORD-[0-9]{4}"#, "***ORD***")])
        XCTAssertEqual(r.redact(["note": "ORD-1234"])["note"] as? String, "***ORD***")
    }

    func testNestedRedaction() {
        let r = Redactor()
        let out = r.redact(["meta": ["token": "xyz", "ok": "visible"] as [String: Any]])
        let inner = out["meta"] as? [String: Any]
        XCTAssertEqual(inner?["token"] as? String, "***")
        XCTAssertEqual(inner?["ok"] as? String, "visible")
    }

    func testCaseInsensitive() {
        let r = Redactor()
        XCTAssertEqual(r.redact(["API_KEY": "x"])["API_KEY"] as? String, "***")
        XCTAssertEqual(r.redact(["Password": "x"])["Password"] as? String, "***")
    }

    func testJwtValueRedacted() {
        let r = Redactor()
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1LTQyIn0.abc123def456ghi789"
        let out = r.redact(["notes": jwt])
        XCTAssertEqual(out["notes"] as? String, "***JWT***")
    }

    func testAwsKeyRedacted() {
        let r = Redactor()
        let out = r.redact(["meta": "AKIAIOSFODNN7EXAMPLE"])
        XCTAssertEqual(out["meta"] as? String, "***AWS_KEY***")
    }

    func testStripeKeyRedacted() {
        let r = Redactor()
        let out = r.redact(["ref": "sk_live_" + String(repeating: "A", count: 24)])
        XCTAssertEqual(out["ref"] as? String, "***STRIPE_KEY***")
    }

    func testGhTokenRedacted() {
        let r = Redactor()
        let tok = "ghp_" + String(repeating: "A", count: 36)
        let out = r.redact(["raw": tok])
        XCTAssertEqual(out["raw"] as? String, "***GH_TOKEN***")
    }

    func testCcLuhnValidRedacted() {
        let r = Redactor()
        // Visa test card number; passes the Luhn check.
        let out = r.redact(["notes": "4111111111111111"])
        XCTAssertEqual(out["notes"] as? String, "***CC***")
    }

    func testCcLuhnInvalidNotRedacted() {
        let r = Redactor()
        let out = r.redact(["notes": "4111111111111112"])
        XCTAssertEqual(out["notes"] as? String, "4111111111111112")
    }

    func testUserPasswordSubstringMatch() {
        let r = Redactor()
        XCTAssertEqual(r.redact(["user_password": "secret"])["user_password"] as? String, "***")
    }
}

// MARK: - SQLite store

private let hex64 = "^[0-9a-f]{64}$"

final class SQLiteStoreTests: FastenTestCase {
    override func setUp() { Fasten._resetForTests() }

    func testOpenMemoryAndPing() throws {
        let store = try SQLiteStore(path: ":memory:")
        XCTAssertNoThrow(try store.ping())
    }

    func testInsertAndCount() throws {
        try Fasten.register("user", codes: userCreated)
        let store = try SQLiteStore(path: ":memory:")
        try Fasten.configure(serviceID: "svc", nodeID: "node",
                              store: store, strategy: .raise)
        try Fasten.emit("USER_CREATED", target: "res-1", actor: "admin")
        XCTAssertEqual(store.maxMonotonicSeq(), 1)
    }

    func testMaxMonotonicSeqIsPerNode() throws {
        let stores: [AuditStore] = [try SQLiteStore(path: ":memory:"), MemoryStore()]
        for store in stores {
            XCTAssertEqual(store.maxMonotonicSeq(), 0, "\(type(of: store))")
            try store.insert(testRow("evt-a1", node: "node-a"))
            try store.insert(testRow("evt-a2", node: "node-a"))
            try store.insert(testRow("evt-b1", node: "node-b"))
            XCTAssertEqual(store.maxMonotonicSeq(sourceNodeID: "node-a"), 2, "\(type(of: store))")
            XCTAssertEqual(store.maxMonotonicSeq(sourceNodeID: "node-b"), 1, "\(type(of: store))")
            XCTAssertEqual(store.maxMonotonicSeq(sourceNodeID: "node-c"), 0, "\(type(of: store))")
            XCTAssertEqual(store.maxMonotonicSeq(), 2, "\(type(of: store))")
            try store.insert(testRow("evt-b2", seq: 7, node: "node-b"))
            XCTAssertEqual(store.maxMonotonicSeq(sourceNodeID: "node-b"), 7, "\(type(of: store))")
            XCTAssertEqual(store.maxMonotonicSeq(), 7, "\(type(of: store))")
        }
    }

    func testSealsAreReported() throws {
        XCTAssertTrue(try SQLiteStore(path: ":memory:").seals)
        XCTAssertFalse(MemoryStore().seals)
    }

    func testInsertReturnsTheSealedRow() throws {
        let store = try SQLiteStore(path: ":memory:")
        let first = try store.insert(testRow("evt-1", detail: ["k": AnyCodable("v")]))
        let second = try store.insert(testRow("evt-2"))
        XCTAssertEqual(first.monotonicSeq, 1)
        XCTAssertEqual(second.monotonicSeq, 2)
        XCTAssertEqual(first.prevHash, "genesis")
        XCTAssertEqual(second.prevHash, first.hash)
        for row in [first, second] {
            XCTAssertNotNil(row.hash.range(of: hex64, options: .regularExpression), row.hash)
            XCTAssertEqual(row.canonicalFormID, "2")
            XCTAssertFalse(row.detailSalt?.isEmpty ?? true)
            XCTAssertFalse(row.detailCommitment?.isEmpty ?? true)
        }
        XCTAssertEqual(first.detail["k"]?.value as? String, "v")
    }

    func testUnsealedRowsCarryNoChainFieldsInJSON() throws {
        let line = String(decoding: try JSONEncoder().encode(testRow("evt-u")), as: UTF8.self)
        XCTAssertFalse(line.contains("canonical_form_id"), line)
        XCTAssertFalse(line.contains("detail_salt"), line)
        XCTAssertFalse(line.contains("detail_commitment"), line)
    }

    func testInsertIdempotent() throws {
        let store = try SQLiteStore(path: ":memory:")
        let row = testRow("evt-idem-001", seq: 1)
        let stored = try store.insert(row)
        let again = try store.insert(row)
        XCTAssertEqual(again.id, stored.id)
        XCTAssertEqual(again.monotonicSeq, 1)
        XCTAssertEqual(store.maxMonotonicSeq(), 1)
    }

    func testRetryOfAStoredRowReturnsItsSeal() throws {
        let store = try SQLiteStore(path: ":memory:")
        let row = testRow("evt-retry")
        let stored = try store.insert(row)
        let again = try store.insert(row)
        XCTAssertEqual(again.monotonicSeq, stored.monotonicSeq)
        XCTAssertEqual(again.hash, stored.hash)
        XCTAssertEqual(store.maxMonotonicSeq(), 1)
    }

    func testADifferentRowUnderAStoredIDIsRejected() throws {
        let store = try SQLiteStore(path: ":memory:")
        try store.insert(testRow("evt-dup"))
        XCTAssertThrowsError(try store.insert(testRow("evt-dup", target: "other"))) { error in
            XCTAssertTrue(error is RowRejectedError, "\(error)")
        }
    }

    func testOwnSeqAtATakenSeqIsRejected() throws {
        let store = try SQLiteStore(path: ":memory:")
        try store.insert(testRow("evt-a"))
        XCTAssertThrowsError(try store.insert(testRow("evt-b", seq: 1))) { error in
            XCTAssertTrue(error is RowRejectedError, "\(error)")
        }
    }

    func testTimestampThatIsNotRFC3339IsRejected() throws {
        let store = try SQLiteStore(path: ":memory:")
        XCTAssertThrowsError(try store.insert(testRow("evt-ts", timestamp: "yesterday"))) { error in
            XCTAssertTrue(error is RowRejectedError, "\(error)")
        }
    }

    func testCallsAfterCloseThrow() throws {
        let store = try SQLiteStore(path: ":memory:")
        store.close()
        XCTAssertThrowsError(try store.insert(testRow("evt-closed")))
        XCTAssertThrowsError(try store.ping())
        XCTAssertEqual(store.maxMonotonicSeq(), 0)
        store.close()
    }

    func testInvalidTableNameThrows() {
        XCTAssertThrowsError(try SQLiteStore(path: ":memory:", table: "bad-name!"))
        // fasten-core's SQLite tables are plain names.
        XCTAssertThrowsError(try SQLiteStore(path: ":memory:", table: "main.events")) { error in
            XCTAssertTrue(error is FastenError, "\(error)")
        }
    }

    func testCustomTableIsUsed() throws {
        let path = tempDBPath(self)
        let store = try SQLiteStore(path: path, table: "events")
        try store.insert(testRow("evt-t"))
        XCTAssertEqual(try SQLiteCLI.run(path, "SELECT id FROM events"), [["evt-t"]])
    }

    func testRollbackJournalModeStoresRows() throws {
        let path = tempDBPath(self)
        let store = try SQLiteStore(path: path, wal: false)
        try store.insert(testRow("evt-j"))
        XCTAssertEqual(try SQLiteCLI.run(path, "PRAGMA journal_mode"), [["delete"]])
        XCTAssertEqual(store.maxMonotonicSeq(), 1)
    }

    func testAMissingChainColumnIsAddedWhenTheStoreOpens() throws {
        let path = tempDBPath(self)
        try SQLiteStore(path: path).close()
        try SQLiteCLI.run(path, "ALTER TABLE audit_log DROP COLUMN detail_commitment")
        let store = try SQLiteStore(path: path)
        let row = try store.insert(testRow("evt-m"))
        XCTAssertFalse(row.detailCommitment?.isEmpty ?? true)
        XCTAssertEqual(try SQLiteCLI.run(path, "SELECT detail_commitment = '\(row.detailCommitment ?? "")' FROM audit_log"),
                       [["1"]])
    }

    func testInsertThrowsWhenTableIsGone() throws {
        let path = tempDBPath(self)
        let store = try SQLiteStore(path: path)
        try SQLiteCLI.run(path, "DROP TABLE audit_log")
        XCTAssertThrowsError(try store.insert(testRow("evt-gone"))) { error in
            XCTAssertTrue(error is CoreError, "\(error)")
        }
    }

    // fasten-core waits out a lock for 5 s before the insert fails as busy.
    func testInsertThrowsWhenDatabaseIsLocked() throws {
        let path = tempDBPath(self)
        let store = try SQLiteStore(path: path)
        let lock = try SQLiteLockHolder(path)
        defer { lock.release() }
        XCTAssertThrowsError(try store.insert(testRow("evt-locked"))) { error in
            XCTAssertTrue(error is CoreError, "\(error)")
        }
    }

    func testRaiseModeEmitThrowsWhenInsertFails() throws {
        try Fasten.register("user", codes: userCreated)
        let path = tempDBPath(self)
        let store = try SQLiteStore(path: path)
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: store, strategy: .raise)
        try SQLiteCLI.run(path, "DROP TABLE audit_log")
        XCTAssertThrowsError(try Fasten.emit("USER_CREATED", target: "res-1", actor: "admin"))
    }

    func testQueueModeRetriesWhileTheDatabaseIsLocked() throws {
        try Fasten.register("user", codes: userCreated)
        let path = tempDBPath(self)
        let store = try SQLiteStore(path: path)
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: store, strategy: .queue)
        let lock = try SQLiteLockHolder(path)
        try Fasten.emit("USER_CREATED", target: "res-1", actor: "admin")
        XCTAssertFalse(Fasten.flush(timeout: 0.3))
        XCTAssertEqual(store.maxMonotonicSeq(), 0)
        lock.release()
        XCTAssertTrue(Fasten.flush(timeout: 15))
        XCTAssertEqual(store.maxMonotonicSeq(), 1)
    }

    // spec/drainer-conformance.md 4: last_error holds the error's type; a
    // store of the SDK's reaches fasten-core's drainer through a callback,
    // whose code is kept.
    func testDrainerRecordsTheStoreFailure() throws {
        let path = tempDBPath(self)
        let store = try SQLiteStore(path: path)
        try SQLiteCLI.run(path, "DROP TABLE audit_log")
        let drainer = try QueueDrainer(store: store, tuning: ["retry_initial_ms": 20, "retry_max_ms": 20, "retry_jitter": false])
        defer { drainer.close() }
        drainer.enqueue(testRow("evt-gone"))
        XCTAssertFalse(drainer.flush(timeout: 0.2))
        XCTAssertTrue(drainer.statsJSON.contains(#""last_error":"CoreError""#),
                      drainer.statsJSON)
    }

    // The drainer's events leave the store's message out, so it goes to
    // stderr, redacted.
    func testQueuedInsertFailureReportsTheStoreMessageRedacted() throws {
        try Fasten.register("user", codes: userCreated)
        let engine = Engine()
        engine.queueTuning["retry_initial_ms"] = 20
        engine.transport.write = { _ in }
        let lock = Lock()
        var warnings: [String] = []
        engine.transport.warn = { w in lock.withLock { warnings.append(w) } }
        try engine.configure(serviceID: "svc", nodeID: "node", store: MessageFailingStore())
        defer { _ = engine.close(timeout: 1) }
        try engine.emit(code: "USER_CREATED", target: "res-1", actor: "admin")
        XCTAssertFalse(engine.flush(timeout: 0.3))
        let w = lock.withLock { warnings }
        XCTAssertGreaterThan(w.count, 1, "\(w)")
        guard w.count > 1 else { return }
        XCTAssertTrue(w[0].hasPrefix("fasten: audit row evt-"), w[0])
        XCTAssertTrue(w[0].hasSuffix(" not stored: FastenError: disk full"), w[0])
        XCTAssertTrue(w[1].hasSuffix(" not stored: ***URL_CREDENTIALS***"), w[1])
        XCTAssertFalse(w.contains { $0.contains("hunter2") }, "\(w)")
    }
}

private final class MessageFailingStore: AuditStore, @unchecked Sendable {
    private let lock = Lock()
    private var calls = 0
    func insert(_ row: AuditRow) throws -> AuditRow {
        let first = lock.withLock { () -> Bool in
            calls += 1
            return calls == 1
        }
        if first { throw FastenError("disk full") }
        throw FastenError("connect to postgres://app:hunter2@db.internal/audit failed")
    }
    func ping() throws {}
    func maxMonotonicSeq(sourceNodeID: String?) -> Int { 0 }
}

// MARK: - Context propagation

final class ContextTests: FastenTestCase {
    override func setUp() { Fasten._resetForTests() }

    func testMintIDFormat() {
        // mintID() is a request id: 12 hex characters, as in the other SDKs.
        let id = Fasten.mintID()
        XCTAssertNotNil(id.range(of: "^[0-9a-f]{12}$", options: .regularExpression), id)
    }

    // Captures the stdout lines an Engine writes, parsed as JSON objects.
    private func capturingEngine() throws -> (Engine, () throws -> [[String: Any]]) {
        let engine = Engine()
        let lock = Lock()
        var lines: [String] = []
        engine.transport.write = { line in lock.withLock { lines.append(line) } }
        try engine.configure(serviceID: "svc", nodeID: "node")
        try? CodeRegistry.shared.register("ctxtest", ["CTX_TEST_EVENT": Meta(
            id: "CTX_TEST_EVENT", domain: "ctxtest", category: "c", action: "a",
            description: "d", emitter: "e")])
        addTeardownBlock { CodeRegistry.shared.clear() }
        return (engine, {
            try lock.withLock { lines }.map {
                try XCTUnwrap(JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any])
            }
        })
    }

    /// A sys line's timestamp is the spec 4.3 form, so it sorts with the
    /// other SDKs' lines and stream rows.
    func testSysLineTimestampIsCanonical() throws {
        let (engine, rows) = try capturingEngine()
        engine.log(level: "info", event: "e", fields: [:])
        let ts = try XCTUnwrap(rows().first?["timestamp"] as? String)
        XCTAssertNotNil(ts.range(of: #"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$"#,
                                 options: .regularExpression), ts)
    }

    func testStdoutLinesCarryShapeAndIDs() throws {
        let (engine, rows) = try capturingEngine()
        try engine.emit(code: "CTX_TEST_EVENT", target: "x", actor: "a")
        engine.log(level: "info", event: "e", fields: [:])

        let all = try rows()
        let audit = try XCTUnwrap(all.first { $0["code"] as? String == "CTX_TEST_EVENT" })
        XCTAssertEqual(audit["shape"] as? String, "audit")
        XCTAssertNotNil((audit["id"] as? String)?.range(of: "^evt-[0-9a-f]{20}$", options: .regularExpression))
        XCTAssertEqual(audit["origin_id"] as? String, audit["id"] as? String)
        XCTAssertNotNil((audit["request_id"] as? String)?.range(of: "^[0-9a-f]{12}$", options: .regularExpression))
        let sys = try XCTUnwrap(all.first { $0["event"] as? String == "e" })
        XCTAssertEqual(sys["shape"] as? String, "sys")
        XCTAssertTrue(sys["request_id"] is NSNull)
    }

    func testScopedRequestIDReachesBothLines() throws {
        let (engine, rows) = try capturingEngine()
        let scope = RequestScope(id: "abcdef012345")
        try engine.emit(code: "CTX_TEST_EVENT", target: "x", actor: "a")
        engine.log(level: "info", event: "e", fields: [:])
        scope.end()

        let all = try rows()
        let audit = try XCTUnwrap(all.first { $0["code"] as? String == "CTX_TEST_EVENT" })
        let sys = try XCTUnwrap(all.first { $0["event"] as? String == "e" })
        XCTAssertEqual(audit["request_id"] as? String, "abcdef012345")
        XCTAssertEqual(sys["request_id"] as? String, "abcdef012345")
    }

    // A detail fasten-core cannot redact (NaN) is the unredactable marker,
    // and a log field with no JSON form is written as its description.
    func testValuesJSONCannotHoldStillWriteTheirLines() throws {
        let (engine, rows) = try capturingEngine()
        let lock = Lock()
        var warnings: [String] = []
        engine.transport.warn = { w in lock.withLock { warnings.append(w) } }
        try engine.emit(code: "CTX_TEST_EVENT", target: "x", actor: "a",
                        detail: ["reading": Double.nan])
        let at = Date(timeIntervalSince1970: 0)
        engine.log(level: "info", event: "e", fields: ["at": at])

        let all = try rows()
        let audit = try XCTUnwrap(all.first { $0["code"] as? String == "CTX_TEST_EVENT" })
        let detail = try XCTUnwrap(audit["detail"] as? [String: Any])
        XCTAssertEqual(detail["_redact_failed"] as? Bool, true, "\(detail)")
        XCTAssertEqual(detail["_summary"] as? String, "<unredactable>")
        XCTAssertNil(detail["reading"])
        let sys = try XCTUnwrap(all.first { $0["event"] as? String == "e" })
        XCTAssertEqual(sys["at"] as? String, "\(at)")
        XCTAssertEqual(lock.withLock { warnings }, [])
    }

    func testCallerFieldsOnALogLine() throws {
        // A caller's request_id wins, as in the other SDKs; shape does not.
        let (engine, rows) = try capturingEngine()
        engine.log(level: "info", event: "e", fields: ["request_id": "job-123", "shape": "x"])

        let sys = try XCTUnwrap(try rows().first { $0["event"] as? String == "e" })
        XCTAssertEqual(sys["request_id"] as? String, "job-123")
        XCTAssertEqual(sys["shape"] as? String, "sys")
    }

    func testALogLineCarriesTheConfiguredTenant() throws {
        // spec persistent-streams §2.1: the configured tenant wins over the
        // caller's tenant_id; with none configured the caller's stays.
        let (engine, rows) = try capturingEngine()
        engine.log(level: "info", event: "own", fields: ["tenant_id": "t-own"])
        try engine.configure(serviceID: "svc", nodeID: "node", tenantID: "acme")
        engine.log(level: "info", event: "e", fields: ["tenant_id": "other"])
        engine.log(level: "info", event: "bare", fields: [:])

        let all = try rows()
        let own = try XCTUnwrap(all.first { $0["event"] as? String == "own" })
        XCTAssertEqual(own["tenant_id"] as? String, "t-own")
        for event in ["e", "bare"] {
            let sys = try XCTUnwrap(all.first { $0["event"] as? String == event })
            XCTAssertEqual(sys["tenant_id"] as? String, "acme", event)
        }
    }

    func testAnOversizeLogLineKeepsItsEnvelope() throws {
        // Over the 64 KiB cap the fields become the truncation marker, but the
        // line keeps its timestamp, level, event and request_id.
        let (engine, rows) = try capturingEngine()
        let scope = RequestScope(id: "req-big")
        engine.log(level: "warn", event: "big.payload",
                   fields: ["blob": String(repeating: "x", count: 70 * 1024)])
        engine.log(level: "warn", event: String(repeating: "e", count: 70 * 1024), fields: [:])
        scope.end()

        // configure() logs its own lines first; take the two truncated ones.
        let lines = try rows().filter { $0["_truncated"] as? Bool == true }
        XCTAssertEqual(lines.count, 2)
        XCTAssertEqual(lines.map { $0["shape"] as? String }, ["sys", "sys"])
        let big = lines[0]
        XCTAssertEqual(big["_truncated"] as? Bool, true)
        XCTAssertNil(big["blob"])
        XCTAssertEqual(big["event"] as? String, "big.payload")
        XCTAssertEqual(big["level"] as? String, "warn")
        XCTAssertEqual(big["request_id"] as? String, "req-big")
        XCTAssertNotNil(big["timestamp"] as? String)
        XCTAssertEqual(big["service_id"] as? String, "svc")
        // An event over the cap on its own is not printed.
        XCTAssertEqual(lines[1]["event"] as? String, "<truncated>")
        XCTAssertEqual(lines[1]["level"] as? String, "warn")
        XCTAssertEqual(lines[1]["_truncated"] as? Bool, true)
        // Each field is redacted on its own: the rest of the envelope stays.
        XCTAssertEqual(lines[1]["request_id"] as? String, "req-big")
        XCTAssertEqual(lines[1]["service_id"] as? String, "svc")
        XCTAssertNotNil(lines[1]["timestamp"] as? String)
    }

    func testRequestScopeSetsCurrent() {
        XCTAssertNil(Fasten.currentRequestID)
        let scope = RequestScope(id: "req-xyz")
        XCTAssertEqual(_currentRequestID(), "req-xyz")
        scope.end()
        XCTAssertNil(Fasten.currentRequestID)
    }

    func testWithRequestIDBlock() {
        Fasten.withRequestID("req-abc") {
            XCTAssertEqual(Fasten.currentRequestID, "req-abc")
        }
        XCTAssertNil(Fasten.currentRequestID)
    }
}

// MARK: - Store-assigned seq (spec 2.1, #92)

private func tempDBPath(_ test: XCTestCase) -> String {
    let path = NSTemporaryDirectory() + "fasten-\(UUID().uuidString).db"
    test.addTeardownBlock { try? FileManager.default.removeItem(atPath: path) }
    return path
}

private func testRow(_ id: String, seq: Int = 0, code: String = "TEST",
                     timestamp: String = canonicalTS(Date()), detail: [String: AnyCodable] = [:],
                     hash: String = "", node: String = "node", target: String = "res") -> AuditRow {
    AuditRow(wireVersion: "1", id: id, originID: id, monotonicSeq: seq,
             timestamp: timestamp, code: code, action: "test", severity: "info",
             serviceID: "svc", sourceNodeID: node, tenantID: nil, actor: "svc",
             actorKind: "service", target: target, category: "test", domain: "test",
             method: "sdk", requestID: "req-001", detail: detail, shippedAt: nil,
             prevHash: hash.isEmpty ? "" : "genesis", hash: hash)
}

private func query(_ path: String, _ sql: String) throws -> [[String]] {
    try SQLiteCLI.run(path, sql)
}

private final class CapturingStore: AuditStore, @unchecked Sendable {
    private let lock = Lock()
    private var captured: [AuditRow] = []
    func insert(_ row: AuditRow) throws -> AuditRow {
        lock.withLock { captured.append(row) }
        return row
    }
    func ping() throws {}
    func maxMonotonicSeq(sourceNodeID: String?) -> Int { 0 }
    var rows: [AuditRow] { lock.withLock { captured } }
}

// A MemoryStore that refuses to write the AUDIT_ROW_REDACTED record.
private final class RecordFailingStore: AuditStore, @unchecked Sendable {
    let inner = MemoryStore()
    func insert(_ row: AuditRow) throws -> AuditRow {
        if row.code == Engine.redactionCode { throw FastenError("record write failed") }
        return try inner.insert(row)
    }
    func ping() throws {}
    func maxMonotonicSeq(sourceNodeID: String?) -> Int { inner.maxMonotonicSeq(sourceNodeID: sourceNodeID) }
    func listRedactionCandidates(before: Date, codes: [Code]) throws -> [RedactionCandidate] {
        try inner.listRedactionCandidates(before: before, codes: codes)
    }
    func redactRows(ids: [String]) throws -> [String] { try inner.redactRows(ids: ids) }
    func countRefusedLegacyRows(before: Date, codes: [Code]) throws -> Int {
        try inner.countRefusedLegacyRows(before: before, codes: codes)
    }
}

private func captureLogs(_ engine: Engine) -> () -> [[String: Any]] {
    let lock = Lock()
    var lines: [String] = []
    engine.transport.write = { line in lock.withLock { lines.append(line) } }
    return {
        lock.withLock { lines }.compactMap {
            try? JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any]
        }
    }
}

private let userCreated: [Code: Meta] = [
    "USER_CREATED": Meta(id: "USER_CREATED", domain: "user", category: "account",
                         action: "create", description: "Test", emitter: "test"),
]

final class ChainTests: FastenTestCase {
    override func setUp() { Fasten._resetForTests() }

    func testEmitHandsTheStoreAnUnsealedRowWithSeqZero() throws {
        try Fasten.register("user", codes: userCreated)
        let store = CapturingStore()
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: store, strategy: .raise)
        try Fasten.emit("USER_CREATED", target: "r1", actor: "a")
        try Fasten.emit("USER_CREATED", target: "r2", actor: "a")
        XCTAssertEqual(store.rows.map(\.monotonicSeq), [0, 0])
        XCTAssertEqual(store.rows.map(\.hash), ["", ""])
        XCTAssertEqual(store.rows.map(\.prevHash), ["", ""])
    }

    func testSeqIsAllocatedPerNodeWhenNodesInterleave() throws {
        let path = tempDBPath(self)
        let sqlite = try SQLiteStore(path: path)
        let mem = MemoryStore()
        for store in [sqlite, mem] as [AuditStore] {
            try store.insert(testRow("a", node: "n1"))
            try store.insert(testRow("b", node: "n2"))
            try store.insert(testRow("c", node: "n1"))
            try store.insert(testRow("d", node: "n2"))
        }
        XCTAssertEqual(try query(path, "SELECT id, monotonic_seq FROM audit_log ORDER BY id"),
                       [["a", "1"], ["b", "1"], ["c", "2"], ["d", "2"]])
        XCTAssertEqual(mem.all().map(\.monotonicSeq), [1, 1, 2, 2])
    }

    func testMemoryStoreAssignsSeqPerNode() throws {
        let store = MemoryStore()
        try store.insert(testRow("a"))
        try store.insert(testRow("b"))
        try store.insert(testRow("c", seq: 7))
        XCTAssertEqual(store.all().map(\.monotonicSeq), [1, 2, 7])
    }

    func testSQLiteStoreAssignsSeqAndKeepsAGivenOne() throws {
        let path = tempDBPath(self)
        let store = try SQLiteStore(path: path)
        try store.insert(testRow("a"))
        try store.insert(testRow("b", seq: 9))
        try store.insert(testRow("c"))
        XCTAssertEqual(try query(path, "SELECT id, monotonic_seq FROM audit_log ORDER BY id"),
                       [["a", "1"], ["b", "9"], ["c", "10"]])
    }

    // #92: two engines, each with its own connection to one file, same node.
    func testTwoEnginesOnOneFileGetSeqsOneToN() throws {
        try Fasten.register("user", codes: userCreated)
        let path = tempDBPath(self)
        let engines = try (0..<2).map { _ -> Engine in
            let e = Engine()
            try e.configure(serviceID: "svc", nodeID: "node",
                        store: try SQLiteStore(path: path), strategy: .raise)
            return e
        }
        let perEngine = 25
        let errors = Lock()
        var failures: [Error] = []
        DispatchQueue.concurrentPerform(iterations: 2 * perEngine) { i in
            do {
                try engines[i % 2].emit(code: "USER_CREATED", target: "r\(i)", actor: "a")
            } catch {
                errors.withLock { failures.append(error) }
            }
        }
        XCTAssertTrue(failures.isEmpty, "\(failures)")
        let seqs = try query(path, "SELECT monotonic_seq FROM audit_log ORDER BY monotonic_seq")
            .map { Int($0[0])! }
        XCTAssertEqual(seqs, Array(1...(2 * perEngine)))
        let result = try CoreChain.verify(rowsJSON: try CoreChain.chainRows(path: path))
        XCTAssertEqual(result["ok"] as? Bool, true, "\(result)")
        XCTAssertEqual(result["sealed_rows"] as? Int, 2 * perEngine, "\(result)")
    }

    // ping and maxMonotonicSeq share the drainer's connection, which SQLite
    // does not serialize in multi-thread mode.
    func testReadsWhileInsertingOnOneStore() throws {
        let store = try SQLiteStore(path: ":memory:")
        let n = 2000
        DispatchQueue.concurrentPerform(iterations: 2) { i in
            for j in 0..<n {
                if i == 0 {
                    try? store.insert(testRow("r\(j)"))
                } else {
                    _ = store.maxMonotonicSeq()
                    try? store.ping()
                }
            }
        }
        XCTAssertEqual(store.maxMonotonicSeq(), n)
    }
}

// MARK: - Sealed stdout lines (spec/chain-replication.md 8)

final class SealedLineTests: FastenTestCase {
    override func setUp() { Fasten._resetForTests() }

    private final class Lines: @unchecked Sendable {
        private let lock = Lock()
        private var raw: [String] = []
        func add(_ line: String) { lock.withLock { raw.append(line) } }
        var all: [String] { lock.withLock { raw } }
        var audit: [(line: String, obj: [String: Any])] {
            all.compactMap { line in
                guard let obj = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                      obj["shape"] as? String == "audit" else { return nil }
                return (line, obj)
            }
        }
        func events(_ name: String) -> [[String: Any]] {
            all.compactMap { try? JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any] }
                .filter { $0["event"] as? String == name }
        }
    }

    private func engine(store: (any AuditStore)?, strategy: FailureStrategy) throws -> (Engine, Lines) {
        try? CodeRegistry.shared.register("user", userCreated)
        let engine = Engine()
        let lines = Lines()
        engine.transport.write = { lines.add($0) }
        try engine.configure(serviceID: "svc", nodeID: "node", store: store, strategy: strategy)
        return (engine, lines)
    }

    private func isSealed(_ obj: [String: Any]) -> Bool {
        !((obj["hash"] as? String) ?? "").isEmpty
    }

    private func assertTwoLinesPerEmit(_ strategy: FailureStrategy) throws {
        let store = try SQLiteStore(path: ":memory:")
        let (engine, lines) = try engine(store: store, strategy: strategy)
        for i in 0..<3 { try engine.emit(code: "USER_CREATED", target: "r\(i)", actor: "a") }
        XCTAssertTrue(engine.flush(timeout: 5))

        let audit = lines.audit.map(\.obj)
        XCTAssertEqual(audit.count, 6, "\(lines.all)")
        let byID = Dictionary(grouping: audit) { $0["id"] as? String ?? "" }
        XCTAssertEqual(byID.count, 3)
        var seqs: [Int] = []
        for (id, pair) in byID {
            XCTAssertEqual(pair.count, 2, id)
            guard pair.count == 2 else { continue }
            let first = pair[0], sealed = pair[1]
            XCTAssertFalse(isSealed(first), "\(first)")
            XCTAssertNil(first["canonical_form_id"], "\(first)")
            XCTAssertEqual(sealed["id"] as? String, id)
            XCTAssertEqual(sealed["target"] as? String, first["target"] as? String)
            let seq = sealed["monotonic_seq"] as? Int ?? 0
            XCTAssertGreaterThanOrEqual(seq, 1, "\(sealed)")
            seqs.append(seq)
            XCTAssertNotNil((sealed["hash"] as? String)?.range(of: hex64, options: .regularExpression),
                            "\(sealed)")
            XCTAssertEqual(sealed["canonical_form_id"] as? String, "2", "\(sealed)")
            XCTAssertFalse((sealed["detail_salt"] as? String ?? "").isEmpty, "\(sealed)")
            XCTAssertFalse((sealed["detail_commitment"] as? String ?? "").isEmpty, "\(sealed)")
        }
        XCTAssertEqual(seqs.sorted(), [1, 2, 3])
    }

    func testRaiseModeWritesASealedSecondLine() throws {
        try assertTwoLinesPerEmit(.raise)
    }

    func testQueueModeWritesASealedSecondLine() throws {
        try assertTwoLinesPerEmit(.queue)
    }

    func testFlushWaitsForASlowSealedLine() throws {
        try CodeRegistry.shared.register("user", userCreated)
        let engine = Engine()
        let lines = Lines()
        try engine.configure(serviceID: "svc", nodeID: "node", store: try SQLiteStore(path: ":memory:"),
                         output: { line in
            if line.contains("\"canonical_form_id\"") { Thread.sleep(forTimeInterval: 0.3) }
            lines.add(line)
        })
        try engine.emit(code: "USER_CREATED", target: "r0", actor: "a")
        XCTAssertTrue(engine.flush(timeout: 3))
        XCTAssertEqual(lines.audit.filter { isSealed($0.obj) }.count, 1, "\(lines.all)")
        XCTAssertTrue(engine.close(timeout: 2))
    }

    // The sealed line goes out after the row's slot is freed, so an emit
    // from the output there with the queue full does not wait on itself.
    func testEmitFromASealedLineWithTheQueueFullDoesNotWaitOnItself() throws {
        try CodeRegistry.shared.register("user", userCreated)
        let engine = Engine()
        let lines = Lines()
        let fired = Lines()
        try engine.configure(serviceID: "svc", nodeID: "node", store: try SQLiteStore(path: ":memory:"),
                         queueCapacity: 1, output: { line in
            lines.add(line)
            guard line.contains("\"target\":\"r0\""), line.contains("\"canonical_form_id\""),
                  fired.all.isEmpty else { return }
            fired.add(line)
            // Another thread takes the slot the row freed first.
            DispatchQueue.global().async { try? engine.emit(code: "USER_CREATED", target: "other", actor: "a") }
            Thread.sleep(forTimeInterval: 0.2)
            try? engine.emit(code: "USER_CREATED", target: "nested", actor: "a")
        })
        try engine.emit(code: "USER_CREATED", target: "r0", actor: "a")
        XCTAssertTrue(engine.flush(timeout: 3), "\(lines.all)")
        // The other rows were queued after the first flush began.
        let deadline = Date().addingTimeInterval(3)
        while lines.audit.filter({ !isSealed($0.obj) }).count < 3, Date() < deadline {
            Thread.sleep(forTimeInterval: 0.01)
        }
        XCTAssertTrue(engine.flush(timeout: 3), "\(lines.all)")
        let sealed = lines.audit.filter { isSealed($0.obj) }.compactMap { $0.obj["target"] as? String }
        XCTAssertEqual(sealed.sorted(), ["nested", "other", "r0"], "\(lines.all)")
        XCTAssertTrue(engine.close(timeout: 2))
    }

    func testSealedLinesVerifyWithFastenCore() throws {
        for strategy in [FailureStrategy.raise, .queue] {
            let (engine, lines) = try engine(store: try SQLiteStore(path: ":memory:"), strategy: strategy)
            for i in 0..<5 { try engine.emit(code: "USER_CREATED", target: "r\(i)", actor: "a") }
            XCTAssertTrue(engine.flush(timeout: 5))
            let sealed = lines.audit.filter { isSealed($0.obj) }.map(\.line)
            XCTAssertEqual(sealed.count, 5, "\(strategy)")
            let result = try CoreChain.verify(lines: sealed)
            XCTAssertEqual(result["ok"] as? Bool, true, "\(strategy): \(result)")
            XCTAssertEqual(result["sealed_rows"] as? Int, 5, "\(strategy): \(result)")
            engine.reset()
        }
    }

    func testATamperedSealedLineFailsVerification() throws {
        let (engine, lines) = try engine(store: try SQLiteStore(path: ":memory:"), strategy: .raise)
        for i in 0..<3 { try engine.emit(code: "USER_CREATED", target: "r\(i)", actor: "a") }
        var sealed = lines.audit.filter { isSealed($0.obj) }.map(\.line)
        XCTAssertEqual(sealed.count, 3)
        guard sealed.count == 3 else { return }
        sealed[1] = sealed[1].replacingOccurrences(of: #""target":"r1""#, with: #""target":"rX""#)
        let result = try CoreChain.verify(lines: sealed)
        XCTAssertEqual(result["ok"] as? Bool, false, "\(result)")
    }

    // The commitment covers detail's number tokens as stored; 1e+16 decoded
    // and re-encoded as 10000000000000000 no longer matches it.
    func testSealedLinesKeepTheStoredNumberTokens() throws {
        let detail: [String: Any] = [
            "big_float": 1.7e18, "e16": 1e16, "tenth": 0.1, "whole": 75.0,
            "tiny": 1e-7, "max": Int.max, "neg_zero": -0.0, "large": 123456789012345,
            "neg": -2.5e-300,
            "nested": ["list": [1e16, 0.1, 3, ["deep": 1.7e18] as [String: Any]] as [Any],
                       "obj": ["x": 1e20, "y": -1] as [String: Any]] as [String: Any],
        ]
        for strategy in [FailureStrategy.raise, .queue] {
            let (engine, lines) = try engine(store: try SQLiteStore(path: ":memory:"), strategy: strategy)
            for i in 0..<3 {
                try engine.emit(code: "USER_CREATED", target: "r\(i)", actor: "a", detail: detail)
            }
            XCTAssertTrue(engine.flush(timeout: 5))
            let sealed = lines.audit.filter { isSealed($0.obj) }.map(\.line)
            XCTAssertEqual(sealed.count, 3, "\(strategy): \(lines.all)")
            let result = try CoreChain.verify(lines: sealed)
            XCTAssertEqual(result["ok"] as? Bool, true, "\(strategy): \(result)\n\(sealed)")
            XCTAssertEqual(result["sealed_rows"] as? Int, 3, "\(strategy): \(result)")
            engine.reset()
        }
    }

    // A retry after the row was redacted gets the stored row back, detail null.
    func testARedactedRowReturnedOnRetryKeepsItsNullDetailOnTheLine() throws {
        let store = try SQLiteStore(path: ":memory:")
        let row = testRow("evt-redacted", code: "USER_CREATED", detail: ["email": AnyCodable("a@b.c")])
        let first = try store.insert(row)
        XCTAssertFalse(first.hash.isEmpty)
        XCTAssertEqual(try store.redactRows(ids: [row.id]), [row.id])
        let again = try store.insert(row)
        XCTAssertEqual(again.hash, first.hash)

        let transport = StdoutTransport()
        var written: [String] = []
        transport.write = { written.append($0) }
        transport.emit(again)
        XCTAssertEqual(written.count, 1)
        guard let line = written.first else { return }
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any])
        XCTAssertTrue(obj["detail"] is NSNull, line)
        let result = try CoreChain.verify(lines: [line])
        XCTAssertEqual(result["ok"] as? Bool, true, "\(result)\n\(line)")
    }

    func testCoreErrorKeepsItsCodeInLastError() {
        XCTAssertEqual(describeError(CoreError(code: 7, message: "disk full")),
                       "CoreError(7): disk full")
    }

    func testAStoreThatDoesNotSealWritesOneLine() throws {
        let (engine, lines) = try engine(store: MemoryStore(), strategy: .raise)
        try engine.emit(code: "USER_CREATED", target: "r", actor: "a")
        XCTAssertEqual(lines.audit.count, 1, "\(lines.all)")
    }

    func testChainUnavailableIsLoggedOnlyWithoutASealingStore() throws {
        let cases: [(String, (any AuditStore)?, Bool)] = [
            ("SQLiteStore", try SQLiteStore(path: ":memory:"), false),
            ("MemoryStore", MemoryStore(), true),
            ("none", nil, true),
        ]
        for (name, store, logged) in cases {
            for strategy in [FailureStrategy.raise, .queue] {
                let (engine, lines) = try engine(store: store, strategy: strategy)
                let events = lines.events("audit_chain_unavailable")
                XCTAssertEqual(events.count, logged ? 1 : 0, "\(name) \(strategy): \(lines.all)")
                if logged { XCTAssertEqual(events.first?["store"] as? String, name) }
                engine.reset()
            }
        }
    }

    // spec/drainer-conformance.md 3: a row the store refuses is not retried.
    func testARejectedRowIsDeadLetteredAfterOneAttempt() throws {
        let store = try SQLiteStore(path: ":memory:")
        try store.insert(testRow("evt-dup"))
        let lock = Lock()
        var events: [(String, [String: Any])] = []
        let drainer = try QueueDrainer(store: store, tuning: ["retry_initial_ms": 1, "retry_max_ms": 1, "retry_jitter": false, "max_attempts": 5],
                                   sysLog: { _, name, fields in lock.withLock { events.append((name, fields)) } })
        defer { drainer.close() }
        drainer.enqueue(testRow("evt-dup", target: "other"))
        XCTAssertTrue(drainer.flush(timeout: 5))
        let logged = lock.withLock { events }
        XCTAssertEqual(logged.filter { $0.0 == "audit_drain_failed" }.count, 0, "\(logged)")
        let dead = logged.filter { $0.0 == "audit_drain_dead_letter" }.map(\.1)
        XCTAssertEqual(dead.count, 1, "\(logged)")
        XCTAssertEqual(dead.first?["row_id"] as? String, "evt-dup")
        XCTAssertEqual(dead.first?["attempt_count"] as? Int, 1)
        XCTAssertEqual(dead.first?["last_error"] as? String, "RowRejectedError", "\(dead)")
    }

    func testDrainerHandsTheStoredRowToOnStored() throws {
        let lock = Lock()
        var stored: [AuditRow] = []
        let drainer = try QueueDrainer(store: try SQLiteStore(path: ":memory:"),
                                   onStored: { row in lock.withLock { stored.append(row) } })
        defer { drainer.close() }
        drainer.enqueue(testRow("evt-s"))
        XCTAssertTrue(drainer.flush(timeout: 5))
        let rows = lock.withLock { stored }
        XCTAssertEqual(rows.map(\.id), ["evt-s"])
        XCTAssertEqual(rows.first?.monotonicSeq, 1)
        XCTAssertEqual(rows.first?.canonicalFormID, "2")
    }
}

// MARK: - PII redaction (spec 7)

final class RedactionTests: FastenTestCase {
    override func setUp() { Fasten._resetForTests() }

    private let day: TimeInterval = 86_400

    private func registerCodes() throws {
        try Fasten.register("user", codes: [
            "USER_EMAIL_SEEN": Meta(id: "USER_EMAIL_SEEN", domain: "user", category: "account",
                                    action: "read", description: "PII", emitter: "test",
                                    piiInDetail: true),
            "USER_LOGIN": Meta(id: "USER_LOGIN", domain: "user", category: "account",
                               action: "login", description: "not PII", emitter: "test"),
        ])
    }

    /// A piiInDetail code registers as short retention, as in the other SDKs.
    func testPiiCodeRegistersAsShortRetention() throws {
        try Fasten.register("user", codes: [
            "USER_PII_LONG": Meta(id: "USER_PII_LONG", domain: "user", category: "account", action: "read",
                                  description: "PII", emitter: "test", retentionClass: .long_, piiInDetail: true),
        ])
        let meta = parseJSON(CodeRegistry.shared.metaJSON("USER_PII_LONG") ?? "") as? [String: Any]
        XCTAssertEqual(meta?["retention_class"] as? String, "short")
        XCTAssertEqual(Fasten.piiCodes(), ["USER_PII_LONG"])
    }

    /// A nested dictionary or array in detail is written as JSON, not null.
    func testNestedDetailIsWritten() throws {
        let detail = AnyCodable(["tenant": ["id": "acme", "tags": ["a", 1]] as [String: Any]] as [String: Any])
        let json = String(decoding: try JSONEncoder().encode(detail), as: UTF8.self)
        XCTAssertTrue(json.contains(#""id":"acme""#), json)
        XCTAssertTrue(json.contains(#""tags":["a",1]"#), json)
    }

    /// emit() on a PII code stores the two markers and the passthrough keys.
    func testEmitReplacesDetailForPiiCodes() throws {
        try Fasten.register("user", codes: [
            "USER_PII": Meta(id: "USER_PII", domain: "user", category: "account",
                             action: "read", description: "PII", emitter: "test",
                             piiInDetail: true, detailPassthroughKeys: ["tenant"]),
            "USER_PLAIN": Meta(id: "USER_PLAIN", domain: "user", category: "account",
                               action: "read", description: "not PII", emitter: "test"),
        ])
        let store = MemoryStore()
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: store, strategy: .raise)
        let detail: [String: Any] = ["email": "alice@example.com", "tenant": "acme"]
        try Fasten.emit("USER_PII", target: "u-1", actor: "admin", detail: detail)
        try Fasten.emit("USER_PLAIN", target: "u-1", actor: "admin", detail: detail)

        let rows = store.all()
        XCTAssertEqual(rows.count, 2)
        let pii = rows[0].detail
        XCTAssertEqual(Set(pii.keys), ["_redacted", "_pii_in_detail", "tenant"])
        XCTAssertEqual(pii["_redacted"]?.value as? String, "***")
        XCTAssertEqual(pii["_pii_in_detail"]?.value as? Bool, true)
        XCTAssertEqual(pii["tenant"]?.value as? String, "acme")
        XCTAssertEqual(rows[1].detail["email"]?.value as? String, "alice@example.com")
    }

    func testPiiCodesFromRegistry() throws {
        try registerCodes()
        try Fasten.register("ops", codes: [
            "OPS_SHORT": Meta(id: "OPS_SHORT", domain: "ops", category: "x", action: "y",
                              description: "", emitter: "test", retentionClass: .short_),
        ])
        XCTAssertEqual(Fasten.piiCodes(), ["OPS_SHORT", "USER_EMAIL_SEEN"])
    }

    func testRedactExpiredOnSQLite() throws {
        try registerCodes()
        let path = tempDBPath(self)
        let store = try SQLiteStore(path: path)
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: store, strategy: .raise)
        let old = isoString40DaysAgo()
        let email: [String: AnyCodable] = ["email": AnyCodable("a@example.com")]
        try store.insert(testRow("pii", code: "USER_EMAIL_SEEN", timestamp: old, detail: email))
        try store.insert(testRow("ops", code: "USER_LOGIN", timestamp: old, detail: email))
        try store.insert(testRow("sealed", seq: 50, code: "USER_EMAIL_SEEN", timestamp: old,
                                 detail: email, hash: "abc"))
        try store.insert(testRow("fresh", code: "USER_EMAIL_SEEN", detail: email))

        let cutoff = Date().addingTimeInterval(-30 * day)
        XCTAssertEqual(try Fasten.redactExpired(before: cutoff), ["pii"])

        let detail = Dictionary(uniqueKeysWithValues: try query(
            path, "SELECT id, detail FROM audit_log WHERE code <> 'AUDIT_ROW_REDACTED'")
            .map { ($0[0], $0[1]) })
        XCTAssertEqual(detail["pii"], "null")
        XCTAssertEqual(detail["ops"], #"{"email":"a@example.com"}"#)
        XCTAssertEqual(detail["sealed"], #"{"email":"a@example.com"}"#)
        XCTAssertEqual(detail["fresh"], #"{"email":"a@example.com"}"#)

        let records = try query(path, "SELECT target, detail FROM audit_log WHERE code = 'AUDIT_ROW_REDACTED'")
        XCTAssertEqual(records.count, 1)
        XCTAssertEqual(records.first?[0], "pii")
        let record = try JSONSerialization.jsonObject(
            with: Data((records.first?[1] ?? "").utf8)) as? [String: Any]
        XCTAssertEqual(record?["redacted_seq"] as? Int, 1, "\(records)")
        XCTAssertEqual(record?["redacted_id"] as? String, "pii")

        XCTAssertEqual(try Fasten.redactExpired(before: cutoff), [])
        XCTAssertEqual(try query(path, "SELECT COUNT(*) FROM audit_log"), [["5"]])
    }

    // Spec 7.1: a sealed form "1" row is refused and the refusal is reported.
    func testSealedFormOneRowIsRefusedAndReported() throws {
        try registerCodes()
        let path = tempDBPath(self)
        let store = try SQLiteStore(path: path)
        let engine = Engine()
        try engine.configure(serviceID: "svc", nodeID: "node", store: store, strategy: .raise)
        let lines = Lock()
        var captured: [String] = []
        engine.transport.write = { line in lines.withLock { captured.append(line) } }
        let email: [String: AnyCodable] = ["email": AnyCodable("a@example.com")]
        try store.insert(testRow("sealed", seq: 1, code: "USER_EMAIL_SEEN",
                                 timestamp: isoString40DaysAgo(), detail: email, hash: "abc"))

        XCTAssertEqual(try engine.redactExpired(before: Date().addingTimeInterval(-30 * day),
                                                reason: "retention"), [])
        XCTAssertEqual(try query(path, "SELECT detail FROM audit_log WHERE id = 'sealed'"),
                       [[#"{"email":"a@example.com"}"#]])
        let warn = lines.withLock { captured }.compactMap { line -> [String: Any]? in
            let obj = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any]
            return obj?["event"] as? String == "pii_redaction_skipped_legacy_form" ? obj : nil
        }
        XCTAssertEqual(warn.count, 1)
        XCTAssertEqual(warn.first?["level"] as? String, "warn")
        XCTAssertEqual(warn.first?["rows"] as? Int, 1)
    }

    func testRedactRowsLeavesASealedFormOneRowIntact() throws {
        let path = tempDBPath(self)
        let sqlite = try SQLiteStore(path: path)
        let mem = MemoryStore()
        let email: [String: AnyCodable] = ["email": AnyCodable("a@example.com")]
        for store in [sqlite, mem] as [AuditStore] {
            try store.insert(testRow("sealed", seq: 1, code: "USER_EMAIL_SEEN",
                                     timestamp: isoString40DaysAgo(), detail: email, hash: "abc"))
            _ = try store.redactRows(ids: ["sealed"])
        }
        XCTAssertEqual(try query(path, "SELECT detail FROM audit_log WHERE id = 'sealed'"),
                       [[#"{"email":"a@example.com"}"#]])
        XCTAssertEqual(mem.all().first?.detail["email"]?.value as? String, "a@example.com")
        XCTAssertFalse(mem.isRedacted("sealed"))
    }

    // Under form "2" the hash covers detail_commitment, not detail, so the
    // chain still verifies once detail is gone.
    func testSealedFormTwoRowIsRedactedAndTheChainStillVerifies() throws {
        try registerCodes()
        let path = tempDBPath(self)
        let store = try SQLiteStore(path: path)
        let engine = Engine()
        try engine.configure(serviceID: "svc", nodeID: "node", store: store, strategy: .raise)
        let logs = captureLogs(engine)
        let email: [String: AnyCodable] = ["email": AnyCodable("a@example.com")]
        let f2 = try store.insert(testRow("f2", code: "USER_EMAIL_SEEN",
                                          timestamp: isoString40DaysAgo(), detail: email))
        try store.insert(testRow("after", code: "USER_LOGIN", detail: email))
        XCTAssertEqual(f2.canonicalFormID, "2")
        XCTAssertEqual(try query(path, "SELECT canonical_form_id FROM audit_log WHERE id = 'f2'"), [["2"]])

        XCTAssertEqual(try engine.redactExpired(before: Date().addingTimeInterval(-30 * day),
                                                reason: "retention"), ["f2"])
        XCTAssertEqual(try query(path, "SELECT detail, hash FROM audit_log WHERE id = 'f2'"),
                       [["null", f2.hash]])
        XCTAssertTrue(logs().filter { $0["event"] as? String == "pii_redaction_skipped_legacy_form" }
            .isEmpty)

        let result = try CoreChain.verify(rowsJSON: try CoreChain.chainRows(path: path))
        XCTAssertEqual(result["ok"] as? Bool, true, "\(result)")
        XCTAssertEqual(result["sealed_rows"] as? Int, 3, "\(result)")
        let record = try XCTUnwrap(logs().last { $0["code"] as? String == Engine.redactionCode })
        XCTAssertNotNil((record["hash"] as? String)?.range(of: hex64, options: .regularExpression),
                        "the redaction record gets a sealed line too: \(record)")
    }

    // The record is written before the detail is destroyed (spec 7.2).
    func testFailedRecordWriteDestroysNothing() throws {
        try registerCodes()
        let store = RecordFailingStore()
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: store, strategy: .raise)
        let email: [String: AnyCodable] = ["email": AnyCodable("a@example.com")]
        try store.insert(testRow("pii", code: "USER_EMAIL_SEEN", timestamp: isoString40DaysAgo(),
                                 detail: email))
        XCTAssertThrowsError(try Fasten.redactExpired(before: Date().addingTimeInterval(-30 * day)))
        XCTAssertFalse(store.inner.isRedacted("pii"))
        XCTAssertEqual(store.inner.all().first?.detail["email"]?.value as? String, "a@example.com")
    }

    func testEmittedRowsCarryPiiInDetailIntoTheStore() throws {
        try registerCodes()
        let path = tempDBPath(self)
        let store = try SQLiteStore(path: path)
        for strategy in [FailureStrategy.raise, .queue] {
            try Fasten.configure(serviceID: "svc", nodeID: "node", store: store, strategy: strategy)
            try Fasten.emit("USER_EMAIL_SEEN", target: "pii", actor: "a")
            try Fasten.emit("USER_LOGIN", target: "plain", actor: "a")
            XCTAssertTrue(Fasten.flush(timeout: 5))
        }
        XCTAssertEqual(try query(path, "SELECT target, pii_in_detail FROM audit_log ORDER BY monotonic_seq"),
                       [["pii", "1"], ["plain", "0"], ["pii", "1"], ["plain", "0"]])
    }

    func testRedactExpiredOnMemoryStore() throws {
        try registerCodes()
        let store = MemoryStore()
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: store, strategy: .raise)
        let old = isoString40DaysAgo()
        try store.insert(testRow("pii", code: "USER_EMAIL_SEEN", timestamp: old,
                                 detail: ["email": AnyCodable("a@example.com")]))
        try store.insert(testRow("ops", code: "USER_LOGIN", timestamp: old))
        let cutoff = Date().addingTimeInterval(-30 * day)
        XCTAssertEqual(try Fasten.redactExpired(before: cutoff), ["pii"])
        XCTAssertTrue(store.isRedacted("pii"))
        XCTAssertFalse(store.isRedacted("ops"))
        XCTAssertTrue(store.all().first { $0.id == "pii" }!.detail.isEmpty)
        XCTAssertEqual(store.all().filter { $0.code == "AUDIT_ROW_REDACTED" }.map(\.target), ["pii"])
        XCTAssertEqual(try Fasten.redactExpired(before: cutoff), [])
    }

    // A retention job that never calls register() passes the codes itself.
    func testRedactExpiredWithExplicitCodes() throws {
        let store = MemoryStore()
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: store, strategy: .raise)
        try store.insert(testRow("pii", code: "USER_EMAIL_SEEN", timestamp: isoString40DaysAgo(),
                                 detail: ["email": AnyCodable("a@example.com")]))
        let cutoff = Date().addingTimeInterval(-30 * day)
        XCTAssertEqual(try Fasten.redactExpired(before: cutoff, codes: ["USER_EMAIL_SEEN"]), ["pii"])
        XCTAssertTrue(store.isRedacted("pii"))
    }

    func testRedactExpiredWithNoCodesWarns() throws {
        let store = MemoryStore()
        let engine = Engine()
        try engine.configure(serviceID: "svc", nodeID: "node", store: store, strategy: .raise)
        let lines = Lock()
        var captured: [String] = []
        engine.transport.write = { line in lines.withLock { captured.append(line) } }
        try store.insert(testRow("pii", code: "USER_EMAIL_SEEN", timestamp: isoString40DaysAgo(),
                                 detail: ["email": AnyCodable("a@example.com")]))

        XCTAssertEqual(try engine.redactExpired(before: Date(), reason: "retention"), [])
        let warn = lines.withLock { captured }.compactMap { line -> [String: Any]? in
            let obj = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any]
            return obj?["event"] as? String == "pii_redaction_no_codes" ? obj : nil
        }
        XCTAssertEqual(warn.count, 1)
        XCTAssertEqual(warn.first?["level"] as? String, "warn")
        XCTAssertFalse(store.isRedacted("pii"))
    }

    func testStoreWithoutRedactionSupportThrows() throws {
        try registerCodes()
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: CapturingStore(),
                             strategy: .raise)
        XCTAssertThrowsError(try Fasten.redactExpired(before: Date()))
    }

    func testStoreWithoutRedactionSupportThrowsOnRefusedCount() {
        XCTAssertThrowsError(try CapturingStore().countRefusedLegacyRows(
            before: Date(), codes: ["USER_EMAIL_SEEN"]))
    }

    private func isoString40DaysAgo() -> String {
        ISO8601DateFormatter().string(from: Date().addingTimeInterval(-40 * day))
    }
}

// MARK: - Queue drainer

final class QueueTests: FastenTestCase {
    override func setUp() { Fasten._resetForTests() }

    func testQueueModeFlushesRows() throws {
        try Fasten.register("user", codes: [
            "USER_CREATED": Meta(id: "USER_CREATED", domain: "user",
                                 category: "account", action: "create",
                                 description: "Test", emitter: "test"),
        ])
        let store = MemoryStore()
        try Fasten.configure(serviceID: "svc", nodeID: "node",
                              store: store, strategy: .queue, queueCapacity: 100)
        try Fasten.emit("USER_CREATED", target: "res", actor: "admin")
        let drained = Fasten.flush(timeout: 5.0)
        XCTAssertTrue(drained)
        XCTAssertEqual(store.all().count, 1)
    }
}

// MARK: - Log

final class LogTests: FastenTestCase {
    override func setUp() { Fasten._resetForTests() }

    private func captureStdout(_ body: () -> Void) -> String {
        fflush(stdout)
        let pipe = Pipe()
        let saved = dup(STDOUT_FILENO)
        dup2(pipe.fileHandleForWriting.fileDescriptor, STDOUT_FILENO)
        body()
        fflush(stdout)
        dup2(saved, STDOUT_FILENO)
        close(saved)
        pipe.fileHandleForWriting.closeFile()
        return String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
    }

    func testLogFieldsAreRedacted() throws {
        try Fasten.configure(serviceID: "svc", nodeID: "node",
                             extraRedactKeys: ["ssn"], redactReplacement: "[x]")
        let out = captureStdout {
            Fasten.log.info("login", fields: ["user": "u-1", "password": "hunter2", "ssn": "123"])
        }
        XCTAssertTrue(out.contains("\"user\":\"u-1\""), out)
        XCTAssertTrue(out.contains("\"password\":\"[x]\""), out)
        XCTAssertTrue(out.contains("\"ssn\":\"[x]\""), out)
    }

    func testSecretInTheEventIsRedacted() throws {
        try Fasten.configure(serviceID: "svc", nodeID: "node")
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1In0.c2lnbmF0dXJl"
        let out = captureStdout { Fasten.log.info("bearer \(jwt)") }
        XCTAssertFalse(out.contains(jwt), out)
        XCTAssertTrue(out.contains("\"event\""), out)
    }
}

/// configure(output:) receives each NDJSON line instead of stdout, one JSON
/// object per call without a newline.
final class OutputTests: FastenTestCase {
    override func setUp() { Fasten._resetForTests() }
    override func tearDown() { Fasten._resetForTests() }

    private final class Sink: @unchecked Sendable {
        private let lock = Lock()
        private var lines: [String] = []
        func add(_ line: String) { lock.withLock { lines.append(line) } }
        var all: [String] { lock.withLock { lines } }
        var objects: [[String: Any]] {
            all.compactMap { try? JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any] }
        }
    }

    private func registerCode() throws {
        try Fasten.register("user", codes: [
            "USER_CREATED": Meta(id: "USER_CREATED", domain: "user", category: "account",
                                 action: "create", description: "Test", emitter: "test"),
        ])
    }

    func testAuditLogAndOwnEventsGoToTheOutputNotStdout() throws {
        try registerCode()
        let sink = Sink()
        let printed = Sink()
        _defaultEngine.transport.write = { printed.add($0) }
        defer { _defaultEngine.transport.write = { print($0) } }
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: MemoryStore(),
                             strategy: .raise, output: { sink.add($0) })
        try Fasten.emit("USER_CREATED", target: "u-1", actor: "admin")
        Fasten.log.info("worker.tick")
        let objects = sink.objects
        XCTAssertEqual(objects.count, sink.all.count, "every line is one JSON object")
        XCTAssertFalse(sink.all.contains { $0.hasSuffix("\n") })
        XCTAssertTrue(objects.contains { $0["code"] as? String == "USER_CREATED" }, "\(sink.all)")
        XCTAssertTrue(objects.contains { $0["event"] as? String == "worker.tick" }, "\(sink.all)")
        // Swift writes its own events to stdout, so they reach the output.
        XCTAssertTrue(objects.contains { $0["event"] as? String == "audit_chain_unavailable" }, "\(sink.all)")
        XCTAssertEqual(printed.all, [], "nothing reached stdout")
    }

    func testAnOutputThatLogsThroughFastenDoesNotDeadlock() throws {
        let sink = Sink()
        try Fasten.configure(serviceID: "svc", nodeID: "node", output: { line in
            sink.add(line)
            if line.contains("\"outer\"") { Fasten.log.info("inner") }
        })
        let done = expectation(description: "logged")
        DispatchQueue.global().async {
            Fasten.log.info("outer")
            done.fulfill()
        }
        wait(for: [done], timeout: 5)
        XCTAssertTrue(sink.all.contains { $0.contains("\"inner\"") }, "\(sink.all)")
    }

    func testThreadsEmittingAtOnceEachGetTheirLines() throws {
        try registerCode()
        let sink = Sink()
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: MemoryStore(),
                             strategy: .raise, output: { sink.add($0) })
        DispatchQueue.concurrentPerform(iterations: 200) { _ in
            try? Fasten.emit("USER_CREATED", target: "u", actor: "admin")
        }
        XCTAssertEqual(sink.objects.filter { $0["code"] as? String == "USER_CREATED" }.count, 200)
    }

    func testConfiguringAgainWithoutAnOutputGoesBackToStdout() throws {
        let sink = Sink()
        let engine = Engine()
        try engine.configure(serviceID: "svc", nodeID: "node", output: { sink.add($0) })
        engine.log(level: "info", event: "first", fields: [:])
        let seen = sink.all.count
        XCTAssertGreaterThan(seen, 0)
        try engine.configure(serviceID: "svc", nodeID: "node")
        let captured = Sink()
        engine.transport.write = { captured.add($0) }
        engine.log(level: "info", event: "second", fields: [:])
        XCTAssertEqual(sink.all.count, seen, "no line reached the old output")
        XCTAssertTrue(captured.all.contains { $0.contains("\"second\"") })
    }

    func testResetDropsTheOutput() throws {
        let sink = Sink()
        let engine = Engine()
        try engine.configure(serviceID: "svc", nodeID: "node", output: { sink.add($0) })
        let seen = sink.all.count
        engine.reset()
        let captured = Sink()
        engine.transport.write = { captured.add($0) }
        engine.log(level: "info", event: "after_reset", fields: [:])
        XCTAssertEqual(sink.all.count, seen)
        XCTAssertTrue(captured.all.contains { $0.contains("\"after_reset\"") })
    }
}

// MARK: - Rows and catalogs through fasten-core

final class CoreRowTests: FastenTestCase {
    override func setUp() { Fasten._resetForTests() }
    override func tearDown() {
        unsetenv("FASTEN_MAX_DETAIL_BYTES")
        Fasten._resetForTests()
    }

    private func meta(_ id: String, domain: String = "user", pii: Bool = false,
                      passthrough: [String] = []) -> Meta {
        Meta(id: id, domain: domain, category: "account", action: "create",
             description: "Test", emitter: "test", piiInDetail: pii,
             detailPassthroughKeys: passthrough)
    }

    // The audit lines of `emits`, parsed, from a stdout-only engine.
    private func lines(_ emits: (Engine) throws -> Void) throws -> [[String: Any]] {
        let engine = Engine()
        let lock = Lock()
        var lines: [String] = []
        engine.transport.write = { line in lock.withLock { lines.append(line) } }
        try engine.configure(serviceID: "svc", nodeID: "node")
        try emits(engine)
        return try lock.withLock { lines }.compactMap {
            try XCTUnwrap(JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any])
        }.filter { $0["shape"] as? String == "audit" }
    }

    func testRowMatchesTheRowSchema() throws {
        try CodeRegistry.shared.register("user", ["USER_CREATED": meta("USER_CREATED")])
        let row = try XCTUnwrap(try lines {
            try $0.emit(code: "USER_CREATED", target: "u-1", actor: "admin", detail: ["n": 1])
        }.first)
        let here = URL(fileURLWithPath: #file)
        let schemaURL = here.deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("spec/row-schema.json")
        let schema = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: schemaURL)) as? [String: Any])
        for key in try XCTUnwrap(schema["required"] as? [String]) {
            XCTAssertNotNil(row[key], key)
        }
        let props = try XCTUnwrap(schema["properties"] as? [String: Any])
        for key in row.keys where key != "shape" {
            XCTAssertNotNil(props[key], "\(key) is not in the row schema")
        }
        for key in ["id", "origin_id"] {
            XCTAssertNotNil((row[key] as? String)?.range(of: "^evt-[0-9a-f]{20}$", options: .regularExpression), key)
        }
        XCTAssertNotNil((row["timestamp"] as? String)?.range(
            of: #"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$"#, options: .regularExpression),
            "\(row["timestamp"] ?? "")")
        XCTAssertEqual(row["wire_version"] as? String, "1")
        XCTAssertEqual(row["monotonic_seq"] as? Int, 0)
        XCTAssertEqual(row["pii_in_detail"] as? Bool, false)
        XCTAssertEqual(row["prev_hash"] as? String, "")
        XCTAssertEqual(row["hash"] as? String, "")
        XCTAssertNil(row["canonical_form_id"])
        XCTAssertEqual(row["severity"] as? String, "info")
        XCTAssertEqual(row["method"] as? String, "sdk")
        XCTAssertEqual(row["actor_kind"] as? String, "user")
    }

    func testPiiRowsCarryTheFlagOnTheLineAndInTheStore() throws {
        try CodeRegistry.shared.register("user", ["USER_PII": meta("USER_PII", pii: true, passthrough: ["tenant"])])
        let line = try XCTUnwrap(try lines {
            try $0.emit(code: "USER_PII", target: "u-1", actor: "a", detail: ["email": "a@b.c", "tenant": "t"])
        }.first)
        XCTAssertEqual(line["pii_in_detail"] as? Bool, true)
        let detail = try XCTUnwrap(line["detail"] as? [String: Any])
        XCTAssertEqual(Set(detail.keys), ["_redacted", "_pii_in_detail", "tenant"])

        let path = tempDBPath(self)
        let store = try SQLiteStore(path: path)
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: store, strategy: .raise)
        try Fasten.emit("USER_PII", target: "u-2", actor: "a", detail: ["email": "a@b.c"])
        store.close()
        XCTAssertEqual(try SQLiteCLI.run(path, "SELECT pii_in_detail FROM audit_log"), [["1"]])
    }

    func testDetailOverTheCapIsTheTruncationMarker() throws {
        setenv("FASTEN_MAX_DETAIL_BYTES", "100", 1)
        try CodeRegistry.shared.register("user", ["USER_CREATED": meta("USER_CREATED")])
        let note = String(repeating: "é", count: 60)
        let row = try XCTUnwrap(try lines {
            try $0.emit(code: "USER_CREATED", target: "u", actor: "a", detail: ["note": note])
        }.first)
        let detail = try XCTUnwrap(row["detail"] as? [String: Any])
        XCTAssertEqual(detail["_truncated"] as? Bool, true, "\(detail)")
        // Compact JSON, non-ASCII text counted in UTF-8: {"note":"..."} is 11 + 120 bytes.
        XCTAssertEqual(detail["_truncated_bytes"] as? Int, 131)
        XCTAssertEqual(detail["_max_detail_bytes"] as? Int, 100)
        XCTAssertNil(detail["note"])
    }

    func testACapOutOfRangeGivesTheDefault() throws {
        try CodeRegistry.shared.register("user", ["USER_CREATED": meta("USER_CREATED")])
        for raw in ["99999999999999999999", "-5", "0", "junk", "1.5"] {
            setenv("FASTEN_MAX_DETAIL_BYTES", raw, 1)
            let rows = try lines {
                try $0.emit(code: "USER_CREATED", target: "u", actor: "a",
                            detail: ["note": String(repeating: "x", count: 1_000)])
                try $0.emit(code: "USER_CREATED", target: "u", actor: "a",
                            detail: ["note": String(repeating: "x", count: 70_000)])
            }
            XCTAssertEqual(rows.count, 2, raw)
            guard rows.count == 2 else { continue }
            XCTAssertEqual(((rows[0]["detail"] as? [String: Any])?["note"] as? String)?.count, 1_000, raw)
            XCTAssertEqual((rows[1]["detail"] as? [String: Any])?["_max_detail_bytes"] as? Int, 65_536, raw)
        }
    }

    private func nested(_ depth: Int) -> [String: Any] {
        var d: [String: Any] = ["leaf": 1]
        for _ in 1..<depth { d = ["n": d] }
        return d
    }

    // A row's detail sits one level down in the row, so 127 levels seal and
    // 128 is the unredactable marker, which seals too.
    func testDetailNestedPastTheLimitIsTheUnredactableMarker() throws {
        try CodeRegistry.shared.register("user", ["USER_CREATED": meta("USER_CREATED")])
        let store = try SQLiteStore(path: ":memory:")
        try Fasten.configure(serviceID: "svc", nodeID: "node", store: store, strategy: .raise)
        try Fasten.emit("USER_CREATED", target: "deep127", actor: "a", detail: nested(127))
        try Fasten.emit("USER_CREATED", target: "deep128", actor: "a", detail: nested(128))
        XCTAssertEqual(store.maxMonotonicSeq(), 2)

        let rows = try lines {
            try $0.emit(code: "USER_CREATED", target: "deep127", actor: "a", detail: self.nested(127))
            try $0.emit(code: "USER_CREATED", target: "deep128", actor: "a", detail: self.nested(128))
        }
        XCTAssertNotNil((rows.first?["detail"] as? [String: Any])?["n"])
        let marker = try XCTUnwrap(rows.last?["detail"] as? [String: Any])
        XCTAssertEqual(marker["_redact_failed"] as? Bool, true, "\(marker)")
        XCTAssertEqual(marker["_summary"] as? String, "<unredactable>")
    }

    func testCatalogRefusalsThrowFastenErrorAndRegisterNothing() throws {
        let cases: [(String, [Code: Meta], String)] = [
            ("user", ["bad_key": meta("bad_key")], "UPPER_SNAKE"),
            ("user", ["USER_A": meta("USER_B")], "USER_B"),
            ("user", ["USER_A": meta("USER_A", domain: "billing")], "billing"),
        ]
        for (domain, codes, mentions) in cases {
            XCTAssertThrowsError(try CodeRegistry.shared.register(domain, codes)) { error in
                XCTAssertTrue(error is FastenError, "\(error)")
                XCTAssertTrue("\(error)".contains(mentions), "\(error)")
            }
        }
        // The good code of a refused batch is not kept, and registers after.
        let batch = ["USER_OK": meta("USER_OK"), "USER_X": meta("USER_X", domain: "billing")]
        XCTAssertThrowsError(try CodeRegistry.shared.register("user", batch))
        XCTAssertNil(CodeRegistry.shared.metaJSON("USER_OK"))
        XCTAssertNoThrow(try CodeRegistry.shared.register("user", ["USER_OK": meta("USER_OK")]))
        XCTAssertNotNil(CodeRegistry.shared.metaJSON("USER_OK"))
        // A code already registered is refused, and its first Meta kept.
        XCTAssertThrowsError(try CodeRegistry.shared.register("user", ["USER_OK": meta("USER_OK", pii: true)])) {
            XCTAssertTrue("\($0)".contains("USER_OK"), "\($0)")
        }
        let kept = parseJSON(CodeRegistry.shared.metaJSON("USER_OK") ?? "") as? [String: Any]
        XCTAssertEqual(kept?["pii_in_detail"] as? Bool, false)
        // The public register throws and keeps nothing of the batch.
        XCTAssertThrowsError(try Fasten.register("user", codes: ["USER_NEW": meta("USER_NEW"), "USER_OK": meta("USER_OK")])) {
            XCTAssertTrue($0 is FastenError, "\($0)")
            XCTAssertTrue("\($0)".contains("USER_OK"), "\($0)")
        }
        XCTAssertNil(CodeRegistry.shared.metaJSON("USER_NEW"))
    }

    func testAnEmitFastenCoreRefusesThrowsFastenError() throws {
        try CodeRegistry.shared.register("user", ["USER_CREATED": meta("USER_CREATED")])
        let engine = Engine()
        engine.transport.write = { _ in }
        try engine.configure(serviceID: "", nodeID: "node")
        XCTAssertThrowsError(try engine.emit(code: "USER_CREATED", target: "u", actor: "a")) { error in
            XCTAssertTrue(error is FastenError, "\(error)")
            XCTAssertTrue("\(error)".contains("service_id"), "\(error)")
            XCTAssertFalse("\(error)".contains("register"), "\(error)")
        }
    }

    func testDetailValuesKeepTheirNumberTokens() throws {
        try CodeRegistry.shared.register("user", ["USER_CREATED": meta("USER_CREATED")])
        let engine = Engine()
        let lock = Lock()
        var lines: [String] = []
        engine.transport.write = { line in lock.withLock { lines.append(line) } }
        try engine.configure(serviceID: "svc", nodeID: "node")
        try engine.emit(code: "USER_CREATED", target: "u", actor: "a",
                        detail: ["e16": 1e16, "whole": 75.0, "i64": Int64(-7), "u64": UInt64.max,
                                 "f": Float(0.1), "cg": CGFloat(1.5), "flag": true, "none": NSNull()])
        let line = try XCTUnwrap(lock.withLock { lines }.first { $0.contains("USER_CREATED") })
        for token in [#""e16":1e+16"#, #""whole":75.0"#, #""i64":-7"#, #""u64":18446744073709551615"#,
                      #""f":0.1"#, #""cg":1.5"#, #""flag":true"#, #""none":null"#] {
            XCTAssertTrue(line.contains(token), "\(token) in \(line)")
        }
    }

    func testJSONWriterAndReaderKeepStringsAndNumbers() throws {
        let tricky = "q\"b\\s/\n\r\t\u{01}\u{1F}\u{7F} é 😀 \u{2028}"
        let key = "k\"\n😀"
        let text = jsonText([key: tricky, "n": [1, -2, 1.5, UInt64.max, NSNull(), true] as [Any]] as [String: Any])
        let standard = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
        XCTAssertEqual(standard[key] as? String, tricky, text)
        let back = try XCTUnwrap(parseJSON(text) as? [String: Any], text)
        XCTAssertEqual(back[key] as? String, tricky)
        let n = try XCTUnwrap(back["n"] as? [Any])
        XCTAssertEqual(n[0] as? Int, 1)
        XCTAssertEqual(n[1] as? Int, -2)
        XCTAssertEqual(n[2] as? Double, 1.5)
        XCTAssertEqual(n[3] as? UInt64, UInt64.max)
        XCTAssertTrue(n[4] is NSNull)
        XCTAssertEqual(n[5] as? Bool, true)
        XCTAssertEqual(Redactor().redact([key: tricky])[key] as? String, tricky)

        XCTAssertEqual(parseJSON(#""é😀\/\b\f""#) as? String, "é😀/\u{8}\u{C}")
        XCTAssertEqual(parseJSON(#""\ud800a\udc00""#) as? String, "\u{FFFD}a\u{FFFD}")
        XCTAssertEqual(parseJSON(#""\ud800A""#) as? String, "\u{FFFD}A")
        XCTAssertEqual(parseJSON(#""x\ud800""#) as? String, "x\u{FFFD}")
        XCTAssertNil(parseJSON(#""\u12""#))
        XCTAssertEqual(parseJSON("123456789012345678901234567890") as? Double,
                       Double("123456789012345678901234567890"))
        XCTAssertEqual(parseJSON("-9223372036854775809") as? Double, -9223372036854775809.0)
        for bad in ["NaN", "Infinity", "-Infinity", "{\"a\":1} x", "[1,]"] {
            XCTAssertNil(parseJSON(bad), bad)
        }

        XCTAssertEqual(jsonText([Double.nan, Double.infinity, -Double.infinity, Float.nan] as [Any]),
                       "[NaN,Infinity,-Infinity,NaN]")
        XCTAssertEqual(jsonText(Int64.min), "-9223372036854775808")
    }
}
