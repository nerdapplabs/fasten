import Foundation
import CFastenCore

/// The store refused the row itself (a different row under a stored id, a
/// row with its own seq at a taken seq, a timestamp that is not RFC 3339):
/// no retry can store it, so the drainer dead-letters it at once. A custom
/// `AuditStore` throws it from `insert(_:)` for a row it can never store.
public struct RowRejectedError: Error, LocalizedError, CustomStringConvertible {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { "RowRejectedError: \(message)" }
    public var errorDescription: String? { message }
}

/// Any other fasten-core failure, with fasten-core's error code.
public struct CoreError: Error, LocalizedError, CustomStringConvertible {
    public let code: Int32
    public let message: String
    public var description: String { "CoreError(\(code)): \(message)" }
    public var errorDescription: String? { message }
}

/// fasten-core's SQLite audit store. It seals each row into its node's hash
/// chain as it stores it (spec 2.1). Pass ":memory:" as the path for a
/// database of the store's own. A new database file is created owner-only
/// (0600), and so are its WAL and shared-memory files.
///
/// fasten-core carries its own SQLite. Don't open the store's file through
/// another SQLite library in the same process while the store is open: two
/// SQLite libraries in one process don't see each other's file locks, and
/// closing the other connection drops the store's.
public final class SQLiteStore: AuditStore, @unchecked Sendable {

    private var handle: OpaquePointer?
    private var calls = 0
    private let cond = NSCondition()

    public var seals: Bool { true }

    private static let safeName = try! NSRegularExpression(
        pattern: #"^[A-Za-z_][A-Za-z0-9_]*$"#
    )

    /// The table and its indexes are created, and columns an older table
    /// lacks are added, when the store opens. `wal: false` keeps SQLite's
    /// rollback journal.
    public init(path: String, table: String = "audit_log", wal: Bool = true) throws {
        guard Self.safeName.firstMatch(
            in: table, range: NSRange(table.startIndex..., in: table)) != nil
        else {
            throw FastenError("invalid table name: \(table)")
        }
        var h: OpaquePointer?
        var err: UnsafeMutablePointer<CChar>?
        let rc = fasten_store_connect("sqlite", path, table, wal ? nil : #"{"wal":false}"#, &h, &err)
        try Self.check(rc, err)
        handle = h
    }

    deinit { close() }

    /// Waits for calls still running, then closes the database. A call after
    /// it throws.
    public func close() {
        cond.lock()
        let h = handle
        handle = nil
        while calls > 0 { cond.wait() }
        cond.unlock()
        if let h { fasten_store_close(h) }
    }

    @discardableResult
    public func insert(_ row: AuditRow) throws -> AuditRow {
        let json = try Self.rowJSON(row)
        let text = try withHandle { h in
            try Self.text { out, err in fasten_store_insert_returning(h, json, out, err) }
        }
        return try Self.decodeRow(text)
    }

    public func ping() throws {
        try withHandle { h in
            var err: UnsafeMutablePointer<CChar>?
            try Self.check(fasten_store_ping(h, &err), err)
        }
    }

    /// Highest seq on `sourceNodeID`, or across every node when it is nil;
    /// 0 when there is none or the store cannot be read.
    public func maxMonotonicSeq(sourceNodeID: String?) -> Int {
        (try? withHandle { h -> Int in
            guard let node = sourceNodeID else {
                var seq: UInt64 = 0
                var err: UnsafeMutablePointer<CChar>?
                try Self.check(fasten_store_max_monotonic_seq(h, &seq, &err), err)
                return Int(seq)
            }
            let text = try Self.text { out, err in fasten_store_chain_tail(h, node, 1, out, err) }
            let rows = try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [[String: Any]]
            return (rows?.first?["monotonic_seq"] as? NSNumber)?.intValue ?? 0
        }) ?? 0
    }

    // ── Redaction (spec 7.1) ───────────────────────────────────────────────

    public func listRedactionCandidates(before: Date, codes: [Code]) throws -> [RedactionCandidate] {
        try candidates(before: before, codes: codes).list
    }

    public func countRefusedLegacyRows(before: Date, codes: [Code]) throws -> Int {
        try candidates(before: before, codes: codes).skipped
    }

    /// Rows whose detail is outside any hash (unsealed rows and form "2"
    /// rows), and how many sealed form "1" rows were left out.
    private func candidates(before: Date, codes: [Code]) throws -> (list: [RedactionCandidate], skipped: Int) {
        guard !codes.isEmpty else { return ([], 0) }
        let codesJSON = String(decoding: try JSONEncoder().encode(codes), as: UTF8.self)
        let cutoff = canonicalTS(before)
        var skipped: UInt64 = 0
        let text = try withHandle { h in
            try Self.text { out, err in
                fasten_store_list_redaction_candidates(h, cutoff, codesJSON, out, &skipped, err)
            }
        }
        let rows = try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [[String: Any]] ?? []
        let list = rows.compactMap { r -> RedactionCandidate? in
            guard let id = r["id"] as? String, let seq = r["monotonic_seq"] as? NSNumber else { return nil }
            return RedactionCandidate(id: id, monotonicSeq: seq.intValue)
        }
        return (list, Int(skipped))
    }

    /// Sets each row's detail to null (spec 7.1); returns `ids`.
    public func redactRows(ids: [String]) throws -> [String] {
        guard !ids.isEmpty else { return [] }
        let idsJSON = String(decoding: try JSONEncoder().encode(ids), as: UTF8.self)
        _ = try withHandle { h in
            try Self.text { out, err in fasten_store_redact_rows(h, idsJSON, out, err) }
        }
        return ids
    }

    // ── Calls into fasten-core ─────────────────────────────────────────────

    // Counts the call, so close() waits for it before freeing the handle.
    private func withHandle<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
        cond.lock()
        guard let h = handle else {
            cond.unlock()
            throw FastenError("SQLiteStore is closed")
        }
        calls += 1
        cond.unlock()
        defer {
            cond.lock()
            calls -= 1
            cond.broadcast()
            cond.unlock()
        }
        return try body(h)
    }

    private static func text(
        _ call: (UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>, UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> FastenErrorCode
    ) throws -> String {
        var out: UnsafeMutablePointer<CChar>?
        var err: UnsafeMutablePointer<CChar>?
        try check(call(&out, &err), err)
        defer { fasten_store_free_str(out) }
        return out.map { String(cString: $0) } ?? ""
    }

    private static func check(_ rc: FastenErrorCode, _ err: UnsafeMutablePointer<CChar>?) throws {
        let code = Int32(rc.rawValue)
        guard code != 0 else { return }
        let message = err.map { String(cString: $0) } ?? "fasten-core error \(code)"
        fasten_store_free_str(err)
        if code == FASTEN_ERR_ROW_REJECTED { throw RowRejectedError(message) }
        throw CoreError(code: code, message: message)
    }

    // ── Rows ───────────────────────────────────────────────────────────────

    private static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return e
    }()

    /// The wire row, with the code's `pii_in_detail` flag, which the stdout
    /// line does not carry.
    static func rowJSON(_ row: AuditRow) throws -> String {
        let body = String(decoding: try encoder.encode(row), as: UTF8.self)
        let pii = CodeRegistry.shared.lookup(row.code)?.piiInDetail == true
        return "{\"pii_in_detail\":\(pii)," + body.dropFirst()
    }

    /// A row as fasten-core returns it; unsealed chain fields may be null.
    private struct Stored: Decodable {
        let wire_version: String?
        let id: String
        let origin_id: String
        let monotonic_seq: Int
        let timestamp: String
        let code, action, severity, service_id, source_node_id: String
        let tenant_id: String?
        let actor, actor_kind, target, category, domain, method, request_id: String
        let detail: [String: AnyCodable]?
        let shipped_at: String?
        let prev_hash: String?
        let hash: String?
        let canonical_form_id: String?
        let detail_salt: String?
        let detail_commitment: String?
    }

    static func decodeRow(_ text: String) throws -> AuditRow {
        let s = try JSONDecoder().decode(Stored.self, from: Data(text.utf8))
        let nonEmpty = { (v: String?) in v.flatMap { $0.isEmpty ? nil : $0 } }
        guard let storedDetail = memberText("detail", in: text) else {
            throw FastenError("fasten-core returned a row without detail")
        }
        return AuditRow(
            wireVersion: s.wire_version ?? "1", id: s.id, originID: s.origin_id,
            monotonicSeq: s.monotonic_seq, timestamp: s.timestamp, code: s.code,
            action: s.action, severity: s.severity, serviceID: s.service_id,
            sourceNodeID: s.source_node_id, tenantID: s.tenant_id, actor: s.actor,
            actorKind: s.actor_kind, target: s.target, category: s.category,
            domain: s.domain, method: s.method, requestID: s.request_id,
            detail: s.detail ?? [:], shippedAt: s.shipped_at,
            prevHash: s.prev_hash ?? "", hash: s.hash ?? "",
            canonicalFormID: nonEmpty(s.hash) == nil ? nil : nonEmpty(s.canonical_form_id),
            detailSalt: nonEmpty(s.detail_salt), detailCommitment: nonEmpty(s.detail_commitment),
            storedDetailJSON: storedDetail)
    }

    /// The JSON text of member `key` of the object `json`, as written.
    static func memberText(_ key: String, in json: String) -> String? {
        let b = Array(json.utf8)
        let quote = UInt8(ascii: "\""), backslash = UInt8(ascii: "\\")
        let want = Array("\"\(key)\"".utf8)
        func isSpace(_ c: UInt8) -> Bool { c == 0x20 || c == 0x09 || c == 0x0A || c == 0x0D }
        func stringEnd(_ start: Int) -> Int {
            var k = start + 1
            while k < b.count {
                if b[k] == backslash { k += 2; continue }
                if b[k] == quote { return k + 1 }
                k += 1
            }
            return k
        }
        var i = 0, depth = 0
        var start: Int?
        while i < b.count, start == nil {
            switch b[i] {
            case quote:
                let end = stringEnd(i)
                if depth == 1, b[i..<end].elementsEqual(want) {
                    var k = end
                    while k < b.count, isSpace(b[k]) { k += 1 }
                    if k < b.count, b[k] == UInt8(ascii: ":") {
                        k += 1
                        while k < b.count, isSpace(b[k]) { k += 1 }
                        start = k
                    }
                }
                i = end
                continue
            case UInt8(ascii: "{"), UInt8(ascii: "["): depth += 1
            case UInt8(ascii: "}"), UInt8(ascii: "]"): depth -= 1
            default: break
            }
            i += 1
        }
        guard let start else { return nil }
        i = start
        depth = 0
        scan: while i < b.count {
            switch b[i] {
            case quote:
                i = stringEnd(i)
                continue
            case UInt8(ascii: "{"), UInt8(ascii: "["):
                depth += 1
            case UInt8(ascii: "}"), UInt8(ascii: "]"):
                if depth == 0 { break scan }
                depth -= 1
            case UInt8(ascii: ","):
                if depth == 0 { break scan }
            default:
                break
            }
            i += 1
        }
        var end = min(i, b.count)
        while end > start, isSpace(b[end - 1]) { end -= 1 }
        guard end > start else { return nil }
        return String(decoding: b[start..<end], as: UTF8.self)
    }
}
