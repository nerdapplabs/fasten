import Foundation
import CFastenCore

/// The store refused the row itself (a different row under a stored id, a
/// row with its own seq at a taken seq, a timestamp that is not RFC 3339):
/// no retry can store it, so the drainer dead-letters it at once. A custom
/// `AuditStore` throws it from `insert(_:)` or `allocateAndInsertOriginated`
/// for a row it can never store.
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
        try coreCheck(rc, err)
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
            try coreText { out, err in fasten_store_insert_returning(h, json, out, err) }
        }
        return try AuditRow.fromCore(text)
    }

    public func ping() throws {
        try withHandle { h in
            var err: UnsafeMutablePointer<CChar>?
            try coreCheck(fasten_store_ping(h, &err), err)
        }
    }

    /// Highest seq on `sourceNodeID`, or across every node when it is nil;
    /// 0 when there is none or the store cannot be read.
    public func maxMonotonicSeq(sourceNodeID: String?) -> Int {
        (try? withHandle { h -> Int in
            guard let node = sourceNodeID else {
                var seq: UInt64 = 0
                var err: UnsafeMutablePointer<CChar>?
                try coreCheck(fasten_store_max_monotonic_seq(h, &seq, &err), err)
                return Int(seq)
            }
            let text = try coreText { out, err in fasten_store_chain_tail(h, node, 1, out, err) }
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
            try coreText { out, err in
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
            try coreText { out, err in fasten_store_redact_rows(h, idsJSON, out, err) }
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

    // ── Rows ───────────────────────────────────────────────────────────────

    private static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return e
    }()

    /// The row as fasten-core wrote it, or else its wire JSON with its
    /// detail as built or stored.
    static func rowJSON(_ row: AuditRow) throws -> String {
        if let text = row.rowJSON { return text }
        return try wireJSON(row, encoder: encoder)
    }

}
