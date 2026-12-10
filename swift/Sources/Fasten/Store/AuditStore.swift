import Foundation

/// A row `listRedactionCandidates` would redact. `monotonicSeq` goes into the
/// AUDIT_ROW_REDACTED detail (spec 7.2); it is only unique per source node.
public struct RedactionCandidate: Sendable, Equatable {
    public let id: String
    public let monotonicSeq: Int

    public init(id: String, monotonicSeq: Int) {
        self.id = id
        self.monotonicSeq = monotonicSeq
    }
}

/// Persistence interface for audit rows. Mirrors AuditRepository in the other SDKs.
///
/// `insert` with `monotonicSeq == 0` must assign the next seq for the row's
/// `source_node_id` inside the insert transaction (spec 2.1), and returns the
/// row as stored. A non-zero seq is written as given. A store that seals
/// implements `allocateAndInsertOriginated` and `seals` too.
public protocol AuditStore: Sendable {
    @discardableResult
    func insert(_ row: AuditRow) throws -> AuditRow
    func ping() throws

    /// Insert a row this node originated and return it as stored. The
    /// engine writes every row through this; the default calls `insert`.
    ///
    /// A store that seals does this for a row with `monotonicSeq` 0, in one
    /// transaction (spec 2.1): take the node's lock; return the stored row
    /// when `row.id` is already stored; read the node's highest seq
    /// (counting unsealed rows) and the hash of its last sealed row
    /// ("genesis" when there is none); call `seal.seal(prevHash:monotonicSeq:)`
    /// with the next seq, which fasten-core seals; store the row it returns
    /// and return it. The engine writes that row to stdout again (spec 8).
    /// A row with a seq of its own is stored as given.
    @discardableResult
    func allocateAndInsertOriginated(_ row: AuditRow, seal: Sealer) throws -> AuditRow

    /// True when `allocateAndInsertOriginated` seals rows into the node's
    /// hash chain (spec 2.1). When false, `configure` logs
    /// `audit_chain_unavailable`.
    var seals: Bool { get }

    /// Highest `monotonic_seq` stored for `sourceNodeID`, or across every
    /// node when it is nil; 0 when there is none. Each node has its own seq.
    func maxMonotonicSeq(sourceNodeID: String?) -> Int

    /// Rows of `codes` older than `before` whose detail can be redacted
    /// without breaking a chain: unsealed rows, or form "2" rows.
    func listRedactionCandidates(before: Date, codes: [Code]) throws -> [RedactionCandidate]

    /// Set `detail` to null on the given rows (spec 7.1). Never deletes.
    /// Idempotent; returns `ids`.
    func redactRows(ids: [String]) throws -> [String]

    /// Rows of `codes` older than `before` that still hold detail but are
    /// sealed under form "1", so they are refused (spec 7.1 says to report
    /// them).
    func countRefusedLegacyRows(before: Date, codes: [Code]) throws -> Int
}

extension AuditStore {
    public var seals: Bool { false }

    @discardableResult
    public func allocateAndInsertOriginated(_ row: AuditRow, seal: Sealer) throws -> AuditRow {
        try insert(row)
    }

    /// How the engine stores a row it built.
    func storeOriginated(_ row: AuditRow) throws -> AuditRow {
        try allocateAndInsertOriginated(row, seal: Sealer(row))
    }

    public func listRedactionCandidates(before: Date, codes: [Code]) throws -> [RedactionCandidate] {
        throw FastenError("\(type(of: self)) does not support redaction (spec 7.1)")
    }

    public func redactRows(ids: [String]) throws -> [String] {
        throw FastenError("\(type(of: self)) does not support redaction (spec 7.1)")
    }

    public func countRefusedLegacyRows(before: Date, codes: [Code]) throws -> Int {
        throw FastenError("\(type(of: self)) does not support redaction (spec 7.1)")
    }
}

public extension AuditStore {
    /// The highest `monotonic_seq` across every node.
    func maxMonotonicSeq() -> Int { maxMonotonicSeq(sourceNodeID: nil) }
}

/// In-memory store, for tests.
public final class MemoryStore: AuditStore, @unchecked Sendable {
    private var rows: [AuditRow] = []
    private var redacted: Set<String> = []
    private let lock = Lock()

    public init() {}

    @discardableResult
    public func insert(_ row: AuditRow) throws -> AuditRow {
        lock.withLock {
            var r = row
            if r.monotonicSeq == 0 {
                let max = rows.filter { $0.sourceNodeID == row.sourceNodeID }
                    .map(\.monotonicSeq).max() ?? 0
                r = row.withMonotonicSeq(max + 1)
            }
            rows.append(r)
            return r
        }
    }

    public func ping() throws {}

    public func maxMonotonicSeq(sourceNodeID: String?) -> Int {
        lock.withLock {
            rows.filter { sourceNodeID == nil || $0.sourceNodeID == sourceNodeID }
                .map(\.monotonicSeq).max() ?? 0
        }
    }

    public func listRedactionCandidates(before: Date, codes: [Code]) throws -> [RedactionCandidate] {
        let cutoff = canonicalTS(before)
        let wanted = Set(codes)
        return lock.withLock {
            rows.filter {
                $0.hash.isEmpty && wanted.contains($0.code)
                    && $0.timestamp < cutoff && !redacted.contains($0.id)
            }
            .sorted { $0.monotonicSeq < $1.monotonicSeq }
            .map { RedactionCandidate(id: $0.id, monotonicSeq: $0.monotonicSeq) }
        }
    }

    // MemoryStore has no canonical_form_id, so every sealed row counts as form "1".
    public func countRefusedLegacyRows(before: Date, codes: [Code]) throws -> Int {
        let cutoff = canonicalTS(before)
        let wanted = Set(codes)
        return lock.withLock {
            rows.filter { !$0.hash.isEmpty && wanted.contains($0.code) && $0.timestamp < cutoff }
                .count
        }
    }

    public func redactRows(ids: [String]) throws -> [String] {
        let wanted = Set(ids)
        lock.withLock {
            for i in rows.indices where wanted.contains(rows[i].id) && rows[i].hash.isEmpty {
                rows[i] = rows[i].withDetail([:])
                redacted.insert(rows[i].id)
            }
        }
        return ids
    }

    public func all() -> [AuditRow] { lock.withLock { rows } }

    /// True once `redactRows` has destroyed this row's detail.
    public func isRedacted(_ id: String) -> Bool { lock.withLock { redacted.contains(id) } }
}
