import Foundation
import CFastenCore

/// Seals the row the engine handed a store's `allocateAndInsertOriginated`,
/// in fasten-core. It holds its own copy of that row, taken before the store
/// saw it, so it seals only that content: a row the store changes, its
/// detail included, is not what gets sealed. No fasten SDK API seals a row
/// its caller hands it; checkpoints are what detect a chain rebuilt through
/// fasten-core's C ABI.
public struct Sealer: Sendable {
    private let row: AuditRow

    init(_ row: AuditRow) {
        var r = row
        r.detailSalt = nil
        r.detailCommitment = nil
        r.canonicalFormID = nil
        self.row = r
    }

    /// The row at `monotonicSeq`, sealed after `prevHash`: the hash of the
    /// node's last sealed row, or "genesis" when it has none. It carries
    /// canonical form "2", `prevHash`, a new detail salt and commitment,
    /// and its `hash`. Throws `CoreError` for a `prevHash` or seq
    /// fasten-core refuses, such as an empty `prevHash`.
    public func seal(prevHash: String, monotonicSeq: Int) throws -> AuditRow {
        let input = try SQLiteStore.rowJSON(row.withMonotonicSeq(monotonicSeq))
        let text = try coreText { out, err in fasten_chain_seal(prevHash, input, out, err) }
        var sealed = try AuditRow.fromCore(text)
        // fasten-core leaves out what the hash does not cover.
        sealed.piiInDetail = row.piiInDetail
        sealed.rowJSON = nil
        return sealed
    }
}
