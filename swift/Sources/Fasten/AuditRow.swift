import Foundation

/// Audit row as written to stdout and the store (spec/row-schema.json, wire_version "1").
///
/// The fields are generated from the spec. `canonicalFormID`, `detailSalt`
/// and `detailCommitment` are nil, and left off the line, until a store seals
/// the row. `piiInDetail` is nil on a row fasten did not build or read.
public struct AuditRow: Codable, Sendable {
    // ── FASTEN GENERATED: AuditRow ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
    /// Schema version; readers MUST tolerate higher values on best-effort.
    public let wireVersion: String
    /// evt-<20 hex chars>
    public let id: String
    /// Dedup key for replication; equals id on first emission.
    public let originID: String
    /// Per-node counter, allocated by the audit store; orders rows whose
    /// timestamps tie. 0 on a row no store has allocated.
    public let monotonicSeq: Int
    /// UTC ISO-8601 with a Z suffix and microsecond precision, e.g.
    /// 2026-06-15T10:30:45.123456Z.
    public let timestamp: String
    /// SCREAMING_SNAKE registered code.
    public let code: String
    /// Denormalised from code.Meta.
    public let action: String
    /// Ascending severity level.
    public let severity: String
    /// The service that emitted the row.
    public let serviceID: String
    /// The node that emitted the row; each node keeps a chain of its own.
    public let sourceNodeID: String
    /// The tenant the row belongs to. Always present on the wire; null when
    /// unset.
    public let tenantID: String?
    /// Who acted: a user, service or agent id.
    public let actor: String
    /// WHO anchor — who initiated the action.
    public let actorKind: String
    /// WHOM anchor: what the action was done to.
    public let target: String
    /// Denormalised from code.Meta.
    public let category: String
    /// Adopter-defined domain, e.g. node, user, billing.
    public let domain: String
    /// HOW anchor — how the event was triggered.
    public let method: String
    /// Correlation id, never empty. Most SDKs mint 12 hex characters. An HTTP
    /// shim keeps a caller's X-Request-ID when it is 1 to 128 characters of
    /// letters, digits, '.', '_' and '-'. Background work gets
    /// <kind>-<service_id>-<12 hex>, and a caller can set any id in code, so
    /// the schema sets no pattern.
    public let requestID: String
    /// Arbitrary key-value pairs; secret keys are redacted. null once retention
    /// has redacted the row (spec §7.1).
    public let detail: [String: AnyCodable]
    /// True when the row's code is registered with pii_in_detail, so retention
    /// redacts its detail.
    public internal(set) var piiInDetail: Bool? = nil
    /// Set once the row has been relayed upstream; null or absent until then.
    public let shippedAt: String?
    /// On a sealed row, the hash of the node's last sealed row before it in the
    /// source_node_id chain (spec §2.1), or the sentinel 'genesis' when there
    /// is none.
    public let prevHash: String
    /// Hex SHA-256 of canonical JSON of this row with the 'hash' key excluded.
    /// Empty string on unsealed rows (written before hash-chain support, or
    /// allocated without sealing, spec §8.2).
    public let hash: String
    /// Which canonical form the hash was computed over (spec §1.4). Absent
    /// means "1".
    public internal(set) var canonicalFormID: String? = nil
    /// Form "2": the salt of detail_commitment. Stored, not hashed; empty once
    /// the row is redacted. null or absent on a row that is not sealed yet.
    public internal(set) var detailSalt: String? = nil
    /// Form "2": hex SHA-256 over detail_salt and the canonical JSON of detail.
    /// The row hash covers this in place of detail, so detail can be redacted
    /// without breaking the chain.
    public internal(set) var detailCommitment: String? = nil
    // ── END FASTEN GENERATED: AuditRow ──────────────────────────────────────────────────
    // The detail as built or stored, JSON text, null for a redacted row.
    // Lines and stores carry it as is: the commitment covers its number
    // tokens, and decoding to `detail` loses them (1e+16 comes back an Int).
    var storedDetailJSON: String? = nil
    // The whole row as fasten-core wrote it, while nothing has changed it.
    var rowJSON: String? = nil

    enum CodingKeys: String, CodingKey {
        // ── FASTEN GENERATED: CodingKeys ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
        case wireVersion = "wire_version"
        case id
        case originID = "origin_id"
        case monotonicSeq = "monotonic_seq"
        case timestamp
        case code
        case action
        case severity
        case serviceID = "service_id"
        case sourceNodeID = "source_node_id"
        case tenantID = "tenant_id"
        case actor
        case actorKind = "actor_kind"
        case target
        case category
        case domain
        case method
        case requestID = "request_id"
        case detail
        case piiInDetail = "pii_in_detail"
        case shippedAt = "shipped_at"
        case prevHash = "prev_hash"
        case hash
        case canonicalFormID = "canonical_form_id"
        case detailSalt = "detail_salt"
        case detailCommitment = "detail_commitment"
        // ── END FASTEN GENERATED: CodingKeys ──────────────────────────────────────────────────
    }
}

extension AuditRow {
    /// This row with `seq` as its `monotonic_seq`, for a custom store's
    /// `insert` to return the row as stored when it assigned the seq.
    public func withMonotonicSeq(_ seq: Int) -> AuditRow {
        copy(monotonicSeq: seq, detail: detail, storedDetailJSON: storedDetailJSON)
    }

    func withDetail(_ newDetail: [String: AnyCodable]) -> AuditRow {
        copy(monotonicSeq: monotonicSeq, detail: newDetail, storedDetailJSON: nil)
    }

    private func copy(monotonicSeq: Int, detail: [String: AnyCodable],
                      storedDetailJSON: String?) -> AuditRow {
        AuditRow(wireVersion: wireVersion, id: id, originID: originID,
                 monotonicSeq: monotonicSeq, timestamp: timestamp, code: code,
                 action: action, severity: severity, serviceID: serviceID,
                 sourceNodeID: sourceNodeID, tenantID: tenantID, actor: actor,
                 actorKind: actorKind, target: target, category: category,
                 domain: domain, method: method, requestID: requestID,
                 detail: detail, piiInDetail: piiInDetail, shippedAt: shippedAt,
                 prevHash: prevHash, hash: hash, canonicalFormID: canonicalFormID,
                 detailSalt: detailSalt, detailCommitment: detailCommitment,
                 storedDetailJSON: storedDetailJSON)
    }

    /// A row as fasten-core writes it; unsealed chain fields may be null.
    private struct CoreRow: Decodable {
        let wire_version: String?
        let id: String
        let origin_id: String
        let monotonic_seq: Int
        let timestamp: String
        let code, action, severity, service_id, source_node_id: String
        let tenant_id: String?
        let actor, actor_kind, target, category, domain, method, request_id: String
        let detail: [String: AnyCodable]?
        let pii_in_detail: Bool?
        let shipped_at: String?
        let prev_hash: String?
        let hash: String?
        let canonical_form_id: String?
        let detail_salt: String?
        let detail_commitment: String?
    }

    /// The row in `text`, a row fasten-core built or stored, keeping that
    /// text for the lines and stores it goes to.
    static func fromCore(_ text: String) throws -> AuditRow {
        let s = try JSONDecoder().decode(CoreRow.self, from: Data(text.utf8))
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
            detail: s.detail ?? [:], piiInDetail: s.pii_in_detail, shippedAt: s.shipped_at,
            prevHash: s.prev_hash ?? "", hash: s.hash ?? "",
            canonicalFormID: nonEmpty(s.hash) == nil ? nil : nonEmpty(s.canonical_form_id),
            detailSalt: nonEmpty(s.detail_salt), detailCommitment: nonEmpty(s.detail_commitment),
            storedDetailJSON: storedDetail, rowJSON: text)
    }
}

/// `row` as wire JSON from `encoder`, which sorts keys, with its detail as
/// built or stored when that is known.
func wireJSON(_ row: AuditRow, encoder: JSONEncoder) throws -> String {
    guard let stored = row.storedDetailJSON else {
        return String(decoding: try encoder.encode(row), as: UTF8.self)
    }
    // Keys are sorted and every key before "detail" holds a string, so the
    // first match is the row's own detail.
    let body = String(decoding: try encoder.encode(row.withDetail([:])), as: UTF8.self)
    guard let r = body.range(of: #""detail":{}"#) else {
        throw FastenError("no detail in the encoded row")
    }
    return body.replacingCharacters(in: r, with: "\"detail\":" + stored)
}

/// A structured log line from Fasten.log.
public struct SysRow: Codable, Sendable {
    public let timestamp:  String
    public let level:      String
    public let event:      String
    public let serviceID:  String?
    public let nodeID:     String?
    public let requestID:  String?
    public let fields:     [String: AnyCodable]

    enum CodingKeys: String, CodingKey {
        case timestamp, level, event
        case serviceID = "service_id"
        case nodeID    = "node_id"
        case requestID = "request_id"
        case fields
    }
}

/// Type-erased Codable value for heterogeneous JSON dictionaries.
public struct AnyCodable: Codable, Sendable, CustomStringConvertible {
    public let value: Any

    public var description: String { "\(value)" }

    /// Nested dictionaries and arrays are wrapped too, so `encode` writes
    /// them as JSON objects and arrays.
    public init(_ value: Any) {
        switch value {
        case let d as [String: Any] where !(value is [String: AnyCodable]):
            self.value = d.mapValues { AnyCodable($0) }
        case let a as [Any] where !(value is [AnyCodable]):
            self.value = a.map { AnyCodable($0) }
        default:
            self.value = value
        }
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if      let v = try? c.decode(Bool.self)              { value = v }
        else if let v = try? c.decode(Int.self)               { value = v }
        else if let v = try? c.decode(Double.self)            { value = v }
        else if let v = try? c.decode(String.self)            { value = v }
        else if let v = try? c.decode([String: AnyCodable].self) { value = v }
        else if let v = try? c.decode([AnyCodable].self)      { value = v }
        else                                                   { value = NSNull() }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch value {
        case let v as Bool:                 try c.encode(v)
        case let v as Int:                  try c.encode(v)
        case let v as Double:               try c.encode(v)
        case let v as String:               try c.encode(v)
        case let v as [String: AnyCodable]: try c.encode(v)
        case let v as [AnyCodable]:         try c.encode(v)
        default:                            try c.encodeNil()
        }
    }
}
