import Foundation

/// Audit row as written to stdout and the store (spec/row-schema.json, wire_version "1").
public struct AuditRow: Codable, Sendable {
    public let wireVersion:    String
    public let id:             String
    public let originID:       String
    public let monotonicSeq:   Int
    public let timestamp:      String      // ISO-8601 UTC
    public let code:           String
    public let action:         String
    public let severity:       String
    public let serviceID:      String
    public let sourceNodeID:   String
    public let tenantID:       String?
    public let actor:          String
    public let actorKind:      String
    public let target:         String
    public let category:       String
    public let domain:         String
    public let method:         String
    public let requestID:      String
    public let detail:         [String: AnyCodable]
    public let shippedAt:      String?
    public let prevHash:       String
    public let hash:           String
    // Set on a row a store sealed (form "2"); nil, and left off the line, before.
    public internal(set) var canonicalFormID:  String? = nil
    public internal(set) var detailSalt:       String? = nil
    public internal(set) var detailCommitment: String? = nil
    /// The row's code is registered with `piiInDetail`, so retention
    /// redacts its detail. Nil on a row fasten did not build or read.
    public internal(set) var piiInDetail: Bool? = nil
    // The detail as built or stored, JSON text, null for a redacted row.
    // Lines and stores carry it as is: the commitment covers its number
    // tokens, and decoding to `detail` loses them (1e+16 comes back an Int).
    var storedDetailJSON: String? = nil
    // The whole row as fasten-core wrote it, while nothing has changed it.
    var rowJSON: String? = nil

    enum CodingKeys: String, CodingKey {
        case wireVersion   = "wire_version"
        case id, originID  = "origin_id"
        case monotonicSeq  = "monotonic_seq"
        case timestamp, code, action, severity
        case serviceID     = "service_id"
        case sourceNodeID  = "source_node_id"
        case tenantID      = "tenant_id"
        case actor, actorKind = "actor_kind"
        case target, category, domain, method
        case requestID     = "request_id"
        case detail, shippedAt = "shipped_at"
        case prevHash      = "prev_hash"
        case hash
        case canonicalFormID  = "canonical_form_id"
        case detailSalt       = "detail_salt"
        case detailCommitment = "detail_commitment"
        case piiInDetail      = "pii_in_detail"
    }
}

extension AuditRow {
    /// A redacted row's detail is null (spec §7.1). It reads as empty, and
    /// the row's wire JSON writes it back as null.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let detail = try c.decodeIfPresent([String: AnyCodable].self, forKey: .detail)
        guard detail != nil || c.contains(.detail) else {
            throw DecodingError.keyNotFound(CodingKeys.detail, DecodingError.Context(
                codingPath: c.codingPath, debugDescription: "No value for detail"))
        }
        self.init(
            wireVersion: try c.decode(String.self, forKey: .wireVersion),
            id: try c.decode(String.self, forKey: .id),
            originID: try c.decode(String.self, forKey: .originID),
            monotonicSeq: try c.decode(Int.self, forKey: .monotonicSeq),
            timestamp: try c.decode(String.self, forKey: .timestamp),
            code: try c.decode(String.self, forKey: .code),
            action: try c.decode(String.self, forKey: .action),
            severity: try c.decode(String.self, forKey: .severity),
            serviceID: try c.decode(String.self, forKey: .serviceID),
            sourceNodeID: try c.decode(String.self, forKey: .sourceNodeID),
            tenantID: try c.decodeIfPresent(String.self, forKey: .tenantID),
            actor: try c.decode(String.self, forKey: .actor),
            actorKind: try c.decode(String.self, forKey: .actorKind),
            target: try c.decode(String.self, forKey: .target),
            category: try c.decode(String.self, forKey: .category),
            domain: try c.decode(String.self, forKey: .domain),
            method: try c.decode(String.self, forKey: .method),
            requestID: try c.decode(String.self, forKey: .requestID),
            detail: detail ?? [:],
            shippedAt: try c.decodeIfPresent(String.self, forKey: .shippedAt),
            prevHash: try c.decode(String.self, forKey: .prevHash),
            hash: try c.decode(String.self, forKey: .hash),
            canonicalFormID: try c.decodeIfPresent(String.self, forKey: .canonicalFormID),
            detailSalt: try c.decodeIfPresent(String.self, forKey: .detailSalt),
            detailCommitment: try c.decodeIfPresent(String.self, forKey: .detailCommitment),
            piiInDetail: try c.decodeIfPresent(Bool.self, forKey: .piiInDetail),
            storedDetailJSON: detail == nil ? "null" : nil)
    }

    /// Writes `tenant_id` null when unset and a redacted row's detail as
    /// null, as every SDK writes them.
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(wireVersion, forKey: .wireVersion)
        try c.encode(id, forKey: .id)
        try c.encode(originID, forKey: .originID)
        try c.encode(monotonicSeq, forKey: .monotonicSeq)
        try c.encode(timestamp, forKey: .timestamp)
        try c.encode(code, forKey: .code)
        try c.encode(action, forKey: .action)
        try c.encode(severity, forKey: .severity)
        try c.encode(serviceID, forKey: .serviceID)
        try c.encode(sourceNodeID, forKey: .sourceNodeID)
        try c.encode(tenantID, forKey: .tenantID)
        try c.encode(actor, forKey: .actor)
        try c.encode(actorKind, forKey: .actorKind)
        try c.encode(target, forKey: .target)
        try c.encode(category, forKey: .category)
        try c.encode(domain, forKey: .domain)
        try c.encode(method, forKey: .method)
        try c.encode(requestID, forKey: .requestID)
        if storedDetailJSON == "null" {
            try c.encodeNil(forKey: .detail)
        } else {
            try c.encode(detail, forKey: .detail)
        }
        try c.encodeIfPresent(shippedAt, forKey: .shippedAt)
        try c.encode(prevHash, forKey: .prevHash)
        try c.encode(hash, forKey: .hash)
        try c.encodeIfPresent(canonicalFormID, forKey: .canonicalFormID)
        try c.encodeIfPresent(detailSalt, forKey: .detailSalt)
        try c.encodeIfPresent(detailCommitment, forKey: .detailCommitment)
        try c.encodeIfPresent(piiInDetail, forKey: .piiInDetail)
    }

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
                 detail: detail, shippedAt: shippedAt, prevHash: prevHash, hash: hash,
                 canonicalFormID: canonicalFormID, detailSalt: detailSalt,
                 detailCommitment: detailCommitment, piiInDetail: piiInDetail,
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
            detail: s.detail ?? [:], shippedAt: s.shipped_at,
            prevHash: s.prev_hash ?? "", hash: s.hash ?? "",
            canonicalFormID: nonEmpty(s.hash) == nil ? nil : nonEmpty(s.canonical_form_id),
            detailSalt: nonEmpty(s.detail_salt), detailCommitment: nonEmpty(s.detail_commitment),
            piiInDetail: s.pii_in_detail, storedDetailJSON: storedDetail, rowJSON: text)
    }
}

/// `row` as wire JSON from `encoder`, which sorts keys, with its detail as
/// built or stored when that is known.
func wireJSON(_ row: AuditRow, encoder: JSONEncoder) throws -> String {
    guard let stored = row.storedDetailJSON else {
        return String(decoding: try encoder.encode(row), as: UTF8.self)
    }
    // Keys are sorted and every key before "detail" holds a string or
    // null, so the first match is the row's own detail.
    var body = String(decoding: try encoder.encode(row.withDetail([:])), as: UTF8.self)
    guard let r = body.range(of: #""detail":{}"#) else {
        throw FastenError("no detail in the encoded row")
    }
    body.replaceSubrange(r, with: "\"detail\":" + stored)
    return body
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
