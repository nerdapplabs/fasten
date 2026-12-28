import Foundation
import CFastenCore

public typealias Code = String

// ── FASTEN GENERATED ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
public enum Severity: String, Codable, Sendable {
    case debug  // Low-level diagnostic, filtered in production
    case info  // Normal operational event
    case warn  // Potentially problematic, not yet an error
    case error  // Operation failed, requires attention
    case critical  // Severe failure, may impact availability
}

public enum RetentionClass: String, Codable, Sendable {
    case short_ = "short"  // Redacted past the PII retention, never deleted; forced for pii_in_detail
    case medium  // Kept until a caller purges them; no deletion age
    case long_ = "long"  // Kept until a caller purges them; no deletion age
}

public enum ActorKind: String, Codable, Sendable {
    case user  // Human user (browser, mobile, CLI on behalf of a user)
    case service  // Internal service or daemon
    case schedule  // Cron job or task scheduler
    case agent  // AI agent
}

public enum Method: String, Codable, Sendable {
    case http  // HTTP/HTTPS request (REST, GraphQL, gRPC-web, webhook)
    case mqtt  // MQTT message (IoT telemetry, device command)
    case cli  // CLI command typed by a human
    case scheduler  // Automated cron or task scheduler
    case ui  // Web or desktop UI action, human-initiated
    case agentTool = "agent_tool"  // AI agent tool call
    case sdk  // Direct SDK call, no transport shim active. Default.
}
// ── END FASTEN GENERATED ──────────────────────────────────────────────────

/// Per-code metadata; the fields are generated from spec/row-schema.json.
///
/// With `piiInDetail`, `emit` replaces the detail with
/// `{"_redacted": "***", "_pii_in_detail": true}` plus the keys in
/// `detailPassthroughKeys`, and `register` warns on stderr when such a code
/// declares a class other than short.
public struct Meta: Sendable {
    // ── FASTEN GENERATED: Meta ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
    /// The code's key. Registering fills it from the catalog key and refuses a
    /// value that differs from it.
    public let id: Code
    /// Adopter-defined domain the code belongs to.
    public let domain: String
    /// Groups codes within the domain.
    public let category: String
    /// What the code records being done.
    public let action: String
    /// Ascending severity level.
    public let severity: Severity
    /// What the event means, for people reading the catalog.
    public let description: String
    /// The component that emits the code.
    public let emitter: String
    /// How long rows of this code are kept. Registering makes it short for a
    /// code whose detail holds personal data.
    public let retentionClass: RetentionClass
    /// Declared in the catalog; fasten keeps it with the code and does not act
    /// on it.
    public let highVolume: Bool
    /// The detail holds personal data: emit keeps only the passthrough keys,
    /// registering makes the retention short, and the row is marked so
    /// retention redacts its detail.
    public let piiInDetail: Bool
    /// Declared in the catalog; fasten keeps it with the code and does not act
    /// on it.
    public let declaredUnused: Bool
    /// For a code whose detail holds personal data, the detail keys emit keeps.
    /// Their values still pass through the redactor.
    public let detailPassthroughKeys: [String]
    // ── END FASTEN GENERATED: Meta ──────────────────────────────────────────────────

    public init(
        id:             Code,
        domain:         String,
        category:       String,
        action:         String,
        severity:       Severity       = .info,
        description:    String,
        emitter:        String,
        retentionClass: RetentionClass = .medium,
        highVolume:     Bool           = false,
        piiInDetail:    Bool           = false,
        declaredUnused: Bool           = false,
        detailPassthroughKeys: [String] = []
    ) {
        self.id             = id
        self.domain         = domain
        self.category       = category
        self.action         = action
        self.severity       = severity
        self.description    = description
        self.emitter        = emitter
        self.retentionClass = retentionClass
        self.highVolume     = highVolume
        self.piiInDetail    = piiInDetail
        self.declaredUnused = declaredUnused
        self.detailPassthroughKeys = detailPassthroughKeys
    }
}

// The SDK side of fasten-core's process-wide code registry, which checks
// and holds the codes.
final class CodeRegistry: @unchecked Sendable {
    static let shared = CodeRegistry()

    /// Registers the batch with fasten_register_codes_ex and writes its
    /// warnings to stderr, or throws FastenError with fasten-core's message
    /// and registers none.
    func register(_ domain: String, _ codes: [Code: Meta]) throws {
        let input = jsonText(codes.mapValues { Self.metaJSON($0) })
        let result: String
        do {
            result = try coreText { out, err in fasten_register_codes_ex(domain, input, nil, out, err) }
        } catch let e as CoreError {
            throw FastenError(e.message)
        }
        let warnings = (parseJSON(result) as? [String: Any])?["warnings"] as? [Any] ?? []
        for case let w as [String: Any] in warnings {
            if let message = w["message"] as? String { fputs(message + "\n", stderr) }
        }
    }

    private static func metaJSON(_ m: Meta) -> [String: Any] {
        [
            "id": m.id, "domain": m.domain, "category": m.category, "action": m.action,
            "severity": m.severity.rawValue, "description": m.description, "emitter": m.emitter,
            "retention_class": m.retentionClass.rawValue, "high_volume": m.highVolume,
            "pii_in_detail": m.piiInDetail, "declared_unused": m.declaredUnused,
            "detail_passthrough_keys": m.detailPassthroughKeys,
        ]
    }

    /// The code's Meta as fasten-core holds it, or nil when not registered.
    func meta(_ code: Code) -> Meta? {
        guard let text = metaJSON(code), let m = parseJSON(text) as? [String: Any] else { return nil }
        let str = { (k: String) in m[k] as? String ?? "" }
        let flag = { (k: String) in m[k] as? Bool ?? false }
        return Meta(
            id: str("id"), domain: str("domain"), category: str("category"), action: str("action"),
            severity: Severity(rawValue: str("severity")) ?? .info, description: str("description"),
            emitter: str("emitter"), retentionClass: RetentionClass(rawValue: str("retention_class")) ?? .medium,
            highVolume: flag("high_volume"), piiInDetail: flag("pii_in_detail"),
            declaredUnused: flag("declared_unused"),
            detailPassthroughKeys: m["detail_passthrough_keys"] as? [String] ?? [])
    }

    /// The code's Meta as fasten-core holds it, or nil when not registered.
    func metaJSON(_ code: Code) -> String? {
        guard let text = try? coreText({ out, err in fasten_meta_of(code, out, err) }),
              let meta = parseJSON(text) as? [String: Any], !meta.isEmpty
        else { return nil }
        return text
    }

    func piiCodes() -> [Code] {
        let text = (try? coreText { out, err in fasten_registry_pii_codes(out, err) }) ?? "[]"
        return (parseJSON(text) as? [Any] ?? []).compactMap { $0 as? String }
    }

    func clear() {
        fasten_registry_clear()
    }
}
