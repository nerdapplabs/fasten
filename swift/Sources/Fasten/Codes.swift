import Foundation
import CFastenCore

public typealias Code = String

public enum Severity: String, Codable, Sendable {
    case debug, info, warn, error
}

public enum RetentionClass: String, Codable, Sendable {
    case short_  = "short"
    case medium  = "medium"
    case long_   = "long"
}

public enum ActorKind: String, Codable, Sendable {
    case user, service, system, device
}

public enum Method: String, Codable, Sendable {
    case sdk, http, mqtt, scheduler, cli, grpc, amqp, kafka
}

public struct Meta: Sendable {
    public let id:             Code
    public let domain:         String
    public let category:       String
    public let action:         String
    public let severity:       Severity
    public let description:    String
    public let emitter:        String
    public let retentionClass: RetentionClass
    /// The row's detail holds personal data. `emit` replaces it with
    /// `{"_redacted": "***", "_pii_in_detail": true}` plus the keys in
    /// `detailPassthroughKeys`, and `Fasten.redactExpired` redacts stored rows.
    /// `register` makes such a code short retention, with a warning on
    /// stderr when another class was given.
    public let piiInDetail:    Bool
    /// Detail keys kept when `piiInDetail` is set.
    public let detailPassthroughKeys: [String]

    public init(
        id:             Code,
        domain:         String,
        category:       String,
        action:         String,
        severity:       Severity       = .info,
        description:    String,
        emitter:        String,
        retentionClass: RetentionClass = .medium,
        piiInDetail:    Bool           = false,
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
        self.piiInDetail    = piiInDetail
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
            "retention_class": m.retentionClass.rawValue, "pii_in_detail": m.piiInDetail,
            "detail_passthrough_keys": m.detailPassthroughKeys,
        ]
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
