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
        // As in the other SDKs, a piiInDetail code is always short retention.
        if piiInDetail && retentionClass != .short_ {
            fputs("fasten: code \(id) has piiInDetail=true; retentionClass forced to short (was \(retentionClass.rawValue)).\n", stderr)
        }
        self.retentionClass = piiInDetail ? .short_ : retentionClass
        self.piiInDetail    = piiInDetail
        self.detailPassthroughKeys = detailPassthroughKeys
    }
}

// Process-wide code registry. fasten-core checks and holds the codes; the
// SDK keeps each code's Meta and its JSON for emit.
final class CodeRegistry: @unchecked Sendable {
    static let shared = CodeRegistry()
    private var cache: [Code: (meta: Meta, json: String)] = [:]
    private let lock = Lock()

    /// Checks the batch as fasten_register_codes does and registers it, or
    /// throws FastenError with fasten-core's message and registers none.
    func register(_ domain: String, _ codes: [Code: Meta]) throws {
        let input = jsonText(codes.mapValues { Self.metaJSON($0) })
        try lock.withLock {
            let normalized: String
            do {
                normalized = try coreText { out, err in fasten_catalog_validate(domain, input, out, err) }
                var err: UnsafeMutablePointer<CChar>?
                try coreCheck(fasten_register_codes(domain, input, &err), err)
            } catch let e as CoreError {
                throw FastenError(e.message)
            }
            let metas = try JSONSerialization.jsonObject(with: Data(normalized.utf8)) as? [String: Any] ?? [:]
            for (code, meta) in codes {
                cache[code] = (meta, jsonText(metas[code] ?? [:]))
            }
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

    func lookup(_ code: Code) -> Meta? {
        lock.withLock { cache[code]?.meta }
    }

    /// The code's Meta as fasten-core holds it, the JSON fasten_row_build takes.
    func metaJSON(_ code: Code) -> String? {
        lock.withLock { cache[code]?.json }
    }

    /// Codes that declare `piiInDetail` or use retention class short, as in
    /// the Python SDK's `pii_codes()`.
    func piiCodes() -> [Code] {
        lock.withLock {
            cache.filter { $0.value.meta.piiInDetail || $0.value.meta.retentionClass == .short_ }
                .map(\.key).sorted()
        }
    }

    func clear() {
        lock.withLock {
            cache.removeAll()
            fasten_registry_clear()
        }
    }
}
