import Foundation
import CFastenCore

/// Redacts `detail` values through fasten-core, walking nested dictionaries
/// and arrays:
///   1. A key matching a key pattern gets `replacement` as its value.
///   2. Otherwise a string value that looks like a known secret (JWT, AWS key,
///      card number, ...) is replaced with a token such as "***JWT***".
///   3. With `checkNumbers` on (off by default), a number with no
///      fractional part whose digits form a card number becomes "***CC***".
/// A value over `FASTEN_MAX_DETAIL_BYTES` (default 64 KiB) as compact JSON
/// becomes the truncation marker, and one fasten-core cannot redact (NaN,
/// Infinity, nesting too deep for a row to seal) the unredactable marker.
public final class Redactor: @unchecked Sendable {

    // The options without max_bytes and detail, which each call adds.
    private let options: String

    /// `extraValuePatterns` are (name, pattern, replacement), the pattern in
    /// fasten-core's (Rust) regex syntax. A pattern fasten-core refuses
    /// (look-around, backreferences) fails closed: its reason goes to
    /// stderr and every string value this Redactor redacts becomes that
    /// pattern's replacement.
    public init(
        extraKeys:           [String]                  = [],
        replacement:         String                    = "***",
        extraValuePatterns:  [(String, String, String)] = [],
        checkNumbers:        Bool                      = false
    ) {
        let patterns = extraValuePatterns.map { name, pattern, replacement in
            let rule = ["pattern": pattern, "replacement": replacement]
            guard let reason = Redactor.refusal(rule) else { return rule }
            fputs("fasten: extra value pattern \"\(name)\" refused, so every string value is "
                  + "redacted as \"\(replacement)\": \(reason)\n", stderr)
            return ["pattern": "(?s).+", "replacement": replacement]
        }
        options = jsonText([
            "extra_keys": extraKeys,
            "replacement": replacement,
            "extra_value_patterns": patterns,
            "check_numbers": checkNumbers,
            "unredactable_marker": true,
        ] as [String: Any])
    }

    // fasten-core's reason for refusing the pattern, or nil when it compiles.
    private static func refusal(_ pattern: [String: String]) -> String? {
        let opts = jsonText(["extra_value_patterns": [pattern]] as [String: Any])
        do {
            _ = try coreText { out, err in fasten_redact_opts("{}", opts, out, err) }
            return nil
        } catch let e as CoreError {
            return e.message
        } catch {
            return "\(error)"
        }
    }

    /// Redacted copy of `dict`, as an audit row's detail.
    public func redact(_ dict: [String: Any]) -> [String: Any] {
        redactObject(dict, detail: true)
    }

    /// Redacted copy of a whole log line, which is not a row's detail.
    func redactLine(_ dict: [String: Any]) -> [String: Any] {
        redactObject(dict, detail: false)
    }

    /// The options fasten_row_build redacts a detail with, as JSON.
    func rowOptions() -> String {
        withCap(detail: true)
    }

    private func redactObject(_ dict: [String: Any], detail: Bool) -> [String: Any] {
        let opts = withCap(detail: detail)
        let input = jsonText(dict)
        guard let text = try? coreText({ out, err in fasten_redact_opts(input, opts, out, err) }),
              let obj = parseJSON(text) as? [String: Any]
        else { return Redactor.unredactable }
        return obj
    }

    private func withCap(detail: Bool) -> String {
        "{\"max_bytes\":\(Redactor.maxDetailBytes()),\"detail\":\(detail)," + options.dropFirst()
    }

    static let unredactable: [String: Any] = ["_redact_failed": true, "_summary": "<unredactable>"]

    static let maxDetailBytesDefault = 64 * 1024

    /// FASTEN_MAX_DETAIL_BYTES. A missing, malformed, non-positive or out
    /// of range value gives the default, so there is always a cap.
    static func maxDetailBytes() -> Int {
        if let raw = ProcessInfo.processInfo.environment["FASTEN_MAX_DETAIL_BYTES"],
           let n = Int(raw), n > 0 {
            return n
        }
        return maxDetailBytesDefault
    }
}
