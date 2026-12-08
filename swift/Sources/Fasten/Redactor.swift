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

    private let detailOptions: String
    private let lineOptions: String
    private let textOptions: String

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
        var options: [String: Any] = [
            "extra_keys": extraKeys,
            "replacement": replacement,
            "extra_value_patterns": patterns,
            "check_numbers": checkNumbers,
            "max_bytes": "env",
            "unredactable_marker": true,
        ]
        textOptions = jsonText(options)
        options["envelope"] = "sys"
        lineOptions = jsonText(options)
        options["envelope"] = nil
        options["detail"] = true
        detailOptions = jsonText(options)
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
        redactObject(dict, options: detailOptions)
    }

    /// Redacted copy of a whole sys line, which keeps its envelope beside
    /// a marker (spec persistent-streams §1.3).
    func redactLine(_ dict: [String: Any]) -> [String: Any] {
        redactObject(dict, options: lineOptions)
    }

    /// `text` redacted as a line's field, or the marker's JSON in its place.
    func redactText(_ text: String) -> String {
        let out = redactObject(["error": text], options: textOptions)
        return out["error"] as? String ?? jsonText(out)
    }

    /// The options fasten_row_build redacts a detail with, as JSON.
    func rowOptions() -> String {
        detailOptions
    }

    private func redactObject(_ dict: [String: Any], options: String) -> [String: Any] {
        let input = jsonText(dict)
        guard let text = try? coreText({ out, err in fasten_redact_opts(input, options, out, err) }),
              let obj = parseJSON(text) as? [String: Any]
        else { return Redactor.unredactable }
        return obj
    }

    private static let unredactable: [String: Any] =
        (try? coreText { out, err in fasten_redact_marker("unredactable", out, err) })
            .flatMap { parseJSON($0) as? [String: Any] } ?? [:]
}
