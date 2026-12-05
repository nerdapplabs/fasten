import Foundation

/// Writes audit rows and log lines to stdout as NDJSON, one object per line.
final class StdoutTransport: @unchecked Sendable {
    private let lock = Lock()
    /// Where lines go without an output; tests swap it to capture them.
    var write: (String) -> Void = { print($0) }
    /// Where a line that could not be written is reported; tests swap it too.
    var warn: (String) -> Void = { fputs($0 + "\n", stderr) }

    /// `configure(output:)`: receives each line in place of `write`.
    private var output: (@Sendable (String) -> Void)?

    /// Send each line to `output`, or back to `write` when nil. Swapped
    /// under the lock, so a line being written goes to one or the other.
    func setOutput(_ output: (@Sendable (String) -> Void)?) {
        lock.withLock { self.output = output }
    }

    // The output runs outside the lock, so it can log through fasten and a
    // slow one does not hold up other threads.
    private func put(_ line: String) {
        if let output = lock.withLock({ output }) {
            output(line)
        } else {
            lock.withLock { write(line) }
        }
    }
    private let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys]
        return e
    }()

    private func encode(_ row: AuditRow) throws -> String {
        guard let stored = row.storedDetailJSON else {
            return String(decoding: try encoder.encode(row), as: UTF8.self)
        }
        // Keys are sorted and every key before "detail" holds a string, so
        // the first match is the row's own detail.
        let body = String(decoding: try encoder.encode(row.withDetail([:])), as: UTF8.self)
        guard let r = body.range(of: #""detail":{}"#) else {
            throw FastenError("no detail in the encoded row")
        }
        return body.replacingCharacters(in: r, with: "\"detail\":" + stored)
    }

    func emit(_ row: AuditRow) {
        let body: String
        do {
            body = try encode(row)
        } catch {
            // e.g. a NaN or infinite number in detail, which JSON cannot hold.
            warn("fasten: audit row \(row.id) not written to stdout: \(error)")
            return
        }
        // shape is a wire field, not a column, so it is added to the line
        // rather than to AuditRow. The row's own encoding is left as it is.
        let line = "{\"shape\":\"audit\"," + body.dropFirst()
        put(line)
    }

    func log(level: String, event: String, serviceID: String?, nodeID: String?,
             requestID: String?, fields: [String: Any],
             redact: ([String: Any]) -> [String: Any] = { $0 }) {
        var obj: [String: Any] = [
            "timestamp": isoNow(),
            "level": level,
            "event": event,
        ]
        if let s = serviceID  { obj["service_id"] = s }
        if let n = nodeID     { obj["node_id"]    = n }
        obj["request_id"] = requestID ?? NSNull()
        // A caller's request_id field wins, as in the other SDKs.
        obj.merge(fields) { _, new in new }

        // The whole line, as the other SDKs do: a secret can be in the event.
        var out = redact(obj)
        if out["_truncated"] as? Bool == true {
            out = keepEnvelope(of: obj, beside: out, redact: redact)
        }
        // shape names the stream, so a caller field cannot replace it (as in Go).
        out["shape"] = "sys"
        // JSONSerialization raises, rather than throws, on a value that is not
        // JSON (a Date, a struct), so check first.
        guard JSONSerialization.isValidJSONObject(out),
              let data = try? JSONSerialization.data(withJSONObject: out, options: [.sortedKeys])
        else {
            // The redacted event, since a secret can be in the event itself.
            let shown = out["event"] as? String ?? "?"
            warn("fasten: log line \(shown) not written to stdout: a field is not a JSON value")
            return
        }
        let line = String(decoding: data, as: UTF8.self)
        put(line)
    }
}

/// The fields a sys line keeps beside the truncation marker when the whole
/// line is over the size cap (spec persistent-streams §1.3).
let sysEnvelope = ["timestamp", "level", "event", "service_id", "node_id", "request_id", "logger"]
let envelopeTextMax = 256

/// `marker` with the envelope fields of `row` put back beside it, each
/// redacted on its own. Only a scalar is put back: text cut to
/// `envelopeTextMax` code points, a number, a boolean or null. An event over
/// the cap on its own, or not a scalar, becomes "<truncated>".
func keepEnvelope(of row: [String: Any], beside marker: [String: Any],
                  redact: ([String: Any]) -> [String: Any]) -> [String: Any] {
    var head: [String: Any] = [:]
    for key in sysEnvelope {
        guard let value = row[key] else { continue }
        let r = redact([key: value])
        if r["_truncated"] as? Bool != true, let v = r[key] {
            if let s = v as? String {
                head[key] = String(String.UnicodeScalarView(s.unicodeScalars.prefix(envelopeTextMax)))
                continue
            }
            if v is NSNull || v is NSNumber || v is Int || v is Double || v is Bool {
                head[key] = v
                continue
            }
        }
        if key == "event" { head[key] = "<truncated>" }
    }
    return head.merging(marker) { _, m in m }
}

func isoNow() -> String {
    ISO8601DateFormatter().string(from: Date())
}

/// Spec 4.3 canonical form, e.g. 2026-08-21T10:00:00.500000Z. Used for
/// cutoffs so they compare correctly against rows from the other SDKs.
func canonicalTS(_ date: Date) -> String {
    let t = date.timeIntervalSince1970
    let secs = t.rounded(.down)
    let micros = Int(((t - secs) * 1_000_000).rounded(.down))
    let base = ISO8601DateFormatter().string(from: Date(timeIntervalSince1970: secs))
    return String(base.dropLast()) + String(format: ".%06dZ", micros)
}
