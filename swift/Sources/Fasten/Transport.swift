import Foundation

/// Writes audit rows and log lines to stdout as NDJSON, one object per line.
final class StdoutTransport: @unchecked Sendable {
    private let lock = Lock()
    /// Where lines go without an output; tests swap it to capture them.
    var write: (String) -> Void = { print($0) }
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

    func emit(_ row: AuditRow) {
        guard let data = try? encoder.encode(row),
              let line = String(data: data, encoding: .utf8) else { return }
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
        if let r = requestID  { obj["request_id"] = r }
        obj.merge(fields) { _, new in new }

        guard let data = try? JSONSerialization.data(withJSONObject: redact(obj),
                                                     options: [.sortedKeys]),
              let line = String(data: data, encoding: .utf8) else { return }
        put(line)
    }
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
