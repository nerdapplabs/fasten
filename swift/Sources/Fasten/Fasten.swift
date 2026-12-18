import Foundation
import CFastenCore

/// fasten: audit and request correlation SDK for Swift.
///
/// ```swift
/// import Fasten
///
/// // 1. Register codes (once, at app start)
/// try Fasten.register("user", codes: [
///     "USER_CREATED": Meta(id: "USER_CREATED", domain: "user",
///                          category: "account", action: "create",
///                          description: "New user", emitter: "auth-svc"),
/// ])
///
/// // 2. Configure
/// let store = try SQLiteStore(path: "./fasten-audit.db")
/// try Fasten.configure(serviceID: "auth-svc", nodeID: "host-01", store: store)
///
/// // 3. Emit
/// try Fasten.emit("USER_CREATED", target: "u-42", actor: "admin",
///                 detail: ["email": "alice@example.com"])
/// Fasten.log.info("signup_complete", fields: ["user_id": "u-42"])
///
/// // 4. Propagate request_id
/// Fasten.withRequestID(Fasten.mintID()) {
///     try? Fasten.emit("USER_CREATED", target: "u-42", actor: "admin")
/// }
///
/// // 5. Shutdown
/// Fasten.flush(timeout: 5.0)
/// Fasten.close()
/// ```
public enum Fasten {

    /// Register audit codes. Call once per domain at process start.
    ///
    /// fasten-core checks the batch: keys are UPPER_SNAKE_CASE and not
    /// already registered, `Meta.id` matches the key (or is empty) and
    /// `Meta.domain` is `domain`. A batch with any code refused registers
    /// none and throws `FastenError` with the reason, as the other SDKs do.
    public static func register(_ domain: String, codes: [Code: Meta]) throws {
        try CodeRegistry.shared.register(domain, codes)
    }

    /// Extra redact keys from FASTEN_REDACT_KEYS (comma-separated), or [] if
    /// unset. Default for `configure(extraRedactKeys:)`; an explicit argument wins.
    public static func envRedactKeys() -> [String] {
        (envRedactSettings()["extra_keys"] as? [Any] ?? []).compactMap { $0 as? String }
    }

    /// Redaction replacement token from FASTEN_REDACT_REPLACEMENT, or "***".
    public static func envRedactReplacement() -> String {
        // "" is fasten-core's default token too.
        envRedactSettings()["replacement"] as? String ?? ""
    }

    /// Whether numbers get the card rule, from FASTEN_REDACT_NUMBERS (1, true,
    /// yes or on), or false if unset. Default for
    /// `configure(redactNumbers:)`; an explicit argument wins.
    public static func envRedactNumbers() -> Bool {
        envRedactSettings()["check_numbers"] as? Bool ?? false
    }

    // fasten-core reads the redaction environment. Settings it refuses, such
    // as a value that is not UTF-8, give the defaults here, with the reason
    // on stderr, and make configure() throw.
    private static func envRedactSettings() -> [String: Any] {
        do {
            return parseJSON(try envRedactConfig()) as? [String: Any] ?? [:]
        } catch {
            fputs("fasten: redaction settings from the environment refused: \(error.localizedDescription)\n", stderr)
            return [:]
        }
    }

    private static func envRedactConfig() throws -> String {
        try coreText { out, err in fasten_redact_config("{}", out, err) }
    }

    /// Configure fasten. Must be called before `emit()`.
    ///
    /// - Parameters:
    ///   - serviceID: Logical service name (e.g. "auth-service").
    ///   - nodeID:    Instance/hostname identifier.
    ///   - tenantID:  Optional tenant for multi-tenant deployments.
    ///   - store:     Audit store; `nil` writes to stdout only.
    ///   - strategy:  `.queue` (default) writes to the store on a background
    ///                thread; `.raise` writes inline and rethrows store errors.
    ///   - queueCapacity: Queue size for `.queue`; `emit()` blocks when full.
    ///   - extraRedactKeys: Additional key names to redact in `detail`.
    ///   - redactReplacement: Value written in place of redacted fields.
    ///   - redactNumbers: Check numbers with no fractional part (integers and
    ///                whole-number floats) against the card rule; a match
    ///                becomes "***CC***". Off by default.
    ///   - output:    Receives each NDJSON line instead of stdout, one JSON
    ///                object per call without a newline: every line the SDK
    ///                would print, its own events included. It runs on the
    ///                thread that wrote the line: the emitting thread for a
    ///                row, the queue's background threads for its sealed
    ///                lines and events. An emit from it while the queue is
    ///                full waits for a free slot when called for a sealed
    ///                line, and is stored inline when called for an event.
    ///                `nil` writes to stdout.
    /// - Throws: `FastenError` when fasten-core refuses the redaction
    ///   settings in the environment (`FASTEN_REDACT_KEYS`,
    ///   `FASTEN_REDACT_REPLACEMENT`, `FASTEN_REDACT_NUMBERS`), or cannot
    ///   open the `.queue` audit queue, with nothing changed.
    public static func configure(
        serviceID: String,
        nodeID: String,
        tenantID: String? = nil,
        store: (any AuditStore)? = nil,
        strategy: FailureStrategy = .queue,
        queueCapacity: Int = 500,
        extraRedactKeys: [String] = Fasten.envRedactKeys(),
        redactReplacement: String = Fasten.envRedactReplacement(),
        redactNumbers: Bool = Fasten.envRedactNumbers(),
        output: (@Sendable (String) -> Void)? = nil
    ) throws {
        do {
            _ = try envRedactConfig()
        } catch {
            throw FastenError("redaction settings from the environment refused: \(error.localizedDescription)")
        }
        try _defaultEngine.configure(
            serviceID: serviceID, nodeID: nodeID, tenantID: tenantID,
            store: store, extraRedactKeys: extraRedactKeys,
            redactReplacement: redactReplacement, redactNumbers: redactNumbers,
            strategy: strategy, queueCapacity: queueCapacity, output: output
        )
    }

    /// Emit an audit row. In `.queue` mode this returns once the row is queued,
    /// and blocks only while the queue is full.
    public static func emit(
        _ code: Code,
        target: String,
        actor: String,
        actorKind: ActorKind = .user,
        detail: [String: Any] = [:],
        method: Method = .sdk,
        severity: Severity? = nil
    ) throws -> Void {
        try _defaultEngine.emit(code: code, target: target, actor: actor,
                                actorKind: actorKind, detail: detail,
                                method: method, severity: severity)
    }

    /// Registered codes whose detail may hold personal data: `piiInDetail`
    /// or retention class short.
    public static func piiCodes() -> [Code] {
        CodeRegistry.shared.piiCodes()
    }

    /// Set `detail` to null on rows of `codes` older than `before` (spec 7).
    /// `codes` defaults to `piiCodes()`, which only knows codes registered in
    /// this process; a job that never calls `register` passes them. With no
    /// codes it logs `pii_redaction_no_codes` and redacts nothing. Rows are
    /// never deleted. Each redaction is recorded first as an
    /// AUDIT_ROW_REDACTED row whose target is the redacted row's id.
    /// Returns the redacted ids; calling it again redacts nothing new.
    ///
    /// The SDK runs no retention loop. Call this on a schedule, e.g. daily
    /// with `before` set to now minus your PII retention period.
    @discardableResult
    public static func redactExpired(
        before: Date, codes: [Code]? = nil, reason: String = "retention"
    ) throws -> [String] {
        try _defaultEngine.redactExpired(before: before, reason: reason, codes: codes)
    }

    public enum log {
        public static func debug(_ event: String, fields: [String: Any] = [:]) {
            _defaultEngine.log(level: "debug", event: event, fields: fields)
        }
        public static func info(_ event: String, fields: [String: Any] = [:]) {
            _defaultEngine.log(level: "info", event: event, fields: fields)
        }
        public static func warn(_ event: String, fields: [String: Any] = [:]) {
            _defaultEngine.log(level: "warn", event: event, fields: fields)
        }
        public static func error(_ event: String, fields: [String: Any] = [:]) {
            _defaultEngine.log(level: "error", event: event, fields: fields)
        }
    }

    /// Run `body` with request_id set on the current thread (see RequestScope).
    public static func withRequestID<T>(
        _ id: String,
        operation body: () throws -> T
    ) rethrows -> T {
        let scope = RequestScope(id: id)
        defer { scope.end() }
        return try body()
    }

    /// Run `body` with request_id bound as a TaskLocal, so child tasks see it too.
    public static func withRequestID<T>(
        _ id: String,
        operation body: () async throws -> T
    ) async rethrows -> T {
        try await FastenContext.$requestID.withValue(id) {
            try await body()
        }
    }

    /// Returns the current request_id or nil.
    public static var currentRequestID: String? { _currentRequestID() }

    /// Mint a new unique request_id.
    public static func mintID() -> String { _mintID() }

    /// A snapshot of the audit queue: depth, peak, rows stored, retries and
    /// dead letters (spec drainer-conformance §5). nil in raise mode, with
    /// no store, and after `close()`, when there is no queue; throws when
    /// the queue's snapshot cannot be read.
    public static func queueStats() throws -> QueueStats? {
        try _defaultEngine.queueStats()
    }

    /// Block until all queued rows are drained (or timeout elapses).
    /// Returns true iff fully drained.
    @discardableResult
    public static func flush(timeout: TimeInterval = 5.0) -> Bool {
        _defaultEngine.flush(timeout: timeout)
    }

    /// Stop the queue drainer at shutdown. Queued rows get one insert attempt
    /// each, within `timeout`. A row not stored is logged as
    /// `audit_drain_lost_at_stop` and close returns false. Later emits in
    /// `.queue` mode write to the store inline.
    @discardableResult
    public static func close(timeout: TimeInterval = 5.0) -> Bool {
        _defaultEngine.close(timeout: timeout)
    }

    /// Reset the default engine. For tests only.
    public static func _resetForTests() {
        _defaultEngine.reset()
    }
}
