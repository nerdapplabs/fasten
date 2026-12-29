package sh.fasten;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * fasten: audit and request correlation SDK for Java services.
 *
 * <p>Not implemented yet. Every public method throws
 * {@link UnsupportedOperationException}, so callers find out at the first
 * call rather than at emit(). Use the Python, Go, JS, Rust, C++ or Swift SDK for
 * now; they share the wire format in {@code spec/row-schema.json}.
 *
 * <p>The types below ({@link Row}, {@link Meta}, {@link Filter},
 * {@link Config}, {@link AuditRepository}, {@link AuditOutboxRepository})
 * are meant to keep their shape when the runtime is written.
 *
 * <p>See {@code java/README.md}.
 */
public final class Fasten {

    private static final String NOT_IMPLEMENTED =
        "fasten-java is a v1.0-beta placeholder; runtime is not implemented. "
        + "Use the Python, Go, JS, Rust, C++ or Swift SDK in the meantime; their "
        + "wire format is compatible (one shared spec/row-schema.json across "
        + "all SDKs). Track progress at https://github.com/nerdapplabs/fasten/issues.";

// ── FASTEN GENERATED ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
    public enum Severity {
        DEBUG, INFO, WARN, ERROR, CRITICAL;

        @Override public String toString() {
            switch (this) {
                case DEBUG: return "debug";
                case INFO: return "info";
                case WARN: return "warn";
                case ERROR: return "error";
                case CRITICAL: return "critical";
                default: throw new IllegalStateException();
            }
        }
    }

    public enum RetentionClass {
        SHORT, MEDIUM, LONG;

        @Override public String toString() {
            switch (this) {
                case SHORT: return "short";
                case MEDIUM: return "medium";
                case LONG: return "long";
                default: throw new IllegalStateException();
            }
        }
    }

    // WHO anchor wire values.
    public static final String ACTOR_USER = "user";  // Human user (browser, mobile, CLI on behalf of a user)
    public static final String ACTOR_SERVICE = "service";  // Internal service or daemon
    public static final String ACTOR_SCHEDULE = "schedule";  // Cron job or task scheduler
    public static final String ACTOR_AGENT = "agent";  // AI agent

    // HOW anchor wire values.
    public static final String METHOD_HTTP = "http";  // HTTP/HTTPS request (REST, GraphQL, gRPC-web, webhook)
    public static final String METHOD_MQTT = "mqtt";  // MQTT message (IoT telemetry, device command)
    public static final String METHOD_CLI = "cli";  // CLI command typed by a human
    public static final String METHOD_SCHEDULER = "scheduler";  // Automated cron or task scheduler
    public static final String METHOD_UI = "ui";  // Web or desktop UI action, human-initiated
    public static final String METHOD_AGENT_TOOL = "agent_tool";  // AI agent tool call
    public static final String METHOD_SDK = "sdk";  // Direct SDK call, no transport shim active. Default.

    public static final String REDACT_REPLACEMENT = "***";
    public static final String[] REDACT_PATTERNS = {
        "api[_-]?key",
        "password",
        "passwd",
        "token",
        "secret",
        "authorization",
        "bearer",
        "m2m[_-]?key",
        "cert[_-]?private",
        "private[_-]?key",
        "access[_-]?key",
        "session[_-]?id",
        "cookie",
        "credential",
        "[_-]pwd$",
        "passphrase",
        "dsn$",
    };
// ── END FASTEN GENERATED ──────────────────────────────────────────────────

    // Field names follow spec/row-schema.json. Domain is a free string chosen
    // by the adopter ("user", "billing", ...), not an enum.

    /**
     * Audit row, with the fields of spec/row-schema.json except the wire-only
     * shape; the components are generated from the spec.
     */
    public record Row(
            // ── FASTEN GENERATED: Row ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
            // `evt-<20 hex chars>`
            String id,
            // Dedup key for replication; equals id on first emission.
            String originId,
            // Per-node counter, allocated by the audit store; orders rows whose
            // timestamps tie. 0 on a row no store has allocated.
            long monotonicSeq,
            // UTC ISO-8601 with a Z suffix and microsecond precision, e.g.
            // 2026-06-15T10:30:45.123456Z.
            Instant timestamp,
            // SCREAMING_SNAKE registered code.
            String code,
            // Denormalised from code.Meta.
            String action,
            // Ascending severity level.
            Severity severity,
            // The service that emitted the row.
            String serviceId,
            // The node that emitted the row; each node keeps a chain of its
            // own.
            String sourceNodeId,
            // The tenant the row belongs to; null when unset.
            Optional<String> tenantId,
            // Who acted: a user, service or agent id.
            String actor,
            // WHO anchor — who initiated the action.
            String actorKind,
            // WHOM anchor: what the action was done to.
            String target,
            // Denormalised from code.Meta.
            String category,
            // Adopter-defined domain, e.g. node, user, billing.
            String domain,
            // HOW anchor — how the event was triggered.
            String method,
            // Correlation id, never empty. Most SDKs mint 12 hex characters. An
            // HTTP shim keeps a caller's X-Request-ID when it is 1 to 128
            // characters of letters, digits, '.', '_' and '-'. Background work
            // gets `<kind>-<service_id>-<12 hex>`, and a caller can set any id
            // in code, so the schema sets no pattern.
            String requestId,
            // Arbitrary key-value pairs; secret keys are redacted. On the wire,
            // null once retention has redacted the row (spec §7.1).
            Map<String, Object> detail,
            // True when the row's code is registered with pii_in_detail, so
            // retention redacts its detail.
            boolean piiInDetail,
            // Set once the row has been relayed upstream; null or absent until
            // then.
            Optional<Instant> shippedAt,
            // Schema version; readers MUST tolerate higher values on
            // best-effort.
            String wireVersion,
            // On a sealed row, the hash of the node's last sealed row before it
            // in the source_node_id chain (spec §2.1), or the sentinel
            // 'genesis' when there is none.
            String prevHash,
            // Hex SHA-256 of canonical JSON of this row with the 'hash' key
            // excluded. Empty string on unsealed rows (written before
            // hash-chain support, or allocated without sealing, spec §8.2).
            String hash,
            // Which canonical form the hash was computed over (spec §1.4).
            // Absent means "1".
            Optional<String> canonicalFormId,
            // Form "2": the salt of detail_commitment. Stored, not hashed;
            // empty once the row is redacted. null or absent on a row that is
            // not sealed yet.
            Optional<String> detailSalt,
            // Form "2": hex SHA-256 over detail_salt and the canonical JSON of
            // detail. The row hash covers this in place of detail, so detail
            // can be redacted without breaking the chain.
            Optional<String> detailCommitment
            // ── END FASTEN GENERATED: Row ──────────────────────────────────────────────────
    ) {}

    /** Per-code metadata. */
    public record Meta(
            // ── FASTEN GENERATED: Meta ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
            // The code's key. Registering fills it from the catalog key and
            // refuses a value that differs from it.
            String id,
            // Adopter-defined domain the code belongs to.
            String domain,
            // Groups codes within the domain.
            String category,
            // What the code records being done.
            String action,
            // Ascending severity level.
            Severity severity,
            // What the event means, for people reading the catalog.
            String description,
            // The component that emits the code.
            String emitter,
            // How long rows of this code are kept. Registering makes it short
            // for a code whose detail holds personal data.
            RetentionClass retentionClass,
            // Declared in the catalog; fasten keeps it with the code and does
            // not act on it.
            boolean highVolume,
            // The detail holds personal data: emit keeps only the passthrough
            // keys, registering makes the retention short, and the row is
            // marked so retention redacts its detail.
            boolean piiInDetail,
            // Declared in the catalog; fasten keeps it with the code and does
            // not act on it.
            boolean declaredUnused,
            // For a code whose detail holds personal data, the detail keys emit
            // keeps. Their values still pass through the redactor.
            List<String> detailPassthroughKeys
            // ── END FASTEN GENERATED: Meta ──────────────────────────────────────────────────
    ) {}

    /** Query filter for reader implementations. */
    public record Filter(
            Optional<String> requestId,
            Optional<String> code,
            Optional<String> domain,
            Optional<String> sourceNodeId,
            Optional<Instant> since,
            Optional<Instant> until,
            int limit
    ) {}

    /** Runtime config. Pass once at init. */
    public record Config(
            String serviceId,
            String nodeId,
            Optional<String> tenantId,
            Optional<AuditRepository> auditStore,
            Optional<AuditRepository> apiStore
    ) {}

    /** Audit store. Adopters implement one per backend. */
    public interface AuditRepository {
        void insert(Row row);
        List<Row> query(Filter filter);
        List<Row> listUnshipped(int limit);
        void markShipped(List<String> ids);
        int purge(Instant before, boolean respectUnshipped);
    }

    /** Outbox of rows waiting to be shipped to a remote store. */
    public interface AuditOutboxRepository {
        void enqueue(Row row);
        List<Row> nextBatch(int n);
        void ack(List<String> ids);
        void requeue(List<String> ids);
        int depth();
    }

    /** Initialise fasten. Call once at startup. */
    public static void init(Config cfg) {
        throw new UnsupportedOperationException(NOT_IMPLEMENTED);
    }

    /** Register a batch of codes under a domain. */
    public static void register(String domain, Map<String, Meta> codes) {
        throw new UnsupportedOperationException(NOT_IMPLEMENTED);
    }

    /** Look up registered metadata for a code. */
    public static Optional<Meta> metaOf(String code) {
        throw new UnsupportedOperationException(NOT_IMPLEMENTED);
    }

    /** Registered codes as sorted {@code id,domain,severity} lines, for comparing catalogs across SDKs. */
    public static String dump() {
        throw new UnsupportedOperationException(NOT_IMPLEMENTED);
    }

    // The request_id helpers throw too, since working ones would suggest the
    // SDK is usable without emit().

    public static String mintId() {
        throw new UnsupportedOperationException(NOT_IMPLEMENTED);
    }

    public static String currentRequestId() {
        throw new UnsupportedOperationException(NOT_IMPLEMENTED);
    }

    public static void setRequestId(String id) {
        throw new UnsupportedOperationException(NOT_IMPLEMENTED);
    }

    public static void clearRequestId() {
        throw new UnsupportedOperationException(NOT_IMPLEMENTED);
    }

    /** Run {@code r} with request_id set; restore previous on exit. */
    public static void withRequestId(String id, Runnable r) {
        throw new UnsupportedOperationException(NOT_IMPLEMENTED);
    }

    // No fluent Emit builder yet: one that can never write() would let callers
    // chain calls before anything fails.

    public static void emit(String code, String target) {
        throw new UnsupportedOperationException(NOT_IMPLEMENTED);
    }

    private Fasten() {}
}
