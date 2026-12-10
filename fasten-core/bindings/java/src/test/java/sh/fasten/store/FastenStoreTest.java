package sh.fasten.store;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.*;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.*;

/**
 * Tests for {@link FastenStore}.
 *
 * <p>Requires libfasten_core to be built and findable:
 * <pre>
 *   cd fasten-core
 *   cargo build --release --locked --features all
 *   cd bindings/java
 *   FASTEN_CORE_LIB=../../target/release/libfasten_core.so mvn test
 * </pre>
 *
 * <p>All tests are skipped when the native library is absent, so the Java
 * SDK's own CI passes without Rust installed. Set
 * {@code FASTEN_REQUIRE_CORE_LIB=1} to fail instead.
 *
 * <p>PostgreSQL tests are additionally skipped when
 * {@code FASTEN_TEST_POSTGRES_DSN} is absent.
 */
class FastenStoreTest {

    private static boolean libAvailable;

    @BeforeAll
    static void checkLibrary() {
        try {
            // Trigger JNA load; if it throws the library isn't present.
            FastenStoreLib.INSTANCE.fasten_store_version();
            libAvailable = true;
        } catch (UnsatisfiedLinkError | ExceptionInInitializerError e) {
            libAvailable = false;
        }
    }

    void requireLib() {
        String why = "libfasten_core not found; build with `cargo build --release --locked --features all`";
        if ("1".equals(System.getenv("FASTEN_REQUIRE_CORE_LIB"))) {
            assertTrue(libAvailable, why);
        }
        assumeTrue(libAvailable, why);
    }

    String pgDsn() {
        String dsn = System.getenv("FASTEN_TEST_POSTGRES_DSN");
        assumeTrue(dsn != null && !dsn.isBlank(), "FASTEN_TEST_POSTGRES_DSN not set");
        return dsn;
    }

    static Map<String, Object> makeRow(String id, String code) {
        return Map.ofEntries(
            Map.entry("wire_version", "1"),
            Map.entry("id", id),
            Map.entry("origin_id", id),
            Map.entry("monotonic_seq", 1),
            Map.entry("timestamp", "2026-05-07T00:00:00.000Z"),
            Map.entry("code", code),
            Map.entry("action", "test"),
            Map.entry("severity", "info"),
            Map.entry("service_id", "test-svc"),
            Map.entry("source_node_id", "node-1"),
            Map.entry("actor", "tester"),
            Map.entry("actor_kind", "user"),
            Map.entry("target", "res-1"),
            Map.entry("category", "test"),
            Map.entry("domain", "test"),
            Map.entry("method", "sdk"),
            Map.entry("request_id", "req-001"),
            Map.entry("detail", Map.of("key", "value"))
        );
    }

    // Version

    @Test
    void version_returnsNonEmpty() {
        requireLib();
        String v = FastenStore.version();
        assertNotNull(v);
        assertFalse(v.isBlank());
    }

    // SQLite

    @Test
    void sqlite_openMemoryAndPing() {
        requireLib();
        try (var store = FastenStore.open("sqlite", ":memory:", "audit_log")) {
            assertDoesNotThrow(store::ping);
        }
    }

    @Test
    void sqlite_insertRow() {
        requireLib();
        try (var store = FastenStore.open("sqlite", ":memory:", "audit_log")) {
            assertDoesNotThrow(() -> store.insert(makeRow("evt-java-sqlite-001", "TEST")));
        }
    }

    @Test
    void sqlite_insertIdempotent() {
        requireLib();
        try (var store = FastenStore.open("sqlite", ":memory:", "audit_log")) {
            var row = makeRow("evt-java-idem-001", "TEST");
            store.insert(row);
            assertDoesNotThrow(() -> store.insert(row)); // INSERT OR IGNORE
        }
    }

    @Test
    void sqlite_insertJsonString() {
        requireLib();
        try (var store = FastenStore.open("sqlite", ":memory:", "audit_log")) {
            var json = assertDoesNotThrow(
                () -> new ObjectMapper().writeValueAsString(makeRow("evt-java-json-001", "TEST")));
            assertDoesNotThrow(() -> store.insertJson(json));
        }
    }

    @Test
    void sqlite_nullableColumns() {
        requireLib();
        try (var store = FastenStore.open("sqlite", ":memory:", "audit_log")) {
            // Map.of doesn't support null values; use a mutable map
            var row = new java.util.HashMap<>(makeRow("evt-java-null-001", "TEST"));
            row.put("tenant_id", "tenant-abc");
            row.put("shipped_at", "2026-05-07T01:00:00.000Z");
            assertDoesNotThrow(() -> store.insert(row));
        }
    }

    @Test
    void sqlite_piiInDetail() {
        requireLib();
        try (var store = FastenStore.open("sqlite", ":memory:", "audit_log")) {
            var row = new java.util.HashMap<>(makeRow("evt-java-pii-001", "TEST"));
            row.put("pii_in_detail", true);
            assertDoesNotThrow(() -> store.insert(row));
        }
    }

    @Test
    void sqlite_invalidTableNameThrows() {
        requireLib();
        assertThrows(FastenStoreException.class,
            () -> FastenStore.open("sqlite", ":memory:", "bad-name!"));
    }

    @Test
    void sqlite_unknownBackendThrows() {
        requireLib();
        assertThrows(FastenStoreException.class,
            () -> FastenStore.open("nope", ":memory:", "audit_log"));
    }

    @Test
    void sqlite_tryWithResources_closesCleanly() {
        requireLib();
        try (var store = FastenStore.open("sqlite", ":memory:", "audit_log")) {
            store.insert(makeRow("evt-java-twr-001", "TEST"));
        }
        // close() must be idempotent
    }

    // PostgreSQL

    @Test
    void postgres_openAndPing() {
        requireLib();
        String dsn = pgDsn();
        try (var store = FastenStore.open("postgres", dsn, "fasten_java_sc_test")) {
            assertDoesNotThrow(store::ping);
        }
    }

    @Test
    void postgres_insertIdempotent() {
        requireLib();
        String dsn = pgDsn();
        try (var store = FastenStore.open("postgres", dsn, "fasten_java_sc_test")) {
            var row = makeRow("evt-java-pg-001", "TEST");
            store.insert(row);
            assertDoesNotThrow(() -> store.insert(row)); // ON CONFLICT DO NOTHING
        }
    }

    @Test
    void postgres_schemaQualifiedTable() {
        requireLib();
        String dsn = pgDsn();
        try (var store = FastenStore.open("postgres", dsn, "fasten_java_sc_schema.audit_rows")) {
            assertDoesNotThrow(() -> store.insert(makeRow("evt-java-schema-001", "TEST")));
        }
    }
}
