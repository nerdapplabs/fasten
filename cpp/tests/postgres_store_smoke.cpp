// Smoke tests for fasten_store_postgres.hpp.
//
// Table-name validation and the connection error run without a database.
// The rest need FASTEN_TEST_POSTGRES_DSN and are skipped (still passing)
// when it is unset.
#include "fasten.hpp"
#include "fasten_store_postgres.hpp"

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <libpq-fe.h>

namespace {

const char* get_dsn() {
    return std::getenv("FASTEN_TEST_POSTGRES_DSN");
}

fasten::Row make_row(const std::string& id, const std::string& code) {
    fasten::Row r;
    r.id             = id;
    r.origin_id      = id;
    r.monotonic_seq  = 0;
    r.timestamp      = "2026-05-07T00:00:00.000Z";
    r.code           = code;
    r.action         = "test_action";
    r.severity       = "info";
    r.service_id     = "test-svc";
    r.source_node_id = "node-1";
    r.actor          = "tester";
    r.actor_kind     = "user";
    r.target         = "resource-1";
    r.category       = "test";
    r.domain         = "test";
    r.method         = "sdk";
    r.request_id     = "req-test-001";
    r.detail["key"] = "value";
    return r;
}

// No-DSN tests

void test_invalid_table_name() {
    bool threw = false;
    try {
        // Validation happens before connecting; no DSN required.
        fasten::PostgresStore store("host=localhost user=nobody", "bad-name!");
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    assert(threw && "expected std::invalid_argument for bad table name");
    std::cout << "  test_invalid_table_name: PASS\n";
}

void test_connection_error() {
    bool threw = false;
    try {
        fasten::PostgresStore store(
            "host=127.0.0.1 port=1 user=nobody dbname=nobody connect_timeout=1",
            "audit"
        );
    } catch (const std::runtime_error&) {
        threw = true;
    }
    assert(threw && "expected std::runtime_error for unreachable host");
    std::cout << "  test_connection_error: PASS\n";
}

// A connection string libpq can't parse is reported without its text.
void test_unparsable_dsn_error_omits_dsn() {
    std::string msg;
    try {
        fasten::PostgresStore store("postgresql://app:s3cret@[::1]x/db", "audit");
    } catch (const std::runtime_error& e) {
        msg = e.what();
    }
    assert(msg == "fasten PostgresStore: invalid Postgres connection string");
    std::cout << "  test_unparsable_dsn_error_omits_dsn: PASS\n";
}

// Live-database tests (require FASTEN_TEST_POSTGRES_DSN)

void test_insert_idempotent(const std::string& dsn) {
    fasten::PostgresStore store(dsn, "fasten_cpp_pg_test");
    auto row = make_row("evt-cpp-pg-insert-001", "TEST_INSERT");
    store.insert(row);
    store.insert(row); // the same row again is stored once: must not throw
    std::cout << "  test_insert_idempotent: PASS\n";
}

void test_sink_callable(const std::string& dsn) {
    fasten::PostgresStore store(dsn, "fasten_cpp_pg_test");
    fasten::AuditSink s = store.sink();
    s(make_row("evt-cpp-pg-sink-001", "TEST_SINK"));
    std::cout << "  test_sink_callable: PASS\n";
}

void test_null_columns(const std::string& dsn) {
    fasten::PostgresStore store(dsn, "fasten_cpp_pg_test");
    fasten::Row row  = make_row("evt-cpp-pg-null-001", "TEST_NULLS");
    row.tenant_id    = "";  // stored as NULL
    row.shipped_at   = "";  // stored as NULL
    store.insert(row);
    std::cout << "  test_null_columns: PASS\n";
}

void test_populated_nullable_columns(const std::string& dsn) {
    fasten::PostgresStore store(dsn, "fasten_cpp_pg_test");
    fasten::Row row  = make_row("evt-cpp-pg-nullable-001", "TEST_NULLABLE_SET");
    row.tenant_id    = "tenant-abc";
    row.shipped_at   = "2026-05-07T01:00:00.000Z";
    store.insert(row);
    std::cout << "  test_populated_nullable_columns: PASS\n";
}

void test_pii_in_detail(const std::string& dsn) {
    fasten::PostgresStore store(dsn, "fasten_cpp_pg_test");
    fasten::Row row   = make_row("evt-cpp-pg-pii-001", "TEST_PII");
    row.pii_in_detail = true;
    store.insert(row);
    std::cout << "  test_pii_in_detail: PASS\n";
}

void test_schema_qualified_table(const std::string& dsn) {
    // Auto-creates the schema if absent.
    fasten::PostgresStore store(dsn, "fasten_cpp_test_schema.audit_rows");
    auto row = make_row("evt-cpp-schema-001", "TEST_SCHEMA");
    store.insert(row);
    std::cout << "  test_schema_qualified_table: PASS\n";
}

// Two stores inserting seq-0 rows for one node at once get 1..N with no
// repeats (the advisory lock); another node starts at 1.
void test_seq_allocated_per_node(const std::string& dsn) {
    const std::string table = "fasten_cpp_seq_" + fasten::mint_id();
    {
        fasten::PostgresStore a(dsn, table);
        fasten::PostgresStore b(dsn, table);
        auto insert_many = [](fasten::PostgresStore& store, const std::string& prefix) {
            for (int i = 0; i < 10; ++i) {
                auto row = make_row(prefix + std::to_string(i), "TEST_SEQ");
                row.monotonic_seq = 0;
                store.insert(row);
            }
        };
        std::thread ta([&] { insert_many(a, "evt-seq-a"); });
        std::thread tb([&] { insert_many(b, "evt-seq-b"); });
        ta.join();
        tb.join();
        auto other = make_row("evt-seq-other", "TEST_SEQ");
        other.monotonic_seq  = 0;
        other.source_node_id = "node-2";
        a.insert(other);
    }
    PGconn* conn = PQconnectdb(dsn.c_str());
    assert(PQstatus(conn) == CONNECTION_OK);
    PGresult* res = PQexec(conn, ("SELECT source_node_id, monotonic_seq FROM " + table +
                                  " ORDER BY source_node_id, monotonic_seq").c_str());
    assert(PQresultStatus(res) == PGRES_TUPLES_OK);
    std::string got;
    for (int i = 0; i < PQntuples(res); ++i) {
        got += std::string(PQgetvalue(res, i, 0)) + ":" + PQgetvalue(res, i, 1) + " ";
    }
    PQclear(res);
    PQclear(PQexec(conn, ("DROP TABLE " + table).c_str()));
    PQfinish(conn);
    std::string want;
    for (int i = 1; i <= 20; ++i) want += "node-1:" + std::to_string(i) + " ";
    want += "node-2:1 ";
    assert(got == want);
    std::cout << "  test_seq_allocated_per_node: PASS\n";
}

// Stores opening a table from before the seq index all at once (a rolling
// deploy) each construct without racing on the CREATE INDEX.
void test_concurrent_open_existing_table(const std::string& dsn) {
    const std::string table = "fasten_cpp_open_" + fasten::mint_id();
    { fasten::PostgresStore first(dsn, table); }
    PGconn* conn = PQconnectdb(dsn.c_str());
    assert(PQstatus(conn) == CONNECTION_OK);
    // An index the store adds when it is missing; eight opens race to
    // build it again.
    PQclear(PQexec(conn, ("DROP INDEX idx_" + table + "_req").c_str()));
    // Enough rows that building the index takes a while, one seq each: the
    // table holds one row per node and seq.
    PQclear(PQexec(conn, ("INSERT INTO " + table + " (id, origin_id, monotonic_seq, timestamp, code)"
                          " SELECT 'evt-' || g, 'evt-' || g, g, '', 'TEST'"
                          " FROM generate_series(1, 200000) g").c_str()));

    std::atomic<int> failed{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < 8; ++i) {
        threads.emplace_back([&] {
            try {
                fasten::PostgresStore store(dsn, table);
            } catch (const std::exception& e) {
                std::cerr << "    open failed: " << e.what() << "\n";
                ++failed;
            }
        });
    }
    for (auto& t : threads) t.join();

    PGresult* res = PQexec(conn, ("SELECT 1 FROM pg_indexes WHERE indexname = 'idx_" +
                                  table + "_req'").c_str());
    assert(PQresultStatus(res) == PGRES_TUPLES_OK && PQntuples(res) == 1);
    PQclear(res);
    PQclear(PQexec(conn, ("DROP TABLE " + table).c_str()));
    PQfinish(conn);
    assert(failed == 0);
    std::cout << "  test_concurrent_open_existing_table: PASS\n";
}

// Runs sql and returns the first column of each row.
std::vector<std::string> pg_col(const std::string& dsn, const std::string& sql) {
    PGconn* c = PQconnectdb(dsn.c_str());
    PGresult* r = PQexec(c, sql.c_str());
    assert(PQresultStatus(r) == PGRES_TUPLES_OK || PQresultStatus(r) == PGRES_COMMAND_OK);
    std::vector<std::string> out;
    if (PQresultStatus(r) == PGRES_TUPLES_OK)
        for (int i = 0; i < PQntuples(r); ++i) out.push_back(PQgetvalue(r, i, 0));
    PQclear(r);
    PQfinish(c);
    return out;
}

// #92: two stores on one table, one node, interleaved inserts.
void test_two_stores_one_node(const std::string& dsn) {
    const std::string table = "fasten_cpp_pg_two";
    pg_col(dsn, "DROP TABLE IF EXISTS " + table);
    const int per_store = 30;
    {
        fasten::PostgresStore a(dsn, table);
        fasten::PostgresStore b(dsn, table);
        auto run = [&](fasten::PostgresStore& s, const std::string& tag) {
            for (int i = 0; i < per_store; ++i) {
                auto row = make_row("evt-pg-two-" + tag + std::to_string(i), "TEST_TWO");
                row.monotonic_seq = 0;
                s.insert(row);
            }
        };
        std::thread ta(run, std::ref(a), "a");
        std::thread tb(run, std::ref(b), "b");
        ta.join();
        tb.join();
    }
    auto seqs = pg_col(dsn, "SELECT monotonic_seq FROM " + table + " ORDER BY monotonic_seq");
    assert(seqs.size() == static_cast<size_t>(2 * per_store));
    for (size_t i = 0; i < seqs.size(); ++i) assert(seqs[i] == std::to_string(i + 1));
    std::cout << "  test_two_stores_one_node: PASS\n";
}

void test_redaction(const std::string& dsn) {
    const std::string table = "fasten_cpp_pg_redact";
    pg_col(dsn, "DROP TABLE IF EXISTS " + table);
    // A table from before the chain columns.
    pg_col(dsn, "CREATE TABLE " + table + " (id TEXT PRIMARY KEY, origin_id TEXT NOT NULL,"
                " monotonic_seq BIGINT NOT NULL DEFAULT 0, timestamp TEXT NOT NULL,"
                " code TEXT NOT NULL, action TEXT NOT NULL DEFAULT '',"
                " severity TEXT NOT NULL DEFAULT 'info', service_id TEXT NOT NULL DEFAULT '',"
                " source_node_id TEXT NOT NULL DEFAULT '', tenant_id TEXT,"
                " actor TEXT NOT NULL DEFAULT '', actor_kind TEXT NOT NULL DEFAULT '',"
                " target TEXT NOT NULL DEFAULT '', category TEXT NOT NULL DEFAULT '',"
                " domain TEXT NOT NULL DEFAULT '', method TEXT NOT NULL DEFAULT '',"
                " request_id TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}',"
                " pii_in_detail SMALLINT NOT NULL DEFAULT 0, shipped_at TEXT)");
    fasten::PostgresStore store(dsn, table);
    fasten::PostgresStore again(dsn, table);  // the migration runs twice

    auto old_row = [](const std::string& id, const std::string& code) {
        auto r = make_row(id, code);
        r.monotonic_seq = 0;
        r.timestamp = "2020-01-01T00:00:00.000000Z";
        return r;
    };
    store.insert(old_row("evt-pg-pii", "TEST_PII"));
    store.insert(old_row("evt-pg-plain", "TEST_PLAIN"));
    store.insert(old_row("evt-pg-form1", "TEST_PII"));
    pg_col(dsn, "UPDATE " + table + " SET hash = 'x', canonical_form_id = '1'"
                " WHERE id = 'evt-pg-form1'");

    const auto cutoff = std::chrono::system_clock::now();
    int64_t skipped = 0;
    auto c = store.list_redaction_candidates(cutoff, {"TEST_PII"}, &skipped);
    assert(c.size() == 1 && c[0].first == "evt-pg-pii" && c[0].second == 1);
    assert(skipped == 1);
    auto ids = store.redact_rows({"evt-pg-pii", "evt-pg-form1"});
    assert(ids.size() == 2);
    store.redact_rows({"evt-pg-pii"});

    auto detail = [&](const std::string& id) {
        return pg_col(dsn, "SELECT detail FROM " + table + " WHERE id = '" + id + "'").at(0);
    };
    assert(detail("evt-pg-pii") == "null");
    assert(detail("evt-pg-plain") != "null");
    assert(detail("evt-pg-form1") != "null");
    assert(store.list_redaction_candidates(cutoff, {"TEST_PII"}).empty());
    std::cout << "  test_redaction: PASS\n";
}

} // namespace

void test_id_held_by_a_different_row_is_rejected(const std::string& dsn) {
    const std::string table = "fasten_cpp_dup_" + fasten::mint_id();
    fasten::PostgresStore store(dsn, table);
    auto first = make_row("evt-dup-1", "TEST_DUP");
    store.insert(first);
    for (int64_t seq : {int64_t(7), int64_t(0)}) {
        auto other = make_row("evt-dup-1", "TEST_DUP");
        other.request_id    = "req-other";
        other.monotonic_seq = seq;
        bool rejected = false;
        try {
            store.insert(other);
        } catch (const fasten::InsertRejected&) {
            rejected = true;
        }
        assert(rejected);
    }
    store.insert(first);  // the same row again is still fine
    auto next = make_row("evt-dup-2", "TEST_DUP");
    next.monotonic_seq = 0;
    store.insert(next);   // the rolled-back transaction left the store usable
    std::cout << "  test_id_held_by_a_different_row_is_rejected: PASS\n";
}

void test_text_with_a_nul_byte_is_rejected(const std::string& dsn) {
    fasten::PostgresStore store(dsn, "fasten_cpp_pg_test");
    auto row = make_row("evt-cpp-pg-nul-1", "TEST_NUL");
    row.monotonic_seq = 0;  // allocated, so no other test's seq 1 is in the way
    row.actor = std::string("a\0b", 3);
    bool rejected = false;
    try {
        store.insert(row);
    } catch (const fasten::InsertRejected& e) {
        rejected = std::string(e.what()).find("actor") != std::string::npos;
    }
    assert(rejected);
    std::cout << "  test_text_with_a_nul_byte_is_rejected: PASS\n";
}

// A row the server refuses (here SQLSTATE 54000, a request_id too long for
// its index) is InsertRejected, so the drainer dead-letters it at once.
void test_refused_row_is_rejected(const std::string& dsn) {
    fasten::PostgresStore store(dsn, "audit_log_cpp_refused");
    auto row = make_row("evt-cpp-pg-refused-001", "TEST_REFUSED");
    // 10000 random hex chars, which do not compress under the index limit.
    row.request_id.clear();
    while (row.request_id.size() < 10000) row.request_id += fasten::mint_id();
    bool rejected = false;
    try {
        store.insert(row);
    } catch (const fasten::InsertRejected& e) {
        rejected = std::string(e.what()).find("SQLSTATE 54000") != std::string::npos;
    }
    assert(rejected);
    std::cout << "  test_refused_row_is_rejected: PASS\n";
}

int main() {
    std::cout << "=== postgres_store_smoke ===\n";

    test_invalid_table_name();
    test_connection_error();
    test_unparsable_dsn_error_omits_dsn();

    const char* raw_dsn = get_dsn();
    if (!raw_dsn) {
        const char* req = std::getenv("FASTEN_REQUIRE_POSTGRES");
        if (req && std::string(req) == "1") {
            std::cerr << "FASTEN_REQUIRE_POSTGRES=1 but FASTEN_TEST_POSTGRES_DSN is not set\n";
            return 1;
        }
        std::cout << "FASTEN_TEST_POSTGRES_DSN not set, skipping live tests.\n";
        std::cout << "All PostgreSQL store smoke tests passed.\n";
        return 0;
    }

    std::string dsn(raw_dsn);
    test_insert_idempotent(dsn);
    test_sink_callable(dsn);
    test_null_columns(dsn);
    test_populated_nullable_columns(dsn);
    test_pii_in_detail(dsn);
    test_schema_qualified_table(dsn);
    test_seq_allocated_per_node(dsn);
    test_concurrent_open_existing_table(dsn);
    test_two_stores_one_node(dsn);
    test_redaction(dsn);
    test_id_held_by_a_different_row_is_rejected(dsn);
    test_text_with_a_nul_byte_is_rejected(dsn);
    test_refused_row_is_rejected(dsn);

    std::cout << "All PostgreSQL store smoke tests passed.\n";
    return 0;
}
