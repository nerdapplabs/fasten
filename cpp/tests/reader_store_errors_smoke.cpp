// A store whose reads fail: every reader route answers 500 with a fixed
// body, the doctor reports the failed checks, and the log lines name the
// fasten-core call and its rc but never the store's message.
#include "fasten.hpp"
#include "fasten_reader.hpp"
#include "fasten_store_sqlite.hpp"

#include <sqlite3.h>
#include <unistd.h>

#include <cassert>
#include <cstdio>
#include <iostream>
#include <string>

namespace reader = fasten::reader;

namespace {

bool has(const std::string& body, const std::string& s) {
    return body.find(s) != std::string::npos;
}

fasten::Row audit_row() {
    fasten::Row r;
    r.id = "evt-1";
    r.origin_id = "evt-1";
    r.timestamp = fasten::detail_::now_iso8601();
    r.code = "ORDER_PLACED";
    r.action = "place";
    r.severity = "info";
    r.service_id = "svc";
    r.source_node_id = "node";
    r.actor = "alice";
    r.actor_kind = "user";
    r.target = "order-1";
    r.category = "orders";
    r.domain = "orders";
    r.method = "sdk";
    r.request_id = "req-1";
    r.detail["note"] = "needle";
    return r;
}

// The last sys ring row with `event`.
fasten::Fields last_event(const std::string& event) {
    for (auto& r : fasten::query_syslog(2000)) {
        if (r["event"] == event) return r;
    }
    return {};
}

void assert_logged(const std::string& event, const char* call) {
    auto row = last_event(event);
    assert(row["call"] == call);
    assert(!row["rc"].empty() && row["rc"] != "0");
    assert(!row["error_type"].empty());
    for (auto& kv : row) assert(!has(kv.second, "no such table"));
}

}  // namespace

int main() {
    const std::string path = "/tmp/fasten-reader-errors-" + std::to_string(getpid()) + ".db";
    std::remove(path.c_str());
    {
        fasten::SqliteStore store(path);
        fasten::set_audit_sink(store.sink());
        fasten::Config c;
        c.service_id = "svc";
        c.node_id = "node";
        c.audit_store_failure_strategy = "raise";
        c.search_enabled = true;
        fasten::init(c);
        store.insert(audit_row());

        sqlite3* db = nullptr;
        assert(sqlite3_open(path.c_str(), &db) == SQLITE_OK);
        assert(sqlite3_exec(db, "DROP TABLE audit_log", nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(db);

        const std::string internal = "{\"error\":\"internal error\"}";
        {
            fasten::RequestScope scope("req-failing");
            auto r = reader::handle_audit({});
            assert(r.status == 500 && r.body == internal);
            auto row = last_event("reader_query_failed");
            assert(row["path"] == "/audit" && row["request_id"] == "req-failing");
            assert_logged("reader_query_failed", "store read");
        }
        auto r = reader::handle_correlate({{"request_id", "req-1"}});
        assert(r.status == 500 && r.body == internal);
        assert(last_event("reader_query_failed")["path"] == "/correlate");
        assert_logged("reader_query_failed", "store read");

        r = reader::handle_search({{"q", "needle"}, {"since", "2000-01-01T00:00:00Z"},
                                   {"streams", "audit"}});
        assert(r.status == 500 && r.body == internal);
        assert_logged("reader_query_failed", "store search");

        r = reader::handle_topology({});
        assert(r.status == 500 && r.body == internal);
        assert_logged("reader_query_failed", "store sources");

        r = reader::handle_audit_doctor({});
        assert(r.status == 200);
        assert(has(r.body, "\"reachable\":false"));
        assert(has(r.body, "\"last_error\":\"store check failed; see the service log\""));
        assert(has(r.body, "\"chain\":{\"verified\":null,\"breaks\":null,\"last_verified_at\":null,"
                           "\"error\":\"query failed\",\"reason\":\"chain check failed; see the service log\"}"));
        assert(!has(r.body, "no such table"));
        assert_logged("doctor_check_failed", "store chain_tail");

        fasten::detail_::globals().reset_for_tests();
    }
    std::remove(path.c_str());
    std::cout << "store errors: PASS\n";
    return 0;
}
