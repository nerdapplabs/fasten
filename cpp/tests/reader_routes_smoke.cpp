// The reader routes through mount(), over a SQLite audit store and the log
// rings. Built against tests/shim_stubs/simpleweb, which stands in for
// Simple-Web-Server.
#include "fasten.hpp"
#include "fasten_reader_simplehttp.hpp"
#include "fasten_store_sqlite.hpp"

#include <cassert>
#include <iostream>
#include <memory>
#include <string>
#include <utility>

namespace sh = fasten::reader::simplehttp;

namespace {

struct Reply {
    int status;
    std::string body;
};

bool has(const std::string& body, const std::string& s) {
    return body.find(s) != std::string::npos;
}

// Requests carry x-api-key: "k" unless `key` says otherwise, and
// x-tenant when `tenant` is not empty.
Reply get(sh::HttpServer& server, const std::string& route,
          const SimpleWeb::CaseInsensitiveMultimap& query,
          const std::string& key = "k", const std::string& tenant = "") {
    auto req = std::make_shared<sh::HttpServer::Request>();
    req->query = query;
    req->local.addr.ip = "127.0.0.1";
    req->header.emplace("x-api-key", key);
    if (!tenant.empty()) req->header.emplace("x-tenant", tenant);
    auto resp = std::make_shared<sh::HttpServer::Response>();
    server.resource["^/logs" + route + "$"]["GET"](resp, req);
    return {resp->status, resp->body};
}

bool key_ok(const SimpleWeb::CaseInsensitiveMultimap& h) {
    auto it = h.find("x-api-key");
    return it != h.end() && it->second == "k";
}

std::string tenant_of(const SimpleWeb::CaseInsensitiveMultimap& h) {
    auto it = h.find("x-tenant");
    return it == h.end() ? "" : it->second;
}

fasten::Row audit_row(const std::string& id, const std::string& rid, const std::string& tenant) {
    fasten::Row r;
    r.id             = id;
    r.origin_id      = id;
    r.timestamp      = fasten::detail_::now_iso8601();
    r.code           = "ORDER_PLACED";
    r.action         = "place";
    r.severity       = "info";
    r.service_id     = "svc";
    r.source_node_id = "node";
    r.tenant_id      = tenant;
    r.actor          = "alice";
    r.actor_kind     = "user";
    r.target         = "order-1";
    r.category       = "orders";
    r.domain         = "orders";
    r.method         = "sdk";
    r.request_id     = rid;
    r.detail["note"] = "needle " + id;
    return r;
}

void sys_row(const std::string& rid, const std::string& tenant, const std::string& event) {
    fasten::detail_::globals().syslog_ring.push(
        {{"level", "info"}, {"event", event}, {"request_id", rid}, {"tenant_id", tenant},
         {"service_id", "svc"}, {"timestamp", fasten::detail_::now_iso8601()}});
}

void api_row(const std::string& rid, const std::string& tenant) {
    fasten::detail_::globals().api_ring.push(
        {{"method", "GET"}, {"path", "/orders"}, {"status", "200"}, {"request_id", rid},
         {"tenant_id", tenant}, {"timestamp", fasten::detail_::now_iso8601()}});
}

// Two tenants' rows under one request_id, in the store and both rings.
void seed(fasten::SqliteStore& store) {
    fasten::detail_::globals().reset_for_tests();
    fasten::Config c;
    c.service_id = "svc";
    c.node_id = "node";
    c.audit_store_failure_strategy = "raise";
    fasten::set_audit_sink(store.sink());
    fasten::init(c);
    for (int i = 0; i < 3; ++i) {
        store.insert(audit_row("evt-a" + std::to_string(i), "req-1", "tenant-a"));
        sys_row("req-1", "tenant-a", "sys-a" + std::to_string(i));
        api_row("req-1", "tenant-a");
    }
    store.insert(audit_row("evt-b0", "req-1", "tenant-b"));
    sys_row("req-1", "tenant-b", "sys-b0");
    api_row("req-1", "tenant-b");
    sys_row("req-2", "tenant-a", "sys-other");
}

void audit_reads_the_sink_store() {
    fasten::SqliteStore store(":memory:");
    seed(store);
    sh::HttpServer server;
    sh::mount(server, "/logs", key_ok);
    auto r = get(server, "/audit", {{"request_id", "req-1"}});
    assert(r.status == 200);
    assert(has(r.body, "evt-a0") && has(r.body, "evt-b0"));
    assert(!has(r.body, "warning"));

    sh::HttpServer scoped;
    sh::mount(scoped, "/logs", key_ok, tenant_of);
    r = get(scoped, "/audit", {{"tenant_id", "tenant-b"}}, "k", "tenant-a");
    assert(has(r.body, "evt-a0") && !has(r.body, "evt-b0"));
    fasten::detail_::globals().reset_for_tests();
    std::cout << "audit from the sink store: PASS\n";
}

void correlate() {
    fasten::SqliteStore store(":memory:");
    seed(store);
    sh::HttpServer server;
    sh::mount(server, "/logs", key_ok);

    auto r = get(server, "/correlate", {{"request_id", "req-1"}});
    assert(r.status == 200);
    assert(has(r.body, "\"request_id\":\"req-1\""));
    assert(has(r.body, "evt-a0") && has(r.body, "evt-b0"));
    assert(has(r.body, "sys-a0") && has(r.body, "sys-b0") && !has(r.body, "sys-other"));
    assert(has(r.body, "\"counts\":{\"audit\":4,\"api\":4,\"sys\":4}"));
    assert(has(r.body, "\"totals\":{\"audit\":4,\"api\":4,\"sys\":4}"));
    assert(has(r.body, "\"truncated\":{\"audit\":false,\"api\":false,\"sys\":false}"));
    assert(has(r.body, "\"completeness\":{\"audit\":\"store\",\"api\":\"ring\",\"sys\":\"ring\"}"));

    r = get(server, "/correlate", {{"request_id", "req-1"}, {"limit", "2"}});
    assert(has(r.body, "\"counts\":{\"audit\":2,\"api\":2,\"sys\":2}"));
    assert(has(r.body, "\"totals\":{\"audit\":4,\"api\":4,\"sys\":4}"));
    assert(has(r.body, "\"truncated\":{\"audit\":true,\"api\":true,\"sys\":true}"));

    assert(get(server, "/correlate", {{"request_id", "req-1"}}, "wrong").status == 401);
    r = get(server, "/correlate", {});
    assert(r.status == 400 && r.body == "{\"error\":\"request_id is required\"}");
    for (const char* bad : {"0", "1001", "x", "-1"}) {
        r = get(server, "/correlate", {{"request_id", "req-1"}, {"limit", bad}});
        assert(r.status == 422 && has(r.body, "\"error\":\"limit must be"));
    }

    sh::HttpServer scoped;
    sh::mount(scoped, "/logs", key_ok, tenant_of);
    r = get(scoped, "/correlate", {{"request_id", "req-1"}, {"tenant_id", "tenant-b"}}, "k", "tenant-a");
    assert(r.status == 200);
    assert(has(r.body, "evt-a0") && !has(r.body, "evt-b0") && !has(r.body, "sys-b0"));
    assert(has(r.body, "\"totals\":{\"audit\":3,\"api\":3,\"sys\":3}"));
    assert(get(scoped, "/correlate", {{"request_id", "req-1"}}).status == 401);

    // A query callback cannot count, so the audit total is unknown.
    fasten::reader::set_audit_query([](const std::string&, const std::string&,
                                       const std::string&, int) {
        return std::vector<fasten::Row>{audit_row("evt-cb", "req-1", "tenant-a")};
    });
    r = get(server, "/correlate", {{"request_id", "req-1"}});
    assert(has(r.body, "evt-cb") && !has(r.body, "evt-a0"));
    assert(has(r.body, "\"totals\":{\"audit\":null,"));
    assert(has(r.body, "\"truncated\":{\"audit\":null,"));
    fasten::reader::set_audit_query({});
    fasten::detail_::globals().reset_for_tests();
    std::cout << "correlate: PASS\n";
}

}  // namespace

int main() {
    audit_reads_the_sink_store();
    correlate();
    return 0;
}
