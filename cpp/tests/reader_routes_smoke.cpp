// The reader routes through mount(), over a SQLite audit store and the log
// rings. Built against tests/shim_stubs/simpleweb, which stands in for
// Simple-Web-Server.
#include "fasten.hpp"
#include "fasten_reader_simplehttp.hpp"
#include "fasten_store_sqlite.hpp"

#include <cassert>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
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
void seed(fasten::SqliteStore& store, bool search = false) {
    fasten::detail_::globals().reset_for_tests();
    fasten::Config c;
    c.service_id = "svc";
    c.node_id = "node";
    c.audit_store_failure_strategy = "raise";
    c.search_enabled = search;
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

    const auto rows = [](const std::string& body) {
        size_t n = 0;
        for (auto at = body.find("\"code\":"); at != std::string::npos; at = body.find("\"code\":", at + 1)) ++n;
        return n;
    };
    assert(rows(get(server, "/audit", {{"limit", "2"}}).body) == 2);
    assert(has(get(server, "/audit", {{"code", "OTHER"}}).body, "{\"rows\":[],\"total\":0,"));
    assert(rows(get(server, "/audit", {{"code", "ORDER_PLACED"}}).body) == 4);
    assert(rows(get(server, "/audit", {{"domain", ""}}).body) == 4);
    assert(rows(get(server, "/audit", {{"domain", "orders"}}).body) == 4);
    assert(has(get(server, "/audit", {{"domain", "billing"}}).body, "{\"rows\":[],\"total\":0,"));
    fasten::detail_::globals().reset_for_tests();
    std::cout << "audit from the sink store: PASS\n";
}

size_t count_of(const std::string& body, const std::string& s) {
    size_t n = 0;
    for (auto at = body.find(s); at != std::string::npos; at = body.find(s, at + 1)) ++n;
    return n;
}

// The value of a top-level number or null member of a /audit body.
std::string member(const std::string& body, const std::string& key) {
    const auto at = body.rfind("\"" + key + "\":");
    assert(at != std::string::npos);
    const auto from = at + key.size() + 3;
    return body.substr(from, body.find_first_of(",}", from) - from);
}

// /audit takes Go's filters, paging and validation, and answers its body.
void audit_filters_and_paging() {
    fasten::SqliteStore store(":memory:");
    seed(store);
    auto x1 = audit_row("evt-x1", "req-9", "tenant-a");
    x1.actor = "bob";
    auto x2 = audit_row("evt-x2", "req-9", "tenant-a");
    x2.target = "order-2";
    auto x3 = audit_row("evt-x3", "req-9", "tenant-a");
    x3.source_node_id = "node-2";
    auto x4 = audit_row("evt-x4", "req-9", "tenant-c");
    x4.timestamp = "2001-01-01T00:00:00.000000Z";
    for (auto* r : {&x1, &x2, &x3, &x4}) store.insert(*r);
    sh::HttpServer server;
    sh::mount(server, "/logs", key_ok);
    const auto ids = [](const std::string& body) { return count_of(body, "\"origin_id\":"); };

    auto r = get(server, "/audit", {{"tenant_id", "tenant-b"}});
    assert(r.status == 200 && ids(r.body) == 1 && has(r.body, "evt-b0"));
    assert(member(r.body, "total") == "1");
    for (const auto& c : std::vector<std::pair<std::string, std::string>>{
             {"actor", "bob"}, {"target", "order-2"}, {"source_node_id", "node-2"}}) {
        r = get(server, "/audit", {{c.first, c.second}});
        assert(ids(r.body) == 1 && member(r.body, "total") == "1");
    }
    assert(has(get(server, "/audit", {{"actor", "bob"}}).body, "evt-x1"));
    assert(has(get(server, "/audit", {{"target", "order-2"}}).body, "evt-x2"));
    assert(has(get(server, "/audit", {{"source_node_id", "node-2"}}).body, "evt-x3"));
    r = get(server, "/audit", {{"until", "2002-01-01T00:00:00+01:00"}});
    assert(ids(r.body) == 1 && has(r.body, "evt-x4"));
    r = get(server, "/audit", {{"since", "2002-01-01T00:00:00Z"}});
    assert(ids(r.body) == 7 && !has(r.body, "evt-x4"));

    r = get(server, "/audit", {{"limit", "2"}});
    assert(ids(r.body) == 2);
    assert(has(r.body, "\"total\":8,\"limit\":2,\"offset\":0,\"next_after\":"));
    assert(has(r.body, ",\"completeness\":{\"audit\":\"store\"}}"));
    r = get(server, "/audit", {{"offset", "7"}});
    assert(ids(r.body) == 1 && has(r.body, "evt-x4") && has(r.body, "\"offset\":7,"));
    assert(member(get(server, "/audit", {{"offset", "8"}}).body, "next_after") == "null");

    // after= pages on by seq: the walk reads each row once.
    std::string seen, after;
    for (int page = 0; page < 10; ++page) {
        SimpleWeb::CaseInsensitiveMultimap q = {
            {"tenant_id", "tenant-a"}, {"source_node_id", "node"}, {"limit", "2"}};
        if (!after.empty()) q.emplace("after", after);
        r = get(server, "/audit", q);
        assert(member(r.body, "total") == "5");
        after = member(r.body, "next_after");
        if (after == "null") break;
        seen += r.body;
    }
    assert(after == "null" && ids(seen) == 5);
    for (const char* id : {"evt-a0", "evt-a1", "evt-a2", "evt-x1", "evt-x2"}) {
        assert(count_of(seen, std::string("\"") + id + "\"") == 2);
    }
    assert(ids(get(server, "/audit", {{"after", "2"}}).body) < 8);

    // Under a scope, ?tenant_id= is ignored and total counts the caller's.
    sh::HttpServer scoped;
    sh::mount(scoped, "/logs", key_ok, tenant_of);
    r = get(scoped, "/audit", {{"tenant_id", "tenant-b"}}, "k", "tenant-a");
    assert(ids(r.body) == 6 && !has(r.body, "evt-b0") && member(r.body, "total") == "6");

    for (const auto& c : std::vector<std::pair<std::string, std::string>>{
             {"limit", "0"}, {"limit", "1001"}, {"limit", "x"}, {"offset", "-1"},
             {"offset", "x"}, {"offset", "99999999999999999999"}, {"after", "0"},
             {"after", "-3"}, {"after", "1.5"}, {"since", "yesterday"},
             {"until", "2026-02-30T00:00:00Z"}}) {
        r = get(server, "/audit", {{c.first, c.second}});
        assert(r.status == 422 && has(r.body, "{\"error\":\"" + c.first + " must be"));
    }
    for (const char* route : {"/sys", "/api"}) {
        for (const char* bad : {"0", "-1", "1001", "x"}) {
            r = get(server, route, {{"limit", bad}});
            assert(r.status == 422 && has(r.body, "{\"error\":\"limit must be"));
        }
        assert(get(server, route, {{"limit", "50"}}).status == 200);
        assert(get(server, route, {}).status == 200);
    }
    assert(has(get(server, "/audit", {{"offset", "-1"}}).body, "offset must be non-negative"));
    assert(has(get(server, "/audit", {{"offset", "x"}}).body,
               "offset must be a non-negative integer"));
    assert(has(get(server, "/audit", {{"after", "0"}}).body, "after must be >= 1"));

    // A query callback cannot count or page, and refuses what it cannot take.
    fasten::reader::set_audit_query([](const std::string&, const std::string&,
                                       const std::string&, int) {
        return std::vector<fasten::Row>{audit_row("evt-cb-a", "req-1", "tenant-a"),
                                        audit_row("evt-cb-b", "req-1", "tenant-b")};
    });
    r = get(server, "/audit", {{"tenant_id", "tenant-b"}, {"limit", "5"}});
    assert(r.status == 200 && has(r.body, "evt-cb-b") && !has(r.body, "evt-cb-a"));
    assert(has(r.body, "\"total\":null,\"limit\":5,\"offset\":0,\"next_after\":null,"
                       "\"completeness\":{\"audit\":\"store\"}}"));
    r = get(server, "/audit", {{"actor", "bob"}, {"after", "3"}});
    assert(r.status == 400 && has(r.body, "actor, after need a SqliteStore"));
    assert(get(server, "/audit", {{"limit", "0"}}).status == 422);
    fasten::detail_::globals().reset_for_tests();
    std::cout << "audit filters and paging: PASS\n";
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

    // On a scoped mount, a plain callback's rows of other tenants are
    // dropped, and a scoped callback gets the caller's tenant.
    fasten::reader::set_audit_query([](const std::string&, const std::string&,
                                       const std::string&, int) {
        return std::vector<fasten::Row>{audit_row("evt-cb-a", "req-1", "tenant-a"),
                                        audit_row("evt-cb-b", "req-1", "tenant-b")};
    });
    r = get(scoped, "/correlate", {{"request_id", "req-1"}}, "k", "tenant-a");
    assert(has(r.body, "evt-cb-a") && !has(r.body, "evt-cb-b"));
    assert(has(r.body, "\"counts\":{\"audit\":1,"));
    std::string seen;
    fasten::reader::set_scoped_audit_query([&seen](const std::string&, const std::string&,
                                                   const std::string&, const std::string& t, int) {
        seen = t;
        return std::vector<fasten::Row>{audit_row("evt-cb-" + t, "req-1", t)};
    });
    r = get(scoped, "/correlate", {{"request_id", "req-1"}, {"tenant_id", "tenant-b"}}, "k", "tenant-a");
    assert(seen == "tenant-a");
    assert(has(r.body, "evt-cb-tenant-a") && !has(r.body, "evt-cb-tenant-b"));
    r = get(server, "/correlate", {{"request_id", "req-1"}});
    assert(seen.empty());
    fasten::detail_::globals().reset_for_tests();
    assert(has(fasten::reader::handle_audit({}).body, "\"warning\""));
    std::cout << "correlate: PASS\n";
}

void search() {
    unsetenv("FASTEN_SEARCH_ENABLED");
    fasten::SqliteStore store(":memory:");
    seed(store, true);
    sh::HttpServer server;
    sh::mount(server, "/logs", key_ok);
    const std::string since = "2000-01-01T00:00:00Z";

    auto r = get(server, "/search", {{"q", "NEEDLE"}, {"since", since}, {"streams", "audit"}});
    assert(r.status == 200);
    assert(has(r.body, "\"stream\":\"audit\"") && has(r.body, "\"summary\":\"ORDER_PLACED\""));
    assert(has(r.body, "\"request_id\":\"req-1\"") && has(r.body, "evt-b0"));
    assert(has(r.body, "\"counts\":{\"audit\":4}"));
    assert(has(r.body, "\"completeness\":{\"audit\":\"store\"}"));
    assert(!has(r.body, "\"errors\""));

    r = get(server, "/search", {{"q", "needle evt-a1"}, {"since", since}, {"streams", "audit"}});
    assert(has(r.body, "\"counts\":{\"audit\":1}") && has(r.body, "evt-a1"));
    r = get(server, "/search", {{"q", "needle"}, {"since", since}, {"streams", "audit"}, {"limit", "2"}});
    assert(has(r.body, "\"counts\":{\"audit\":2}"));

    // api and sys have no store in C++.
    r = get(server, "/search", {{"q", "needle"}, {"since", since}, {"streams", "sys, api,audit"}});
    assert(has(r.body, "\"counts\":{\"sys\":0,\"api\":0,\"audit\":4}"));
    assert(has(r.body, "\"errors\":{\"sys\":\"requires sys persistence: configure a syslog store\","
                       "\"api\":\"requires api persistence: configure an api store\"}"));
    r = get(server, "/search", {{"q", "needle"}, {"since", since}});
    assert(has(r.body, "\"counts\":{\"sys\":0}") && has(r.body, "\"completeness\":{\"sys\":\"ring\"}"));

    assert(get(server, "/search", {{"q", "needle"}, {"since", since}}, "wrong").status == 401);
    r = get(server, "/search", {{"q", "needle"}, {"since", since}, {"streams", "audit,foo"}});
    assert(r.status == 400 && has(r.body, "unknown stream \\\"foo\\\""));
    for (const char* bad : {"0", "201", "x"}) {
        r = get(server, "/search", {{"q", "needle"}, {"since", since}, {"limit", bad}});
        assert(r.status == 422 && has(r.body, "limit must be"));
    }
    r = get(server, "/search", {{"q", "needle"}, {"since", "yesterday"}});
    assert(r.status == 422 && has(r.body, "since must be RFC3339"));
    r = get(server, "/search", {{"q", "needle"}, {"since", since}, {"until", "2026-02-30T00:00:00Z"}});
    assert(r.status == 422 && has(r.body, "until must be RFC3339"));
    r = get(server, "/search", {{"since", since}});
    assert(r.status == 200 && has(r.body, "\"error\":\"q= is required\""));
    r = get(server, "/search", {{"q", "needle"}});
    assert(has(r.body, "requires a 'since' bound") && has(r.body, "\"matches\":[]"));
    r = get(server, "/search", {{"q", std::string(1025, 'x')}, {"since", since}});
    assert(has(r.body, "q= is capped at 1024 characters"));
    // A byte that starts no UTF-8 sequence is one character, as in Go.
    const auto ascii = get(server, "/search", {{"q", std::string(5000, 'x')}, {"since", since}});
    r = get(server, "/search", {{"q", std::string(5000, '\x80')}, {"since", since}});
    assert(has(ascii.body, "q= is capped at 1024 characters"));
    assert(r.status == ascii.status && r.body == ascii.body);
    std::string euros;
    for (int i = 0; i < 1024; ++i) euros += "\xE2\x82\xAC";
    r = get(server, "/search", {{"q", euros}, {"since", since}, {"streams", "audit"}});
    assert(r.status == 200 && !has(r.body, "capped") && has(r.body, "\"counts\":{\"audit\":0}"));
    r = get(server, "/search", {{"q", "needle"}, {"since", "2999-01-01T00:00:00+05:30"}, {"streams", "audit"}});
    assert(has(r.body, "\"counts\":{\"audit\":0}"));

    sh::HttpServer scoped;
    sh::mount(scoped, "/logs", key_ok, tenant_of);
    r = get(scoped, "/search", {{"q", "needle"}, {"since", since}, {"streams", "audit"}}, "k", "tenant-b");
    assert(has(r.body, "\"counts\":{\"audit\":1}") && has(r.body, "evt-b0") && !has(r.body, "evt-a0"));
    assert(get(scoped, "/search", {{"q", "needle"}, {"since", since}}).status == 401);

    // /sys?q= answers as /search does for sys, and /api refuses q=.
    r = get(server, "/sys", {{"q", "needle"}, {"since", since}});
    assert(r.status == 200 && has(r.body, "\"rows\":[]") &&
           has(r.body, "search requires sys persistence: configure a syslog store"));
    r = get(server, "/sys", {{"q", "needle"}, {"since", since}, {"level", "info"}});
    assert(r.status == 400 && has(r.body, "structured filters (level)"));
    r = get(server, "/sys", {{"q", "needle"}, {"since", since}, {"limit", "500"}});
    assert(r.status == 422);
    r = get(server, "/sys", {});
    assert(has(r.body, "sys-a0") && has(r.body, "\"completeness\":{\"sys\":\"ring\"}"));
    r = get(server, "/api", {{"q", ""}});
    assert(r.status == 400 && has(r.body, "use /search?streams=api"));

    // Search is off unless enabled.
    fasten::Config off;
    off.service_id = "svc";
    off.node_id = "node";
    off.audit_store_failure_strategy = "raise";
    fasten::init(off);
    r = get(server, "/search", {{"q", "needle"}, {"since", since}, {"streams", "audit"}});
    assert(has(r.body, "search disabled") && has(r.body, "\"counts\":{\"audit\":0}"));
    r = get(server, "/sys", {{"q", "needle"}, {"since", since}});
    assert(has(r.body, "search disabled"));

    // With no store to search, audit is "ring", whether or not a query
    // callback is set.
    fasten::detail_::globals().reset_for_tests();
    fasten::Config on = off;
    on.search_enabled = true;
    fasten::init(on);
    for (int k = 0; k < 2; ++k) {
        if (k == 1) {
            fasten::reader::set_audit_query([](const std::string&, const std::string&,
                                               const std::string&, int) {
                return std::vector<fasten::Row>{audit_row("evt-cb", "req-1", "tenant-a")};
            });
        }
        r = get(server, "/search", {{"q", "needle"}, {"since", since}, {"streams", "audit"}});
        assert(has(r.body, "\"counts\":{\"audit\":0},\"completeness\":{\"audit\":\"ring\"}"));
        assert(has(r.body, "\"errors\":{\"audit\":"));
    }
    fasten::detail_::globals().reset_for_tests();
    std::cout << "search: PASS\n";
}

void topology() {
    sh::HttpServer server;
    sh::mount(server, "/logs", key_ok);
    fasten::detail_::globals().reset_for_tests();
    auto r = get(server, "/topology", {});
    assert(r.status == 200 && has(r.body, "\"error\":\"audit store not configured\""));
    assert(has(r.body, "\"sources\":[],\"nodes\":0"));

    fasten::SqliteStore store(":memory:");
    seed(store);
    auto other = audit_row("evt-c0", "req-3", "");
    other.source_node_id = "node-2";
    other.service_id = "svc-2";
    store.insert(other);

    r = get(server, "/topology", {});
    assert(r.status == 200);
    assert(has(r.body, "\"nodes\":2,\"services\":2,\"tenants\":2}"));
    assert(has(r.body, "\"tenant_id\":\"tenant-a\"") && has(r.body, "\"rows\":3"));
    assert(has(r.body, "\"first_seen\"") && has(r.body, "\"last_seen\""));

    r = get(server, "/topology", {{"since", "2999-01-01T00:00:00Z"}});
    assert(has(r.body, "\"sources\":[],\"nodes\":0,\"services\":0,\"tenants\":0}"));
    r = get(server, "/topology", {{"until", "soon"}});
    assert(r.status == 422 && has(r.body, "until must be RFC3339"));
    assert(get(server, "/topology", {}, "wrong").status == 401);

    sh::HttpServer scoped;
    sh::mount(scoped, "/logs", key_ok, tenant_of);
    r = get(scoped, "/topology", {}, "k", "tenant-b");
    assert(has(r.body, "\"nodes\":1,\"services\":1,\"tenants\":1}"));
    assert(has(r.body, "tenant-b") && !has(r.body, "tenant-a") && !has(r.body, "node-2"));
    assert(get(scoped, "/topology", {}).status == 401);

    fasten::detail_::globals().reset_for_tests();
    fasten::reader::set_audit_query([](const std::string&, const std::string&,
                                       const std::string&, int) {
        return std::vector<fasten::Row>{};
    });
    r = get(server, "/topology", {});
    assert(has(r.body, "store does not support topology aggregation"));
    std::cout << "topology: PASS\n";
}

void doctor() {
    sh::HttpServer server;
    sh::mount(server, "/logs", key_ok);
    sh::HttpServer scoped;
    sh::mount(scoped, "/logs", key_ok, tenant_of);
    fasten::detail_::globals().reset_for_tests();
    auto r = get(server, "/audit/doctor", {});
    assert(r.status == 200);
    assert(has(r.body, "\"store\":{\"kind\":null,\"reachable\":false,\"rows\":null"));
    assert(has(r.body, "\"chain\":{\"verified\":null,\"breaks\":null,\"last_verified_at\":null}"));
    assert(has(r.body, "\"queue\":null") && has(r.body, "\"stdout_active\":false"));

    fasten::SqliteStore store(":memory:");
    seed(store);
    r = get(server, "/audit/doctor", {});
    assert(has(r.body, "\"store\":{\"kind\":\"SqliteStore\",\"reachable\":true,\"rows\":4,"));
    assert(has(r.body, "\"chain\":{\"verified\":true,\"breaks\":0,\"first_break_at\":null"));
    assert(has(r.body, "\"transport\":{\"stdout_active\":true,\"syslog_ring_depth\":"));
    assert(has(r.body, "\"api_ring_depth\":4}"));
    assert(has(r.body, "\"init\":{\"service_id\":\"svc\",\"node_id\":\"node\",\"tenant_id\":\"\","
                       "\"failure_strategy\":\"raise\",\"worker_pid\":"));
    assert(get(server, "/audit/doctor", {}, "wrong").status == 401);

    r = get(scoped, "/audit/doctor", {}, "k", "tenant-b");
    assert(has(r.body, "\"rows\":1,") && has(r.body, "\"tenant_id\":null"));
    assert(get(scoped, "/audit/doctor", {}).status == 401);

    // A row stored under the next seq with a hash of its own breaks the chain.
    auto forged = audit_row("evt-forged", "req-9", "tenant-a");
    forged.monotonic_seq = 5;
    forged.canonical_form_id = "2";
    forged.prev_hash = std::string(64, '0');
    forged.hash = std::string(64, 'f');
    store.insert(forged);
    r = get(server, "/audit/doctor", {});
    assert(has(r.body, "\"chain\":{\"verified\":false,\"breaks\":1,\"first_break_at\":5,"));
    r = get(scoped, "/audit/doctor", {}, "k", "tenant-b");
    assert(has(r.body, "\"first_break_at\":null,\"reason\":\"chain break in this node's recent rows\""));

    // A query callback cannot be probed, so whether it reaches its store is
    // unknown.
    fasten::detail_::globals().reset_for_tests();
    fasten::reader::set_audit_query([](const std::string&, const std::string&,
                                       const std::string&, int) {
        return std::vector<fasten::Row>{};
    });
    r = get(server, "/audit/doctor", {});
    assert(has(r.body, "\"store\":{\"kind\":\"audit_query\",\"reachable\":null,\"rows\":null,"
                       "\"last_insert_at\":null,\"last_error\":null,"
                       "\"reason\":\"an audit query callback cannot be probed\"}"));

    fasten::detail_::globals().reset_for_tests();
    std::cout << "doctor: PASS\n";
}

// The doctor samples by seq: a later row with an earlier timestamp (a
// clock step back) still verifies.
void doctor_reads_by_seq() {
    fasten::SqliteStore store(":memory:");
    seed(store);
    auto late = audit_row("evt-late", "req-4", "tenant-a");
    late.timestamp = "2000-01-01T00:00:00.000000Z";
    store.insert(late);
    sh::HttpServer server;
    sh::mount(server, "/logs", key_ok);
    auto r = get(server, "/audit/doctor", {});
    assert(has(r.body, "\"rows\":5,"));
    assert(has(r.body, "\"chain\":{\"verified\":true,\"breaks\":0,"));
    fasten::detail_::globals().reset_for_tests();
    std::cout << "doctor reads by seq: PASS\n";
}

// Before init() there is no node id, so the doctor has no chain to check:
// a sample across nodes would read as a break.
void doctor_without_a_node_id() {
    fasten::detail_::globals().reset_for_tests();
    fasten::SqliteStore store(":memory:");
    fasten::set_audit_sink(store.sink());
    for (int i = 0; i < 3; ++i) {
        store.insert(audit_row("evt-n1-" + std::to_string(i), "req-1", ""));
        auto other = audit_row("evt-n2-" + std::to_string(i), "req-1", "");
        other.source_node_id = "node-2";
        store.insert(other);
    }
    sh::HttpServer server;
    sh::mount(server, "/logs", key_ok);
    auto r = get(server, "/audit/doctor", {});
    assert(has(r.body, "\"rows\":6,"));
    assert(has(r.body, "\"chain\":{\"verified\":null,\"breaks\":null,\"last_verified_at\":null,"
                       "\"reason\":\"no node id to check\"}"));
    fasten::detail_::globals().reset_for_tests();
    std::cout << "doctor without a node id: PASS\n";
}

// A dead-lettered row makes the audit completeness store-degraded.
void degraded_after_dead_letter() {
    fasten::detail_::globals().reset_for_tests();
    fasten::Meta m;
    m.domain = "orders"; m.category = "orders"; m.action = "place";
    m.severity = fasten::Sev::Info; m.description = "x"; m.emitter = "t";
    fasten::register_codes("orders", {{"ORDER_PLACED", m}});
    fasten::reader::set_audit_query([](const std::string&, const std::string&,
                                       const std::string&, int) {
        return std::vector<fasten::Row>{};
    });
    fasten::set_audit_sink([](const fasten::Row&) {
        throw fasten::InsertRejected("refused");
    });
    fasten::Config c;
    c.service_id = "svc";
    c.node_id = "node";
    c.audit_store_failure_strategy = "queue";
    fasten::init(c);
    sh::HttpServer server;
    sh::mount(server, "/logs", key_ok);
    assert(has(get(server, "/correlate", {{"request_id", "req-1"}}).body,
               "\"completeness\":{\"audit\":\"store\""));

    fasten::emit("ORDER_PLACED", fasten::target("o-1"));
    fasten::flush(std::chrono::milliseconds(2000));
    for (int i = 0; i < 200 && fasten::queue_stats()->dead_lettered_total == 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    assert(has(get(server, "/correlate", {{"request_id", "req-1"}}).body,
               "\"completeness\":{\"audit\":\"store-degraded\""));
    fasten::detail_::globals().reset_for_tests();
    std::cout << "store-degraded after a dead letter: PASS\n";
}

// A sink the reader cannot read: each route that reads the store says so.
void foreign_sink() {
    sh::HttpServer server;
    sh::mount(server, "/logs", key_ok);
    const std::string why =
        "the audit sink is not a SqliteStore or PostgresStore sink(); reader routes cannot read it";
    fasten::SqliteStore store(":memory:");
    auto inner = store.sink();
    const fasten::AuditSink wrapped = [inner](const fasten::Row& r) { inner(r); };
    const fasten::AllocatingAuditSink allocating = [](const fasten::Row& r, const fasten::Sealer&) {
        return r;
    };
    for (int k = 0; k < 2; ++k) {
        fasten::detail_::globals().reset_for_tests();
        if (k == 0) {
            fasten::set_audit_sink(wrapped);
        } else {
            fasten::set_allocating_audit_sink(allocating);
        }
        fasten::Config c;
        c.service_id = "svc";
        c.node_id = "node";
        c.audit_store_failure_strategy = "raise";
        c.search_enabled = true;
        fasten::init(c);

        auto r = get(server, "/audit", {});
        assert(r.status == 200 && has(r.body, "\"rows\":[],\"warning\":\"" + why + "\""));
        r = get(server, "/search", {{"q", "needle"}, {"since", "2000-01-01T00:00:00Z"}, {"streams", "audit"}});
        assert(has(r.body, "\"errors\":{\"audit\":\"" + why + "\"}"));
        r = get(server, "/topology", {});
        assert(has(r.body, "\"error\":\"" + why + "\""));
        r = get(server, "/audit/doctor", {});
        assert(has(r.body, "\"store\":{\"kind\":null,\"reachable\":null,\"rows\":null,"
                           "\"last_insert_at\":null,\"last_error\":null,\"reason\":\"" + why + "\"}"));
        assert(has(r.body, "\"chain\":{\"verified\":null,\"breaks\":null,\"last_verified_at\":null,"
                           "\"reason\":\"" + why + "\"}"));
    }
    fasten::detail_::globals().reset_for_tests();
    std::cout << "foreign sink: PASS\n";
}

// A throw from the auth or tenant function, std::exception or not, answers
// 500 and is logged without its message.
void handler_throws() {
    fasten::detail_::globals().reset_for_tests();
    fasten::init("svc", "node");
    const auto last_failure = [] {
        for (auto& row : fasten::query_syslog(2000)) {
            if (row["event"] == "reader_query_failed") return row;
        }
        return fasten::Fields{};
    };
    const sh::AuthFn auth_std = [](const SimpleWeb::CaseInsensitiveMultimap&) -> bool {
        throw std::runtime_error("auth backend at db.internal down");
    };
    const sh::AuthFn auth_other = [](const SimpleWeb::CaseInsensitiveMultimap&) -> bool {
        throw 42;
    };
    const sh::TenantFn tenant_std = [](const SimpleWeb::CaseInsensitiveMultimap&) -> std::string {
        throw std::runtime_error("tenant lookup at db.internal down");
    };
    const sh::TenantFn tenant_other = [](const SimpleWeb::CaseInsensitiveMultimap&) -> std::string {
        throw 42;
    };
    struct Case {
        sh::AuthFn auth;
        sh::TenantFn tenant;
        bool std_exception;
    };
    for (const auto& c : {Case{auth_std, {}, true}, Case{auth_other, {}, false},
                          Case{key_ok, tenant_std, true}, Case{key_ok, tenant_other, false}}) {
        for (const char* route : {"/audit", "/audit/doctor", "/correlate"}) {
            sh::HttpServer server;
            sh::mount(server, "/logs", c.auth, c.tenant);
            fasten::detail_::globals().syslog_ring.clear();
            auto r = get(server, route, {{"request_id", "req-1"}}, "k", "tenant-a");
            assert(r.status == 500 && r.body == "{\"error\":\"internal error\"}");
            auto row = last_failure();
            assert(row["path"] == std::string("/logs") + route);
            assert(c.std_exception ? row["error_type"] != "unknown" : row["error_type"] == "unknown");
            for (auto& kv : row) assert(!has(kv.second, "db.internal"));
        }
    }
    fasten::detail_::globals().reset_for_tests();
    std::cout << "handler throws: PASS\n";
}

void window_timestamps() {
    namespace d = fasten::reader::detail_;
    const auto ok = [](const std::string& in, const std::string& want) {
        std::string out;
        assert(d::canonical_ts(in, out) && out == want);
    };
    ok("2026-08-21T10:00:00Z", "2026-08-21T10:00:00.000000Z");
    ok("2026-08-21T10:00:00.5Z", "2026-08-21T10:00:00.500000Z");
    ok("2026-08-21T10:00:00.1234567+02:00", "2026-08-21T08:00:00.123456Z");
    ok("2026-08-21T23:30:00-01:00", "2026-08-22T00:30:00.000000Z");
    ok("2024-02-29T00:00:00Z", "2024-02-29T00:00:00.000000Z");
    for (const char* bad : {"2026-08-21", "2026-08-21T10:00", "2026-02-30T00:00:00Z",
                            "2026-08-21T24:00:00Z", "2026-08-21T10:00:60Z",
                            "2026-08-21T10:00:00+24:00", "2026-08-21T10:00:00.Z",
                            "2026-08-21T10:00:00+0200", " 2026-08-21T10:00:00Z",
                            "2026-08-21 10:00:00Z", "0001-01-01T00:00:00+01:00",
                            "9999-12-31T23:59:59-01:00", "2026-08-21T10:00:00"}) {
        std::string out;
        assert(!d::canonical_ts(bad, out));
    }
    std::cout << "window timestamps: PASS\n";
}

}  // namespace

int main() {
    audit_reads_the_sink_store();
    audit_filters_and_paging();
    correlate();
    search();
    topology();
    doctor();
    doctor_reads_by_seq();
    doctor_without_a_node_id();
    degraded_after_dead_letter();
    handler_throws();
    foreign_sink();
    window_timestamps();
    return 0;
}
