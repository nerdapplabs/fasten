// Routes mounted without a tenant function write one reader_tenant_unscoped
// warning, the first time /audit answers 200 from an audit source for a
// request whose ?tenant_id= names a tenant. A 401, a 422, a 500, another
// route, no audit source, enforce_tenant_isolation() and a tenant function
// never write it. The line names the request's path. Built against
// tests/shim_stubs/simpleweb, which stands in for Simple-Web-Server.
#include "fasten.hpp"
#include "fasten_reader_simplehttp.hpp"

#include <cassert>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace sh = fasten::reader::simplehttp;

namespace {

std::vector<fasten::Fields> warnings() {
    std::vector<fasten::Fields> out;
    for (auto& r : fasten::query_syslog(2000)) {
        if (r["event"] == "reader_tenant_unscoped") out.push_back(r);
    }
    return out;
}

bool pass(const SimpleWeb::CaseInsensitiveMultimap& h) { return h.count("x-ok") > 0; }

struct Req {
    std::string route;  // "sys" or "audit"
    std::vector<std::pair<std::string, std::string>> query;
    int status;  // a 401 request has no x-ok header
};

void serve(sh::TenantFn tenant, const std::vector<Req>& reqs) {
    sh::HttpServer server;
    sh::mount(server, "/logs", pass, std::move(tenant));
    for (auto& q : reqs) {
        auto req = std::make_shared<sh::HttpServer::Request>();
        req->path = "/api/v1/logs/" + q.route;
        if (q.status != 401) req->header.emplace("x-ok", "1");
        for (auto& kv : q.query) req->query.emplace(kv.first, kv.second);
        auto resp = std::make_shared<sh::HttpServer::Response>();
        server.resource["^/logs/" + q.route + "$"]["GET"](resp, req);
        assert(resp->status == q.status);
    }
}

}  // namespace

int main() {
    fasten::init("svc", "node");

    // No audit source: /audit answers 200 with no rows and does not warn.
    serve({}, {{"audit", {{"tenant_id", "acme"}}, 200}});
    assert(warnings().empty());

    // The audit query fails for request_id "boom".
    fasten::reader::set_audit_query([](const std::string& rid, const std::string&,
                                       const std::string&, int) {
        if (rid == "boom") throw std::runtime_error("store down");
        return std::vector<fasten::Row>{};
    });

    serve({}, {
        {"audit", {}, 200},
        {"audit", {{"tenant_id", ""}}, 200},
        {"sys", {{"tenant_id", "acme"}}, 200},
        {"audit", {{"tenant_id", "acme"}}, 401},
        {"audit", {{"tenant_id", "acme"}, {"limit", "x"}}, 422},
        {"audit", {{"tenant_id", "acme"}, {"request_id", "boom"}}, 500},
    });
    serve([](const SimpleWeb::CaseInsensitiveMultimap&) { return std::string("acme"); }, {
        {"audit", {{"tenant_id", "beta"}}, 200},
        {"audit", {{"tenant_id", "acme"}}, 200},
    });
    fasten::reader::enforce_tenant_isolation();
    serve({}, {{"audit", {{"tenant_id", "acme"}}, 401}});
    fasten::reader::enforce_tenant_isolation(false);
    assert(warnings().empty());

    serve({}, {
        {"audit", {{"tenant_id", "acme"}}, 401},
        {"audit", {{"tenant_id", "acme"}, {"limit", "x"}}, 422},
        {"audit", {{"tenant_id", "acme"}, {"request_id", "boom"}}, 500},
        {"audit", {{"tenant_id", "acme"}}, 200},
        {"audit", {{"tenant_id", "beta"}}, 200},
    });
    auto got = warnings();
    assert(got.size() == 1);
    assert(got[0]["level"] == "warn");
    assert(got[0]["path"] == "/api/v1/logs/audit");

    fasten::shutdown();
    return 0;
}
