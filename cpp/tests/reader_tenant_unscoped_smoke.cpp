// Routes mounted without a tenant function write one reader_tenant_unscoped
// warning, on the first /audit request whose ?tenant_id= names a tenant.
// Routes with a tenant function never write it. Built against
// tests/shim_stubs/simpleweb, which stands in for Simple-Web-Server.
#include "fasten.hpp"
#include "fasten_reader_simplehttp.hpp"

#include <cassert>
#include <memory>
#include <string>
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

bool pass(const SimpleWeb::CaseInsensitiveMultimap&) { return true; }

void serve(sh::TenantFn tenant, const std::vector<std::string>& tenant_ids) {
    sh::HttpServer server;
    sh::mount(server, "/logs", pass, std::move(tenant));
    for (const char* route : {"^/logs/sys$", "^/logs/audit$"}) {
        for (auto& t : tenant_ids) {
            auto req = std::make_shared<sh::HttpServer::Request>();
            req->local.addr.ip = "127.0.0.1";
            if (t != "-") req->query.emplace("tenant_id", t);
            server.resource[route]["GET"](std::make_shared<sh::HttpServer::Response>(), req);
        }
    }
}

}  // namespace

int main() {
    fasten::init("svc", "node");

    // "-" sends no ?tenant_id=.
    serve({}, {"-", ""});
    assert(warnings().empty());

    serve([](const SimpleWeb::CaseInsensitiveMultimap&) { return std::string("acme"); },
          {"-", "", "acme", "beta"});
    assert(warnings().empty());

    serve({}, {"-", "", "acme", "beta"});
    auto got = warnings();
    assert(got.size() == 1);
    assert(got[0]["level"] == "warn");
    assert(got[0]["path"] == "/logs/audit");

    fasten::shutdown();
    return 0;
}
