// Routes mounted with no_auth() write one reader_no_auth_exposed warning,
// on the first request they serve on a non-loopback address. start() binds
// every address, so start() with no_auth() writes it once the server
// listens, naming the port it got. Built against
// tests/shim_stubs/simpleweb, which stands in for Simple-Web-Server.
#include "fasten.hpp"
#include "fasten_reader_simplehttp.hpp"

#include <cassert>
#include <memory>
#include <string>
#include <vector>

namespace sh = fasten::reader::simplehttp;

namespace {

std::vector<fasten::Fields> warnings(const std::string& addr) {
    std::vector<fasten::Fields> out;
    for (auto& r : fasten::query_syslog(2000)) {
        if (r["event"] == "reader_no_auth_exposed" && r["addr"] == addr) out.push_back(r);
    }
    return out;
}

void serve(sh::AuthFn auth, const std::string& ip, unsigned short port) {
    sh::HttpServer server;
    sh::mount(server, "/logs", std::move(auth));
    for (const char* route : {"^/logs/sys$", "^/logs/audit$"}) {
        auto req = std::make_shared<sh::HttpServer::Request>();
        req->local.addr.ip = ip;
        req->local.port_ = port;
        server.resource[route]["GET"](std::make_shared<sh::HttpServer::Response>(), req);
    }
}

}  // namespace

int main() {
    fasten::init("svc", "node");

    serve(sh::no_auth(), "10.1.2.3", 9000);
    auto got = warnings("10.1.2.3:9000");
    assert(got.size() == 1);
    assert(got[0]["level"] == "warn");

    serve(sh::no_auth(), "2001:db8::1", 9000);
    assert(warnings("[2001:db8::1]:9000").size() == 1);

    for (const char* ip : {"127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1"}) {
        serve(sh::no_auth(), ip, 9001);
        auto served = sh::detail_::served_on(ip, 9001);
        assert(!served.second);
        assert(warnings(served.first).empty());
    }

    serve([](const SimpleWeb::CaseInsensitiveMultimap&) { return true; }, "10.1.2.4", 9000);
    assert(warnings("10.1.2.4:9000").empty());

    // start() warns once the server listens, and a request on its routes
    // from a non-loopback address does not warn again.
    sh::HttpServer::on_start = [](sh::HttpServer& server) {
        auto req = std::make_shared<sh::HttpServer::Request>();
        req->local.addr.ip = "10.1.2.5";
        req->local.port_ = 9002;
        server.resource["^/logs/sys$"]["GET"](std::make_shared<sh::HttpServer::Response>(), req);
    };
    sh::start(9002, "/logs", sh::no_auth()).join();
    sh::HttpServer::on_start = nullptr;
    assert(warnings("*:9002").size() == 1);
    assert(warnings("10.1.2.5:9002").empty());

    sh::start(9003, "/logs", [](const SimpleWeb::CaseInsensitiveMultimap&) { return true; }).join();
    assert(warnings("*:9003").empty());

    // Port 0 names the port the server got.
    sh::start(0, "/logs", sh::no_auth()).join();
    assert(warnings("*:" + std::to_string(sh::HttpServer::assigned_port)).size() == 1);
    assert(warnings("*:0").empty());

    // A server that fails to bind writes no warning.
    sh::HttpServer::port_in_use = 9004;
    sh::start(9004, "/logs", sh::no_auth()).join();
    sh::HttpServer::port_in_use = 0;
    assert(warnings("*:9004").empty());

    fasten::shutdown();
    return 0;
}
