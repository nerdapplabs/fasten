#pragma once
/**
 * fasten_reader_simplehttp.hpp: Simple-Web-Server adapter for fasten_reader.hpp.
 *
 * Requires:
 *   - fasten_reader.hpp (included automatically)
 *   - Simple-Web-Server: https://gitlab.com/eidheim/Simple-Web-Server
 *     Add its directory to your include path; no linking required.
 *
 * CMake:
 *   target_include_directories(mytarget PRIVATE path/to/Simple-Web-Server)
 *   target_link_libraries(mytarget PRIVATE fasten pthread)
 *
 * mount() and start() need an auth function: the routes return audit rows
 * and log payloads. It gets the request headers and returns whether the
 * caller may read. An empty function throws std::invalid_argument.
 *
 * API key auth:
 *   auto t = fasten::reader::simplehttp::start(9000, "/api/v1/logs",
 *       [](const SimpleWeb::CaseInsensitiveMultimap& h) {
 *           auto it = h.find("x-api-key");
 *           return it != h.end() && it->second == api_key_from_my_config();
 *       });
 *   t.detach();
 *
 * No auth, for a port only a trusted network can reach:
 *   auto t = fasten::reader::simplehttp::start(9000, "/api/v1/logs",
 *       fasten::reader::simplehttp::no_auth());
 *   t.detach();
 * Routes mounted with no_auth() write a reader_no_auth_exposed warning to
 * the sys stream and stderr the first time they serve a request on a
 * non-loopback address (the connection's local address). start() binds
 * every address, so start() with no_auth() writes it once the server
 * listens, naming *:port.
 *
 * Tenant isolation on a shared multi-tenant store: return the caller's
 * tenant from your auth ("" answers 401); rows are limited to that tenant:
 *   fasten::reader::simplehttp::mount(server, "/api/v1/logs", auth_fn,
 *       [](const SimpleWeb::CaseInsensitiveMultimap& h) {
 *           return tenant_for_api_key(h);
 *       });
 * Routes mounted without a tenant function serve the tenant ?tenant_id=
 * names on /audit; they write a reader_tenant_unscoped warning the first
 * time they do.
 *
 * On an existing server, next to the app routes:
 *   HttpServer server;
 *   server.config.port = 9000;
 *   // ... register your own routes ...
 *   fasten::reader::simplehttp::mount(server, "/api/v1/logs", auth_fn);
 *   server.start();
 */

#include "fasten_reader.hpp"
#include "server_http.hpp"

#include <atomic>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>

namespace fasten {
namespace reader {
namespace simplehttp {

using HttpServer = SimpleWeb::Server<SimpleWeb::HTTP>;
using AuthFn     = std::function<bool(const SimpleWeb::CaseInsensitiveMultimap&)>;
using TenantFn   = std::function<std::string(const SimpleWeb::CaseInsensitiveMultimap&)>;

namespace detail_ {

// Flatten SimpleWeb's CaseInsensitiveMultimap into fasten::reader::Params.
inline fasten::reader::Params to_params(const SimpleWeb::CaseInsensitiveMultimap& q) {
    fasten::reader::Params p;
    for (auto& kv : q) p[kv.first] = kv.second;
    return p;
}

inline void send(std::shared_ptr<HttpServer::Response> response,
                 const fasten::reader::Response& r)
{
    SimpleWeb::CaseInsensitiveMultimap headers;
    headers.emplace("Content-Type", "application/json");
    response->write(static_cast<SimpleWeb::StatusCode>(r.status), r.body, headers);
}

inline void unauthorized(std::shared_ptr<HttpServer::Response> response) {
    send(response, {401, "{\"error\":\"unauthorized\"}"});
}

// The function no_auth() returns; mount() recognises it by its type.
struct NoAuth {
    bool operator()(const SimpleWeb::CaseInsensitiveMultimap&) const { return true; }
};

// The address `ip` and `port` name ("[ip]:port" for IPv6) and whether it
// is not loopback (127.0.0.0/8, ::1, or either mapped into IPv6).
inline std::pair<std::string, bool> served_on(std::string ip, unsigned short port) {
    if (ip.empty()) return {"", false};
    const bool v6 = ip.find(':') != std::string::npos;
    std::string addr = (v6 ? "[" + ip + "]" : ip) + ":" + std::to_string(port);
    const std::string mapped = "::ffff:";
    if (ip.compare(0, mapped.size(), mapped) == 0 && ip.find('.') != std::string::npos) {
        ip.erase(0, mapped.size());
    }
    const bool loopback = ip == "::1" || ip.compare(0, 4, "127.") == 0;
    return {addr, !loopback};
}

// Writes reader_no_auth_exposed naming `addr`, unless `warned` is set.
inline void warn_no_auth_exposed(std::atomic<bool>& warned, const std::string& addr) {
    if (warned.exchange(true)) return;
    fasten::detail_::drainer_sys_log("warn", "reader_no_auth_exposed", {
        {"addr", addr},
        {"reason", "the routes were mounted with no_auth() and serve a non-loopback "
                   "address; any caller that reaches them reads the audit trail"},
    });
}

// Writes reader_no_auth_exposed the first time it is called with a
// non-loopback address.
inline void warn_no_auth_exposed(std::atomic<bool>& warned, const std::string& ip,
                                 unsigned short port) {
    if (warned.load()) return;
    const auto served = served_on(ip, port);
    if (served.second) warn_no_auth_exposed(warned, served.first);
}

// Writes reader_tenant_unscoped the first time it is called, after an
// unscoped /audit answered 200 from an audit source, with a non-empty
// ?tenant_id=. A failure to write it does not fail the request.
inline void warn_tenant_unscoped(std::atomic<bool>& warned, const fasten::reader::Params& p,
                                 const std::string& path) noexcept {
    try {
        if (warned.load() || fasten::reader::detail_::isolation_enforced() ||
            !fasten::reader::detail_::has_audit_source()) {
            return;
        }
        auto it = p.find("tenant_id");
        if (it == p.end() || it->second.empty() || warned.exchange(true)) return;
        fasten::detail_::drainer_sys_log("warn", "reader_tenant_unscoped", {
            {"path", path},
            {"reason", "the routes were mounted without a tenant function and serve the "
                       "tenant ?tenant_id= names"},
        });
    } catch (...) {
    }
}

} // namespace detail_

// An auth function that lets every request through. Pass it to mount() or
// start() only when the port is reachable from a trusted network alone.
inline AuthFn no_auth() {
    return detail_::NoAuth{};
}

namespace detail_ {

// mount() with the warned flag of its caller, which start() shares with
// the warning it writes once the server listens.
inline void mount(HttpServer& server,
                  const std::string& prefix,
                  AuthFn auth,
                  TenantFn tenant,
                  std::shared_ptr<std::atomic<bool>> warned)
{
    if (!auth) {
        throw std::invalid_argument(
            "fasten::reader::simplehttp: an auth function is required; "
            "pass no_auth() to serve the routes without one");
    }
    // Routes are regexes and `prefix` is not escaped.
    auto route = [&prefix](const std::string& s) {
        return "^" + prefix + s + "$";
    };
    using Unscoped = fasten::reader::Response (*)(const fasten::reader::Params&);
    using Scoped   = fasten::reader::Response (*)(const fasten::reader::Params&,
                                                  const std::string&);
    // One reader_tenant_unscoped warning for the routes of this mount, when
    // they have no tenant function.
    std::shared_ptr<std::atomic<bool>> tenant_warned;
    if (!tenant) tenant_warned = std::make_shared<std::atomic<bool>>(false);
    // A throw must not reach Simple-Web-Server, which sends no response
    // for it.
    auto handler = [auth, tenant, warned, tenant_warned, &prefix](const std::string& name,
                                                                   Unscoped unscoped, Scoped scoped) {
        const std::string path = prefix + name;
        // Only /audit reads ?tenant_id=.
        auto names_tenant = name == "/audit" ? tenant_warned : nullptr;
        return [auth, tenant, warned, names_tenant, unscoped, scoped, path](auto resp, auto req) {
            fasten::reader::Response r;
            try {
                if (warned && !warned->load()) {
                    const auto local = req->local_endpoint();
                    detail_::warn_no_auth_exposed(*warned, local.address().to_string(), local.port());
                }
                if (!auth(req->header)) {
                    return detail_::unauthorized(resp);
                }
                auto params = detail_::to_params(req->parse_query_string());
                r = tenant ? scoped(params, tenant(req->header)) : unscoped(params);
                if (names_tenant && r.status == 200) {
                    detail_::warn_tenant_unscoped(*names_tenant, params, req->path);
                }
            } catch (const std::exception& e) {
                r = fasten::reader::detail_::server_error(path, &e);
            } catch (...) {
                r = fasten::reader::detail_::server_error(path, nullptr);
            }
            detail_::send(resp, r);
        };
    };

    server.resource[route("/sys")]["GET"] =
        handler("/sys", &fasten::reader::handle_sys, &fasten::reader::handle_sys);
    server.resource[route("/api")]["GET"] =
        handler("/api", &fasten::reader::handle_api, &fasten::reader::handle_api);
    server.resource[route("/audit")]["GET"] =
        handler("/audit", &fasten::reader::handle_audit, &fasten::reader::handle_audit);
    server.resource[route("/correlate")]["GET"] =
        handler("/correlate", &fasten::reader::handle_correlate, &fasten::reader::handle_correlate);
    server.resource[route("/search")]["GET"] =
        handler("/search", &fasten::reader::handle_search, &fasten::reader::handle_search);
    server.resource[route("/topology")]["GET"] =
        handler("/topology", &fasten::reader::handle_topology, &fasten::reader::handle_topology);
    server.resource[route("/audit/doctor")]["GET"] =
        handler("/audit/doctor", &fasten::reader::handle_audit_doctor,
                &fasten::reader::handle_audit_doctor);
}

// One warning for the routes of a mount, when they take no_auth().
inline std::shared_ptr<std::atomic<bool>> no_auth_flag(const AuthFn& auth) {
    if (!auth.target<NoAuth>()) return nullptr;
    return std::make_shared<std::atomic<bool>>(false);
}

} // namespace detail_

// Mount /sys, /api, /audit, /audit/doctor, /correlate, /search and
// /topology under `prefix` on an existing server.
// `auth` decides each request; a request it refuses gets 401. It is
// required: an empty function throws std::invalid_argument (see no_auth()).
// With `tenant`, each request is scoped to the tenant it returns.
// A throw from `auth`, `tenant` or a handler answers 500
// {"error":"internal error"} and is logged as reader_query_failed.
// Call this before server.start().
inline void mount(HttpServer& server,
                  const std::string& prefix,
                  AuthFn auth,
                  TenantFn tenant = {})
{
    auto warned = detail_::no_auth_flag(auth);
    detail_::mount(server, prefix, std::move(auth), std::move(tenant), std::move(warned));
}

// Start a dedicated HTTP server on `port` in a new thread, with the
// routes mount() adds. `auth` is required, as in mount(). The server binds
// every address, so with no_auth() it writes the reader_no_auth_exposed
// warning once it listens, naming *:port with the port it got, and not
// again on a request. A server that fails to start writes none.
// Returns the thread; detach() it or join() it.
inline std::thread start(unsigned short     port,
                          const std::string& prefix,
                          AuthFn             auth,
                          TenantFn           tenant = {})
{
    auto srv = std::make_shared<HttpServer>();
    srv->config.port = port;
    auto warned = detail_::no_auth_flag(auth);
    detail_::mount(*srv, prefix, std::move(auth), std::move(tenant), warned);
    return std::thread([srv, warned]() {
        // Simple-Web-Server calls this with the bound port once it listens.
        // It binds [::] or, without IPv6, 0.0.0.0, and does not say which.
        srv->start([warned](unsigned short bound) {
            if (warned) detail_::warn_no_auth_exposed(*warned, "*:" + std::to_string(bound));
        });
    });
}

} // namespace simplehttp
} // namespace reader
} // namespace fasten
