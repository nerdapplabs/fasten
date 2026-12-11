#pragma once
/**
 * fasten_reader.hpp: framework-independent handlers for the /logs endpoints.
 *
 * Each handler takes the query params as a flat string map and returns
 * {status, JSON body}.
 *
 * Usage pattern (any framework):
 *   fasten::reader::Params p = {{"level","warn"},{"limit","50"}};
 *   auto r = fasten::reader::handle_sys(p);
 *   // r.status == 200, r.body == {"rows":[...]}
 *   // send r.body with Content-Type: application/json
 *
 * For Simple-Web-Server: include fasten_reader_simplehttp.hpp instead.
 * For Crow / Drogon / Pistache / custom server: call handle_* directly.
 *
 * /audit reads the audit store set with set_audit_sink(store.sink()) for a
 * SqliteStore or PostgresStore. For a store of your own, set a query
 * callback, which /audit and /correlate read instead:
 *   fasten::reader::set_audit_query([](auto rid, auto code, auto dom, int lim) {
 *       return my_store.query(rid, code, dom, lim);
 *   });
 *
 * Tenant isolation (shared-store multi-tenant deployments): resolve the
 * caller's tenant from your own auth and call the handlers that take it.
 * Rows are limited to that tenant and ?tenant_id= is ignored; an empty tenant
 * answers 401. enforce_tenant_isolation() makes the handlers without a tenant
 * answer 401 too, so a route that forgets to pass one fails closed.
 *   auto r = fasten::reader::handle_audit(p, tenant_from_my_auth(req));
 * set_scoped_audit_query() passes the tenant to your store query; with only
 * set_audit_query(), rows from other tenants are dropped after the query.
 */

#include "fasten.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <typeinfo>

namespace fasten {
namespace reader {

// Query params, filled in by the HTTP framework.
using Params = std::unordered_map<std::string, std::string>;

struct Response {
    int         status = 200;  // HTTP status code
    std::string body;          // always JSON; Content-Type: application/json
};

// Audit store query used by handle_audit(). An empty filter matches all.
using AuditQueryFn = std::function<
    std::vector<fasten::Row>(
        const std::string& request_id,
        const std::string& code,
        const std::string& domain,
        int                limit)>;

// Same as AuditQueryFn, with the caller's tenant ("" when not scoped).
using ScopedAuditQueryFn = std::function<
    std::vector<fasten::Row>(
        const std::string& request_id,
        const std::string& code,
        const std::string& domain,
        const std::string& tenant_id,
        int                limit)>;

// Set once at startup. Without one, /audit reads the SqliteStore or
// PostgresStore set as the audit sink, and with neither returns no rows and
// a "warning".
inline void set_audit_query(AuditQueryFn fn);
inline void set_scoped_audit_query(ScopedAuditQueryFn fn);

// Make the handlers without a tenant answer 401.
inline void enforce_tenant_isolation(bool on = true);

// Safe to call from several threads once set_audit_query() has run.
// Params (limit defaults to 100, clamped to 1..1000):
//   /sys:   level, request_id, limit
//   /api:   method, path, request_id, limit
//   /audit: request_id, code, domain, limit
// /correlate: request_id (required, else 400), limit (1..1000, default 100;
//   anything else answers 422). The audit, api and sys rows of one request,
//   with counts, totals, truncated and completeness. api and sys come from
//   the in-process rings; totals.audit is null when the audit rows come
//   from a query callback, which cannot count.

inline Response handle_sys      (const Params& p);
inline Response handle_api      (const Params& p);
inline Response handle_audit    (const Params& p);
inline Response handle_correlate(const Params& p);

// Scoped to `tenant`; an empty tenant answers 401.
inline Response handle_sys      (const Params& p, const std::string& tenant);
inline Response handle_api      (const Params& p, const std::string& tenant);
inline Response handle_audit    (const Params& p, const std::string& tenant);
inline Response handle_correlate(const Params& p, const std::string& tenant);

namespace detail_ {

inline AuditQueryFn& audit_query_fn() {
    static AuditQueryFn fn;
    return fn;
}

inline ScopedAuditQueryFn& scoped_audit_query_fn() {
    static ScopedAuditQueryFn fn;
    return fn;
}

inline std::atomic<bool>& isolation_enforced() {
    static std::atomic<bool> on{false};
    return on;
}

inline Response unscoped() {
    return {401, "{\"error\":\"unauthenticated: tenant scope unresolved\"}"};
}

// Stream rows carry tenant_id as a field; a row without it is dropped
// (fail closed).
inline std::vector<fasten::Fields> scope_rows(std::vector<fasten::Fields> rows,
                                              const std::string& tenant) {
    rows.erase(std::remove_if(rows.begin(), rows.end(), [&](const fasten::Fields& r) {
        auto it = r.find("tenant_id");
        return it == r.end() || it->second != tenant;
    }), rows.end());
    return rows;
}

inline std::string param(const Params& p, const std::string& key,
                          const std::string& def = "") {
    auto it = p.find(key);
    return it != p.end() ? it->second : def;
}

inline int param_int(const Params& p, const std::string& key, int def = 100) {
    auto s = param(p, key);
    if (s.empty()) return def;
    try { return std::stoi(s); } catch (...) { return def; }
}

inline int clamp(int v, int lo, int hi) {
    return v < lo ? lo : v > hi ? hi : v;
}

inline std::string json_array(const std::vector<std::string>& items) {
    std::string js = "[";
    for (size_t i = 0; i < items.size(); ++i) {
        if (i) js += ',';
        js += items[i];
    }
    return js + "]";
}

inline std::string fields_array(const std::vector<fasten::Fields>& rows) {
    std::vector<std::string> items;
    for (auto& r : rows) items.push_back(fasten::detail_::fields_to_json(r));
    return json_array(items);
}

inline Response error_response(int status, const std::string& msg) {
    return {status, "{\"error\":" + fasten::detail_::json_str(msg) + "}"};
}

// ?limit= for the routes that refuse a bad one: empty gives `def`, and
// anything but an integer in [1, max] is the message for a 422.
inline bool parse_limit(const Params& p, int def, int max, int& out, std::string& err) {
    const auto s = param(p, "limit");
    if (s.empty()) {
        out = def;
        return true;
    }
    const size_t digits = s[0] == '+' || s[0] == '-' ? 1 : 0;
    if (digits == s.size() || s.find_first_not_of("0123456789", digits) != std::string::npos ||
        s.size() - digits > 18) {
        err = "limit must be an integer";
        return false;
    }
    const long long n = std::stoll(s);
    if (n < 1 || n > max) {
        err = "limit must be between 1 and " + std::to_string(max);
        return false;
    }
    out = static_cast<int>(n);
    return true;
}

// The SqliteStore or PostgresStore set as the audit sink, or null. It must
// outlive the sink, as for set_audit_sink().
inline fasten::detail_::CoreAuditStore* engine_store() {
    auto& g = fasten::detail_::globals();
    std::lock_guard<std::mutex> lk(g.sink_mu);
    auto* cs = g.audit_sink.target<fasten::detail_::CoreAuditStore::CoreSink>();
    return cs ? cs->store : nullptr;
}

inline std::string core_result(int32_t rc, char* out, char* err, const char* call) {
    std::string text = fasten::detail_::take_core_str_(out);
    std::string msg  = fasten::detail_::take_core_str_(err);
    if (rc != 0) throw std::runtime_error(std::string("fasten ") + call + ": " + msg);
    return text;
}

// A query object for fasten_store_read: the non-empty strings, then limit.
inline std::string store_query(const std::vector<std::pair<const char*, std::string>>& text,
                               int limit = 0) {
    std::string js = "{";
    for (auto& kv : text) {
        if (kv.second.empty()) continue;
        if (js.size() > 1) js += ',';
        js += fasten::detail_::json_str(kv.first) + ":" + fasten::detail_::json_str(kv.second);
    }
    if (limit > 0) js += std::string(js.size() > 1 ? "," : "") + "\"limit\":" + std::to_string(limit);
    return js + "}";
}

// The stored rows as JSON objects, each detail with its JSON types.
inline std::vector<std::string> store_read(fasten::detail_::CoreAuditStore& s,
                                           const std::string& query) {
    char* out = nullptr;
    char* err = nullptr;
    const int32_t rc = fasten_store_read(s.handle(), query.c_str(), &out, &err);
    return fasten::detail_::json_array_objects_(core_result(rc, out, err, "store read"));
}

inline uint64_t store_count(fasten::detail_::CoreAuditStore& s, const std::string& query) {
    uint64_t n = 0;
    char* err = nullptr;
    const int32_t rc = fasten_store_read_count(s.handle(), query.c_str(), &n, &err);
    core_result(rc, nullptr, err, "store count");
    return n;
}

// Logs the error's type, not its text, and answers 500: the store's message
// can quote SQL and the database host and user.
inline Response server_error(const char* path, const std::exception& e) {
#if defined(__cpp_rtti) || defined(__GXX_RTTI) || defined(_CPPRTTI)
    const char* type = typeid(e).name();
#else
    (void)e;
    const char* type = "std::exception";
#endif
    fasten::detail_::drainer_sys_log("error", "reader_query_failed",
        {{"path", path}, {"error_type", type}});
    return {500, "{\"error\":\"internal error\"}"};
}

// spec persistent-streams §6: "store" when audit rows have a store,
// "store-degraded" once the queue has dead-lettered a row, else "ring".
// api and sys are always "ring": C++ keeps them in memory only.
inline std::string audit_completeness() {
    if (!audit_query_fn() && !scoped_audit_query_fn() && !engine_store()) return "ring";
    auto qs = fasten::queue_stats();
    return qs && qs->dead_lettered_total > 0 ? "store-degraded" : "store";
}

} // namespace detail_

inline void set_audit_query(AuditQueryFn fn) {
    detail_::audit_query_fn() = std::move(fn);
}

inline void set_scoped_audit_query(ScopedAuditQueryFn fn) {
    detail_::scoped_audit_query_fn() = std::move(fn);
}

inline void enforce_tenant_isolation(bool on) {
    detail_::isolation_enforced() = on;
}

namespace detail_ {

// The ring is scanned past `limit` when scoping, so a busy tenant can't hide
// the caller's rows behind its own.
inline Response sys_rows(const Params& p, const std::string* tenant) {
    auto level = param(p, "level");
    auto rid   = param(p, "request_id");
    auto limit = static_cast<size_t>(clamp(param_int(p, "limit", 100), 1, 1000));
    auto rows  = fasten::query_syslog(tenant ? SIZE_MAX : limit, level, rid);
    if (tenant) {
        rows = scope_rows(std::move(rows), *tenant);
        if (rows.size() > limit) rows.resize(limit);
    }
    return {200, "{\"rows\":" + fields_array(rows) + "}"};
}

inline Response api_rows(const Params& p, const std::string* tenant) {
    auto meth  = param(p, "method");
    auto path  = param(p, "path");
    auto rid   = param(p, "request_id");
    auto limit = static_cast<size_t>(clamp(param_int(p, "limit", 100), 1, 1000));
    auto rows  = fasten::query_api(tenant ? SIZE_MAX : limit, rid, meth, path);
    if (tenant) {
        rows = scope_rows(std::move(rows), *tenant);
        if (rows.size() > limit) rows.resize(limit);
    }
    return {200, "{\"rows\":" + fields_array(rows) + "}"};
}

// Audit rows from the query callback when one is set, else from the
// engine's store. Rows of other tenants are dropped even if a callback
// returned them.
inline Response audit_rows(const Params& p, const std::string* tenant) {
    auto& scoped = scoped_audit_query_fn();
    auto& plain  = audit_query_fn();
    auto* store  = scoped || plain ? nullptr : engine_store();
    if (!scoped && !plain && !store) {
        return {200,
            "{\"rows\":[],"
            "\"warning\":\"call fasten::reader::set_audit_query() or set a SqliteStore or "
            "PostgresStore as the audit sink to enable this endpoint\"}"};
    }
    auto rid   = param(p, "request_id");
    auto code  = param(p, "code");
    auto dom   = param(p, "domain");
    auto limit = clamp(param_int(p, "limit", 100), 1, 1000);
    try {
        if (store) {
            return {200, "{\"rows\":" + json_array(store_read(*store, store_query(
                {{"request_id", rid}, {"code", code}, {"domain", dom},
                 {"tenant_id", tenant ? *tenant : ""}}, limit))) + "}"};
        }
        std::vector<fasten::Row> rows = scoped
            ? scoped(rid, code, dom, tenant ? *tenant : "", limit)
            : plain(rid, code, dom, limit);
        std::vector<std::string> out;
        for (auto& r : rows) {
            if (!tenant || r.tenant_id == *tenant) out.push_back(r.to_json());
        }
        return {200, "{\"rows\":" + json_array(out) + "}"};
    } catch (const std::exception& e) {
        return server_error("/audit", e);
    }
}

// Rows of one stream's ring for `rid`, the caller's only under a scope, and
// how many there are before `limit` cuts them.
inline std::vector<fasten::Fields> ring_rows(bool api, const std::string& rid,
                                             const std::string* tenant, size_t limit,
                                             size_t& total) {
    auto rows = api ? fasten::query_api(SIZE_MAX, rid) : fasten::query_syslog(SIZE_MAX, "", rid);
    if (tenant) rows = scope_rows(std::move(rows), *tenant);
    total = rows.size();
    if (rows.size() > limit) rows.resize(limit);
    return rows;
}

inline std::string bool_json(bool b) { return b ? "true" : "false"; }

// The audit, api and sys rows of one request_id. counts is what the
// response holds and totals what the source holds, so counts < totals
// means it was cut at limit. Under a scope every stream holds the caller's
// rows only, so a known request_id of another tenant reads nothing.
inline Response correlate_rows(const Params& p, const std::string* tenant) {
    const auto rid = param(p, "request_id");
    if (rid.empty()) return error_response(400, "request_id is required");
    int limit = 0;
    std::string err;
    if (!parse_limit(p, 100, 1000, limit, err)) return error_response(422, err);

    std::vector<std::string> audit;
    std::string audit_total = "null";
    auto& scoped = scoped_audit_query_fn();
    auto& plain  = audit_query_fn();
    try {
        if (scoped || plain) {
            auto rows = scoped ? scoped(rid, "", "", tenant ? *tenant : "", limit)
                               : plain(rid, "", "", limit);
            for (auto& r : rows) {
                if (!tenant || r.tenant_id == *tenant) audit.push_back(r.to_json());
            }
        } else if (auto* store = engine_store()) {
            const std::vector<std::pair<const char*, std::string>> f =
                {{"request_id", rid}, {"tenant_id", tenant ? *tenant : ""}};
            audit = store_read(*store, store_query(f, limit));
            audit_total = std::to_string(store_count(*store, store_query(f)));
        }
    } catch (const std::exception& e) {
        return server_error("/correlate", e);
    }

    size_t api_total = 0, sys_total = 0;
    const auto api = ring_rows(true, rid, tenant, static_cast<size_t>(limit), api_total);
    const auto sys = ring_rows(false, rid, tenant, static_cast<size_t>(limit), sys_total);

    const std::string audit_truncated = audit_total == "null"
        ? "null" : bool_json(audit.size() < std::stoull(audit_total));
    std::string js = "{\"request_id\":" + fasten::detail_::json_str(rid);
    js += ",\"audit\":" + json_array(audit);
    js += ",\"api\":" + fields_array(api);
    js += ",\"sys\":" + fields_array(sys);
    js += ",\"counts\":{\"audit\":" + std::to_string(audit.size()) +
          ",\"api\":" + std::to_string(api.size()) +
          ",\"sys\":" + std::to_string(sys.size()) + "}";
    js += ",\"totals\":{\"audit\":" + audit_total +
          ",\"api\":" + std::to_string(api_total) +
          ",\"sys\":" + std::to_string(sys_total) + "}";
    js += ",\"truncated\":{\"audit\":" + audit_truncated +
          ",\"api\":" + bool_json(api.size() < api_total) +
          ",\"sys\":" + bool_json(sys.size() < sys_total) + "}";
    js += ",\"completeness\":{\"audit\":" + fasten::detail_::json_str(audit_completeness()) +
          ",\"api\":\"ring\",\"sys\":\"ring\"}}";
    return {200, js};
}

} // namespace detail_

inline Response handle_sys(const Params& p) {
    if (detail_::isolation_enforced()) return detail_::unscoped();
    return detail_::sys_rows(p, nullptr);
}

inline Response handle_api(const Params& p) {
    if (detail_::isolation_enforced()) return detail_::unscoped();
    return detail_::api_rows(p, nullptr);
}

inline Response handle_audit(const Params& p) {
    if (detail_::isolation_enforced()) return detail_::unscoped();
    return detail_::audit_rows(p, nullptr);
}

inline Response handle_correlate(const Params& p) {
    if (detail_::isolation_enforced()) return detail_::unscoped();
    return detail_::correlate_rows(p, nullptr);
}

inline Response handle_sys(const Params& p, const std::string& tenant) {
    if (tenant.empty()) return detail_::unscoped();
    return detail_::sys_rows(p, &tenant);
}

inline Response handle_api(const Params& p, const std::string& tenant) {
    if (tenant.empty()) return detail_::unscoped();
    return detail_::api_rows(p, &tenant);
}

inline Response handle_audit(const Params& p, const std::string& tenant) {
    if (tenant.empty()) return detail_::unscoped();
    return detail_::audit_rows(p, &tenant);
}

inline Response handle_correlate(const Params& p, const std::string& tenant) {
    if (tenant.empty()) return detail_::unscoped();
    return detail_::correlate_rows(p, &tenant);
}

} // namespace reader
} // namespace fasten
