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
 * The routes read the audit store set with set_audit_sink(store.sink()) for
 * a SqliteStore or PostgresStore, which must outlive the reader server. For
 * a store of your own, set a query callback, which /audit and /correlate
 * read instead; /search, /topology and the doctor still read the sink's
 * store:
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
#include <cstdio>
#include <iterator>
#include <typeinfo>
#ifdef _WIN32
#include <process.h>
#else
#include <unistd.h>
#endif

namespace fasten {
namespace reader {

// Query params, filled in by the HTTP framework.
using Params = std::unordered_map<std::string, std::string>;

struct Response {
    int         status = 200;  // HTTP status code
    std::string body;          // always JSON; Content-Type: application/json
};

// Audit store query used by handle_audit() and handle_correlate(). An
// empty filter matches all.
using AuditQueryFn = std::function<
    std::vector<fasten::Row>(
        const std::string& request_id,
        const std::string& code,
        const std::string& domain,
        int                limit)>;

// Same as AuditQueryFn, with the tenant to read: the caller's, else
// /audit's ?tenant_id= when not scoped, else "".
using ScopedAuditQueryFn = std::function<
    std::vector<fasten::Row>(
        const std::string& request_id,
        const std::string& code,
        const std::string& domain,
        const std::string& tenant_id,
        int                limit)>;

// Set once at startup. Without one, /audit and /correlate read the
// SqliteStore or PostgresStore set as the audit sink, and with neither /audit
// returns no rows and a "warning".
inline void set_audit_query(AuditQueryFn fn);
inline void set_scoped_audit_query(ScopedAuditQueryFn fn);

// Make the handlers without a tenant answer 401.
inline void enforce_tenant_isolation(bool on = true);

// Set the query callbacks and isolation before serving; the handlers are
// then safe to call from several threads.
// Params (limit defaults to 100, clamped to 1..1000):
//   /sys:   level, request_id, limit
//   /api:   method, path, request_id, limit
// /audit: request_id, code, domain, source_node_id, tenant_id, actor,
//   target, since, until (RFC 3339), limit (1..1000, default 100), offset,
//   after (a monotonic_seq cursor, at least 1); a bad limit, offset, after,
//   since or until answers 422. Answers rows, total, limit, offset,
//   next_after (the smallest seq on the page, passed back as after=) and
//   completeness. A query callback takes request_id, code, domain and the
//   tenant only, so the other filters answer 400 there, and total and
//   next_after are null.
// /correlate: request_id (required, else 400), limit (1..1000, default 100;
//   anything else answers 422). The audit, api and sys rows of one request,
//   with counts, totals, truncated and completeness. api and sys come from
//   the in-process rings; totals.audit is null when the audit rows come
//   from a query callback, which cannot count.
// /search: q, since (both required), until, streams (audit, api, sys;
//   default sys), limit (1..200, default 50). Needs Config::search_enabled
//   or FASTEN_SEARCH_ENABLED.
//   Audit matches come from the store set as the audit sink; api and sys
//   have no store in C++, so each gets an entry in "errors".
// /sys?q= answers as /search does for sys; /api refuses q= with a 400.
// /topology: since, until (RFC 3339). Sources from the store set as the
//   audit sink.
// /audit/doctor: audit pipeline health (store, queue, rings, init, and a
//   verify of this node's latest 50 rows by seq in the store set as the
//   audit sink; skipped before init(), which sets the node id).

inline Response handle_sys      (const Params& p);
inline Response handle_api      (const Params& p);
inline Response handle_audit    (const Params& p);
inline Response handle_correlate(const Params& p);
inline Response handle_search   (const Params& p);
inline Response handle_topology (const Params& p);
inline Response handle_audit_doctor(const Params& p);

// Scoped to `tenant`; an empty tenant answers 401.
inline Response handle_sys      (const Params& p, const std::string& tenant);
inline Response handle_api      (const Params& p, const std::string& tenant);
inline Response handle_audit    (const Params& p, const std::string& tenant);
inline Response handle_correlate(const Params& p, const std::string& tenant);
inline Response handle_search   (const Params& p, const std::string& tenant);
inline Response handle_topology (const Params& p, const std::string& tenant);
inline Response handle_audit_doctor(const Params& p, const std::string& tenant);

namespace detail_ {

inline AuditQueryFn& audit_query_fn() {
    return fasten::detail_::globals().reader_audit_query;
}

inline ScopedAuditQueryFn& scoped_audit_query_fn() {
    return fasten::detail_::globals().reader_scoped_audit_query;
}

inline std::atomic<bool>& isolation_enforced() {
    return fasten::detail_::globals().reader_isolation;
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

// ?offset= or ?after=: empty gives 0, and anything but a non-negative
// 64-bit integer is the message for a 422.
inline bool parse_non_neg(const Params& p, const char* name, int64_t& out, std::string& err) {
    const auto s = param(p, name);
    out = 0;
    if (s.empty()) return true;
    const size_t digits = s[0] == '+' || s[0] == '-' ? 1 : 0;
    long long n = 0;
    bool ok = digits < s.size() && s.find_first_not_of("0123456789", digits) == std::string::npos;
    if (ok) {
        try { n = std::stoll(s); } catch (const std::out_of_range&) { ok = false; }
    }
    if (!ok) {
        err = std::string(name) + " must be a non-negative integer";
        return false;
    }
    if (n < 0) {
        err = std::string(name) + " must be non-negative";
        return false;
    }
    out = n;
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

// A fasten-core store call that failed: its return code and name. what()
// holds the store's message, which stays out of logs and responses.
class CoreCallError : public std::runtime_error {
public:
    CoreCallError(int32_t rc, const char* call, const std::string& msg)
        : std::runtime_error(std::string("fasten ") + call + ": " + msg), rc_(rc), call_(call) {}
    int32_t rc() const { return rc_; }
    const char* call() const { return call_; }

private:
    int32_t     rc_;
    const char* call_;
};

const char* const kForeignSink =
    "the audit sink is not a SqliteStore or PostgresStore sink(); reader routes cannot read it";

// True when an audit sink is set that the reader cannot read: one of the
// caller's own, a wrapper around a bundled store's sink(), or one set with
// set_allocating_audit_sink().
inline bool foreign_sink() {
    auto& g = fasten::detail_::globals();
    std::lock_guard<std::mutex> lk(g.sink_mu);
    if (g.audit_allocator) return true;
    return g.audit_sink && !g.audit_sink.target<fasten::detail_::CoreAuditStore::CoreSink>();
}

inline std::string core_result(int32_t rc, char* out, char* err, const char* call) {
    std::string text = fasten::detail_::take_core_str_(out);
    std::string msg  = fasten::detail_::take_core_str_(err);
    if (rc != 0) throw CoreCallError(rc, call, msg);
    return text;
}

// A query object for fasten_store_read: the non-empty strings, then the
// numbers above 0.
inline std::string store_query(const std::vector<std::pair<const char*, std::string>>& text,
                               int limit = 0, int64_t offset = 0, int64_t after_seq = 0) {
    std::string js = "{";
    for (auto& kv : text) {
        if (kv.second.empty()) continue;
        if (js.size() > 1) js += ',';
        js += fasten::detail_::json_str(kv.first) + ":" + fasten::detail_::json_str(kv.second);
    }
    for (const auto& kv : {std::make_pair("limit", static_cast<int64_t>(limit)),
                           std::make_pair("offset", offset),
                           std::make_pair("after_seq", after_seq)}) {
        if (kv.second <= 0) continue;
        if (js.size() > 1) js += ',';
        js += std::string("\"") + kv.first + "\":" + std::to_string(kv.second);
    }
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

// The log fields for an error: its type, and for a failed fasten-core call
// its rc and call name, never its text: a store's message can quote SQL
// and the database host and user. `e` is null for a throw that is not a
// std::exception. The line's request_id is the one in scope.
inline std::vector<std::pair<std::string, std::string>> error_fields(const std::exception* e) {
    std::vector<std::pair<std::string, std::string>> fields;
#if defined(__cpp_rtti) || defined(__GXX_RTTI) || defined(_CPPRTTI)
    fields.push_back({"error_type", e ? typeid(*e).name() : "unknown"});
    if (auto* core = dynamic_cast<const CoreCallError*>(e)) {
        fields.push_back({"rc", std::to_string(core->rc())});
        fields.push_back({"call", core->call()});
    }
#else
    fields.push_back({"error_type", e ? "std::exception" : "unknown"});
#endif
    return fields;
}

// Logs the error (see error_fields()) and answers 500.
inline Response server_error(const std::string& path, const std::exception* e) {
    auto fields = error_fields(e);
    fields.insert(fields.begin(), {"path", path});
    fasten::detail_::drainer_sys_log("error", "reader_query_failed", fields);
    return {500, "{\"error\":\"internal error\"}"};
}

// spec persistent-streams §6: "store" when audit rows are read from a
// store, "store-degraded" once the queue has dead-lettered a row, else
// "ring". api and sys are always "ring": C++ keeps them in memory only.
// /search reads the sink's store only, so a query callback alone is "ring"
// there.
inline std::string audit_completeness(bool callback_counts = true) {
    const bool callback = callback_counts && (audit_query_fn() || scoped_audit_query_fn());
    if (!callback && !engine_store()) return "ring";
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

inline int64_t days_from_civil(int64_t y, int m, int d) {
    y -= m <= 2;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const int64_t yoe = y - era * 400;
    const int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    return era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
}

// An RFC 3339 timestamp ("2026-08-21T10:00:00Z", "...00.5+02:00") in the
// canonical form stored timestamps have (spec persistent-streams §4.3), so
// it compares with them as a string. False for anything else.
inline bool canonical_ts(const std::string& s, std::string& out) {
    const auto num = [&s](size_t at, size_t n, int& v) {
        if (at + n > s.size()) return false;
        v = 0;
        for (size_t i = at; i < at + n; ++i) {
            if (s[i] < '0' || s[i] > '9') return false;
            v = v * 10 + (s[i] - '0');
        }
        return true;
    };
    int y, mo, d, h, mi, sec;
    if (!num(0, 4, y) || s.size() < 19 || s[4] != '-' || !num(5, 2, mo) || s[7] != '-' ||
        !num(8, 2, d) || s[10] != 'T' || !num(11, 2, h) || s[13] != ':' ||
        !num(14, 2, mi) || s[16] != ':' || !num(17, 2, sec)) {
        return false;
    }
    size_t i = 19;
    int64_t us = 0;
    if (i < s.size() && s[i] == '.') {
        const size_t start = ++i;
        while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i;
        if (i == start) return false;
        for (size_t k = 0; k < 6; ++k) us = us * 10 + (start + k < i ? s[start + k] - '0' : 0);
    }
    int64_t offset = 0;
    if (i + 1 == s.size() && s[i] == 'Z') {
    } else if (i + 6 == s.size() && (s[i] == '+' || s[i] == '-') && s[i + 3] == ':') {
        int oh, om;
        if (!num(i + 1, 2, oh) || !num(i + 4, 2, om) || oh > 23 || om > 59) return false;
        offset = (oh * 60 + om) * 60 * (s[i] == '-' ? -1 : 1);
    } else {
        return false;
    }
    static const int month_days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    const bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    if (mo < 1 || mo > 12 || d < 1 || d > month_days[mo - 1] + (mo == 2 && leap) ||
        h > 23 || mi > 59 || sec > 59) {
        return false;
    }
    const int64_t t = days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + sec - offset;
    int64_t days = t / 86400, rem = t % 86400;
    if (rem < 0) {
        rem += 86400;
        --days;
    }
    const int64_t z = days + 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const int64_t doe = z - era * 146097;
    const int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    const int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const int64_t mp = (5 * doy + 2) / 153;
    const int64_t dd = doy - (153 * mp + 2) / 5 + 1;
    const int64_t mm = mp < 10 ? mp + 3 : mp - 9;
    const int64_t yy = yoe + era * 400 + (mm <= 2);
    if (yy < 1 || yy > 9999) return false;
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d.%06dZ",
                  static_cast<int>(yy), static_cast<int>(mm), static_cast<int>(dd),
                  static_cast<int>(rem / 3600), static_cast<int>(rem / 60 % 60),
                  static_cast<int>(rem % 60), static_cast<int>(us));
    out = buf;
    return true;
}

// ?since= or ?until= in canonical form; empty stays empty. False with the
// message for a 422 when it is not RFC 3339.
inline bool parse_window(const Params& p, const char* name, std::string& out, std::string& err) {
    const auto s = param(p, name);
    out.clear();
    if (s.empty() || canonical_ts(s, out)) return true;
    err = std::string(name) + " must be RFC3339 (e.g. 2026-08-21T10:00:00Z)";
    return false;
}

const size_t kMaxQueryLength = 1024;

// Why a q= read is refused, or "" when it may run (spec
// persistent-streams §9): q= is capped in characters, search must be
// enabled, and since= bounds the scan.
inline std::string search_guard(const std::string& q, const std::string& since) {
    // Counted as Go's utf8.RuneCountInString counts: a byte that starts no
    // valid sequence is one character.
    size_t chars = 0;
    for (size_t i = 0; i < q.size(); ++chars) {
        const size_t n = fasten::detail_::utf8_seq_len_(q, i);
        i += n ? n : 1;
    }
    if (chars > kMaxQueryLength) {
        return "q= is capped at " + std::to_string(kMaxQueryLength) + " characters";
    }
    {
        auto& g = fasten::detail_::globals();
        std::lock_guard<std::mutex> lk(g.cfg_mu);
        if (!g.search_enabled) {
            return "search disabled: set Config::search_enabled or FASTEN_SEARCH_ENABLED "
                   "to enable free-text q=";
        }
    }
    if (since.empty()) return "q= search requires a 'since' bound (no unbounded scans)";
    return "";
}

// /sys?q=: free text over sys rows needs a syslog store, which C++ does
// not keep, so a q= that passes its checks reads no rows and says why.
inline Response sys_search(const Params& p) {
    const std::string comp = ",\"completeness\":{\"sys\":\"ring\"}";
    const auto msg = search_guard(param(p, "q"), param(p, "since"));
    if (!msg.empty()) {
        return {200, "{\"rows\":[]" + comp + ",\"error\":" + fasten::detail_::json_str(msg) + "}"};
    }
    std::string dropped;
    for (const char* name : {"level", "request_id", "service_id", "event"}) {
        if (param(p, name).empty()) continue;
        if (!dropped.empty()) dropped += ", ";
        dropped += name;
    }
    if (!dropped.empty()) {
        return error_response(400, "q= is a free-text search and cannot be combined with "
            "structured filters (" + dropped + "). Use one or the other: structured filters "
            "run over the store index; q= runs over the raw payload.");
    }
    int limit = 0;
    std::string err, since, until;
    if (!parse_limit(p, 50, 200, limit, err) || !parse_window(p, "since", since, err) ||
        !parse_window(p, "until", until, err)) {
        return error_response(422, err);
    }
    return {200, "{\"rows\":[]" + comp +
                 ",\"error\":\"search requires sys persistence: configure a syslog store\"}"};
}

// The ring is scanned past `limit` when scoping, so a busy tenant can't hide
// the caller's rows behind its own.
inline Response sys_rows(const Params& p, const std::string* tenant) {
    if (!param(p, "q").empty()) return sys_search(p);
    auto level = param(p, "level");
    auto rid   = param(p, "request_id");
    auto limit = static_cast<size_t>(clamp(param_int(p, "limit", 100), 1, 1000));
    auto rows  = fasten::query_syslog(tenant ? SIZE_MAX : limit, level, rid);
    if (tenant) {
        rows = scope_rows(std::move(rows), *tenant);
        if (rows.size() > limit) rows.resize(limit);
    }
    return {200, "{\"rows\":" + fields_array(rows) + ",\"completeness\":{\"sys\":\"ring\"}}"};
}

inline Response api_rows(const Params& p, const std::string* tenant) {
    if (p.count("q")) {
        return error_response(400, "free-text q= not accepted on /api; use /search?streams=api "
                                   "(or /sys?q= for syslog only)");
    }
    auto meth  = param(p, "method");
    auto path  = param(p, "path");
    auto rid   = param(p, "request_id");
    auto limit = static_cast<size_t>(clamp(param_int(p, "limit", 100), 1, 1000));
    auto rows  = fasten::query_api(tenant ? SIZE_MAX : limit, rid, meth, path);
    if (tenant) {
        rows = scope_rows(std::move(rows), *tenant);
        if (rows.size() > limit) rows.resize(limit);
    }
    return {200, "{\"rows\":" + fields_array(rows) + ",\"completeness\":{\"api\":\"ring\"}}"};
}

// Audit rows from the query callback when one is set, else from the
// engine's store, with Go's filters, paging and body. The tenant read is
// the caller's scope, else ?tenant_id=; rows of other tenants are dropped
// even if a callback returned them. A callback cannot count, skip or page,
// so its total and next_after are null and it refuses the filters it
// cannot take.
// Whether /audit has rows to read: a query function or a fasten store.
inline bool has_audit_source() {
    return scoped_audit_query_fn() || audit_query_fn() || engine_store();
}

inline Response audit_rows(const Params& p, const std::string* tenant) {
    auto& scoped = scoped_audit_query_fn();
    auto& plain  = audit_query_fn();
    auto* store  = scoped || plain ? nullptr : engine_store();
    if (!scoped && !plain && !store) {
        if (foreign_sink()) {
            return {200, "{\"rows\":[],\"warning\":" + fasten::detail_::json_str(kForeignSink) + "}"};
        }
        return {200,
            "{\"rows\":[],"
            "\"warning\":\"call fasten::reader::set_audit_query() or set a SqliteStore or "
            "PostgresStore as the audit sink to enable this endpoint\"}"};
    }
    int limit = 0;
    int64_t offset = 0, after = 0;
    std::string err, since, until;
    if (!parse_limit(p, 100, 1000, limit, err) || !parse_non_neg(p, "offset", offset, err) ||
        !parse_window(p, "since", since, err) || !parse_window(p, "until", until, err) ||
        !parse_non_neg(p, "after", after, err)) {
        return error_response(422, err);
    }
    if (!param(p, "after").empty() && after == 0) {
        return error_response(422, "after must be >= 1 (MonotonicSeq starts at 1; 0 is not a "
                                   "valid cursor)");
    }
    const auto rid  = param(p, "request_id");
    const auto code = param(p, "code");
    const auto dom  = param(p, "domain");
    const auto tid  = tenant ? *tenant : param(p, "tenant_id");
    const auto tail = [&](const std::string& total, const std::string& next_after) {
        return ",\"total\":" + total + ",\"limit\":" + std::to_string(limit) +
               ",\"offset\":" + std::to_string(offset) + ",\"next_after\":" + next_after +
               ",\"completeness\":{\"audit\":" +
               fasten::detail_::json_str(audit_completeness()) + "}}";
    };
    try {
        if (store) {
            const std::vector<std::pair<const char*, std::string>> f = {
                {"request_id", rid}, {"code", code}, {"domain", dom},
                {"source_node_id", param(p, "source_node_id")}, {"tenant_id", tid},
                {"actor", param(p, "actor")}, {"target", param(p, "target")},
                {"since", since}, {"until", until}};
            const auto rows = store_read(*store, store_query(f, limit, offset, after));
            const auto total = store_count(*store, store_query(f));
            std::string next_after = "null";
            if (!rows.empty()) {
                const auto seq = fasten::detail_::json_member_(rows.back(), "monotonic_seq");
                if (!seq.empty()) next_after = seq;
            }
            return {200, "{\"rows\":" + json_array(rows) + tail(std::to_string(total), next_after)};
        }
        std::string refused;
        for (const char* name : {"source_node_id", "actor", "target", "since", "until",
                                 "offset", "after"}) {
            if (param(p, name).empty()) continue;
            if (!refused.empty()) refused += ", ";
            refused += name;
        }
        if (!refused.empty()) {
            return error_response(400, "the audit query callback filters by request_id, code, "
                "domain and tenant_id only; " + refused + " need a SqliteStore or "
                "PostgresStore as the audit sink");
        }
        std::vector<fasten::Row> rows = scoped
            ? scoped(rid, code, dom, tid, limit)
            : plain(rid, code, dom, limit);
        std::vector<std::string> out;
        for (auto& r : rows) {
            if (tid.empty() || r.tenant_id == tid) out.push_back(r.to_json());
        }
        return {200, "{\"rows\":" + json_array(out) + tail("null", "null")};
    } catch (const std::exception& e) {
        return server_error("/audit", &e);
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
        return server_error("/correlate", &e);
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

inline std::string member_text(const std::string& obj, const char* key) {
    auto v = fasten::detail_::json_member_(obj, key);
    return v.empty() || v == "null" ? "" : fasten::detail_::json_value_text_(v);
}

inline std::string match_json(const char* stream, const std::string& rid, const std::string& ts,
                              const std::string& summary, const std::string& row) {
    const auto str_or_null = [](const std::string& v) {
        return v.empty() ? std::string("null") : fasten::detail_::json_str(v);
    };
    return std::string("{\"stream\":\"") + stream + "\",\"request_id\":" + str_or_null(rid) +
           ",\"ts\":" + str_or_null(ts) + ",\"summary\":" + fasten::detail_::json_str(summary) +
           ",\"row\":" + row + "}";
}

// Free-text search (spec persistent-streams §9) over ?streams=, a
// comma-separated subset of audit, api and sys (default sys). C++ keeps
// api and sys rows in memory only, so those streams get an entry in
// "errors" rather than an empty list that would look like no matches.
// Audit rows are searched in the SqliteStore or PostgresStore set as the
// audit sink, under the caller's tenant when scoped.
inline Response search_rows(const Params& p, const std::string* tenant) {
    static const char* const order[] = {"sys", "api", "audit"};
    bool want[3] = {false, false, false};
    const auto streams = param(p, "streams");
    size_t start = 0;
    while (start <= streams.size() && !streams.empty()) {
        size_t end = streams.find(',', start);
        if (end == std::string::npos) end = streams.size();
        auto name = streams.substr(start, end - start);
        name.erase(0, name.find_first_not_of(" \t"));
        name.erase(name.find_last_not_of(" \t") + 1);
        if (!name.empty()) {
            const auto at = std::find(std::begin(order), std::end(order), name);
            if (at == std::end(order)) {
                return error_response(400, "streams=" + fasten::detail_::json_str(streams) +
                    ": unknown stream " + fasten::detail_::json_str(name) +
                    " (valid: audit, api, sys)");
            }
            want[at - std::begin(order)] = true;
        }
        start = end + 1;
    }
    if (!want[0] && !want[1] && !want[2]) want[0] = true;

    const std::string audit_comp = want[2] ? audit_completeness(false) : "";
    std::string completeness = "{", zero = "{";
    for (int k = 0; k < 3; ++k) {
        if (!want[k]) continue;
        if (completeness.size() > 1) {
            completeness += ',';
            zero += ',';
        }
        const std::string key = std::string("\"") + order[k] + "\":";
        completeness += key + fasten::detail_::json_str(k == 2 ? audit_comp : "ring");
        zero += key + "0";
    }
    completeness += "}";
    zero += "}";
    const auto fail = [&](const std::string& msg) -> Response {
        return {200, "{\"matches\":[],\"counts\":" + zero + ",\"completeness\":" + completeness +
                     ",\"error\":" + fasten::detail_::json_str(msg) + "}"};
    };

    const auto q = param(p, "q");
    if (q.empty()) return fail("q= is required");
    const auto msg = search_guard(q, param(p, "since"));
    if (!msg.empty()) return fail(msg);
    if (fasten::detail_::globals().identity().service_id.empty()) return fail("fasten not initialised");
    int limit = 0;
    std::string err, since, until;
    if (!parse_limit(p, 50, 200, limit, err) || !parse_window(p, "since", since, err) ||
        !parse_window(p, "until", until, err)) {
        return error_response(422, err);
    }

    std::vector<std::string> matches;
    std::string counts = "{", errors = "{";
    const auto add = [](std::string& obj, const char* key, const std::string& value) {
        if (obj.size() > 1) obj += ',';
        obj += std::string("\"") + key + "\":" + value;
    };
    if (want[0]) {
        add(counts, "sys", "0");
        add(errors, "sys", "\"requires sys persistence: configure a syslog store\"");
    }
    if (want[1]) {
        add(counts, "api", "0");
        add(errors, "api", "\"requires api persistence: configure an api store\"");
    }
    if (want[2]) {
        auto* store = engine_store();
        if (!store) {
            add(counts, "audit", "0");
            add(errors, "audit", foreign_sink() ? fasten::detail_::json_str(kForeignSink)
                                                : "\"requires a SqliteStore or PostgresStore sink() as the audit sink\"");
        } else {
            std::string query = "{\"q\":" + fasten::detail_::json_str(q) +
                                ",\"since\":" + fasten::detail_::json_str(since) +
                                ",\"limit\":" + std::to_string(limit);
            if (!until.empty()) query += ",\"until\":" + fasten::detail_::json_str(until);
            if (tenant) query += ",\"tenant_id\":" + fasten::detail_::json_str(*tenant);
            query += "}";
            std::vector<std::string> rows;
            try {
                char* out = nullptr;
                char* cerr = nullptr;
                const int32_t rc = fasten_store_search(store->handle(), query.c_str(), &out, &cerr);
                rows = fasten::detail_::json_array_objects_(core_result(rc, out, cerr, "store search"));
            } catch (const std::exception& e) {
                return server_error("/search", &e);
            }
            add(counts, "audit", std::to_string(rows.size()));
            for (auto& row : rows) {
                std::string ts = member_text(row, "timestamp");
                std::string canon;
                if (canonical_ts(ts, canon)) ts = canon;
                matches.push_back(match_json("audit", member_text(row, "request_id"), ts,
                                             member_text(row, "code"), row));
            }
        }
    }
    std::string js = "{\"matches\":" + json_array(matches) + ",\"counts\":" + counts +
                     "},\"completeness\":" + completeness;
    if (errors.size() > 1) js += ",\"errors\":" + errors + "}";
    return {200, js + "}"};
}

// Who writes to the audit store: one entry per (source_node_id,
// service_id, tenant_id) with rows, first_seen and last_seen, and the
// number of distinct nodes, services and tenants. A scoped caller sees its
// own tenant's entries only.
inline Response topology_rows(const Params& p, const std::string* tenant) {
    const auto empty = [](const char* error) -> Response {
        return {200, std::string("{\"sources\":[],\"nodes\":0,\"services\":0,\"tenants\":0,"
                                 "\"error\":\"") + error + "\"}"};
    };
    auto* store = engine_store();
    if (!store) {
        if (foreign_sink()) return empty(kForeignSink);
        if (audit_query_fn() || scoped_audit_query_fn()) {
            return empty("store does not support topology aggregation");
        }
        return empty("audit store not configured");
    }
    std::string err, since, until;
    if (!parse_window(p, "since", since, err) || !parse_window(p, "until", until, err)) {
        return error_response(422, err);
    }
    std::vector<std::string> sources;
    try {
        char* out = nullptr;
        char* cerr = nullptr;
        const int32_t rc = fasten_store_sources(store->handle(), since.c_str(), until.c_str(),
                                                &out, &cerr);
        sources = fasten::detail_::json_array_objects_(core_result(rc, out, cerr, "store sources"));
    } catch (const std::exception& e) {
        return server_error("/topology", &e);
    }
    if (tenant) {
        sources.erase(std::remove_if(sources.begin(), sources.end(), [&](const std::string& s) {
            return member_text(s, "tenant_id") != *tenant;
        }), sources.end());
    }
    std::vector<std::string> nodes, services, tenants;
    const auto note = [](std::vector<std::string>& seen, std::string v) {
        if (std::find(seen.begin(), seen.end(), v) == seen.end()) seen.push_back(std::move(v));
    };
    for (auto& s : sources) {
        note(nodes, member_text(s, "source_node_id"));
        note(services, member_text(s, "service_id"));
        auto t = member_text(s, "tenant_id");
        if (!t.empty()) note(tenants, std::move(t));
    }
    return {200, "{\"sources\":" + json_array(sources) +
                 ",\"nodes\":" + std::to_string(nodes.size()) +
                 ",\"services\":" + std::to_string(services.size()) +
                 ",\"tenants\":" + std::to_string(tenants.size()) + "}"};
}

// Logs a failed doctor check (see error_fields()) and returns the fixed
// text the response carries in its place.
inline std::string doctor_error(const char* check, const std::exception& e) {
    auto fields = error_fields(&e);
    fields.insert(fields.begin(), {"check", check});
    fasten::detail_::drainer_sys_log("error", "doctor_check_failed", fields);
    return std::string(check) + " check failed; see the service log";
}

inline std::string queue_stats_json(const fasten::QueueStats& q) {
    const auto n = [](std::size_t v) { return std::to_string(v); };
    return "{\"depth\":" + n(q.depth) + ",\"capacity\":" + n(q.capacity) +
           ",\"high_water\":" + n(q.high_water) + ",\"drained_total\":" + n(q.drained_total) +
           ",\"retry_count_active\":" + n(q.retry_count_active) +
           ",\"in_backoff_seconds\":" + std::to_string(q.in_backoff_seconds) +
           ",\"last_error\":" + fasten::detail_::json_str(q.last_error) +
           ",\"dead_lettered_total\":" + n(q.dead_lettered_total) +
           ",\"dead_letter_depth\":" + n(q.dead_letter_depth) +
           ",\"capacity_semantics\":" + fasten::detail_::json_str(q.capacity_semantics) +
           ",\"lost_total\":" + n(q.lost_total) + ",\"unstored_total\":" + n(q.unstored_total) +
           ",\"events_dropped\":" + n(q.events_dropped) + "}";
}

inline long worker_pid() {
#ifdef _WIN32
    return static_cast<long>(_getpid());
#else
    return static_cast<long>(getpid());
#endif
}

// Audit pipeline health: the store (reachable, row count), the queue, the
// rings, init settings, and a verify of this node's latest 50 rows by seq. A
// scoped caller gets its own row count, no host tenant_id, and a chain
// verdict without the row a break is on. Store errors go to the service
// log, not the response.
inline Response doctor(const std::string* tenant) {
    using fasten::detail_::json_str;
    auto* store = engine_store();
    const bool callback = audit_query_fn() || scoped_audit_query_fn();
    const auto id = fasten::detail_::globals().identity();

    const bool foreign = !store && foreign_sink();
    std::string kind = "null", rows = "null", last_error = "null", reachable = "false", why;
    if (store) {
        kind = json_str(store->kind());
        try {
            rows = std::to_string(store_count(*store, store_query({{"tenant_id", tenant ? *tenant : ""}})));
            reachable = "true";
        } catch (const std::exception& e) {
            last_error = json_str(doctor_error("store", e));
        }
    } else if (callback) {
        kind = "\"audit_query\"";
        reachable = "null";
        why = "an audit query callback cannot be probed";
    } else if (foreign) {
        reachable = "null";
        why = kForeignSink;
    }

    std::string chain = "{\"verified\":null,\"breaks\":null,\"last_verified_at\":null}";
    if (foreign) {
        chain = "{\"verified\":null,\"breaks\":null,\"last_verified_at\":null,\"reason\":" +
                json_str(kForeignSink) + "}";
    }
    if (store && id.node_id.empty()) {
        chain = "{\"verified\":null,\"breaks\":null,\"last_verified_at\":null,"
                "\"reason\":\"no node id to check\"}";
    } else if (store) {
        try {
            // By seq: a timestamp-ordered sample skips seqs after a clock
            // step back and reads as a break.
            char* out = nullptr;
            char* err = nullptr;
            const int32_t rc = fasten_store_chain_tail(store->handle(), id.node_id.c_str(), 50, &out, &err);
            const std::string sample = core_result(rc, out, err, "store chain_tail");
            if (!fasten::detail_::json_array_objects_(sample).empty()) {
                const auto res = fasten::verify_chain_json(sample);
                std::string first = res.ok || res.first_break_at < 0 ? "null" : std::to_string(res.first_break_at);
                std::string reason = json_str(res.reason);
                // The sample is this node's chain, which can hold other
                // tenants' rows. Filtering it by tenant would break its
                // prev_hash links, so a scoped caller gets the verdict only.
                if (tenant && !res.ok) {
                    first = "null";
                    reason = "\"chain break in this node's recent rows\"";
                }
                chain = std::string("{\"verified\":") + bool_json(res.ok) +
                        ",\"breaks\":" + (res.ok ? "0" : "1") +
                        ",\"first_break_at\":" + first + ",\"reason\":" + reason +
                        ",\"last_verified_at\":" + json_str(fasten::detail_::now_iso8601()) + "}";
            }
        } catch (const std::exception& e) {
            chain = "{\"verified\":null,\"breaks\":null,\"last_verified_at\":null,"
                    "\"error\":\"query failed\",\"reason\":" + json_str(doctor_error("chain", e)) + "}";
        }
    }

    auto qs = fasten::queue_stats();
    auto& g = fasten::detail_::globals();
    const bool active = !id.service_id.empty();
    std::string js = "{\"store\":{\"kind\":" + kind + ",\"reachable\":" + reachable +
                     ",\"rows\":" + rows + ",\"last_insert_at\":null,\"last_error\":" + last_error +
                     (why.empty() ? "" : ",\"reason\":" + json_str(why)) + "}";
    js += ",\"queue\":" + (qs ? queue_stats_json(*qs) : std::string("null"));
    js += ",\"transport\":{\"stdout_active\":" + bool_json(active) +
          ",\"syslog_ring_depth\":" + std::to_string(active ? g.syslog_ring.size() : 0) +
          ",\"api_ring_depth\":" + std::to_string(active ? g.api_ring.size() : 0) + "}";
    js += ",\"redactor\":{\"active\":" + bool_json(active) + "}";
    js += ",\"init\":{\"service_id\":" + json_str(id.service_id) +
          ",\"node_id\":" + json_str(id.node_id) +
          ",\"tenant_id\":" + (tenant ? std::string("null") : json_str(id.tenant_id)) +
          ",\"failure_strategy\":" + json_str(g.strategy()) +
          ",\"worker_pid\":" + std::to_string(worker_pid()) + "}";
    js += ",\"chain\":" + chain + "}";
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

inline Response handle_search(const Params& p) {
    if (detail_::isolation_enforced()) return detail_::unscoped();
    return detail_::search_rows(p, nullptr);
}

inline Response handle_topology(const Params& p) {
    if (detail_::isolation_enforced()) return detail_::unscoped();
    return detail_::topology_rows(p, nullptr);
}

inline Response handle_audit_doctor(const Params&) {
    if (detail_::isolation_enforced()) return detail_::unscoped();
    return detail_::doctor(nullptr);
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

inline Response handle_search(const Params& p, const std::string& tenant) {
    if (tenant.empty()) return detail_::unscoped();
    return detail_::search_rows(p, &tenant);
}

inline Response handle_topology(const Params& p, const std::string& tenant) {
    if (tenant.empty()) return detail_::unscoped();
    return detail_::topology_rows(p, &tenant);
}

inline Response handle_audit_doctor(const Params&, const std::string& tenant) {
    if (tenant.empty()) return detail_::unscoped();
    return detail_::doctor(&tenant);
}

} // namespace reader
} // namespace fasten
