#pragma once
/**
 * fasten.hpp: C++14 audit and correlation SDK.
 * Header-only; redaction, the code catalog and the audit queue live in
 * libfasten_core, so link with -lfasten_core.
 *
 * Usage:
 *   fasten::register_codes("node", {
 *       {"CONN_UP", {
 *           "CONN_UP", "node", "connector", "connected",
 *           fasten::Sev::Info, "Connection established", "my-service"
 *       }},
 *   });
 *   fasten::init({"my-service", "edge-01"});
 *
 *   // emit() and log calls inside this scope use this request_id.
 *   fasten::RequestScope scope("req-a1b2c3");
 *
 *   fasten::emit("CONN_UP",
 *       fasten::target("modbus://192.168.1.10"),
 *       fasten::detail({{"host", "192.168.1.10"}, {"port", "502"}}));
 *
 *   fasten::log::info("poll_started", {{"interval_ms", "1000"}});
 *
 * Env vars: FASTEN_SERVICE_ID, FASTEN_NODE_ID, FASTEN_TENANT_ID
 */

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <deque>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <tuple>
#include <atomic>
#include <condition_variable>
#include <queue>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

// libfasten_core C ABI, declared here so no extra header is needed.
extern "C" {
    // Functions returning int32_t return 0 on success.
    int32_t fasten_redact(
        const char* in_json, char** out_json, char** out_err);
    int32_t fasten_redact_opts(
        const char* in_json, const char* options_json,
        char** out_json, char** out_err);
    int32_t fasten_register_codes(
        const char* domain, const char* codes_json, char** out_err);
    int32_t fasten_catalog_validate(
        const char* domain, const char* codes_json,
        char** out_normalized_json, char** out_err);
    int32_t fasten_mint_id(
        const char* kind, const char* service_id, char** out_id, char** out_err);
    int32_t fasten_row_build(
        const char* input_json, char** out_row_json, char** out_err);
    int32_t fasten_meta_of(
        const char* code, char** out_json, char** out_err);
    void fasten_registry_clear(void);
    void fasten_store_free_str(char* s);

    // Opaque store and queue drainer handle.
    typedef int32_t (*FastenInsertCallbackFn)(const char* row_json, void* userdata);
    struct FastenStore;
    struct FastenStore* fasten_store_from_callback(
        FastenInsertCallbackFn fn, void* userdata, char** out_err);
    void fasten_store_close(struct FastenStore* store);
    typedef void (*FastenSysLogFn)(const char* event_json, void* userdata);
    typedef void (*FastenStoredRowFn)(const char* row_json, void* userdata);
    int32_t fasten_drainer_start(
        struct FastenStore* store, const char* config_json,
        FastenSysLogFn sys_log, void* sys_log_userdata,
        FastenStoredRowFn on_stored, void* on_stored_userdata, char** out_err);
    int32_t fasten_drainer_enqueue(
        struct FastenStore* store, const char* row_json, char** out_err);
    int32_t fasten_drainer_flush(
        struct FastenStore* store, uint64_t timeout_ms,
        int* out_fully_drained, char** out_err);
    int32_t fasten_drainer_stats_json(
        struct FastenStore* store, char** out_json, char** out_err);
    void fasten_drainer_close(struct FastenStore* store);
    int32_t fasten_store_connect(
        const char* backend, const char* connstr, const char* table,
        const char* options_json, struct FastenStore** out_store, char** out_err);
    int32_t fasten_store_insert_returning(
        struct FastenStore* store, const char* row_json, char** out_row_json, char** out_err);
    int32_t fasten_store_list_redaction_candidates(
        struct FastenStore* store, const char* before_iso8601, const char* codes_json,
        char** out_json, uint64_t* out_skipped, char** out_err);
    int32_t fasten_store_redact_rows(
        struct FastenStore* store, const char* ids_json, char** out_ids_json, char** out_err);
}

namespace fasten {

// Domain is any string the application chooses, e.g. "node" or "billing".
using Domain = std::string;

// ── FASTEN GENERATED ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
enum class Sev       { Debug, Info, Warn, Error, Critical };
enum class Retention { Short, Medium, Long };

inline std::string to_string(Sev s) {
    switch (s) {
        case Sev::Debug: return "debug";
        case Sev::Info: return "info";
        case Sev::Warn: return "warn";
        case Sev::Error: return "error";
        case Sev::Critical: return "critical";
    }
    return "info";
}
inline std::string to_string(Retention r) {
    switch (r) {
        case Retention::Short: return "short";
        case Retention::Medium: return "medium";
        case Retention::Long: return "long";
    }
    return "medium";
}

// WHO anchor wire values.
struct ActorKind {
    static constexpr const char* user = "user";  // Human user (browser, mobile, CLI on behalf of a user)
    static constexpr const char* service = "service";  // Internal service or daemon
    static constexpr const char* schedule = "schedule";  // Cron job or task scheduler
    static constexpr const char* agent = "agent";  // AI agent
};

// HOW anchor — set by transport shims. Use Method::sdk for direct calls.
struct Method {
    static constexpr const char* http = "http";  // HTTP/HTTPS request (REST, GraphQL, gRPC-web, webhook)
    static constexpr const char* mqtt = "mqtt";  // MQTT message (IoT telemetry, device command)
    static constexpr const char* cli = "cli";  // CLI command typed by a human
    static constexpr const char* scheduler = "scheduler";  // Automated cron or task scheduler
    static constexpr const char* ui = "ui";  // Web or desktop UI action, human-initiated
    static constexpr const char* agent_tool = "agent_tool";  // AI agent tool call
    static constexpr const char* sdk = "sdk";  // Direct SDK call, no transport shim active. Default.
};

constexpr const char* kRedactReplacement = "***";
// ── END FASTEN GENERATED ──────────────────────────────────────────────────

constexpr const char* kAuditRowRedacted = "AUDIT_ROW_REDACTED";

// The size cap on a detail or log line's fields when FASTEN_MAX_DETAIL_BYTES
// is unset. At 64 KiB, 2000 ring slots stay under 128 MiB.
constexpr uint64_t kMaxDetailBytesDefault = 64 * 1024;

using Fields = std::unordered_map<std::string, std::string>;

struct Meta {
    // Optional; register_codes() fills it from the key. If set, it must
    // match the key.
    std::string id;
    Domain      domain;
    std::string category;
    std::string action;
    Sev         severity        = Sev::Info;
    std::string description;
    std::string emitter;
    Retention   retention_class = Retention::Medium;
    bool        high_volume     = false;
    bool        pii_in_detail   = false;
    // With pii_in_detail, only these detail keys are kept; their values
    // still go through the normal redactor.
    std::vector<std::string> detail_passthrough_keys;
};

struct Row {
    std::string wire_version     = "1";  // wire schema version; readers tolerate higher values
    std::string id;                  // evt-<20 hex chars>
    std::string origin_id;           // dedup key for replication
    int64_t     monotonic_seq   = 0;
    std::string timestamp;           // ISO-8601 UTC with ms
    std::string code;
    std::string action;
    std::string severity;
    std::string service_id;
    std::string source_node_id;
    std::string tenant_id;           // empty = null on wire
    std::string actor           = "system";
    std::string actor_kind      = "service";
    std::string target;
    std::string category;
    std::string domain;
    std::string method          = "sdk";
    std::string request_id;
    Fields      detail;
    bool        pii_in_detail   = false;
    std::string shipped_at;          // empty = not shipped

    std::string to_json() const;
    std::string to_cloud_event_json() const;
};

struct AuditCatalogError : std::runtime_error {
    explicit AuditCatalogError(const std::string& msg)
        : std::runtime_error("fasten: " + msg) {}
};

struct InitError : std::runtime_error {
    explicit InitError(const std::string& msg)
        : std::runtime_error("fasten: " + msg) {}
};

// FastenErrorCode values from fasten-core/src/error.rs that this header
// tests; spec/codegen.py checks them against that enum.
static constexpr int32_t kErrBadTable = 2;
static constexpr int32_t kErrBadJson = 3;
static constexpr int32_t kErrNullArg = 4;
static constexpr int32_t kErrRowRejected = 11;
static constexpr int32_t kErrUnknown = 99;

namespace detail_ {

inline std::string env_or(const char* key, const char* fallback = "") {
    const char* v = std::getenv(key);
    return (v && *v) ? v : fallback;
}

inline std::string sev_str(Sev s) { return fasten::to_string(s); }

// Length of the valid UTF-8 sequence starting at s[i], or 0 if the bytes
// there are not one (overlong forms and surrogates included).
inline size_t utf8_seq_len_(const std::string& s, size_t i) {
    const auto b = [&s](size_t k) { return static_cast<unsigned char>(s[k]); };
    const unsigned char c = b(i);
    size_t n;
    unsigned char lo = 0x80, hi = 0xBF;
    if      (c >= 0xC2 && c <= 0xDF) n = 2;
    else if (c == 0xE0)              { n = 3; lo = 0xA0; }
    else if (c == 0xED)              { n = 3; hi = 0x9F; }
    else if (c >= 0xE1 && c <= 0xEF) n = 3;
    else if (c == 0xF0)              { n = 4; lo = 0x90; }
    else if (c == 0xF4)              { n = 4; hi = 0x8F; }
    else if (c >= 0xF1 && c <= 0xF3) n = 4;
    else return 0;
    if (i + n > s.size()) return 0;
    if (b(i + 1) < lo || b(i + 1) > hi) return 0;
    for (size_t k = 2; k < n; ++k) {
        if (b(i + k) < 0x80 || b(i + k) > 0xBF) return 0;
    }
    return n;
}

// JSON-escape a string value (including control chars below 0x20). Bytes
// that are not valid UTF-8 become U+FFFD, so the result is always valid JSON.
inline std::string json_str(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 2);
    out += '"';
    for (size_t i = 0; i < s.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c >= 0x80) {
            const size_t n = utf8_seq_len_(s, i);
            if (n == 0) {
                out += "\xEF\xBF\xBD";
            } else {
                out.append(s, i, n);
                i += n - 1;
            }
            continue;
        }
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    out += '"';
    return out;
}

// Fields as a JSON object with sorted keys. Fields holds only strings, but
// keys other SDKs write as JSON scalars are written the same way:
// `_pii_in_detail` (a boolean); in the detail of an AUDIT_ROW_REDACTED row
// (`code`), `redacted_seq` (a number, spec §7.2) when it is a canonical JSON
// integer (no leading zero, fits int64); and the booleans and byte counts of
// fasten-core's truncation and unredactable markers, in a detail that is one.
// Anything else stays a string, so the line is always valid JSON, and the
// redactor's value-shape checks, which only look at strings, see every other
// value.
inline bool is_canonical_uint_(const std::string& val) {
    return !val.empty() && val.size() <= 18 &&
        (val == "0" || val[0] != '0') &&
        std::all_of(val.begin(), val.end(), [](char c) { return c >= '0' && c <= '9'; });
}

inline bool is_redacted_seq_number_(const std::string& key, const std::string& val,
                                    const std::string& code) {
    return key == "redacted_seq" && code == kAuditRowRedacted && is_canonical_uint_(val);
}

// Whether `f` holds fasten-core's truncation or unredactable marker.
inline bool is_core_marker_(const Fields& f) {
    const auto has = [&f](const char* k, const char* v) {
        auto it = f.find(k);
        return it != f.end() && (!v || it->second == v);
    };
    const auto uint = [&f](const char* k) {
        auto it = f.find(k);
        return it != f.end() && is_canonical_uint_(it->second);
    };
    if (!has("_summary", nullptr)) return false;
    return (has("_truncated", "true") && uint("_truncated_bytes") && uint("_max_detail_bytes")) ||
           has("_redact_failed", "true");
}

inline std::string field_json_value_(const std::string& key, const std::string& val,
                                     const std::string& code = "", bool marker = false) {
    if (key == "_pii_in_detail") return val == "true" ? "true" : "false";
    if (is_redacted_seq_number_(key, val, code)) return val;
    if (marker) {
        if ((key == "_truncated" || key == "_redact_failed") && val == "true") return val;
        if ((key == "_truncated_bytes" || key == "_max_detail_bytes") && is_canonical_uint_(val)) {
            return val;
        }
    }
    return json_str(val);
}

inline std::string fields_to_json(const Fields& f, const std::string& code = "") {
    std::vector<std::pair<std::string, std::string>> pairs(f.begin(), f.end());
    std::sort(pairs.begin(), pairs.end());
    const bool marker = is_core_marker_(f);
    std::string out = "{";
    bool first = true;
    for (auto& kv : pairs) {
        if (!first) out += ',';
        out += json_str(kv.first) + ':' + field_json_value_(kv.first, kv.second, code, marker);
        first = false;
    }
    out += '}';
    return out;
}

// Canonical UTC timestamp (spec §4.3): six fractional digits and Z, e.g.
// 2026-08-21T10:00:00.500000Z. Thread-safe (gmtime_r / gmtime_s).
inline std::string iso8601(std::chrono::system_clock::time_point tp) {
    using namespace std::chrono;
    auto us  = duration_cast<microseconds>(tp.time_since_epoch()) % 1000000;
    if (us.count() < 0) us += seconds(1);
    auto t   = system_clock::to_time_t(time_point_cast<seconds>(tp - us));
    struct tm tmb {};
#ifdef _WIN32
    gmtime_s(&tmb, &t);
#else
    gmtime_r(&t, &tmb);
#endif
    char buf[64];
    std::snprintf(buf, sizeof(buf),
        "%04d-%02d-%02dT%02d:%02d:%02d.%06lldZ",
        tmb.tm_year + 1900, tmb.tm_mon + 1, tmb.tm_mday,
        tmb.tm_hour, tmb.tm_min, tmb.tm_sec,
        static_cast<long long>(us.count()));
    return buf;
}

inline std::string now_iso8601() { return iso8601(std::chrono::system_clock::now()); }

// The string a libfasten_core call returned, freed.
inline std::string take_core_str_(char* s) {
    if (!s) return "";
    std::string out(s);
    fasten_store_free_str(s);
    return out;
}

// An id from fasten_mint_id: kind "event" gives "evt-" and 20 hex digits,
// a sentinel kind ("boot", "sched", "bg", "lib", "orphan") gives
// "<kind>-<svc>-<12 hex>". Throws when the random source fails, so a caller
// never goes on without its id.
inline std::string mint_core_id_(const char* kind, const std::string& svc = "") {
    char* id = nullptr;
    char* err = nullptr;
    const int32_t rc = fasten_mint_id(kind, svc.c_str(), &id, &err);
    const std::string out = take_core_str_(id);
    const std::string msg = take_core_str_(err);
    if (rc != 0 || out.empty()) {
        throw std::runtime_error("fasten: mint_id: " + (msg.empty() ? "failed" : msg));
    }
    return out;
}

// Redaction settings from init(). The redaction itself runs in libfasten_core.
struct RedactConfig {
    std::vector<std::string> extra_keys;
    std::string              replacement { fasten::kRedactReplacement };
    bool                     check_numbers = false;
    uint64_t                 max_bytes = kMaxDetailBytesDefault;
};

// FASTEN_MAX_DETAIL_BYTES, read as Go and Python read it: a missing,
// malformed, non-positive or past-int64 value gives the default, so there is
// always a cap and a bad value never fails an emit or a log line.
inline uint64_t max_detail_bytes_from_env_() {
    std::string v = env_or("FASTEN_MAX_DETAIL_BYTES", "");
    const size_t a = v.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return kMaxDetailBytesDefault;
    v = v.substr(a, v.find_last_not_of(" \t\r\n") - a + 1);
    size_t i = (v[0] == '+' || v[0] == '-') ? 1 : 0;
    if (i == v.size() || v[0] == '-') return kMaxDetailBytesDefault;
    uint64_t n = 0;
    const uint64_t limit = static_cast<uint64_t>(INT64_MAX);
    for (; i < v.size(); ++i) {
        if (v[i] < '0' || v[i] > '9') return kMaxDetailBytesDefault;
        const uint64_t d = static_cast<uint64_t>(v[i] - '0');
        if (n > (limit - d) / 10) return kMaxDetailBytesDefault;
        n = n * 10 + d;
    }
    return n > 0 ? n : kMaxDetailBytesDefault;
}

// fasten_redact_opts options for `cfg`. Input core cannot redact becomes the
// unredactable marker instead of an error. `detail` applies an audit row
// detail's depth limit.
inline std::string redact_options_json_(const RedactConfig& cfg, bool detail) {
    std::string o = "{\"replacement\":" + json_str(
        cfg.replacement.empty() ? std::string(fasten::kRedactReplacement) : cfg.replacement);
    o += ",\"extra_keys\":[";
    for (size_t i = 0; i < cfg.extra_keys.size(); ++i) {
        if (i) o += ',';
        o += json_str(cfg.extra_keys[i]);
    }
    o += "],\"check_numbers\":";
    o += cfg.check_numbers ? "true" : "false";
    o += ",\"max_bytes\":" + std::to_string(cfg.max_bytes);
    o += ",\"unredactable_marker\":true";
    if (detail) o += ",\"detail\":true";
    return o + "}";
}

// Minimal JSON readers for the flat objects libfasten_core returns. They
// look keys up by text search and are not general JSON parsers.

// Appends the character a JSON escape stands for. pos is on the character
// after the backslash and is left on the escape's last character. A "u"
// escape with four hex digits, or a surrogate pair of them, is written as UTF-8.
inline void json_unescape_(const std::string& j, size_t& pos, std::string& out) {
    auto hex4 = [&j](size_t at, unsigned& cp) {
        if (at + 4 > j.size()) return false;
        cp = 0;
        for (size_t k = at; k < at + 4; ++k) {
            char c = j[k];
            cp <<= 4;
            if      (c >= '0' && c <= '9') cp |= static_cast<unsigned>(c - '0');
            else if (c >= 'a' && c <= 'f') cp |= static_cast<unsigned>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') cp |= static_cast<unsigned>(c - 'A' + 10);
            else return false;
        }
        return true;
    };
    switch (j[pos]) {
        case 'n': out += '\n'; return;
        case 'r': out += '\r'; return;
        case 't': out += '\t'; return;
        case 'b': out += '\b'; return;
        case 'f': out += '\f'; return;
        case 'u': break;
        default:  out += j[pos]; return;  // " \\ / and anything else
    }
    unsigned cp = 0;
    if (!hex4(pos + 1, cp)) { out += 'u'; return; }
    pos += 4;
    unsigned lo = 0;
    if (cp >= 0xD800 && cp < 0xDC00 && pos + 6 < j.size() &&
        j[pos + 1] == '\\' && j[pos + 2] == 'u' && hex4(pos + 3, lo) &&
        lo >= 0xDC00 && lo < 0xE000) {
        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
        pos += 6;
    }
    if (cp < 0x80) {
        out += static_cast<char>(cp);
    } else if (cp < 0x800) {
        out += static_cast<char>(0xC0 | (cp >> 6));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
        out += static_cast<char>(0xE0 | (cp >> 12));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    } else {
        out += static_cast<char>(0xF0 | (cp >> 18));
        out += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
        out += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        out += static_cast<char>(0x80 | (cp & 0x3F));
    }
}

// Read a string body starting just after its opening quote, unescaping it
// with json_unescape_. Leaves `i` on the closing quote.
inline std::string read_json_str(const std::string& j, size_t& i) {
    std::string val;
    while (i < j.size() && j[i] != '"') {
        if (j[i] == '\\' && i + 1 < j.size()) {
            ++i;
            json_unescape_(j, i, val);
        } else { val += j[i]; }
        ++i;
    }
    return val;
}

inline std::string json_extract_str_(const std::string& j, const std::string& k) {
    std::string needle = "\"" + k + "\":\"";
    auto pos = j.find(needle);
    if (pos == std::string::npos) return "";
    pos += needle.size();
    return read_json_str(j, pos);
}

// Parse a flat JSON object with string or boolean values into Fields,
// e.g. fasten_redact output {"key":"val","_pii_in_detail":true}.
inline Fields parse_flat_json_fields(const std::string& json) {
    Fields out;
    if (json.size() < 2) return out;
    size_t i = 0;
    while (i < json.size() && json[i] != '{') ++i;
    if (i >= json.size()) return out;
    ++i;
    while (i < json.size()) {
        while (i < json.size() &&
               (json[i] == ' ' || json[i] == '\n' || json[i] == '\r' ||
                json[i] == '\t' || json[i] == ',')) ++i;
        if (i >= json.size() || json[i] == '}') break;
        if (json[i] != '"') break;
        ++i;
        std::string key = read_json_str(json, i);
        if (i < json.size()) ++i; // skip closing '"'
        while (i < json.size() && (json[i] == ' ' || json[i] == ':')) ++i;
        std::string val;
        if (i < json.size() && json[i] == '"') {
            ++i;
            val = read_json_str(json, i);
            if (i < json.size()) ++i; // skip closing '"'
        } else if (i + 4 <= json.size() && json.substr(i, 4) == "true") {
            val = "true"; i += 4;
        } else if (i + 5 <= json.size() && json.substr(i, 5) == "false") {
            val = "false"; i += 5;
        } else if (i < json.size() && (json[i] == '-' || (json[i] >= '0' && json[i] <= '9'))) {
            // A number keeps its text, so redacted_seq survives a redact pass.
            while (i < json.size() && json[i] != ',' && json[i] != '}' &&
                   json[i] != ' ' && json[i] != '\n') val += json[i++];
        } else {
            while (i < json.size() && json[i] != ',' && json[i] != '}') ++i;
            continue;
        }
        if (!key.empty()) out[key] = val;
    }
    return out;
}

// Splits a JSON object into its keys and the JSON text of each value, so
// numbers, booleans, null and arrays keep their type.
inline std::vector<std::pair<std::string, std::string>>
split_json_object_(const std::string& json) {
    std::vector<std::pair<std::string, std::string>> out;
    const auto ws = [&json](size_t& i) {
        while (i < json.size() && (json[i] == ' ' || json[i] == '\n' ||
                                   json[i] == '\r' || json[i] == '\t')) ++i;
    };
    // Index just past the string starting at json[i] (its opening quote).
    const auto skip_str = [&json](size_t i) {
        for (++i; i < json.size() && json[i] != '"'; ++i) {
            if (json[i] == '\\') ++i;
        }
        return i + 1;
    };
    size_t i = json.find('{');
    if (i == std::string::npos) return out;
    ++i;
    for (;;) {
        ws(i);
        if (i >= json.size() || json[i] != '"') break;
        ++i;
        std::string key = read_json_str(json, i);
        ++i;
        ws(i);
        if (i >= json.size() || json[i] != ':') break;
        ++i;
        ws(i);
        const size_t start = i;
        if (i < json.size() && json[i] == '"') {
            i = skip_str(i);
        } else if (i < json.size() && (json[i] == '[' || json[i] == '{')) {
            int depth = 0;
            while (i < json.size()) {
                const char c = json[i];
                if (c == '"') { i = skip_str(i); continue; }
                ++i;
                if (c == '[' || c == '{') ++depth;
                else if ((c == ']' || c == '}') && --depth == 0) break;
            }
        } else {
            while (i < json.size() && json[i] != ',' && json[i] != '}' &&
                   json[i] != ' ' && json[i] != '\n') ++i;
        }
        if (i > json.size()) break;
        out.emplace_back(std::move(key), json.substr(start, i - start));
        ws(i);
        if (i < json.size() && json[i] == ',') { ++i; continue; }
        break;
    }
    return out;
}

// The text of a JSON value: a string decoded, anything else as written.
inline std::string json_value_text_(const std::string& v) {
    if (v.empty() || v[0] != '"') return v;
    size_t i = 1;
    return read_json_str(v, i);
}

// Serialize a Meta to JSON for fasten_register_codes.
inline std::string meta_to_codes_json_entry(
    const std::string& key, const Meta& m)
{
    const std::string id  = m.id.empty() ? key : m.id;
    std::string ret;
    switch (m.retention_class) {
        case Retention::Short:  ret = "short";  break;
        case Retention::Medium: ret = "medium"; break;
        case Retention::Long:   ret = "long";   break;
    }
    std::string out = "{";
    out += "\"domain\":"            + json_str(m.domain);
    out += ",\"category\":"         + json_str(m.category);
    out += ",\"action\":"           + json_str(m.action);
    out += ",\"severity\":"         + json_str(sev_str(m.severity));
    out += ",\"description\":"      + json_str(m.description);
    out += ",\"emitter\":"          + json_str(m.emitter);
    out += ",\"id\":"               + json_str(id);
    out += ",\"retention_class\":"  + json_str(ret);
    out += ",\"high_volume\":";     out += (m.high_volume   ? "true" : "false");
    out += ",\"pii_in_detail\":";   out += (m.pii_in_detail ? "true" : "false");
    out += ",\"detail_passthrough_keys\":[";
    bool first = true;
    for (const auto& k : m.detail_passthrough_keys) {
        if (!first) out += ',';
        out += json_str(k); first = false;
    }
    out += "]}";
    return out;
}

inline Sev sev_from_str_(const std::string& s) {
    if (s == "debug")    return Sev::Debug;
    if (s == "warn")     return Sev::Warn;
    if (s == "error")    return Sev::Error;
    if (s == "critical") return Sev::Critical;
    return Sev::Info;
}

inline Retention retention_from_str_(const std::string& s) {
    if (s == "short") return Retention::Short;
    if (s == "long")  return Retention::Long;
    return Retention::Medium;
}

// Parse a Meta JSON object as fasten_meta_of and fasten_catalog_validate
// return it.
inline Meta parse_meta_json(const std::string& json) {
    Meta m;
    for (const auto& kv : split_json_object_(json)) {
        const std::string& k = kv.first;
        const std::string v = json_value_text_(kv.second);
        if      (k == "id")              m.id = v;
        else if (k == "domain")          m.domain = v;
        else if (k == "category")        m.category = v;
        else if (k == "action")          m.action = v;
        else if (k == "description")     m.description = v;
        else if (k == "emitter")         m.emitter = v;
        else if (k == "severity")        m.severity = sev_from_str_(v);
        else if (k == "retention_class") m.retention_class = retention_from_str_(v);
        else if (k == "high_volume")     m.high_volume = v == "true";
        else if (k == "pii_in_detail")   m.pii_in_detail = v == "true";
        else if (k == "detail_passthrough_keys") {
            for (size_t i = 0; i < kv.second.size(); ++i) {
                if (kv.second[i] != '"') continue;
                ++i;
                m.detail_passthrough_keys.push_back(read_json_str(kv.second, i));
            }
        }
    }
    return m;
}

// Bounded, newest-first buffer behind query_syslog() and query_api().
struct RingBuffer {
    size_t             max_;
    std::deque<Fields> buf_;
    mutable std::mutex mu_;

    explicit RingBuffer(size_t max = 2000) : max_(max) {}

    RingBuffer(const RingBuffer&) = delete;
    RingBuffer& operator=(const RingBuffer&) = delete;

    void push(Fields row) {
        std::lock_guard<std::mutex> lk(mu_);
        buf_.push_front(std::move(row));
        while (buf_.size() > max_) buf_.pop_back();
    }

    std::vector<Fields> query(
        size_t             limit      = 100,
        const std::string& level      = "",
        const std::string& request_id = "",
        const std::string& method     = "",
        const std::string& path       = "") const
    {
        std::lock_guard<std::mutex> lk(mu_);
        std::vector<Fields> out;
        for (auto& r : buf_) {
            if (!level.empty()) {
                auto it = r.find("level");
                if (it == r.end() || it->second != level) continue;
            }
            if (!request_id.empty()) {
                auto it = r.find("request_id");
                if (it == r.end() || it->second != request_id) continue;
            }
            if (!method.empty()) {
                auto it = r.find("method");
                if (it == r.end() || it->second != method) continue;
            }
            if (!path.empty()) {
                auto it = r.find("path");
                if (it == r.end() || it->second.find(path) == std::string::npos) continue;
            }
            out.push_back(r);
            if (out.size() >= limit) break;
        }
        return out;
    }

    size_t size() const {
        std::lock_guard<std::mutex> lk(mu_);
        return buf_.size();
    }

    void clear() {
        std::lock_guard<std::mutex> lk(mu_);
        buf_.clear();
    }
};

}  // namespace detail_

// Thrown by emit() in "raise" mode when the audit sink throws. Carries
// only the original message.
struct AuditStoreError : std::runtime_error {
    explicit AuditStoreError(const std::string& msg)
        : std::runtime_error("fasten audit store: " + msg) {}
};

// Thrown by a store for a row that can never be written: an id another row
// already holds, or text with a NUL byte. The drainer dead-letters the row
// at once instead of retrying it.
struct InsertRejected : std::runtime_error {
    explicit InsertRejected(const std::string& msg) : std::runtime_error(msg) {}
};


namespace detail_ {

// Postgres refuses NUL in text, so its store rejects a row with one rather
// than store it cut short. The SQLite store binds text with its length and
// keeps it whole.
inline void reject_nul_text(const char* store, const Row& row, const std::string& detail_json) {
    const std::pair<const char*, const std::string*> fields[] = {
        {"id", &row.id}, {"origin_id", &row.origin_id}, {"timestamp", &row.timestamp},
        {"code", &row.code}, {"action", &row.action}, {"severity", &row.severity},
        {"service_id", &row.service_id}, {"source_node_id", &row.source_node_id},
        {"tenant_id", &row.tenant_id}, {"actor", &row.actor}, {"actor_kind", &row.actor_kind},
        {"target", &row.target}, {"category", &row.category}, {"domain", &row.domain},
        {"method", &row.method}, {"request_id", &row.request_id},
        {"detail", &detail_json}, {"shipped_at", &row.shipped_at},
    };
    for (const auto& f : fields) {
        if (f.second->find('\0') != std::string::npos) {
            throw InsertRejected(std::string(store) + " insert: " + f.first + " contains a NUL byte");
        }
    }
}

}  // namespace detail_

// Returned by queue_stats(). depth counts queued and in-flight rows.
struct QueueStats {
    std::size_t depth                = 0;
    std::size_t capacity             = 0;
    std::size_t high_water           = 0;
    std::size_t drained_total        = 0;
    std::size_t retry_count_active   = 0;
    double      in_backoff_seconds   = 0.0;
    std::string last_error;
    std::size_t dead_lettered_total  = 0;
    std::size_t dead_letter_depth    = 0;
    std::string capacity_semantics   = "block";
};

namespace detail_ {

using SysLog = std::function<void(const std::string&,
                                  const std::string&,
                                  const std::vector<std::pair<std::string, std::string>>&)>;

inline int64_t json_extract_int_(const std::string& j, const std::string& k) {
    std::string needle = "\"" + k + "\":";
    auto pos = j.find(needle);
    if (pos == std::string::npos) return 0;
    pos += needle.size();
    while (pos < j.size() && j[pos] == ' ') ++pos;
    if (pos >= j.size() || j[pos] == '"') return 0;
    std::string num;
    if (j[pos] == '-') { num += '-'; ++pos; }
    while (pos < j.size() && j[pos] >= '0' && j[pos] <= '9') num += j[pos++];
    if (num.empty() || num == "-") return 0;
    return std::stoll(num);
}

inline double json_extract_double_(const std::string& j, const std::string& k) {
    std::string needle = "\"" + k + "\":";
    auto pos = j.find(needle);
    if (pos == std::string::npos) return 0.0;
    pos += needle.size();
    while (pos < j.size() && j[pos] == ' ') ++pos;
    if (pos >= j.size()) return 0.0;
    std::string num;
    if (j[pos] == '-') { num += '-'; ++pos; }
    while (pos < j.size() && ((j[pos] >= '0' && j[pos] <= '9') || j[pos] == '.'))
        num += j[pos++];
    if (num.empty()) return 0.0;
    try { return std::stod(num); } catch (...) { return 0.0; }
}

inline bool json_extract_bool_(const std::string& j, const std::string& k) {
    std::string needle = "\"" + k + "\":";
    auto pos = j.find(needle);
    if (pos == std::string::npos) return false;
    pos += needle.size();
    while (pos < j.size() && j[pos] == ' ') ++pos;
    return pos + 4 <= j.size() && j.substr(pos, 4) == "true";
}

// The members of a JSON object, each value as its raw text. Strings and
// nested values are skipped whole, so a key inside "detail" is never read as
// a column.
inline std::unordered_map<std::string, std::string> json_members_(const std::string& j) {
    std::unordered_map<std::string, std::string> out;
    size_t i = j.find('{');
    if (i == std::string::npos) return out;
    ++i;
    auto skip_ws = [&] {
        while (i < j.size() && (j[i] == ' ' || j[i] == '\t' || j[i] == '\n' || j[i] == '\r')) ++i;
    };
    auto skip_string = [&] {  // at the opening quote
        for (++i; i < j.size() && j[i] != '"'; ++i)
            if (j[i] == '\\') ++i;
        ++i;
    };
    while (true) {
        skip_ws();
        if (i >= j.size() || j[i] != '"') break;
        size_t key_start = i + 1;
        skip_string();
        if (i > j.size()) break;
        std::string key = j.substr(key_start, i - 1 - key_start);
        skip_ws();
        if (i >= j.size() || j[i] != ':') break;
        ++i;
        skip_ws();
        size_t val_start = i;
        if (i < j.size() && j[i] == '"') {
            skip_string();
        } else if (i < j.size() && (j[i] == '{' || j[i] == '[')) {
            int depth = 0;
            while (i < j.size()) {
                if (j[i] == '"') { skip_string(); continue; }
                if (j[i] == '{' || j[i] == '[') ++depth;
                else if ((j[i] == '}' || j[i] == ']') && --depth == 0) { ++i; break; }
                ++i;
            }
        } else {
            while (i < j.size() && j[i] != ',' && j[i] != '}') ++i;
        }
        if (i > j.size()) break;
        std::string val = j.substr(val_start, i - val_start);
        while (!val.empty() && (val.back() == ' ' || val.back() == '\t' ||
                                val.back() == '\n' || val.back() == '\r')) val.pop_back();
        out[key] = val;
        skip_ws();
        if (i >= j.size() || j[i] != ',') break;
        ++i;
    }
    return out;
}

inline Row row_from_json_(const std::string& j) {
    const auto m = json_members_(j);
    auto raw = [&](const char* k) {
        auto it = m.find(k);
        return it == m.end() ? std::string() : it->second;
    };
    // null or absent reads as "".
    auto str = [&](const char* k) -> std::string {
        std::string v = raw(k);
        if (v.empty() || v[0] != '"') return {};
        size_t i = 1;
        return read_json_str(v, i);
    };
    Row r;
    r.wire_version   = str("wire_version");
    r.id             = str("id");
    r.origin_id      = str("origin_id");
    try { r.monotonic_seq = std::stoll(raw("monotonic_seq")); } catch (...) {}
    r.timestamp      = str("timestamp");
    r.code           = str("code");
    r.action         = str("action");
    r.severity       = str("severity");
    r.service_id     = str("service_id");
    r.source_node_id = str("source_node_id");
    r.tenant_id      = str("tenant_id");
    r.actor          = str("actor");
    r.actor_kind     = str("actor_kind");
    r.target         = str("target");
    r.category       = str("category");
    r.domain         = str("domain");
    r.method         = str("method");
    r.request_id     = str("request_id");
    r.detail         = parse_flat_json_fields(raw("detail"));
    r.pii_in_detail  = raw("pii_in_detail") == "true";
    r.shipped_at     = str("shipped_at");
    return r;
}

// Keeps the audit sink alive while the drainer thread can call it.
struct SinkRef {
    std::function<void(const Row&)> sink;
};

inline void drainer_sys_log(const std::string& level,
                            const std::string& event,
                            const std::vector<std::pair<std::string, std::string>>& fields);
// The keys the SDK always sets on a sys line. A field with one of these
// names is left out, so each key appears once and holds the SDK's value.
// request_id and tenant_id are written once too, but a field can supply
// them (see write_sys_fields_).
inline bool sys_envelope_key_(const std::string& key) {
    return key == "shape" || key == "level" || key == "event" ||
           key == "service_id" || key == "timestamp";
}

// The text before the first newline.
inline std::string first_line_(const std::string& s) {
    return s.substr(0, s.find('\n'));
}

// A sys line field: its key, its value as JSON, and its value as text for
// the sys ring.
struct SysField {
    std::string key;
    std::string json;
    std::string text;
};
inline void drainer_sys_log_fields(const std::string& level,
                                   const std::string& event,
                                   const std::vector<SysField>& fields);
inline void write_redacted_sys_(std::ostream& out,
                                const std::string& level,
                                const std::string& event,
                                const std::vector<std::pair<std::string, std::string>>& json_fields);
inline Fields redact(const Fields& f, const std::string& code = "");
inline std::vector<SysField> redact_json_fields_(
    const std::vector<std::pair<std::string, std::string>>& fields);

// Queue mode: rows go to the libfasten_core drainer, whose background
// thread calls the sink with retry and backoff.
//
// Every call that uses store_ is counted in busy_ (see Use). shutdown() first
// closes the core drainer, which wakes a put() blocked on a full queue and
// drains with one attempt per row, then waits for busy_ to reach 0 before it
// frees store_. A put() that starts after stopped_ is set, including one made
// by the sink while the drain finishes, never touches store_.
class CFastenDrainer {
  public:
    CFastenDrainer(std::function<void(const Row&)> sink,
                   std::size_t               capacity,
                   std::chrono::milliseconds retry_initial,
                   std::chrono::milliseconds retry_max,
                   bool                      retry_jitter,
                   std::size_t               max_attempts = 50) {
        auto* ref = new SinkRef{std::move(sink)};
        char* err = nullptr;
        store_ = fasten_store_from_callback(&CFastenDrainer::bridge_, ref, &err);
        if (!store_) {
            delete ref;
            std::string msg = err ? err : "fasten_store_from_callback failed";
            if (err) fasten_store_free_str(err);
            throw std::runtime_error(msg);
        }
        sink_ref_ = ref;
        // 0 means the default: left out of the config.
        std::string config = std::string("{\"retry_jitter\":") + (retry_jitter ? "true" : "false");
        const std::pair<const char*, uint64_t> settings[] = {
            {"capacity", static_cast<uint64_t>(capacity)},
            {"retry_initial_ms", static_cast<uint64_t>(retry_initial.count())},
            {"retry_max_ms", static_cast<uint64_t>(retry_max.count())},
            {"max_attempts", static_cast<uint64_t>(max_attempts)},
        };
        for (const auto& kv : settings) {
            if (kv.second > 0) config += std::string(",\"") + kv.first + "\":" + std::to_string(kv.second);
        }
        config += "}";
        int32_t rc = fasten_drainer_start(
            store_, config.c_str(), &CFastenDrainer::sys_log_, this, nullptr, nullptr, &err);
        if (rc != 0) {
            std::string msg = err ? err : "fasten_drainer_start failed";
            if (err) fasten_store_free_str(err);
            fasten_store_close(store_);
            delete sink_ref_;
            store_ = nullptr; sink_ref_ = nullptr;
            throw std::runtime_error(msg);
        }
    }

    ~CFastenDrainer() { shutdown(std::chrono::seconds(2)); }

    CFastenDrainer(const CFastenDrainer&)            = delete;
    CFastenDrainer& operator=(const CFastenDrainer&) = delete;

    // Returns false if the row was not queued, so the caller can store it
    // itself (spec §10). Each refusal is reported once: the core reports the
    // rows it refuses at stop, and this reports the rest.
    bool put(const Row& row) {
        Use use(*this);
        if (!use.ok) {
            drainer_sys_log("error", "audit_drain_abandoned",
                {{"reason", "drainer_stopped"}, {"row_id", row.id}});
            return false;
        }
        std::string json = row.to_json();
        char* err = nullptr;
        int32_t rc = fasten_drainer_enqueue(store_, json.c_str(), &err);
        if (rc != 0 && rc != kErrDrainerStopped) {
            drainer_sys_log("error", "audit_drain_abandoned",
                {{"reason", err ? err : "enqueue failed"}, {"row_id", row.id}});
        }
        if (err) fasten_store_free_str(err);
        return rc == 0;
    }

    QueueStats stats() const {
        Use use(*this);
        QueueStats s;
        if (!use.ok) return s;
        char* out_json = nullptr;
        char* err      = nullptr;
        fasten_drainer_stats_json(store_, &out_json, &err);
        if (err) fasten_store_free_str(err);
        if (out_json) {
            std::string j(out_json);
            fasten_store_free_str(out_json);
            s.depth               = static_cast<std::size_t>(json_extract_int_(j, "depth"));
            s.capacity            = static_cast<std::size_t>(json_extract_int_(j, "capacity"));
            s.high_water          = static_cast<std::size_t>(json_extract_int_(j, "high_water"));
            s.drained_total       = static_cast<std::size_t>(json_extract_int_(j, "drained_total"));
            s.retry_count_active  = static_cast<std::size_t>(json_extract_int_(j, "retry_count_active"));
            s.in_backoff_seconds  = json_extract_double_(j, "in_backoff_seconds");
            s.last_error          = json_extract_str_(j, "last_error");
            s.dead_lettered_total = static_cast<std::size_t>(json_extract_int_(j, "dead_lettered_total"));
            s.dead_letter_depth   = static_cast<std::size_t>(json_extract_int_(j, "dead_letter_depth"));
            s.capacity_semantics  = json_extract_str_(j, "capacity_semantics");
        }
        return s;
    }

    // The core reads a timeout of 0 as none, so at least 1 ms is passed.
    // Once shutdown() has started, waits for it to finish closing.
    bool flush(std::chrono::milliseconds timeout) {
        if (timeout.count() < 1) timeout = std::chrono::milliseconds(1);
        {
            Use use(*this);
            if (use.ok) {
                int drained = 0;
                fasten_drainer_flush(store_,
                    static_cast<uint64_t>(timeout.count()), &drained, nullptr);
                return drained != 0;
            }
        }
        std::unique_lock<std::mutex> lk(mu_);
        return closed_cv_.wait_for(lk, timeout, [this] { return closed_; });
    }

    void shutdown(std::chrono::milliseconds /*timeout*/) {
        if (stopped_.exchange(true)) return;
        fasten_drainer_close(store_);
        {
            std::unique_lock<std::mutex> lk(mu_);
            idle_.wait(lk, [this] { return busy_.load() == 0; });
        }
        delete sink_ref_; sink_ref_ = nullptr;
        fasten_store_close(store_); store_ = nullptr;
        {
            std::lock_guard<std::mutex> lk(mu_);
            closed_ = true;
        }
        closed_cv_.notify_all();
    }

    // Wait until a shutdown() started on any thread has finished.
    void wait_closed() {
        std::unique_lock<std::mutex> lk(mu_);
        closed_cv_.wait(lk, [this] { return closed_; });
    }

    // Rows dead-lettered or lost at stop so far.
    std::size_t unstored() const { return unstored_.load(); }

    // True once shutdown() has started.
    bool stopping() const { return stopped_.load(); }

  private:
    // fasten_drainer_enqueue's FASTEN_ERR_DRAINER_STOPPED: the drainer is
    // stopping, the row was not queued, and the core has reported it.
    static constexpr int32_t kErrDrainerStopped = 10;

    // The core's drainer events join the SDK's sys stream (stderr and the
    // sys ring), redacted like other sys lines and keeping their JSON types.
    // Runs on the drain thread or a thread in the constructor (install),
    // put() or shutdown(), with no drainer lock held.
    static void sys_log_(const char* event_json, void* userdata) {
        if (!event_json) return;
        try {
            std::string level, event;
            std::vector<std::pair<std::string, std::string>> kv;
            for (auto& e : split_json_object_(event_json)) {
                if (e.first == "level") level = json_value_text_(e.second);
                else if (e.first == "event") event = json_value_text_(e.second);
                else if (!sys_envelope_key_(e.first) && e.first != "request_id" &&
                         e.first != "tenant_id") kv.push_back(std::move(e));
            }
            if (event == "audit_drain_dead_letter" || event == "audit_drain_lost_at_stop") {
                ++static_cast<CFastenDrainer*>(userdata)->unstored_;
            }
            write_redacted_sys_(std::cerr, level, event, kv);
        } catch (...) {}
    }

    static int32_t bridge_(const char* row_json, void* userdata) {
        auto* ref = static_cast<SinkRef*>(userdata);
        if (!ref || !row_json) return 1;
        try {
            ref->sink(row_from_json_(std::string(row_json)));
            return 0;
        } catch (const InsertRejected&) {
            return -1;  // FASTEN_INSERT_REJECTED: dead-letter, no retry
        } catch (...) { return 1; }
    }

    struct FastenStore*  store_    = nullptr;
    SinkRef*             sink_ref_ = nullptr;
    std::atomic<bool>    stopped_{false};
    std::atomic<std::size_t> unstored_{0};

    // Counts a call in busy_ for its lifetime; ok is false once stopped_ is
    // set. Incrementing before reading stopped_ (both seq_cst) means
    // shutdown() either sees this call in busy_ or this call sees stopped_.
    struct Use {
        const CFastenDrainer& d;
        bool ok;
        explicit Use(const CFastenDrainer& owner) : d(owner) {
            ++d.busy_;
            ok = !d.stopped_.load();
        }
        ~Use() {
            std::lock_guard<std::mutex> lk(d.mu_);
            if (--d.busy_ == 0) d.idle_.notify_all();
        }
    };
    mutable std::atomic<int>        busy_{0};
    mutable std::mutex              mu_;
    mutable std::condition_variable idle_;
    // Set under mu_ when shutdown() has finished.
    bool                            closed_ = false;
    std::condition_variable         closed_cv_;
};

// All mutable state. globals() returns one instance per process, however
// many translation units include this header.
struct Globals {
    std::mutex                            reg_mu;
    std::unordered_map<std::string, Meta> registry;

    // init() replaces the strings guarded by cfg_mu while other threads may
    // be emitting or logging, so readers copy them under it (identity(),
    // strategy(), redaction()) and a re-init can't free one mid-copy.
    mutable std::mutex cfg_mu;
    std::string service_id;
    std::string node_id;
    std::string tenant_id;
    // Declared before drainer: a drainer stopping at exit logs through it.
    RedactConfig redact_cfg;

    RingBuffer syslog_ring;
    RingBuffer api_ring;

    // Sys rows with no request in scope carry this until the first real
    // request_id is seen (spec persistent-streams §7). Set by init(), guarded
    // by cfg_mu.
    std::string       boot_request_id;
    std::atomic<bool> boot_over{false};

    // Config::output, guarded by cfg_mu. Empty writes to stdout.
    std::function<void(const std::string&)> output;

    std::function<void(const Row&)> audit_sink;
    std::mutex                      sink_mu;
    // emit() calls running a copy of audit_sink, and their end. Guarded by
    // sink_mu; shutdown() waits for them.
    std::size_t                     sink_calls = 0;
    std::condition_variable         sink_idle;

    std::string                     failure_strategy{"queue"};  // "queue" or "raise"
    std::shared_ptr<CFastenDrainer> drainer;  // null in raise mode or with no sink
    // Drainers a re-init replaced and is still flushing, so flush() waits
    // for their rows too. Guarded by drainer_mu.
    std::vector<std::shared_ptr<CFastenDrainer>> retiring_drainers;
    std::mutex                      drainer_mu;

    struct Identity {
        std::string service_id;
        std::string node_id;
        std::string tenant_id;
    };

    Identity identity() const {
        std::lock_guard<std::mutex> lk(cfg_mu);
        return Identity{service_id, node_id, tenant_id};
    }

    std::string strategy() const {
        std::lock_guard<std::mutex> lk(cfg_mu);
        return failure_strategy;
    }

    RedactConfig redaction() const {
        std::lock_guard<std::mutex> lk(cfg_mu);
        return redact_cfg;
    }

    std::function<void(const std::string&)> output_fn() const {
        std::lock_guard<std::mutex> lk(cfg_mu);
        return output;
    }

    // Reset runtime state between tests: stops the drainer and clears config,
    // seq, the audit sink and the log rings. The code registry is kept.
    void reset_for_tests() {
        // Shut down outside drainer_mu, as uninstall_drainer() does: a sink
        // that emits during the final drain needs it.
        std::shared_ptr<CFastenDrainer> old;
        {
            std::lock_guard<std::mutex> lk(drainer_mu);
            old.swap(drainer);
        }
        if (old) old->shutdown(std::chrono::seconds(2));
        {
            std::lock_guard<std::mutex> lk(cfg_mu);
            service_id.clear();
            node_id.clear();
            tenant_id.clear();
            failure_strategy = "queue";
            redact_cfg = RedactConfig{};
            boot_request_id.clear();
            output = nullptr;
        }
        { std::lock_guard<std::mutex> lk(sink_mu); audit_sink = nullptr; }
        syslog_ring.clear();
        api_ring.clear();
        boot_over = false;
    }
};

inline Globals& globals() {
    static Globals g;
    return g;
}

// Function-local so every translation unit shares the same thread_local.
inline std::string& tl_request_id() {
    thread_local std::string rid;
    return rid;
}

// Sentinel request_ids (spec persistent-streams §7), recognised by prefix.
inline bool is_sentinel(const std::string& rid) {
    for (const char* p : {"boot-", "sched-", "bg-", "lib-", "orphan-"}) {
        if (rid.compare(0, std::char_traits<char>::length(p), p) == 0) return true;
    }
    return false;
}

inline std::string mint_sentinel(const std::string& kind, const std::string& svc) {
    return mint_core_id_(kind.c_str(), svc);
}

// The request_id for a sys row: the one in scope, else the boot sentinel until
// a real id has been seen, else a fresh orphan sentinel. Never empty.
inline std::string sys_request_id() {
    auto& g = globals();
    const std::string& rid = tl_request_id();
    if (!rid.empty()) {
        if (!is_sentinel(rid)) g.boot_over = true;
        return rid;
    }
    if (!g.boot_over) {
        std::lock_guard<std::mutex> lk(g.cfg_mu);
        if (!g.boot_request_id.empty()) return g.boot_request_id;
    }
    return mint_sentinel("orphan", g.identity().service_id);
}

// Adds a sys row to the ring with its request_id and tenant_id, so a
// tenant-scoped reader can return it. The engine's tenant wins; with none,
// the row keeps a tenant_id it carries, as in Go and Python.
inline void push_sys_row(Fields row) {
    auto& g = globals();
    auto rid = row.find("request_id");
    if (rid == row.end() || rid->second.empty()) row["request_id"] = sys_request_id();
    const std::string tenant = g.identity().tenant_id;
    if (!tenant.empty()) {
        row["tenant_id"] = tenant;
    } else {
        auto t = row.find("tenant_id");
        if (t != row.end() && t->second.empty()) row.erase(t);
    }
    g.syslog_ring.push(std::move(row));
}

template <typename KeyValues>
inline void write_sys_line(std::ostream& out,
                           const std::string& level,
                           const std::string& event,
                           const KeyValues& fields);

// Hand one NDJSON line (no newline) to Config::output, or write it to
// stdout. A throwing output costs only the line, and stderr says so once
// per process: the row is still stored.
inline void write_stdout_line_(const std::string& line) {
    const auto output = globals().output_fn();
    if (!output) {
        std::cout << line << "\n" << std::flush;
        return;
    }
    try {
        output(line);
    } catch (...) {
        static std::atomic<bool> warned{false};
        if (!warned.exchange(true)) {
            std::cerr << "fasten: output write failed; rows are still stored" << std::endl;
        }
    }
}

inline void log_redact_failed_(int32_t rc) {
    // The core's error codes; the message is not logged, it may quote input.
    const std::string error_type = rc == kErrBadJson ? "bad_json"
                                 : rc == kErrNullArg ? "invalid_input"
                                 : "error_" + std::to_string(rc);
    write_sys_line(std::cerr, "error", "redact_failed",
        std::vector<std::pair<std::string, std::string>>{{"error_type", error_type}});
}

inline std::string redact_replacement_(const RedactConfig& cfg) {
    return cfg.replacement.empty() ? std::string(fasten::kRedactReplacement)
                                   : cfg.replacement;
}

// Used when the core returns an error: every value becomes the replacement
// and the keys are kept, so nothing passes through unredacted. The
// redacted_seq of an AUDIT_ROW_REDACTED row (`code`) is a number and kept.
inline Fields redact_all_values_(const Fields& f, const std::string& replacement,
                                 int32_t rc, const std::string& code = "") {
    Fields out;
    for (const auto& kv : f) {
        out[kv.first] = is_redacted_seq_number_(kv.first, kv.second, code)
            ? kv.second : replacement;
    }
    log_redact_failed_(rc);
    return out;
}

// Runs a JSON object through libfasten_core's redactor, with the size cap
// and the unredactable marker. Returns the core's error code; `out` is set
// only on success.
inline int32_t core_redact_json_(const std::string& in_json, const RedactConfig& cfg,
                                 std::string& out) {
    char* out_json = nullptr;
    char* out_err  = nullptr;
    int32_t rc = fasten_redact_opts(in_json.c_str(), redact_options_json_(cfg, false).c_str(),
                                    &out_json, &out_err);
    take_core_str_(out_err);
    if (rc == 0 && !out_json) rc = kErrUnknown;
    const std::string result = take_core_str_(out_json);
    if (rc == 0) out = result;
    return rc;
}

// The options left when core refuses `cfg`'s: the size cap alone, so a
// detail or log line whose values are all replaced is still capped.
inline RedactConfig cap_only_(const RedactConfig& cfg) {
    RedactConfig c;
    c.max_bytes = cfg.max_bytes;
    return c;
}

// Redact detail fields through libfasten_core. `code` is the row's code.
inline Fields redact(const Fields& f, const std::string& code) {
    if (f.empty()) return f;
    const RedactConfig cfg = globals().redaction();
    std::string result;
    const int32_t rc = core_redact_json_(fields_to_json(f, code), cfg, result);
    if (rc != 0) return redact_all_values_(f, redact_replacement_(cfg), rc, code);
    return parse_flat_json_fields(result);
}

// A log message redacted as an "event" field. Over the size cap it is
// "<truncated>", as spec persistent-streams §1.3 has an oversize event.
inline std::string redact_event_(const std::string& event) {
    Fields out = redact(Fields{{"event", event}});
    auto it = out.find("event");
    if (it != out.end()) return it->second;
    return out.count("_redact_failed") ? "<unredactable>" : "<truncated>";
}

// Redacts fields whose values are JSON text, keeping each value's type. If
// the core returns an error, strings, numbers, arrays and objects become the
// replacement; booleans and null are kept.
inline std::vector<SysField> redact_json_fields_(
    const std::vector<std::pair<std::string, std::string>>& fields) {
    std::vector<SysField> out;
    if (fields.empty()) return out;
    std::string in = "{";
    for (const auto& kv : fields) {
        if (in.size() > 1) in += ',';
        in += json_str(kv.first) + ':' + kv.second;
    }
    in += '}';
    const RedactConfig cfg = globals().redaction();
    std::string result;
    const int32_t rc = core_redact_json_(in, cfg, result);
    if (rc != 0) {
        const std::string repl = redact_replacement_(cfg);
        std::string masked = "{";
        for (const auto& kv : fields) {
            // Numbers are kept unless the option checks them; literals always are.
            const std::string& v = kv.second;
            const char c = v.empty() ? '"' : v[0];
            const bool literal = v == "true" || v == "false" || v == "null";
            if (c == '"' || c == '[' || c == '{' || (cfg.check_numbers && !literal)) {
                out.push_back({kv.first, json_str(repl), repl});
            } else {
                out.push_back({kv.first, v, v});
            }
            if (masked.size() > 1) masked += ',';
            masked += json_str(kv.first) + ':' + out.back().json;
        }
        log_redact_failed_(rc);
        if (core_redact_json_(masked + '}', cap_only_(cfg), result) != 0) return out;
        out.clear();
    }
    for (auto& kv : split_json_object_(result)) {
        out.push_back({kv.first, kv.second, json_value_text_(kv.second)});
    }
    return out;
}

} // namespace detail_

inline std::string Row::to_json() const {
    std::string js = "{";
    js += "\"wire_version\":"    + detail_::json_str(wire_version);
    js += ",\"id\":"             + detail_::json_str(id);
    js += ",\"origin_id\":"      + detail_::json_str(origin_id);
    js += ",\"monotonic_seq\":"  + std::to_string(monotonic_seq);
    js += ",\"timestamp\":"      + detail_::json_str(timestamp);
    js += ",\"code\":"           + detail_::json_str(code);
    js += ",\"action\":"         + detail_::json_str(action);
    js += ",\"severity\":"       + detail_::json_str(severity);
    js += ",\"service_id\":"     + detail_::json_str(service_id);
    js += ",\"source_node_id\":" + detail_::json_str(source_node_id);
    js += ",\"tenant_id\":"      + (tenant_id.empty() ? "null" : detail_::json_str(tenant_id));
    js += ",\"actor\":"          + detail_::json_str(actor);
    js += ",\"actor_kind\":"     + detail_::json_str(actor_kind);
    js += ",\"target\":"         + detail_::json_str(target);
    js += ",\"category\":"       + detail_::json_str(category);
    js += ",\"domain\":"         + detail_::json_str(domain);
    js += ",\"method\":"         + detail_::json_str(method);
    js += ",\"request_id\":"     + detail_::json_str(request_id);
    js += ",\"detail\":"         + detail_::fields_to_json(detail, code);
    js += ",\"pii_in_detail\":";
    js += (pii_in_detail ? "true" : "false");
    if (!shipped_at.empty()) {
        js += ",\"shipped_at\":" + detail_::json_str(shipped_at);
    }
    js += "}";
    return js;
}

inline std::string Row::to_cloud_event_json() const {
    // CloudEvents 1.0 envelope. `data` holds detail plus actor, target,
    // method, request_id and pii_in_detail.
    std::string data = "{";
    bool first = true;
    const bool marker = detail_::is_core_marker_(detail);
    for (auto& kv : detail) {
        if (!first) data += ',';
        data += detail_::json_str(kv.first) + ':' +
                detail_::field_json_value_(kv.first, kv.second, code, marker);
        first = false;
    }
    if (!first) data += ',';
    data += "\"actor\":"          + detail_::json_str(actor);
    data += ",\"actor_kind\":"    + detail_::json_str(actor_kind);
    data += ",\"target\":"        + detail_::json_str(target);
    data += ",\"method\":"        + detail_::json_str(method);
    data += ",\"request_id\":"    + detail_::json_str(request_id);
    // Lets consumers apply retention and access rules without reading detail.
    data += ",\"pii_in_detail\":";
    data += (pii_in_detail ? "true" : "false");
    data += "}";

    std::string js = "{";
    js += "\"specversion\":\"1.0\"";
    js += ",\"id\":"     + detail_::json_str(id);
    js += ",\"source\":" + detail_::json_str(source_node_id);
    js += ",\"type\":"   + detail_::json_str(code);
    js += ",\"time\":"   + detail_::json_str(timestamp);
    js += ",\"data\":"   + data;
    js += "}";
    return js;
}

namespace detail_ {

// Validate and register in libfasten_core, then cache the stored Meta here.
template<typename CodesRange>
inline void register_codes_impl(
    const Domain& domain, const CodesRange& codes)
{
    for (const auto& kv : codes) {
        if (kv.second.pii_in_detail &&
            kv.second.retention_class != Retention::Short) {
            std::cerr << "fasten: code " << kv.first
                      << " has pii_in_detail=true; retention_class forced to short (was "
                      << fasten::to_string(kv.second.retention_class) << ").\n";
        }
    }

    std::string codes_json = "{";
    bool first = true;
    for (const auto& kv : codes) {
        if (!first) codes_json += ',';
        codes_json += json_str(kv.first) + ':' +
                      meta_to_codes_json_entry(kv.first, kv.second);
        first = false;
    }
    codes_json += '}';

    char* out_err = nullptr;
    const int32_t rc = fasten_register_codes(
        domain.c_str(), codes_json.c_str(), &out_err);
    std::string err_msg;
    if (out_err) {
        err_msg = out_err;
        fasten_store_free_str(out_err);
    }
    if (rc != 0) throw AuditCatalogError(err_msg.empty() ? "register_codes failed" : err_msg);

    // Read back what the core stored (id filled in, retention forced to
    // short for pii_in_detail codes).
    auto& g = globals();
    std::lock_guard<std::mutex> lk(g.reg_mu);
    for (const auto& kv : codes) {
        char* meta_json = nullptr;
        char* meta_err  = nullptr;
        if (fasten_meta_of(kv.first.c_str(), &meta_json, &meta_err) == 0 &&
            meta_json) {
            const std::string mj(meta_json);
            fasten_store_free_str(meta_json);
            if (mj != "{}") g.registry[kv.first] = parse_meta_json(mj);
        }
        if (meta_err) fasten_store_free_str(meta_err);
    }
}

}  // namespace detail_

inline void register_codes(
    const Domain& domain,
    std::initializer_list<std::pair<std::string, Meta>> codes)
{
    detail_::register_codes_impl(domain, codes);
}

// For code tables built at runtime.
inline void register_codes(
    const Domain& domain,
    const std::vector<std::pair<std::string, Meta>>& codes)
{
    detail_::register_codes_impl(domain, codes);
}

// Return a snapshot of the current catalog.
inline std::unordered_map<std::string, Meta> registry() {
    auto& g = detail_::globals();
    std::lock_guard<std::mutex> lk(g.reg_mu);
    return g.registry;
}

// The catalog as sorted "id,domain,severity" lines, for comparing catalogs.
inline std::string dump() {
    auto reg = registry();
    std::vector<std::tuple<std::string, std::string, std::string>> rows;
    rows.reserve(reg.size());
    for (auto& kv : reg) {
        rows.emplace_back(kv.first, kv.second.domain,
                          detail_::sev_str(kv.second.severity));
    }
    std::sort(rows.begin(), rows.end());
    std::string out;
    for (auto& t : rows) {
        out += std::get<0>(t) + ',' + std::get<1>(t) + ',' + std::get<2>(t) + '\n';
    }
    if (!out.empty()) out.pop_back(); // strip trailing newline
    return out;
}

// The process-wide state that init(), emit() and the other free functions
// use. Tests call fasten::default_engine().reset_for_tests() between cases.
using Engine = detail_::Globals;

inline Engine& default_engine() { return detail_::globals(); }

struct Config {
    std::string              service_id;
    std::string              node_id;
    std::string              tenant_id;           // optional

    std::vector<std::string> extra_redact_keys;   // added to the built-in patterns; env FASTEN_REDACT_KEYS
    std::string              redact_replacement;  // default "***"; env FASTEN_REDACT_REPLACEMENT
    // Check numbers with no fractional part (integers and whole-number
    // floats) against the card rule; a match becomes "***CC***". 1 on, 0 off,
    // -1 (default) reads env FASTEN_REDACT_NUMBERS (1, true, yes or on).
    int                      redact_numbers = -1;

    // "queue" (default): emit() queues the row and a background thread calls
    //   the audit sink, retrying with exponential backoff if it throws.
    // "raise": emit() calls the sink directly and throws AuditStoreError if
    //   it fails.
    // Empty means env FASTEN_AUDIT_STORE_FAILURE_STRATEGY, then "queue".
    std::string              audit_store_failure_strategy;
    std::size_t              queue_capacity        = 100;   // queued + in-flight
    int                      queue_retry_initial_ms = 100;
    int                      queue_retry_max_ms     = 60000;
    bool                     disable_queue_jitter   = false; // false = jitter ON
    std::size_t              queue_drain_max_attempts = 50;  // then dead-letter

    // Receives each NDJSON line instead of stdout: audit rows and the sys
    // lines written through fasten::log, one JSON object per call without a
    // newline. It runs on the thread that wrote the row, so it must be safe
    // to call from several at once. A throw costs only that line. SDK
    // self-reports still go to stderr. Empty writes to stdout.
    std::function<void(const std::string&)> output;
};

inline void install_drainer_(const Config& cfg);

inline void init(Config cfg = {}) {
    using detail_::env_or;
    auto& g = detail_::globals();
    std::string service_id = cfg.service_id.empty() ? env_or("FASTEN_SERVICE_ID") : cfg.service_id;
    std::string node_id    = cfg.node_id.empty()    ? env_or("FASTEN_NODE_ID")    : cfg.node_id;
    std::string tenant_id  = cfg.tenant_id.empty()  ? env_or("FASTEN_TENANT_ID")  : cfg.tenant_id;

    if (service_id.empty() || node_id.empty()) {
        throw InitError("init: FASTEN_SERVICE_ID and FASTEN_NODE_ID are required");
    }

    detail_::RedactConfig redact_cfg = g.redaction();
    if (!cfg.extra_redact_keys.empty()) {
        redact_cfg.extra_keys = cfg.extra_redact_keys;
    } else {
        // Comma-separated, whitespace trimmed.
        std::string env_keys = env_or("FASTEN_REDACT_KEYS", "");
        if (!env_keys.empty()) {
            std::stringstream ss(env_keys);
            std::string tok;
            while (std::getline(ss, tok, ',')) {
                size_t a = tok.find_first_not_of(" \t");
                size_t b = tok.find_last_not_of(" \t");
                if (a != std::string::npos) redact_cfg.extra_keys.push_back(tok.substr(a, b - a + 1));
            }
        }
    }
    redact_cfg.replacement = cfg.redact_replacement.empty()
        ? env_or("FASTEN_REDACT_REPLACEMENT", redact_cfg.replacement.c_str())
        : cfg.redact_replacement;
    if (cfg.redact_numbers >= 0) {
        redact_cfg.check_numbers = cfg.redact_numbers != 0;
    } else {
        std::string v = env_or("FASTEN_REDACT_NUMBERS", "");
        const size_t a = v.find_first_not_of(" \t\r\n");
        const size_t b = v.find_last_not_of(" \t\r\n");
        v = a == std::string::npos ? "" : v.substr(a, b - a + 1);
        for (auto& c : v) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        redact_cfg.check_numbers = v == "1" || v == "true" || v == "yes" || v == "on";
    }
    redact_cfg.max_bytes = detail_::max_detail_bytes_from_env_();

    std::string strategy = cfg.audit_store_failure_strategy;
    if (strategy.empty()) strategy = env_or("FASTEN_AUDIT_STORE_FAILURE_STRATEGY", "queue");
    if (strategy != "queue" && strategy != "raise") {
        throw InitError("init: audit_store_failure_strategy must be \"queue\" or \"raise\"");
    }

    std::string boot_id;
    try {
        boot_id = detail_::mint_sentinel("boot", service_id);
    } catch (const std::exception& e) {
        std::string why = e.what();
        if (why.compare(0, 8, "fasten: ") == 0) why.erase(0, 8);
        throw InitError("init: " + why);
    }
    {
        std::lock_guard<std::mutex> lk(g.cfg_mu);
        g.service_id       = std::move(service_id);
        g.node_id          = std::move(node_id);
        g.tenant_id        = std::move(tenant_id);
        g.redact_cfg       = std::move(redact_cfg);
        g.failure_strategy = std::move(strategy);
        g.boot_request_id  = std::move(boot_id);
        g.output           = cfg.output;
    }
    g.boot_over = false;
    install_drainer_(cfg);
}

// Shorthand for init(Config{...}) with only the ids set.
inline void init(std::string service_id,
                 std::string node_id,
                 std::string tenant_id = "") {
    Config cfg;
    cfg.service_id = std::move(service_id);
    cfg.node_id    = std::move(node_id);
    cfg.tenant_id  = std::move(tenant_id);
    init(std::move(cfg));
}

// Called with every emitted Row, e.g. to write it to SQLite or PostgreSQL.
// In queue mode the drainer thread calls the sink that was set when init()
// ran; if none was, emit() calls the current sink directly and
// reports its failures as sys events instead of throwing.
using AuditSink = std::function<void(const Row&)>;

namespace detail_ {

// The JSON text of each object in a JSON array of objects, strings inside
// them skipped whole.
inline std::vector<std::string> json_array_objects_(const std::string& json) {
    std::vector<std::string> out;
    int depth = 0;
    size_t start = 0;
    for (size_t i = 0; i < json.size(); ++i) {
        const char c = json[i];
        if (c == '"') {
            for (++i; i < json.size() && json[i] != '"'; ++i) {
                if (json[i] == '\\') ++i;
            }
        } else if (c == '{') {
            if (depth++ == 0) start = i;
        } else if (c == '}' && --depth == 0) {
            out.push_back(json.substr(start, i - start + 1));
        }
    }
    return out;
}

// The strings of a JSON array of strings.
inline std::vector<std::string> json_array_strings_(const std::string& json) {
    std::vector<std::string> out;
    for (size_t i = 0; i < json.size(); ++i) {
        if (json[i] != '"') continue;
        ++i;
        out.push_back(read_json_str(json, i));
    }
    return out;
}

inline std::string json_string_array_(const std::vector<std::string>& items) {
    std::string out = "[";
    for (size_t i = 0; i < items.size(); ++i) {
        if (i) out += ',';
        out += json_str(items[i]);
    }
    return out + "]";
}

// An audit store held by fasten-core: SqliteStore and PostgresStore open
// one, and every call goes through the C ABI. A row with monotonic_seq 0
// gets the node's next seq and is sealed into the node's hash chain in the
// insert's transaction (spec §2.1); a row with a seq of its own is stored
// as given.
class CoreAuditStore {
public:
    CoreAuditStore(const char* kind, const char* backend, const std::string& connstr,
                   const std::string& table, const char* options_json)
        : kind_(kind)
    {
        char* err = nullptr;
        const int32_t rc = fasten_store_connect(backend, connstr.c_str(), table.c_str(),
                                             options_json, &store_, &err);
        if (rc != 0) {
            const std::string msg = std::string("fasten ") + kind_ + ": " + take_(err);
            if (rc == kErrBadTable) throw std::invalid_argument(msg);
            throw std::runtime_error(msg);
        }
    }

    ~CoreAuditStore() { fasten_store_close(store_); }

    CoreAuditStore(const CoreAuditStore&)            = delete;
    CoreAuditStore& operator=(const CoreAuditStore&) = delete;

    /// Insert one audit row. Thread-safe. The same row again is fine.
    /// Throws InsertRejected for a row that can never be stored (a different
    /// row under its id, data the database refuses), so the drainer
    /// dead-letters it; std::runtime_error else.
    void insert(const Row& row) {
        char* stored = nullptr;
        char* err = nullptr;
        const int32_t rc = fasten_store_insert_returning(store_, row.to_json().c_str(), &stored, &err);
        take_(stored);
        if (rc == 0) return;
        const std::string msg = take_(err);
        if (rc == kErrRowRejected) throw InsertRejected(std::string("fasten ") + kind_ + " insert: " + msg);
        throw std::runtime_error(std::string("fasten ") + kind_ + " insert: " + msg);
    }

    /// An AuditSink that calls insert(). The store must outlive it.
    AuditSink sink() {
        return [this](const Row& row) { insert(row); };
    }

    /// (id, monotonic_seq) of rows with a code in `codes`, older than
    /// `before`, that redact_rows() would redact (spec §7.1), by seq. A
    /// sealed row under form "1" is never one: its detail is in the hash.
    /// Their number goes to `skipped`.
    std::vector<std::pair<std::string, int64_t>> list_redaction_candidates(
        std::chrono::system_clock::time_point before,
        const std::vector<std::string>& codes,
        int64_t* skipped = nullptr)
    {
        std::vector<std::pair<std::string, int64_t>> out;
        if (skipped) *skipped = 0;
        if (codes.empty()) return out;
        char* json = nullptr;
        char* err = nullptr;
        uint64_t n = 0;
        const int32_t rc = fasten_store_list_redaction_candidates(
            store_, iso8601(before).c_str(), json_string_array_(codes).c_str(), &json, &n, &err);
        if (rc != 0)
            throw std::runtime_error(std::string("fasten ") + kind_ + " list_redaction_candidates: " + take_(err));
        const std::string text = take_(json);
        for (const auto& obj : json_array_objects_(text)) {
            std::string id;
            int64_t seq = 0;
            for (const auto& kv : split_json_object_(obj)) {
                if (kv.first == "id" && !kv.second.empty()) {
                    size_t i = 1;
                    id = read_json_str(kv.second, i);
                } else if (kv.first == "monotonic_seq") {
                    seq = std::stoll(kv.second);
                }
            }
            out.emplace_back(id, seq);
        }
        if (skipped) *skipped = static_cast<int64_t>(n);
        return out;
    }

    /// Sets detail to the JSON literal null and clears detail_salt on these
    /// ids (spec §7.1). Hash, prev_hash and seq are kept. A sealed form-"1"
    /// row is left alone. Safe to repeat; returns `ids`.
    std::vector<std::string> redact_rows(const std::vector<std::string>& ids) {
        if (ids.empty()) return ids;
        char* json = nullptr;
        char* err = nullptr;
        const int32_t rc = fasten_store_redact_rows(store_, json_string_array_(ids).c_str(), &json, &err);
        if (rc != 0)
            throw std::runtime_error(std::string("fasten ") + kind_ + " redact_rows: " + take_(err));
        return json_array_strings_(take_(json));
    }

private:
    static std::string take_(char* s) {
        if (!s) return "";
        std::string out(s);
        fasten_store_free_str(s);
        return out;
    }

    const char*         kind_;
    struct FastenStore* store_ = nullptr;
};

}  // namespace detail_

inline void set_audit_sink(AuditSink sink) {
    auto& g = detail_::globals();
    std::lock_guard<std::mutex> lk(g.sink_mu);
    g.audit_sink = std::move(sink);
}

namespace detail_ {

// Write a {"shape":"sys"} NDJSON line to `out` and add it to the sys ring.
// `fields` is written as given, except the envelope keys; callers redact
// first if needed. Each key appears once. A string request_id field is the
// line's request_id, as in the other SDKs. A string tenant_id field is its
// tenant only when the engine has none.
inline void write_sys_fields_(std::ostream& out,
                              const std::string& level,
                              const std::string& event,
                              const std::vector<SysField>& fields) {
    const auto id = globals().identity();
    std::string rid;
    std::string tenant = id.tenant_id;
    for (const auto& f : fields) {
        const bool text = !f.text.empty() && !f.json.empty() && f.json[0] == '"';
        if (f.key == "request_id" && text) rid = f.text;
        if (f.key == "tenant_id" && text && id.tenant_id.empty()) tenant = f.text;
    }
    if (rid.empty()) rid = sys_request_id();
    const std::string ts = now_iso8601();
    Fields ring_row;
    std::string js = "{\"shape\":\"sys\"";
    js += ",\"level\":"      + json_str(level);
    js += ",\"event\":"      + json_str(event);
    js += ",\"request_id\":" + json_str(rid);
    js += ",\"service_id\":" + json_str(id.service_id);
    if (!tenant.empty()) js += ",\"tenant_id\":" + json_str(tenant);
    js += ",\"timestamp\":"  + json_str(ts);
    for (const auto& f : fields) {
        if (sys_envelope_key_(f.key) || f.key == "request_id" || f.key == "tenant_id") continue;
        js += ',' + json_str(f.key) + ':' + f.json;
        ring_row[f.key] = f.text;
    }
    js += "}\n";
    ring_row["level"]      = level;
    ring_row["event"]      = event;
    ring_row["request_id"] = rid;
    ring_row["service_id"] = id.service_id;
    ring_row["timestamp"]  = ts;
    if (!tenant.empty()) ring_row["tenant_id"] = tenant;
    push_sys_row(std::move(ring_row));
    if (&out == &std::cout) {
        js.pop_back();  // the newline
        write_stdout_line_(js);
    } else {
        out << js << std::flush;
    }
}

template <typename KeyValues>
inline void write_sys_line(std::ostream& out,
                           const std::string& level,
                           const std::string& event,
                           const KeyValues& fields) {
    std::vector<SysField> sf;
    for (const auto& kv : fields) sf.push_back({kv.first, json_str(kv.second), kv.second});
    write_sys_fields_(out, level, event, sf);
}

// The first `n` code points of the UTF-8 text `s`.
inline std::string utf8_prefix_(const std::string& s, std::size_t n) {
    std::size_t i = 0;
    for (std::size_t count = 0; i < s.size() && count < n; ++count) {
        ++i;
        while (i < s.size() && (static_cast<unsigned char>(s[i]) & 0xC0) == 0x80) ++i;
    }
    return s.substr(0, i);
}

// A sys line's envelope field redacted on its own, as spec
// persistent-streams §1.3 puts it back beside a marker: text cut to 256 code
// points, a number, boolean or null as it is, and nothing for an array, an
// object or a value over the cap alone.
inline bool sys_envelope_alone_(const std::string& key, const std::string& json,
                                SysField& out) {
    for (auto& f : redact_json_fields_({{key, json}})) {
        if (f.key != key || f.json.empty() || f.json[0] == '[' || f.json[0] == '{') continue;
        if (f.json[0] == '"') {
            const std::string text = utf8_prefix_(f.text, 256);
            out = {key, json_str(text), text};
        } else {
            out = f;
        }
        return true;
    }
    return false;
}

// Writes a sys line redacted whole: the message, level and fields go to the
// redactor as one object, so the size cap counts the line. Over the cap, or
// unredactable, the line is the marker with its envelope put back.
// `json_fields` are keys and JSON values.
inline void write_redacted_sys_(std::ostream& out,
                                const std::string& level,
                                const std::string& event,
                                const std::vector<std::pair<std::string, std::string>>& json_fields) {
    std::vector<std::pair<std::string, std::string>> row{
        {"level", json_str(level)}, {"event", json_str(event)}};
    for (const auto& f : json_fields) {
        if (!sys_envelope_key_(f.first)) row.push_back(f);
    }
    std::vector<SysField> fields = redact_json_fields_(row);
    bool marker = false;
    for (const auto& f : fields) {
        if ((f.key == "_truncated" || f.key == "_redact_failed") && f.json == "true") marker = true;
    }
    std::string redacted;
    if (!marker) {
        std::vector<SysField> rest;
        for (auto& f : fields) {
            if (f.key == "event") redacted = f.text;
            else if (f.key != "level") rest.push_back(std::move(f));
        }
        write_sys_fields_(out, level, redacted, rest);
        return;
    }
    SysField put;
    redacted = sys_envelope_alone_("event", json_str(event), put) ? put.text : "<truncated>";
    for (const auto& f : json_fields) {
        if (f.first != "request_id" && f.first != "node_id" && f.first != "logger") continue;
        if (sys_envelope_alone_(f.first, f.second, put)) fields.push_back(put);
    }
    write_sys_fields_(out, level, redacted, fields);
}

// SDK self-reports go to stderr so a slow stdout reader can't stall them.
// Redacted like other sys lines: a store error message can quote row values.
inline void drainer_sys_log(const std::string& level,
                            const std::string& event,
                            const std::vector<std::pair<std::string, std::string>>& fields) {
    std::vector<std::pair<std::string, std::string>> kv;
    for (const auto& f : fields) kv.push_back({f.first, json_str(f.second)});
    write_redacted_sys_(std::cerr, level, event, kv);
}

inline void drainer_sys_log_fields(const std::string& level,
                                   const std::string& event,
                                   const std::vector<SysField>& fields) {
    write_sys_fields_(std::cerr, level, event, fields);
}

}  // namespace detail_

inline void install_drainer_(const Config& cfg) {
    auto& g = detail_::globals();
    // Swap in the new drainer under the lock, then flush and stop the old
    // one outside it so emit() isn't blocked for up to 7 s. A put() that
    // reaches the old drainer after shutdown is refused (an
    // audit_drain_abandoned sys event) and the row is stored synchronously.
    std::shared_ptr<detail_::CFastenDrainer> next;
    if (g.strategy() == "queue") {
        std::function<void(const Row&)> sink_copy;
        {
            std::lock_guard<std::mutex> sk(g.sink_mu);
            sink_copy = g.audit_sink;
        }
        if (sink_copy) {
            next = std::make_shared<detail_::CFastenDrainer>(
                std::move(sink_copy),
                cfg.queue_capacity,
                std::chrono::milliseconds(cfg.queue_retry_initial_ms),
                std::chrono::milliseconds(cfg.queue_retry_max_ms),
                !cfg.disable_queue_jitter,
                cfg.queue_drain_max_attempts);
        }
    }
    std::shared_ptr<detail_::CFastenDrainer> old;
    {
        std::lock_guard<std::mutex> lk(g.drainer_mu);
        old = g.drainer;
        g.drainer = next;
        if (old) g.retiring_drainers.push_back(old);
    }
    if (old) {
        const std::size_t unstored_before = old->unstored();
        const bool flushed = old->flush(std::chrono::seconds(5));
        old->shutdown(std::chrono::seconds(2));
        const std::size_t unstored = old->unstored() - unstored_before;
        {
            std::lock_guard<std::mutex> lk(g.drainer_mu);
            auto& r = g.retiring_drainers;
            r.erase(std::remove(r.begin(), r.end(), old), r.end());
        }
        if (!flushed || unstored > 0) {
            detail_::drainer_sys_log_fields("warn", "audit_drain_install_incomplete", {
                {"flushed", flushed ? "true" : "false", flushed ? "true" : "false"},
                {"unstored", std::to_string(unstored), std::to_string(unstored)}});
        }
    }
}

// Drainer stats, or nullptr when no drainer is running (raise mode, or no
// sink at init()).
inline std::unique_ptr<QueueStats> queue_stats() {
    auto& g = detail_::globals();
    std::lock_guard<std::mutex> lk(g.drainer_mu);
    if (!g.drainer) return nullptr;
    return std::unique_ptr<QueueStats>(new QueueStats(g.drainer->stats()));
}

// Wait until queued audit rows are written or the timeout passes. Returns
// true if everything drained, and true at once when no drainer is running.
// A drainer a re-init is replacing is waited for as well. Each drainer gets
// at least 1 ms, so flush(0) is true when nothing is queued.
inline bool flush(std::chrono::milliseconds timeout = std::chrono::milliseconds(5000)) {
    auto& g = detail_::globals();
    std::vector<std::shared_ptr<detail_::CFastenDrainer>> ds;
    {
        std::lock_guard<std::mutex> lk(g.drainer_mu);
        ds = g.retiring_drainers;
        if (g.drainer) ds.push_back(g.drainer);
    }
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    bool drained = true;
    for (const auto& d : ds) {
        const auto left = deadline - std::chrono::steady_clock::now();
        // Rounded up, and never below 1 ms.
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(left);
        if (ms < left) ++ms;
        if (ms < std::chrono::milliseconds(1)) ms = std::chrono::milliseconds(1);
        if (!d->flush(ms)) drained = false;
    }
    return drained;
}

// Stop the drainer; rows still queued get one last attempt without retries.
// Afterwards emit() calls the sink directly. The drainer is in
// retiring_drainers while it stops, so a shutdown() on another thread waits
// for it too.
inline void uninstall_drainer() {
    auto& g = detail_::globals();
    std::shared_ptr<detail_::CFastenDrainer> old;
    {
        std::lock_guard<std::mutex> lk(g.drainer_mu);
        old = g.drainer;
        g.drainer.reset();
        if (old) g.retiring_drainers.push_back(old);
    }
    if (old) {
        old->shutdown(std::chrono::seconds(2));
        old->wait_closed();
        std::lock_guard<std::mutex> lk(g.drainer_mu);
        auto& r = g.retiring_drainers;
        r.erase(std::remove(r.begin(), r.end(), old), r.end());
    }
}

// Write queued rows, stop the drainer and drop the audit sink. When it
// returns, nothing calls the sink: it waits for emit() calls already running
// the sink on other threads, and for a drainer an init() is replacing. The
// engine is a static, destroyed after main()'s locals, so call this (or hold
// a ShutdownGuard) before anything the sink writes to is destroyed. Don't
// call it from the sink, or while another thread runs init().
// Returns false if rows were still queued when the timeout passed; they get
// one last attempt before the drainer stops.
inline bool shutdown(std::chrono::milliseconds timeout = std::chrono::milliseconds(5000)) {
    auto& g = detail_::globals();
    const bool drained = flush(timeout);
    uninstall_drainer();
    std::vector<std::shared_ptr<detail_::CFastenDrainer>> retiring;
    {
        std::lock_guard<std::mutex> lk(g.drainer_mu);
        retiring = g.retiring_drainers;
    }
    for (const auto& d : retiring) {
        d->shutdown(std::chrono::seconds(2));
        d->wait_closed();
    }
    std::unique_lock<std::mutex> lk(g.sink_mu);
    g.audit_sink = nullptr;
    g.sink_idle.wait(lk, [&g] { return g.sink_calls == 0; });
    return drained;
}

// Calls shutdown() when it goes out of scope. Declare it after the store
// the sink writes to, so it runs before the store is destroyed:
//
//   fasten::SqliteStore store("audit.db");
//   fasten::set_audit_sink(store.sink());
//   fasten::init({"svc", "node"});
//   fasten::ShutdownGuard guard;
class ShutdownGuard {
public:
    ShutdownGuard() = default;
    ShutdownGuard(const ShutdownGuard&) = delete;
    ShutdownGuard& operator=(const ShutdownGuard&) = delete;
    ~ShutdownGuard() {
        try {
            shutdown();
        } catch (const std::exception& e) {
            std::cerr << "fasten: shutdown failed: " << e.what() << std::endl;
        } catch (...) {
            std::cerr << "fasten: shutdown failed" << std::endl;
        }
    }
};

// New 12-char hex request id: the first 12 random hex digits of a
// fasten-core event id.
inline std::string mint_id() {
    return detail_::mint_core_id_("event").substr(4, 12);
}

// Set the request id for the current thread. RequestScope also restores
// the previous one.
inline void set_request_id(const std::string& id) {
    detail_::tl_request_id() = id;
}

inline std::string current_request_id() {
    return detail_::tl_request_id();
}

// Sets the thread's request_id and restores the previous one on exit.
//
//   fasten::RequestScope scope;           // mints a new id
//   fasten::RequestScope scope("req-42"); // uses provided id
//   scope.id()                            // read the active id
struct RequestScope {
    std::string prev_;
    bool        owns_ = true;

    explicit RequestScope(std::string rid = "") {
        prev_ = detail_::tl_request_id();
        detail_::tl_request_id() = rid.empty() ? mint_id() : std::move(rid);
    }

    const std::string& id() const { return detail_::tl_request_id(); }

    ~RequestScope() {
        if (owns_) detail_::tl_request_id() = prev_;
    }

    RequestScope(const RequestScope&) = delete;
    RequestScope& operator=(const RequestScope&) = delete;

    RequestScope(RequestScope&& o) noexcept
        : prev_(std::move(o.prev_)), owns_(o.owns_) { o.owns_ = false; }
};

// Options for emit(), set with target(), actor(), detail() and method().
struct EmitOpts {
    std::string target;
    std::string actor      = "system";
    std::string actor_kind = "service";
    std::string method_val = "sdk";
    Fields      fields;
};

inline std::function<void(EmitOpts&)> target(const std::string& t) {
    return [t](EmitOpts& o) { o.target = t; };
}
inline std::function<void(EmitOpts&)> actor(const std::string& a,
                                             const std::string& kind = "service") {
    return [a, kind](EmitOpts& o) { o.actor = a; o.actor_kind = kind; };
}
inline std::function<void(EmitOpts&)> detail(Fields d) {
    return [d](EmitOpts& o) { o.fields = d; };
}
inline std::function<void(EmitOpts&)> method(const std::string& m) {
    return [m](EmitOpts& o) { o.method_val = m; };
}

namespace detail_ {

// Builds the row for `code` with fasten_row_build and writes its NDJSON
// line to stdout. Core sets the ids, the timestamp, the PII markers and the
// redacted, size-capped detail.
inline Row make_row_(const std::string& code, const EmitOpts& o) {
    auto& g = globals();
    const auto id = g.identity();
    if (id.service_id.empty()) {
        throw InitError("emit: fasten::init() must be called first");
    }

    std::string meta_json;
    {
        std::lock_guard<std::mutex> lk(g.reg_mu);
        auto it = g.registry.find(code);
        if (it == g.registry.end()) {
            throw std::invalid_argument("fasten: unknown audit code: " + code);
        }
        meta_json = meta_to_codes_json_entry(code, it->second);
    }

    const std::string& rid = detail_::tl_request_id();
    if (!rid.empty() && !detail_::is_sentinel(rid)) g.boot_over = true;

    // An empty request_id is minted by core; an empty method is left out so
    // core's "sdk" applies.
    std::string head = "{\"code\":" + json_str(code);
    head += ",\"target\":" + json_str(o.target);
    head += ",\"actor\":" + json_str(o.actor);
    head += ",\"actor_kind\":" + json_str(o.actor_kind);
    if (!o.method_val.empty()) head += ",\"method\":" + json_str(o.method_val);
    if (!rid.empty()) head += ",\"request_id\":" + json_str(rid);
    head += ",\"service_id\":" + json_str(id.service_id);
    head += ",\"source_node_id\":" + json_str(id.node_id);
    if (!id.tenant_id.empty()) head += ",\"tenant_id\":" + json_str(id.tenant_id);
    head += ",\"meta\":" + meta_json;

    std::string row_json, msg;
    const auto build = [&](const std::string& tail) {
        char* out = nullptr;
        char* err = nullptr;
        const int32_t rc = fasten_row_build((head + tail).c_str(), &out, &err);
        row_json = take_core_str_(out);
        msg = take_core_str_(err);
        return row_json.empty() && rc == 0 ? kErrUnknown : rc;
    };
    const RedactConfig cfg = g.redaction();
    int32_t rc = build(",\"redact\":" + redact_options_json_(cfg, true) +
                       ",\"detail\":" + fields_to_json(o.fields, code) + "}");
    if (rc != 0) {
        // Options core refuses fail every redaction: the row is still
        // written, with every detail value replaced, as a log line is.
        std::string probe;
        const int32_t redact_rc = core_redact_json_("{}", cfg, probe);
        if (redact_rc != 0) {
            const Fields masked =
                redact_all_values_(o.fields, redact_replacement_(cfg), redact_rc, code);
            rc = build(",\"redact\":" + redact_options_json_(cap_only_(cfg), true) +
                       ",\"detail\":" + fields_to_json(masked, code) + "}");
        }
    }
    if (rc != 0) {
        if (msg.compare(0, 10, "register: ") == 0) msg.erase(0, 10);
        if (msg.empty()) msg = "fasten_row_build failed";
        if (rc == kErrBadJson) throw std::invalid_argument("fasten: emit: " + msg);
        throw std::runtime_error("fasten: emit: " + msg);
    }

    // NDJSON audit line on stdout, or Config::output: the row's JSON with
    // "shape" first.
    write_stdout_line_("{\"shape\":\"audit\"," + row_json.substr(1));
    return row_from_json_(row_json);
}

}  // namespace detail_

template<typename... Opts>
inline Row emit(const std::string& code, Opts&&... opts) {
    auto& g = detail_::globals();
    EmitOpts o;
    // Apply each option in order (C++14 has no fold expressions).
    int dummy[] = {0, (std::forward<Opts>(opts)(o), 0)...};
    (void)dummy;
    Row row = detail_::make_row_(code, o);
    const std::string strategy = g.strategy();

    {
        std::shared_ptr<detail_::CFastenDrainer> drainer_copy;
        {
            std::lock_guard<std::mutex> lk(g.drainer_mu);
            drainer_copy = g.drainer;
        }
        // A row the drainer refuses (a re-init stopped it) is stored below.
        const bool offered = drainer_copy && strategy == "queue";
        const bool queued  = offered && drainer_copy->put(row);
        if (!queued) {
            std::function<void(const Row&)> sink_copy;
            {
                std::lock_guard<std::mutex> lk(g.sink_mu);
                sink_copy = g.audit_sink;
                if (sink_copy) ++g.sink_calls;
            }
            // Ends the counted call however the sink returns.
            struct SinkCall {
                detail_::Globals& g;
                bool active;
                ~SinkCall() {
                    if (!active) return;
                    std::lock_guard<std::mutex> lk(g.sink_mu);
                    if (--g.sink_calls == 0) g.sink_idle.notify_all();
                }
            } call{g, static_cast<bool>(sink_copy)};
            if (sink_copy) {
                if (strategy == "raise") {
                    try {
                        sink_copy(row);
                    } catch (const std::exception& e) {
                        throw AuditStoreError(e.what());
                    } catch (...) {
                        throw AuditStoreError("unknown exception");
                    }
                } else {
                    // Queue mode with no drainer (sink registered after
                    // init()), or the drainer refused the row: call the
                    // sink here and report failures as sys events.
                    try {
                        sink_copy(row);
                        if (offered) {
                            // Follows the abandoned event.
                            detail_::drainer_sys_log("info",
                                "audit_drain_stored_inline",
                                {{"row_id", row.id}});
                        }
                    } catch (const std::exception& e) {
                        // The first line of the store's error is logged.
                        detail_::drainer_sys_log("error",
                            "audit_sync_fallback_failed",
                            {{"error", detail_::first_line_(e.what())},
                             {"row_id", row.id}});
                    } catch (...) {
                        detail_::drainer_sys_log("error",
                            "audit_sync_fallback_failed",
                            {{"error", "unknown exception"},
                             {"row_id", row.id}});
                    }
                }
            }
        }
    }

    return row;
}

// Codes whose rows may carry personal data in detail (spec §7):
// pii_in_detail, or retention class short. Sorted.
inline std::vector<std::string> pii_codes() {
    std::vector<std::string> out;
    for (const auto& kv : registry()) {
        if (kv.second.pii_in_detail || kv.second.retention_class == Retention::Short)
            out.push_back(kv.first);
    }
    std::sort(out.begin(), out.end());
    return out;
}

namespace detail_ {

inline void ensure_redaction_code_() {
    static std::mutex mu;
    std::lock_guard<std::mutex> lk(mu);
    {
        auto& g = globals();
        std::lock_guard<std::mutex> rk(g.reg_mu);
        if (g.registry.count(kAuditRowRedacted)) return;
    }
    Meta m;
    m.domain          = "fasten";
    m.category        = "retention";
    m.action          = "redact";
    m.severity        = Sev::Warn;
    m.description     = "Audit row detail destroyed under a retention policy";
    m.emitter         = "fasten";
    m.retention_class = Retention::Long;
    register_codes("fasten", {{kAuditRowRedacted, m}});
}

}  // namespace detail_

// Redacts the detail of rows with a PII code (pii_codes()) older than
// `before`, and returns their ids. Rows are never deleted: detail becomes the
// JSON literal null and the row keeps its id, seq and place in the table.
//
// For each row an AUDIT_ROW_REDACTED row (target = the row's id) is inserted
// with store.insert() first, then the row is redacted. The insert goes to the
// store directly, not through the queue, so the record exists before the data
// is gone; if it throws, that row is left as it was.
//
// `store` is SqliteStore, PostgresStore, or any type with insert(Row),
// list_redaction_candidates() and redact_rows() of the same shape. fasten has
// no background loop here: call this on a schedule, e.g. daily with
// before = now - 30 days. Needs init(). A sealed form-"1" row is not redacted
// (its detail is in the hash); those are counted on the sys stream as
// pii_redaction_skipped_legacy_form.
template<typename Store>
inline std::vector<std::string> redact_expired(
    Store& store,
    std::chrono::system_clock::time_point before,
    std::string reason = "retention")
{
    std::vector<std::string> redacted;
    const auto codes = pii_codes();
    if (codes.empty()) return redacted;
    detail_::ensure_redaction_code_();
    int64_t skipped = 0;
    const auto candidates = store.list_redaction_candidates(before, codes, &skipped);
    if (skipped > 0) {
        detail_::drainer_sys_log("warn", "pii_redaction_skipped_legacy_form",
            {{"rows", std::to_string(skipped)},
             {"reason", "sealed under canonical form 1, detail is in the hash; "
                        "the personal data in these rows still exists"}});
    }
    if (reason.empty()) reason = "retention";
    for (const auto& c : candidates) {
        EmitOpts o;
        o.target = c.first;
        o.fields = {{"redacted_seq", std::to_string(c.second)},
                    {"reason", reason},
                    {"redacted_id", c.first}};
        store.insert(detail_::make_row_(kAuditRowRedacted, o));
        for (auto& id : store.redact_rows({c.first})) redacted.push_back(std::move(id));
    }
    return redacted;
}

// Newest-first reads of the in-process log buffers.
inline std::vector<Fields> query_syslog(
    size_t             limit      = 100,
    const std::string& level      = "",
    const std::string& request_id = "")
{
    return detail_::globals().syslog_ring.query(limit, level, request_id);
}

inline std::vector<Fields> query_api(
    size_t             limit      = 100,
    const std::string& request_id = "",
    const std::string& method_str = "",
    const std::string& path       = "")
{
    return detail_::globals().api_ring.query(limit, "", request_id, method_str, path);
}

// Structured logs: redacted {"shape":"sys"} lines on stdout, also kept
// for query_syslog().
namespace log {

inline void _write(const std::string& level, const std::string& event,
                   const Fields& fields)
{
    std::vector<std::pair<std::string, std::string>> kv;
    for (const auto& f : fields) kv.push_back({f.first, detail_::json_str(f.second)});
    detail_::write_redacted_sys_(std::cout, level, event, kv);
}

inline void debug(const std::string& event, const Fields& f = {}) { _write("debug",    event, f); }
inline void info (const std::string& event, const Fields& f = {}) { _write("info",     event, f); }
inline void warn (const std::string& event, const Fields& f = {}) { _write("warn",     event, f); }
inline void error(const std::string& event, const Fields& f = {}) { _write("error",    event, f); }

} // namespace log

namespace scheduler {

// Scope for one scheduled job run, with request id run_id or a new
// "sched-<service_id>-<12 hex>" sentinel (spec persistent-streams §7).
//
//   auto scope = fasten::scheduler::job_run();
//   fasten::emit("JOB_STARTED", ...);
inline RequestScope job_run(const std::string& run_id = "") {
    std::string rid = run_id.empty()
        ? detail_::mint_sentinel("sched", detail_::globals().identity().service_id)
        : run_id;
    return RequestScope(std::move(rid));
}

} // namespace scheduler

} // namespace fasten
