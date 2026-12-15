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
    int32_t fasten_redact_config(
        const char* overrides_json, char** out_options_json, char** out_err);
    int32_t fasten_redact_marker(
        const char* kind, char** out_json, char** out_err);
    uint64_t fasten_ring_max_bytes(void);
    int32_t fasten_register_codes_ex(
        const char* domain, const char* codes_json, const char* source,
        char** out_result_json, char** out_err);
    int32_t fasten_catalog_load_doc(
        const char* source_path, const char* doc_json,
        char** out_result_json, char** out_err);
    int32_t fasten_catalog_reload(
        const char* docs_json, char** out_result_json, char** out_err);
    int32_t fasten_registry_pii_codes(char** out_json, char** out_err);
    int32_t fasten_registry_dump(char** out_csv, char** out_err);
    int32_t fasten_mint_id(
        const char* kind, const char* service_id, char** out_id, char** out_err);
    int32_t fasten_row_build(
        const char* input_json, char** out_row_json, char** out_err);
    int32_t fasten_meta_of(
        const char* code, char** out_json, char** out_err);
    void fasten_registry_clear(void);
    void fasten_store_free_str(char* s);

    // Opaque store handle, and queues addressed by id.
    struct FastenStore;
    void fasten_store_close(struct FastenStore* store);
    int32_t fasten_queue_open(
        struct FastenStore* store, const char* config_json, uint64_t replaces_id,
        uint64_t* out_id, char** out_err);
    int32_t fasten_queue_open_pull(
        const char* config_json, uint64_t replaces_id, uint64_t* out_id, char** out_err);
    int32_t fasten_queue_submit(
        uint64_t id, const char* row_json, char** out_result_json, char** out_err);
    int32_t fasten_queue_next(
        uint64_t id, uint64_t timeout_ms, char** out_item_json, char** out_err);
    int32_t fasten_queue_settle(
        uint64_t id, uint64_t token, const char* result_json, char** out_err);
    int32_t fasten_queue_flush(
        uint64_t id, uint64_t timeout_ms, int* out_fully_drained, char** out_err);
    int32_t fasten_queue_stats_json(uint64_t id, char** out_json, char** out_err);
    int32_t fasten_queue_close(
        uint64_t id, uint64_t timeout_ms, char** out_report_json, char** out_err);
    int32_t fasten_store_connect(
        const char* backend, const char* connstr, const char* table,
        const char* options_json, struct FastenStore** out_store, char** out_err);
    int32_t fasten_store_insert_returning(
        struct FastenStore* store, const char* row_json, char** out_row_json, char** out_err);
    int32_t fasten_store_chain_rows(
        struct FastenStore* store, const char* filter_json, char** out_rows_json, char** out_err);
    int32_t fasten_chain_verify(
        const char* rows_json, const char* checkpoints_json, int partial,
        char** out_result_json, char** out_err);
    int32_t fasten_store_list_redaction_candidates(
        struct FastenStore* store, const char* before_iso8601, const char* codes_json,
        char** out_json, uint64_t* out_skipped, char** out_err);
    int32_t fasten_store_redact_rows(
        struct FastenStore* store, const char* ids_json, char** out_ids_json, char** out_err);
    int32_t fasten_store_read(
        struct FastenStore* store, const char* query_json, char** out_rows_json, char** out_err);
    int32_t fasten_store_read_count(
        struct FastenStore* store, const char* query_json, uint64_t* out_count, char** out_err);
    int32_t fasten_store_search(
        struct FastenStore* store, const char* search_json, char** out_rows_json, char** out_err);
    int32_t fasten_store_sources(
        struct FastenStore* store, const char* since, const char* until,
        char** out_json, char** out_err);
    int32_t fasten_store_chain_tail(
        struct FastenStore* store, const char* node, uint32_t limit,
        char** out_rows_json, char** out_err);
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

// fasten-core's default size cap on a detail or log line.
constexpr uint64_t kMaxDetailBytesDefault = 64 * 1024;

using Fields = std::unordered_map<std::string, std::string>;

struct Meta {
    // ── FASTEN GENERATED: Meta ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
    // The code's key. register fills it from the catalog key and refuses a
    // value that differs from it.
    std::string id;
    // Adopter-defined domain the code belongs to.
    Domain domain;
    // Groups codes within the domain.
    std::string category;
    // What the code records being done.
    std::string action;
    // Ascending severity level.
    Sev severity = Sev::Info;
    // What the event means, for people reading the catalog.
    std::string description;
    // The component that emits the code.
    std::string emitter;
    // How long rows of this code are kept. register makes a pii_in_detail code
    // short.
    Retention retention_class = Retention::Medium;
    // The catalog's high_volume flag, held with the code.
    bool high_volume = false;
    // The detail holds personal data: emit keeps only detail_passthrough_keys,
    // register makes the code short retention, and the row carries
    // pii_in_detail so retention redacts its detail.
    bool pii_in_detail = false;
    // With pii_in_detail, the detail keys emit keeps. Their values still pass
    // through the redactor.
    std::vector<std::string> detail_passthrough_keys;
    // The catalog's declared_unused flag, held with the code.
    bool declared_unused = false;
    // ── END FASTEN GENERATED: Meta ──────────────────────────────────────────────────
};

// An audit row; the fields are generated from spec/row-schema.json. On the
// wire, an empty tenant_id is null, and an empty shipped_at or chain field is
// left out.
struct Row {
    // ── FASTEN GENERATED: Row ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
    // Schema version; readers MUST tolerate higher values on best-effort.
    std::string wire_version = "1";
    // `evt-<20 hex chars>`
    std::string id;
    // Dedup key for replication; equals id on first emission.
    std::string origin_id;
    // Per-node counter, allocated by the audit store; orders rows whose
    // timestamps tie. 0 on a row no store has allocated.
    int64_t monotonic_seq = 0;
    // UTC ISO-8601 with a Z suffix and microsecond precision, e.g.
    // 2026-06-15T10:30:45.123456Z.
    std::string timestamp;
    // SCREAMING_SNAKE registered code.
    std::string code;
    // Denormalised from code.Meta.
    std::string action;
    // Ascending severity level.
    std::string severity = "info";
    // The service that emitted the row: the init argument, or FASTEN_SERVICE_ID
    // in the SDKs that read the environment. See
    // <https://fasten.sh/docs/identity-model/>.
    std::string service_id;
    // The node that emitted the row: the init argument, or FASTEN_NODE_ID in
    // the SDKs that read the environment; each node keeps a chain of its own. A
    // node's site is not on the row; fasten fleet keeps it in its node
    // registry.
    std::string source_node_id;
    // The tenant (customer) the row belongs to; a reader scoped to a tenant
    // returns only its rows. Always present on the wire; null when unset.
    std::string tenant_id;
    // Who acted: a user, service or agent id.
    std::string actor = "system";
    // WHO anchor — who initiated the action.
    std::string actor_kind = "service";
    // WHOM anchor: what the action was done to.
    std::string target;
    // Denormalised from code.Meta.
    std::string category;
    // Adopter-defined domain, e.g. node, user, billing.
    std::string domain;
    // HOW anchor — how the event was triggered.
    std::string method = "sdk";
    // Correlation id, never empty. Most SDKs mint 12 hex characters. An HTTP
    // shim keeps a caller's X-Request-ID when it is 1 to 128 characters of
    // letters, digits, '.', '_' and '-'. Background work gets
    // `<kind>-<service_id>-<12 hex>`, and a caller can set any id in code, so
    // the schema sets no pattern.
    std::string request_id;
    // Arbitrary key-value pairs; secret keys are redacted. null once retention
    // has redacted the row (spec §7.1).
    Fields detail;
    // True when the row's code is registered with pii_in_detail, so retention
    // redacts its detail.
    bool pii_in_detail = false;
    // Set once the row has been relayed upstream; null or absent until then.
    std::string shipped_at;
    // Which canonical form the hash was computed over (spec §1.4). Absent means
    // "1".
    std::string canonical_form_id;
    // On a sealed row, the hash of the node's last sealed row before it in the
    // source_node_id chain (spec §2.1), or the sentinel 'genesis' when there is
    // none.
    std::string prev_hash;
    // Hex SHA-256 of canonical JSON of this row with the 'hash' key excluded.
    // Empty string on unsealed rows (written before hash-chain support, or
    // allocated without sealing, spec §8.2).
    std::string hash;
    // Form "2": the salt of detail_commitment. Stored, not hashed; empty once
    // the row is redacted. null or absent on a row that is not sealed yet.
    std::string detail_salt;
    // Form "2": hex SHA-256 over detail_salt and the canonical JSON of detail.
    // The row hash covers this in place of detail, so detail can be redacted
    // without breaking the chain.
    std::string detail_commitment;
    // ── END FASTEN GENERATED: Row ──────────────────────────────────────────────────

    std::string to_json() const;
    std::string to_cloud_event_json() const;
};

class Sealer;

// A sink that stores a row this node originated and returns it as stored,
// sealed with `seal` (see set_allocating_audit_sink()).
using AllocatingAuditSink = std::function<Row(const Row& row, const Sealer& seal)>;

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
static constexpr int32_t kErrDrainerStopped = 10;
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

inline std::string json_string_array_(const std::vector<std::string>& items) {
    std::string out = "[";
    for (size_t i = 0; i < items.size(); ++i) {
        if (i) out += ',';
        out += json_str(items[i]);
    }
    return out + "]";
}

// The fasten_redact_opts options fasten_redact_config resolves for
// `overrides_json`. Throws std::invalid_argument with core's message when it
// refuses them.
inline std::string core_redact_config_(const std::string& overrides_json) {
    char* out = nullptr;
    char* err = nullptr;
    const int32_t rc = fasten_redact_config(overrides_json.c_str(), &out, &err);
    const std::string opts = take_core_str_(out);
    const std::string msg = take_core_str_(err);
    if (rc != 0 || opts.empty()) {
        throw std::invalid_argument(msg.empty() ? "redaction settings refused" : msg);
    }
    return opts;
}

// fasten_redact_marker's JSON for `kind`, or "" if core gives none.
inline std::string core_redact_marker_(const char* kind) {
    char* out = nullptr;
    char* err = nullptr;
    fasten_redact_marker(kind, &out, &err);
    take_core_str_(err);
    return take_core_str_(out);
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

// A Meta as the JSON fasten_register_codes_ex takes. An empty id is left
// out, so core takes the key.
inline std::string meta_to_codes_json_entry(const Meta& m)
{
    std::string out = "{";
    out += "\"domain\":"            + json_str(m.domain);
    out += ",\"category\":"         + json_str(m.category);
    out += ",\"action\":"           + json_str(m.action);
    out += ",\"severity\":"         + json_str(sev_str(m.severity));
    out += ",\"description\":"      + json_str(m.description);
    out += ",\"emitter\":"          + json_str(m.emitter);
    if (!m.id.empty()) out += ",\"id\":" + json_str(m.id);
    out += ",\"retention_class\":"  + json_str(fasten::to_string(m.retention_class));
    out += ",\"high_volume\":";     out += (m.high_volume   ? "true" : "false");
    out += ",\"pii_in_detail\":";   out += (m.pii_in_detail ? "true" : "false");
    out += ",\"declared_unused\":"; out += (m.declared_unused ? "true" : "false");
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

// Parse a Meta JSON object as fasten_meta_of and the catalog calls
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
        else if (k == "declared_unused") m.declared_unused = v == "true";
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

// A ring row's size: the bytes of the JSON fields_to_json writes for it.
inline size_t ring_row_bytes_(const Fields& row) {
    return fields_to_json(row).size();
}

// Bounded, newest-first buffer behind query_syslog() and query_api(): at
// most max rows, and at most max_bytes of their JSON (FASTEN_RING_MAX_BYTES,
// 64 MiB unset). The oldest go first.
struct RingBuffer {
    size_t             max_;
    uint64_t           max_bytes_;
    uint64_t           bytes_ = 0;
    std::deque<Fields> buf_;
    std::deque<size_t> sizes_;
    mutable std::mutex mu_;

    explicit RingBuffer(size_t max = 2000, uint64_t max_bytes = fasten_ring_max_bytes())
        : max_(max), max_bytes_(max_bytes) {}

    RingBuffer(const RingBuffer&) = delete;
    RingBuffer& operator=(const RingBuffer&) = delete;

    void push(Fields row) {
        const size_t n = ring_row_bytes_(row);
        std::lock_guard<std::mutex> lk(mu_);
        buf_.push_front(std::move(row));
        sizes_.push_front(n);
        bytes_ += n;
        while (!buf_.empty() && (buf_.size() > max_ || bytes_ > max_bytes_)) {
            buf_.pop_back();
            bytes_ -= sizes_.back();
            sizes_.pop_back();
        }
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
        sizes_.clear();
        bytes_ = 0;
    }

    // Sets the byte cap and drops the oldest rows past it.
    void set_max_bytes(uint64_t max_bytes) {
        std::lock_guard<std::mutex> lk(mu_);
        max_bytes_ = max_bytes;
        while (!buf_.empty() && bytes_ > max_bytes_) {
            buf_.pop_back();
            bytes_ -= sizes_.back();
            sizes_.pop_back();
        }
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
    std::size_t lost_total           = 0;  // rows reported lost at stop
    std::size_t unstored_total       = 0;  // dead-lettered plus lost
    std::size_t events_dropped       = 0;  // sys events the queue dropped
};

namespace detail_ {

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
    r.canonical_form_id = str("canonical_form_id");
    r.prev_hash         = str("prev_hash");
    r.hash              = str("hash");
    r.detail_salt       = str("detail_salt");
    r.detail_commitment = str("detail_commitment");
    return r;
}

// The keys the SDK always sets on a sys line. A field with one of these
// names is left out, so each key appears once and holds the SDK's value.
// request_id and tenant_id are written once too, but a field can supply
// them (see write_sys_fields_).
inline bool sys_envelope_key_(const std::string& key) {
    return key == "shape" || key == "level" || key == "event" ||
           key == "service_id" || key == "timestamp";
}

// The JSON text of member `key` of a JSON object, or "" when absent.
inline std::string json_member_(const std::string& j, const char* key) {
    for (auto& kv : split_json_object_(j)) {
        if (kv.first == key) return kv.second;
    }
    return "";
}

inline void write_redacted_sys_(std::ostream& out,
                                const std::string& level,
                                const std::string& event,
                                const std::vector<std::pair<std::string, std::string>>& json_fields);
inline void write_stdout_line_(const std::string& line);
// Count a sink call that shutdown() waits for. A queue's sink call starts
// only while the queue is not abandoned, and shutdown() abandons every
// queue before it waits, so a call counted after the wait never starts.
inline void sink_call_begin_();
inline std::vector<std::string> json_array_strings_(const std::string& json);
inline void sink_call_end_();
// False once the engine is destroyed at exit, for a detached pump that
// outlives it.
inline std::atomic<bool>& engine_alive_();

// How many items an audit_queue_events_dropped line says were stored rows
// or said their row was stored: its stored_row_ids and
// stored_row_ids_omitted. 0 for any other line.
inline std::size_t stored_items_dropped_(const std::string& line) {
    std::size_t n = 0;
    bool dropped_event = false;
    for (const auto& kv : split_json_object_(line)) {
        if (kv.first == "event") {
            dropped_event = json_value_text_(kv.second) == "audit_queue_events_dropped";
        } else if (kv.first == "stored_row_ids") {
            n += json_array_strings_(kv.second).size();
        } else if (kv.first == "stored_row_ids_omitted") {
            try { n += static_cast<std::size_t>(std::stoull(kv.second)); } catch (...) {}
        }
    }
    return dropped_event ? n : 0;
}

// How long uninstall_drainer(), shutdown() and a queue's destructor give a
// queue to make its last attempts and its pump to finish.
constexpr std::chrono::milliseconds kQueueStopTimeout{2000};

// How long a pump waits after a failed fasten_queue_next before it takes
// again, and how often it reports a run of such failures.
constexpr std::chrono::milliseconds kPumpRetryWait{100};
constexpr std::chrono::milliseconds kPumpReportEvery{10000};

// fasten_queue_next, fasten_queue_flush and fasten_queue_settle as a Queue
// calls them; tests swap them to make a call fail.
using QueueNextFn   = int32_t (*)(uint64_t, uint64_t, char**, char**);
using QueueFlushFn  = int32_t (*)(uint64_t, uint64_t, int*, char**);
using QueueSettleFn = int32_t (*)(uint64_t, uint64_t, const char*, char**);
inline int32_t core_queue_next_(uint64_t id, uint64_t timeout_ms, char** out, char** err) {
    return fasten_queue_next(id, timeout_ms, out, err);
}
inline int32_t core_queue_flush_(uint64_t id, uint64_t timeout_ms, int* drained, char** err) {
    return fasten_queue_flush(id, timeout_ms, drained, err);
}
inline std::atomic<QueueNextFn>& queue_next_fn_() {
    static std::atomic<QueueNextFn> fn{&core_queue_next_};
    return fn;
}
inline std::atomic<QueueFlushFn>& queue_flush_fn_() {
    static std::atomic<QueueFlushFn> fn{&core_queue_flush_};
    return fn;
}
inline int32_t core_queue_settle_(uint64_t id, uint64_t token, const char* result, char** err) {
    return fasten_queue_settle(id, token, result, err);
}
inline std::atomic<QueueSettleFn>& queue_settle_fn_() {
    static std::atomic<QueueSettleFn> fn{&core_queue_settle_};
    return fn;
}

inline void warn_sink_failure_(const std::string& row_id, const std::string& what);

// A fasten-core queue (spec/drainer-conformance.md §11) and the pump thread
// that takes its items. Over a fasten-core store core writes each row, and
// the pump writes the sealed row as a second audit line (spec
// chain-replication §8); in pull mode the pump hands each insert to the sink,
// settles it, and writes the row the sink returns as that line when it is
// sealed. Sys events go to stderr and the sys ring.
class Queue {
  public:
    // A null `store` opens a pull-mode queue whose rows go to `sink`, which
    // returns each row as stored.
    Queue(std::function<Row(const Row&)> sink, struct FastenStore* store,
          const std::string& config_json, uint64_t replaces_id)
        : st_(std::make_shared<State>()) {
        st_->sink = std::move(sink);
        st_->sealed = store && config_json.find("\"notify_stored\":true") != std::string::npos;
        char* err = nullptr;
        const int32_t rc = store
            ? fasten_queue_open(store, config_json.c_str(), replaces_id, &st_->id, &err)
            : fasten_queue_open_pull(config_json.c_str(), replaces_id, &st_->id, &err);
        const std::string msg = take_core_str_(err);
        if (rc != 0) throw std::runtime_error("fasten: queue: " + (msg.empty() ? "open failed" : msg));
        const std::shared_ptr<State> st = st_;
        try {
            pump_ = std::thread([st] { pump(st); });
        } catch (...) {
            fasten_queue_close(st_->id, 0, nullptr, nullptr);
            throw;
        }
        pump_id_ = pump_.get_id();
    }

    ~Queue() { close(kQueueStopTimeout); }

    Queue(const Queue&)            = delete;
    Queue& operator=(const Queue&) = delete;

    uint64_t id() const { return st_->id; }

    // False when the queue has closed without taking the row: the caller
    // stores it itself. A row a closing queue refuses in pull mode is stored
    // here through the sink, and core reports the outcome.
    bool put(const Row& row) {
        char* out = nullptr;
        char* err = nullptr;
        const int32_t rc = fasten_queue_submit(st_->id, row.to_json().c_str(), &out, &err);
        take_core_str_(err);
        const std::string result = take_core_str_(out);
        if (rc != 0) return false;
        const std::string token = json_member_(result, "insert_token");
        if (!token.empty()) {
            std::string outcome;
            Row stored;
            {
                sink_call_begin_();
                struct End { ~End() { sink_call_end_(); } } end;
                outcome = call_sink(*st_, row, &stored);
            }
            settle_and_write_(*st_, token, outcome, stored);
            return true;
        }
        const std::string stored = json_member_(result, "row");
        if (!stored.empty()) write_sealed_(stored);
        return true;
    }

    QueueStats stats() const {
        QueueStats s;
        char* out = nullptr;
        char* err = nullptr;
        fasten_queue_stats_json(st_->id, &out, &err);
        take_core_str_(err);
        const auto count = [](const std::string& v) -> std::size_t {
            try { return static_cast<std::size_t>(std::stoull(v)); } catch (...) { return 0; }
        };
        for (const auto& kv : split_json_object_(take_core_str_(out))) {
            const std::string& k = kv.first;
            const std::string& v = kv.second;
            if      (k == "depth")               s.depth = count(v);
            else if (k == "capacity")            s.capacity = count(v);
            else if (k == "high_water")          s.high_water = count(v);
            else if (k == "drained_total")       s.drained_total = count(v);
            else if (k == "retry_count_active")  s.retry_count_active = count(v);
            else if (k == "dead_lettered_total") s.dead_lettered_total = count(v);
            else if (k == "dead_letter_depth")   s.dead_letter_depth = count(v);
            else if (k == "lost_total")          s.lost_total = count(v);
            else if (k == "unstored_total")      s.unstored_total = count(v);
            else if (k == "events_dropped")      s.events_dropped = count(v);
            else if (k == "capacity_semantics")  s.capacity_semantics = json_value_text_(v);
            else if (k == "last_error" && v != "null") s.last_error = json_value_text_(v);
            else if (k == "in_backoff_seconds") {
                try { s.in_backoff_seconds = std::stod(v); } catch (...) {}
            }
        }
        return s;
    }

    // Core reads a timeout of 0 as none, so at least 1 ms is passed. A queue
    // whose pump has finished has nothing left to flush. Over a fasten-core
    // store core's flush returns once the rows are stored, so this then
    // waits, within the same timeout, for the pump to write their sealed
    // lines, and is false if it has not; on the pump thread it cannot wait,
    // and returns without them. A stored item the outbox drops is never
    // taken, so its sealed line is never written: a flush that sees the
    // outbox drop one is false. In pull mode it waits, within the same
    // timeout, for the sealed lines of rows the sink sealed.
    bool flush(std::chrono::milliseconds timeout) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        std::size_t dropped_before;
        {
            std::lock_guard<std::mutex> lk(st_->mu);
            dropped_before = st_->stored_dropped;
        }
        int drained = 0;
        const int32_t rc = queue_flush_fn_().load()(st_->id, ms_(timeout, 1), &drained, nullptr);
        // Closed: every row is stored or reported lost.
        if (rc == kErrDrainerStopped) return true;
        if (rc != 0) {
            std::cerr << "fasten: audit queue flush failed: fasten-core error " << rc << std::endl;
            return false;
        }
        if (drained == 0) return false;
        if (std::this_thread::get_id() == pump_id_) return true;
        if (!st_->sealed) {
            // Pull mode: a row is settled before its sealed line is written.
            std::unique_lock<std::mutex> lk(st_->mu);
            return st_->cv.wait_until(lk, deadline, [&] { return st_->done || st_->lines_pending == 0; });
        }
        const std::size_t want = stats().drained_total;
        std::unique_lock<std::mutex> lk(st_->mu);
        const bool settled = st_->cv.wait_until(lk, deadline, [&] {
            return st_->done || st_->stored_seen + st_->stored_dropped >= want;
        });
        return settled && st_->stored_dropped == dropped_before;
    }

    // Closes the queue within `timeout`, then waits, within the same
    // deadline, for the pump to finish. A sink call still running at the
    // deadline is left to finish on the pump thread, and no other begins:
    // once this returns nothing calls the sink. A later close does not wait
    // for that call again. True when no row was lost.
    // The audit_drain_dead_letter events its pump has taken.
    std::size_t dead_lettered() const { return st_->dead_lettered; }

    bool close(std::chrono::milliseconds timeout) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        char* out = nullptr;
        char* err = nullptr;
        const int32_t rc = fasten_queue_close(st_->id, ms_(timeout, 0), &out, &err);
        take_core_str_(err);
        const std::string report = take_core_str_(out);
        const bool self = std::this_thread::get_id() == pump_id_;
        bool done;
        {
            std::unique_lock<std::mutex> lk(st_->mu);
            if (rc == 0) {
                st_->clean = json_member_(report, "stopped") == "true" &&
                             json_member_(report, "lost_row_ids") == "[]";
            }
            if (!self && !st_->abandoned) {
                st_->cv.wait_until(lk, deadline, [this] { return st_->done; });
            }
            done = st_->done;
        }
        // A pump held in a sink call cannot pass on the events this close
        // sent, such as the rows it reported lost, so they are taken here.
        if (!done && !self) take_items_(*st_);
        bool clean;
        {
            std::lock_guard<std::mutex> lk(st_->mu);
            st_->abandoned = true;
            done = st_->done;
            clean = st_->clean;
        }
        std::lock_guard<std::mutex> tl(thread_mu_);
        if (pump_.joinable()) {
            if (done && !self) pump_.join();
            else pump_.detach();
        }
        return clean;
    }

    // True once the pump has been handed "closed".
    bool done() const {
        std::lock_guard<std::mutex> lk(st_->mu);
        return st_->done;
    }

  private:
    // Shared with the pump thread, which close() may leave running.
    struct State {
        uint64_t id = 0;
        std::function<Row(const Row&)> sink;
        std::mutex mu;
        std::condition_variable cv;
        bool abandoned = false;  // set by close(): no sink call starts after
        bool done      = false;  // the pump has exited
        bool clean     = true;   // close() reported no row lost
        bool sealed    = false;  // over a core store, with stored items
        std::size_t stored_seen = 0;     // stored items taken
        std::size_t stored_dropped = 0;  // stored items the outbox dropped
        std::size_t lines_pending = 0;   // pull mode: settled rows whose sealed line is unwritten
        bool reported_pump_failure = false;
        std::chrono::steady_clock::time_point last_pump_report;
        std::atomic<std::size_t> dead_lettered{0};  // audit_drain_dead_letter items taken
    };

    static uint64_t ms_(std::chrono::milliseconds t, int64_t floor) {
        return static_cast<uint64_t>(std::max<int64_t>(t.count(), floor));
    }

    static bool abandoned_(State& st) {
        std::lock_guard<std::mutex> lk(st.mu);
        return st.abandoned;
    }

    // The fasten_queue_settle result for storing `row` through the sink,
    // which sets `stored` to the row as stored.
    static std::string call_sink(State& st, const Row& row, Row* stored) {
        std::function<Row(const Row&)> sink;
        {
            std::lock_guard<std::mutex> lk(st.mu);
            if (st.abandoned || !st.sink) return "{\"ok\":false}";
            sink = st.sink;
        }
        try {
            *stored = sink(row);
            return "{\"ok\":true}";
        } catch (const InsertRejected& e) {
            warn_sink_failure_(row.id, e.what());
            return "{\"ok\":false,\"rejected\":true}";
        } catch (const std::exception& e) {
            warn_sink_failure_(row.id, e.what());
            return "{\"ok\":false}";
        } catch (...) {
            warn_sink_failure_(row.id, "unknown exception");
            return "{\"ok\":false}";
        }
    }

    static void settle(State& st, const std::string& token, const std::string& result) {
        uint64_t t = 0;
        try { t = std::stoull(token); } catch (...) { return; }
        char* err = nullptr;
        const int32_t rc = queue_settle_fn_().load()(st.id, t, result.c_str(), &err);
        take_core_str_(err);
        if (rc != 0) std::cerr << "fasten: audit queue settle failed: fasten-core error " << rc << std::endl;
    }

    static void write_sealed_(const std::string& row_json) {
        if (row_json.size() > 2) write_stdout_line_("{\"shape\":\"audit\"," + row_json.substr(1));
    }

    // Settles the token, then writes the row the sink stored as its sealed
    // line when the sink sealed it. Counted before the settle, so a flush
    // that sees the row settled waits for its line.
    static void settle_and_write_(State& st, const std::string& token, const std::string& outcome,
                                  const Row& stored) {
        const bool line = !stored.hash.empty();
        if (line) {
            std::lock_guard<std::mutex> lk(st.mu);
            ++st.lines_pending;
        }
        settle(st, token, outcome);
        if (!line) return;
        if (!abandoned_(st)) write_sealed_(stored.to_json());
        {
            std::lock_guard<std::mutex> lk(st.mu);
            --st.lines_pending;
        }
        st.cv.notify_all();
    }

    // The core's drainer events join the SDK's sys stream, redacted like
    // other sys lines and keeping their JSON types.
    static void relay_sys_(const std::string& line) {
        std::string level, event;
        std::vector<std::pair<std::string, std::string>> kv;
        for (auto& e : split_json_object_(line)) {
            if (e.first == "level") level = json_value_text_(e.second);
            else if (e.first == "event") event = json_value_text_(e.second);
            else if (e.first != "request_id" && e.first != "tenant_id") kv.push_back(std::move(e));
        }
        write_redacted_sys_(std::cerr, level, event, kv);
    }

    // Takes the next item, waiting up to `timeout_ms`, and handles it: an
    // insert is stored through the sink and settled, a sys event logged and
    // a stored row written. Once close() has returned no sink call starts
    // and no stored row is written, but sys events, such as a late row's
    // audit_drain_recovered_at_stop, are still logged and items are taken so
    // the queue can finish. Returns
    // false once there is no item to wait for: "closed", a timeout, a
    // failed take, or another thread taking items.
    static bool handle_next_(State& st, uint64_t timeout_ms) {
        char* out = nullptr;
        char* err = nullptr;
        const int32_t rc = queue_next_fn_().load()(st.id, timeout_ms, &out, &err);
        take_core_str_(err);
        const std::string item = take_core_str_(out);
        if (rc == kErrNullArg) {
            if (timeout_ms > 0) std::this_thread::sleep_for(std::chrono::milliseconds(1));
            return false;
        }
        if (rc == kErrDrainerStopped) {
            mark_done_(st);
            return false;
        }
        if (rc != 0) {
            // The queue is still open: its rows wait until a take succeeds.
            report_pump_failure_(st, rc);
            if (timeout_ms > 0) std::this_thread::sleep_for(kPumpRetryWait);
            return false;
        }
        std::string kind, token, row, line;
        for (auto& kv : split_json_object_(item)) {
            if      (kv.first == "kind")  kind = json_value_text_(kv.second);
            else if (kv.first == "token") token = kv.second;
            else if (kv.first == "row")   row = kv.second;
            else if (kv.first == "line")  line = kv.second;
        }
        if (kind == "closed") {
            mark_done_(st);
            return false;
        }
        if (kind == "timeout") return false;
        try {
            if (kind == "insert") {
                Row stored;
                const std::string outcome = call_sink(st, row_from_json_(row), &stored);
                settle_and_write_(st, token, outcome, stored);
            } else if (kind == "sys") {
                if (json_value_text_(json_member_(line, "event")) == "audit_drain_dead_letter") {
                    ++st.dead_lettered;
                }
                if (engine_alive_()) relay_sys_(line);
            } else if (kind == "stored" && !abandoned_(st)) {
                write_sealed_(row);
            }
        } catch (...) {
            if (kind == "insert") settle(st, token, "{\"ok\":false}");
        }
        const std::size_t dropped = kind == "sys" ? stored_items_dropped_(line) : 0;
        if (kind == "stored" || dropped > 0) {
            {
                std::lock_guard<std::mutex> lk(st.mu);
                if (kind == "stored") ++st.stored_seen;
                st.stored_dropped += dropped;
            }
            st.cv.notify_all();
        }
        return true;
    }

    // The message is not logged: it may quote a row.
    static void report_pump_failure_(State& st, int32_t rc) {
        const auto now = std::chrono::steady_clock::now();
        {
            std::lock_guard<std::mutex> lk(st.mu);
            if (st.reported_pump_failure && now - st.last_pump_report < kPumpReportEvery) return;
            st.reported_pump_failure = true;
            st.last_pump_report = now;
        }
        std::cerr << "fasten: audit queue pump failed: fasten-core error " << rc << std::endl;
    }

    static void mark_done_(State& st) {
        {
            std::lock_guard<std::mutex> lk(st.mu);
            st.done = true;
        }
        st.cv.notify_all();
    }

    // The items waiting now, taken without waiting.
    static void take_items_(State& st) {
        while (handle_next_(st, 0)) {}
    }

    // Another thread can briefly take items too (see close()), so a pump
    // refused for that waits and tries again.
    static void pump(std::shared_ptr<State> st) {
        for (;;) {
            handle_next_(*st, 1000);
            {
                std::lock_guard<std::mutex> lk(st->mu);
                if (st->done) return;
            }
        }
    }

    std::shared_ptr<State> st_;
    std::thread            pump_;
    std::thread::id        pump_id_;
    std::mutex             thread_mu_;
};


// All mutable state. globals() returns one instance per process, however
// many translation units include this header.
struct Globals {
    // init() replaces the strings guarded by cfg_mu while other threads may
    // be emitting or logging, so readers copy them under it (identity(),
    // strategy(), redact_options()) and a re-init can't free one mid-copy.
    mutable std::mutex cfg_mu;
    std::string service_id;
    std::string node_id;
    std::string tenant_id;
    // fasten_redact_config's options from init(), for an audit row's detail
    // and for a sys row (the "sys" envelope). Empty until init().
    // Declared before drainer: a queue stopping at exit logs through them.
    std::string redact_detail_opts;
    std::string redact_sys_opts;

    RingBuffer syslog_ring;
    RingBuffer api_ring;

    // Sys rows with no request in scope carry this until the first real
    // request_id is seen (spec persistent-streams §7). Set by init(), guarded
    // by cfg_mu.
    std::string       boot_request_id;
    std::atomic<bool> boot_over{false};

    // Config::output, guarded by cfg_mu. Empty writes to stdout.
    std::function<void(const std::string&)> output;
    // Config::search_enabled or FASTEN_SEARCH_ENABLED, guarded by cfg_mu.
    bool search_enabled = false;

    // fasten_reader.hpp's query callbacks and tenant isolation switch, kept
    // here so reset_for_tests() clears them.
    std::function<std::vector<Row>(const std::string&, const std::string&,
                                   const std::string&, int)> reader_audit_query;
    std::function<std::vector<Row>(const std::string&, const std::string&, const std::string&,
                                   const std::string&, int)> reader_scoped_audit_query;
    std::atomic<bool> reader_isolation{false};

    std::function<void(const Row&)> audit_sink;
    // Set instead of audit_sink by set_allocating_audit_sink().
    AllocatingAuditSink             audit_allocator;
    std::mutex                      sink_mu;
    // emit() calls running a copy of audit_sink or audit_allocator, and
    // their end. Guarded by sink_mu; shutdown() waits for them.
    std::size_t                     sink_calls = 0;
    std::condition_variable         sink_idle;

    std::string                     failure_strategy{"queue"};  // "queue" or "raise"
    std::shared_ptr<Queue>          drainer;  // null in raise mode or with no sink
    // Queues a re-init replaced, which core retires while their pumps run,
    // and queues being stopped, so shutdown() waits for them too. Guarded by
    // drainer_mu.
    std::vector<std::shared_ptr<Queue>> retiring_drainers;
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

    // Before init() these are the settings the environment gives.
    std::string redact_options(bool sys) const {
        {
            std::lock_guard<std::mutex> lk(cfg_mu);
            const std::string& o = sys ? redact_sys_opts : redact_detail_opts;
            if (!o.empty()) return o;
        }
        return core_redact_config_(sys ? "{\"envelope\":\"sys\"}" : "{\"detail\":true}");
    }

    std::function<void(const std::string&)> output_fn() const {
        std::lock_guard<std::mutex> lk(cfg_mu);
        return output;
    }

    // Stops the current queue, then every queue still stopping, all within
    // `timeout` (spec drainer-conformance §10). Newest first: closing a
    // queue closes the ones it is retiring too. False if a row was lost.
    // The installed queue and those it is retiring.
    std::vector<std::shared_ptr<Queue>> queues() {
        std::lock_guard<std::mutex> lk(drainer_mu);
        auto qs = retiring_drainers;
        if (drainer) qs.push_back(drainer);
        return qs;
    }

    bool stop_queues(std::chrono::milliseconds timeout) {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        std::vector<std::shared_ptr<Queue>> qs;
        {
            std::lock_guard<std::mutex> lk(drainer_mu);
            if (drainer) retiring_drainers.push_back(std::move(drainer));
            drainer.reset();
            qs = retiring_drainers;
        }
        bool clean = true;
        for (auto it = qs.rbegin(); it != qs.rend(); ++it) {
            auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now());
            if (left.count() < 0) left = std::chrono::milliseconds(0);
            if (!(*it)->close(left)) clean = false;
        }
        std::lock_guard<std::mutex> lk(drainer_mu);
        auto& r = retiring_drainers;
        for (const auto& q : qs) r.erase(std::remove(r.begin(), r.end(), q), r.end());
        return clean;
    }

    // Queues are stopped while the rest of the engine is still here; a pump
    // left in a sink call then logs nothing more.
    ~Globals() {
        stop_queues(kQueueStopTimeout);
        engine_alive_() = false;
    }

    // Reset runtime state between tests: stops the queue and clears config,
    // the audit sink, the log rings and the reader's callbacks and tenant
    // isolation. The code registry is kept.
    void reset_for_tests() {
        stop_queues(kQueueStopTimeout);
        {
            std::lock_guard<std::mutex> lk(cfg_mu);
            service_id.clear();
            node_id.clear();
            tenant_id.clear();
            failure_strategy = "queue";
            redact_detail_opts.clear();
            redact_sys_opts.clear();
            boot_request_id.clear();
            output = nullptr;
            search_enabled = false;
        }
        {
            std::lock_guard<std::mutex> lk(sink_mu);
            audit_sink = nullptr;
            audit_allocator = nullptr;
        }
        syslog_ring.clear();
        api_ring.clear();
        boot_over = false;
        reader_audit_query = nullptr;
        reader_scoped_audit_query = nullptr;
        reader_isolation = false;
    }
};

inline Globals& globals() {
    static Globals g;
    return g;
}

inline std::atomic<bool>& engine_alive_() {
    // Never destroyed, so a detached pump may read it after the engine is.
    static std::atomic<bool>* alive = new std::atomic<bool>(true);
    return *alive;
}

inline void sink_call_begin_() {
    auto& g = globals();
    std::lock_guard<std::mutex> lk(g.sink_mu);
    ++g.sink_calls;
}

inline void sink_call_end_() {
    auto& g = globals();
    std::lock_guard<std::mutex> lk(g.sink_mu);
    if (--g.sink_calls == 0) g.sink_idle.notify_all();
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

// A sys line field: its key, its value as JSON, and its value as text for
// the sys ring.
struct SysField {
    std::string key;
    std::string json;
    std::string text;
};

// Redacts the JSON object `in_json` with fasten_redact_opts options `opts`.
// init() has had core check the options, so core fails here only on an
// internal fault; the object is then the unredactable marker, so nothing
// passes through unredacted.
inline std::string redact_object_(const std::string& in_json, const std::string& opts) {
    char* out = nullptr;
    char* err = nullptr;
    const int32_t rc = fasten_redact_opts(in_json.c_str(), opts.c_str(), &out, &err);
    take_core_str_(err);
    const std::string result = take_core_str_(out);
    if (rc == 0 && !result.empty()) return result;
    log_redact_failed_(rc == 0 ? kErrUnknown : rc);
    const std::string marker = core_redact_marker_("unredactable");
    return marker.empty() ? "{}" : marker;
}

// A sys row, given as keys and JSON values, redacted whole with the "sys"
// envelope (spec persistent-streams §1.3): over the size cap its envelope
// fields stay beside the truncation marker.
inline std::vector<SysField> redact_sys_row_(
    const std::vector<std::pair<std::string, std::string>>& json_fields) {
    std::string in = "{";
    for (const auto& kv : json_fields) {
        if (in.size() > 1) in += ',';
        in += json_str(kv.first) + ':' + kv.second;
    }
    in += '}';
    std::string opts;
    try {
        opts = globals().redact_options(true);
    } catch (const std::exception&) {}
    std::string out;
    if (opts.empty()) {
        log_redact_failed_(kErrBadJson);
        out = core_redact_marker_("unredactable");
    } else {
        out = redact_object_(in, opts);
    }
    std::vector<SysField> fields;
    for (auto& kv : split_json_object_(out)) {
        fields.push_back({kv.first, kv.second, json_value_text_(kv.second)});
    }
    return fields;
}

// The event of a redacted sys row. The marker core gives when it cannot
// take the options has none, and then its summary stands in.
inline std::string redacted_event_(const std::vector<SysField>& fields) {
    std::string summary;
    for (const auto& f : fields) {
        if (f.key == "event") return f.text;
        if (f.key == "_summary") summary = f.text;
    }
    return summary;
}

// A sink's failure on stderr, redacted: its events name only RowRejected
// or Store, and this says what went wrong.
inline void warn_sink_failure_(const std::string& row_id, const std::string& what) {
    std::string msg;
    for (const auto& f : redact_sys_row_({{"error", json_str(what)}})) {
        if (f.key == "error") msg = f.text;
    }
    std::cerr << "fasten: audit row " << row_id << " not stored: "
              << (msg.empty() ? "<unredactable>" : msg) << std::endl;
}

// A log shim's sys ring row: its message, level and logger, redacted whole.
inline Fields redacted_log_row_(const std::string& level, const std::string& event,
                                const std::string& logger) {
    const auto fields = redact_sys_row_(
        {{"level", json_str(level)}, {"event", json_str(event)}, {"logger", json_str(logger)}});
    Fields row;
    for (const auto& f : fields) row[f.key] = f.text;
    row["event"] = redacted_event_(fields);
    row["level"] = level;
    return row;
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
    // A sealed form "2" row always keeps its salt until redaction clears
    // it with the detail, so such a row without one held a null detail.
    const bool redacted = detail.empty() && !hash.empty() && canonical_form_id == "2" &&
                          detail_salt.empty();
    js += ",\"detail\":"         + (redacted ? std::string("null") : detail_::fields_to_json(detail, code));
    js += ",\"pii_in_detail\":";
    js += (pii_in_detail ? "true" : "false");
    if (!shipped_at.empty()) {
        js += ",\"shipped_at\":" + detail_::json_str(shipped_at);
    }
    const std::pair<const char*, const std::string*> chain[] = {
        {"canonical_form_id", &canonical_form_id}, {"prev_hash", &prev_hash}, {"hash", &hash},
        {"detail_salt", &detail_salt}, {"detail_commitment", &detail_commitment},
    };
    for (const auto& f : chain) {
        if (!f.second->empty()) js += std::string(",\"") + f.first + "\":" + detail_::json_str(*f.second);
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

// Writes the pii_in_detail warnings in a catalog result from fasten-core
// to stderr.
inline void log_catalog_warnings_(const std::string& result_json) {
    for (const auto& w : json_array_objects_(json_member_(result_json, "warnings"))) {
        const std::string msg = json_value_text_(json_member_(w, "message"));
        if (!msg.empty()) std::cerr << msg << "\n";
    }
}

// The result of a fasten-core catalog call that returns
// {"codes","warnings","removed"}, its warnings logged. Throws
// AuditCatalogError with core's message when core refuses the call.
inline std::string catalog_call_(int32_t rc, char* out, char* err, const std::string& prefix = "") {
    const std::string result = take_core_str_(out);
    std::string msg = take_core_str_(err);
    if (rc != 0) throw AuditCatalogError(prefix + (msg.empty() ? "catalog call failed" : msg));
    log_catalog_warnings_(result);
    return result;
}

template<typename CodesRange>
inline void register_codes_impl(
    const Domain& domain, const CodesRange& codes)
{
    std::string codes_json = "{";
    for (const auto& kv : codes) {
        if (codes_json.size() > 1) codes_json += ',';
        codes_json += json_str(kv.first) + ':' + meta_to_codes_json_entry(kv.second);
    }
    codes_json += '}';
    char* out = nullptr;
    char* err = nullptr;
    const int32_t rc = fasten_register_codes_ex(
        domain.c_str(), codes_json.c_str(), nullptr, &out, &err);
    catalog_call_(rc, out, err);
}

// A code's Meta from fasten-core's registry, or false if it is not there.
inline bool meta_of_(const std::string& code, Meta& m) {
    char* out = nullptr;
    char* err = nullptr;
    const int32_t rc = fasten_meta_of(code.c_str(), &out, &err);
    take_core_str_(err);
    const std::string json = take_core_str_(out);
    if (rc != 0 || json.empty() || json == "{}") return false;
    m = parse_meta_json(json);
    return true;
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

// The catalog as sorted "id,domain,severity" lines, for comparing catalogs.
inline std::string dump() {
    char* out = nullptr;
    char* err = nullptr;
    fasten_registry_dump(&out, &err);
    detail_::take_core_str_(err);
    std::string csv = detail_::take_core_str_(out);
    while (!csv.empty() && csv.back() == '\n') csv.pop_back();
    return csv;
}

// Return a snapshot of the current catalog.
inline std::unordered_map<std::string, Meta> registry() {
    std::unordered_map<std::string, Meta> out;
    std::stringstream lines(dump());
    std::string line;
    while (std::getline(lines, line)) {
        const std::string code = line.substr(0, line.find(','));
        Meta m;
        if (!code.empty() && detail_::meta_of_(code, m)) out.emplace(code, std::move(m));
    }
    return out;
}

// The process-wide state that init(), emit() and the other free functions
// use. Tests call fasten::default_engine().reset_for_tests() between cases.
using Engine = detail_::Globals;

inline Engine& default_engine() { return detail_::globals(); }

// verify_chain()'s result. first_break_at is -1 when ok.
struct ChainVerifyResult {
    bool        ok          = false;
    int64_t     total_rows  = 0;
    int64_t     sealed_rows = 0;
    int64_t     first_break_at = -1;
    std::string first_break_node;
    std::string reason;
};

namespace detail_ {

inline ChainVerifyResult chain_verify_result_(const std::string& json) {
    ChainVerifyResult r;
    const auto num = [](const std::string& v, int64_t dflt) {
        try { return static_cast<int64_t>(std::stoll(v)); } catch (...) { return dflt; }
    };
    for (const auto& kv : split_json_object_(json)) {
        if      (kv.first == "ok")               r.ok = kv.second == "true";
        else if (kv.first == "total_rows")       r.total_rows = num(kv.second, 0);
        else if (kv.first == "sealed_rows")      r.sealed_rows = num(kv.second, 0);
        else if (kv.first == "first_break_at")   r.first_break_at = num(kv.second, -1);
        else if (kv.first == "first_break_node" && kv.second != "null") r.first_break_node = json_value_text_(kv.second);
        else if (kv.first == "reason" && kv.second != "null") r.reason = json_value_text_(kv.second);
    }
    return r;
}

}  // namespace detail_

// Verifies rows as one hash chain per source_node_id in fasten-core
// (spec/chain-replication.md §3), whatever SDK sealed them. `rows_json` is
// a JSON array of wire rows in any order; each detail's number tokens are
// hashed as written. A break is reported in the result, not thrown. With
// `partial` the rows are a page or a sample: a node with no sealed row is
// skipped. Throws std::invalid_argument for text that is not rows.
inline ChainVerifyResult verify_chain_json(const std::string& rows_json, bool partial = false) {
    char* out = nullptr;
    char* err = nullptr;
    const int32_t rc = fasten_chain_verify(rows_json.c_str(), nullptr, partial ? 1 : 0, &out, &err);
    const std::string result = detail_::take_core_str_(out);
    const std::string msg = detail_::take_core_str_(err);
    if (rc != 0) throw std::invalid_argument("fasten: verify_chain: " + msg);
    return detail_::chain_verify_result_(result);
}

// verify_chain_json() over rows such as a store's insert() returns them.
// Row::detail holds strings, so a row whose detail has a number, bool or
// nested value (one another SDK wrote) does not verify here: pass a
// store's chain_rows_json() to verify_chain_json() instead.
inline ChainVerifyResult verify_chain(const std::vector<Row>& rows, bool partial = false) {
    std::string json = "[";
    for (const auto& r : rows) {
        if (json.size() > 1) json += ',';
        json += r.to_json();
    }
    return verify_chain_json(json + "]", partial);
}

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

    // Free-text search on the reader's /search and /sys?q= (spec
    // persistent-streams §9). Also on when env FASTEN_SEARCH_ENABLED is 1,
    // true, yes or on.
    bool                     search_enabled = false;
};

inline void install_drainer_(const Config& cfg);
inline void log_chain_unavailable_();

inline void init(Config cfg = {}) {
    using detail_::env_or;
    auto& g = detail_::globals();
    std::string service_id = cfg.service_id.empty() ? env_or("FASTEN_SERVICE_ID") : cfg.service_id;
    std::string node_id    = cfg.node_id.empty()    ? env_or("FASTEN_NODE_ID")    : cfg.node_id;
    std::string tenant_id  = cfg.tenant_id.empty()  ? env_or("FASTEN_TENANT_ID")  : cfg.tenant_id;

    if (service_id.empty() || node_id.empty()) {
        throw InitError("init: FASTEN_SERVICE_ID and FASTEN_NODE_ID are required");
    }

    // Explicit settings win over the redaction environment, which
    // fasten-core reads.
    std::string overrides;
    if (!cfg.extra_redact_keys.empty()) {
        overrides += ",\"extra_keys\":" + detail_::json_string_array_(cfg.extra_redact_keys);
    }
    if (!cfg.redact_replacement.empty()) {
        overrides += ",\"replacement\":" + detail_::json_str(cfg.redact_replacement);
    }
    if (cfg.redact_numbers >= 0) {
        overrides += std::string(",\"check_numbers\":") + (cfg.redact_numbers ? "true" : "false");
    }
    std::string detail_opts, sys_opts;
    try {
        detail_opts = detail_::core_redact_config_("{\"detail\":true" + overrides + "}");
        sys_opts    = detail_::core_redact_config_("{\"envelope\":\"sys\"" + overrides + "}");
    } catch (const std::invalid_argument& e) {
        throw InitError(std::string("init: redaction settings: ") + e.what());
    }

    std::string strategy = cfg.audit_store_failure_strategy;
    if (strategy.empty()) strategy = env_or("FASTEN_AUDIT_STORE_FAILURE_STRATEGY", "queue");
    if (strategy != "queue" && strategy != "raise") {
        throw InitError("init: audit_store_failure_strategy must be \"queue\" or \"raise\"");
    }

    std::string search_env = env_or("FASTEN_SEARCH_ENABLED");
    std::transform(search_env.begin(), search_env.end(), search_env.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    const bool search_enabled = cfg.search_enabled || search_env == "1" ||
        search_env == "true" || search_env == "yes" || search_env == "on";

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
        g.redact_detail_opts = std::move(detail_opts);
        g.redact_sys_opts  = std::move(sys_opts);
        g.failure_strategy = std::move(strategy);
        g.boot_request_id  = std::move(boot_id);
        g.output           = cfg.output;
        g.search_enabled   = search_enabled;
    }
    g.boot_over = false;
    g.syslog_ring.set_max_bytes(fasten_ring_max_bytes());
    g.api_ring.set_max_bytes(fasten_ring_max_bytes());
    install_drainer_(cfg);
    log_chain_unavailable_();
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
// reports its failures as sys events instead of throwing. A sink of your
// own stores rows unsealed, and init() logs audit_chain_unavailable;
// set_allocating_audit_sink() takes one that seals them. With SqliteStore or PostgresStore::sink(), emit() in raise mode
// returns the row as stored, sealed, and writes it as a second audit line.
using AuditSink = std::function<void(const Row&)>;

namespace detail_ {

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

    /// Insert one audit row and return it as stored: a row with
    /// monotonic_seq 0 comes back with its seq and chain fields. Thread-safe.
    /// The same row again is fine, and returns the stored row. Throws
    /// InsertRejected for a row that can never be stored (a different row
    /// under its id, data the database refuses), so the drainer dead-letters
    /// it; std::runtime_error else.
    Row insert(const Row& row) {
        char* stored = nullptr;
        char* err = nullptr;
        const int32_t rc = fasten_store_insert_returning(store_, row.to_json().c_str(), &stored, &err);
        const std::string text = take_(stored);
        if (rc == 0) return row_from_json_(text);
        const std::string msg = take_(err);
        if (rc == kErrRowRejected) throw InsertRejected(std::string("fasten ") + kind_ + " insert: " + msg);
        throw std::runtime_error(std::string("fasten ") + kind_ + " insert: " + msg);
    }

    /// An AuditSink that calls insert(). The store must outlive it and any
    /// reader server, whose routes read the audit sink's store. Set as
    /// the audit sink, the queue hands rows to the store inside fasten-core
    /// and writes each sealed row as a second audit line.
    AuditSink sink() {
        return CoreSink{this};
    }

    struct CoreSink {
        CoreAuditStore* store;
        void operator()(const Row& row) const { store->insert(row); }
    };

    struct FastenStore* handle() const { return store_; }

    /// "SqliteStore" or "PostgresStore".
    const char* kind() const { return kind_; }

    /// The rows of `source_node_id`'s chain, or of every node when it is
    /// empty, by node and seq, as fasten-core's JSON array, for
    /// verify_chain_json(). Each detail keeps its JSON types.
    std::string chain_rows_json(const std::string& source_node_id = "") {
        const std::string filter = source_node_id.empty()
            ? std::string() : "{\"source_node_id\":" + json_str(source_node_id) + "}";
        char* json = nullptr;
        char* err = nullptr;
        const int32_t rc = fasten_store_chain_rows(store_, filter.empty() ? nullptr : filter.c_str(), &json, &err);
        if (rc != 0)
            throw std::runtime_error(std::string("fasten ") + kind_ + " chain_rows: " + take_(err));
        return take_(json);
    }

    /// chain_rows_json() as Rows. Row::detail holds strings, so
    /// verify_chain() over these verifies only rows whose detail values are
    /// all strings, such as rows C++ wrote.
    std::vector<Row> chain_rows(const std::string& source_node_id = "") {
        std::vector<Row> rows;
        for (const auto& obj : json_array_objects_(chain_rows_json(source_node_id))) rows.push_back(row_from_json_(obj));
        return rows;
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

// A SqliteStore or PostgresStore set here through its sink() is also the
// store the reader routes read, so it must outlive the reader server too.
inline void set_audit_sink(AuditSink sink) {
    auto& g = detail_::globals();
    std::lock_guard<std::mutex> lk(g.sink_mu);
    g.audit_sink = std::move(sink);
    g.audit_allocator = nullptr;
}

namespace detail_ {
inline Row store_sealing_(const AllocatingAuditSink& sink, const Row& row);

// Declared here, not with the C ABI above, so that only Sealer calls it.
extern "C" int32_t fasten_chain_seal(
    const char* prev_hash, const char* row_json, char** out_row_json, char** out_err);
}  // namespace detail_

// Seals the row the engine handed an AllocatingAuditSink, in fasten-core.
// It holds a copy of that row taken before the sink saw it, so it seals
// only that content: an edit the sink makes to the row, its detail
// included, is not sealed. No fasten SDK API seals a row its caller hands
// it; fasten-core's C ABI exports fasten_chain_seal, and checkpoints are
// what detect a chain rebuilt with it.
class Sealer {
public:
    // The row at `monotonic_seq`, sealed after `prev_hash`: the hash of the
    // node's last sealed row, or "genesis" when it has none. It carries
    // canonical_form_id "2", prev_hash, a new detail salt and commitment,
    // and its hash. Throws std::invalid_argument for a prev_hash or seq
    // fasten-core refuses (an empty prev_hash, a seq below 1),
    // std::runtime_error when it cannot seal.
    Row seal(const std::string& prev_hash, int64_t monotonic_seq) const {
        Row in = row_;
        in.monotonic_seq = monotonic_seq;
        in.canonical_form_id.clear();
        in.prev_hash.clear();
        in.hash.clear();
        in.detail_salt.clear();
        in.detail_commitment.clear();
        char* out = nullptr;
        char* err = nullptr;
        const int32_t rc = detail_::fasten_chain_seal(prev_hash.c_str(), in.to_json().c_str(), &out, &err);
        const std::string sealed = detail_::take_core_str_(out);
        const std::string msg = detail_::take_core_str_(err);
        if (rc == kErrBadJson) throw std::invalid_argument("fasten: seal: " + msg);
        if (rc != 0) throw std::runtime_error("fasten: seal: " + msg);
        const Row chain = detail_::row_from_json_(sealed);
        in.canonical_form_id = chain.canonical_form_id;
        in.prev_hash         = chain.prev_hash;
        in.hash              = chain.hash;
        in.detail_salt       = chain.detail_salt;
        in.detail_commitment = chain.detail_commitment;
        return in;
    }

private:
    explicit Sealer(Row row) : row_(std::move(row)) {}
    Row row_;
    friend Row detail_::store_sealing_(const AllocatingAuditSink&, const Row&);
};

// Stores rows through `sink`, which seals them into the node's hash chain:
// the write path of an audit store of your own that seals (spec
// chain-replication §2.1). It replaces any sink set_audit_sink() set.
//
// For a row with monotonic_seq 0, in one transaction: take the node's
// lock; return the stored row when row.id is already stored; read the
// node's highest seq (counting unsealed rows) and the hash of its last
// sealed row ("genesis" when there is none); call seal.seal(prev_hash,
// seq + 1); store the row it returns, and return it. A row with a seq of
// its own is stored as given and returned. A sealed row the sink returns
// is written to stdout as the row's second audit line (spec §8), and
// flush() waits for that line. Throw InsertRejected for a row that can
// never be stored. The sink runs on the queue's thread in queue mode, and
// in emit() in raise mode, where emit() returns the row as stored.
inline void set_allocating_audit_sink(AllocatingAuditSink sink) {
    auto& g = detail_::globals();
    std::lock_guard<std::mutex> lk(g.sink_mu);
    g.audit_allocator = std::move(sink);
    g.audit_sink = nullptr;
}

namespace detail_ {

// The Sealer's copy is taken before the sink sees the row.
inline Row store_sealing_(const AllocatingAuditSink& sink, const Row& row) {
    const Sealer seal(row);
    return sink(row, seal);
}

// How the engine stores a row through the sink set now, returning it as
// stored; empty when no sink is set. A plain sink returns the row as given.
inline std::function<Row(const Row&)> store_fn_(const AuditSink& sink, const AllocatingAuditSink& allocator) {
    if (allocator) return [allocator](const Row& r) { return store_sealing_(allocator, r); };
    if (!sink) return nullptr;
    if (auto* cs = sink.target<CoreAuditStore::CoreSink>()) {
        CoreAuditStore* store = cs->store;
        return [store](const Row& r) { return store->insert(r); };
    }
    return [sink](const Row& r) {
        sink(r);
        return r;
    };
}

// The row as stored, written to stdout as its second audit line when it
// is sealed (spec chain-replication §8).
inline void write_sealed_line_(const Row& stored) {
    if (!stored.hash.empty()) write_stdout_line_("{\"shape\":\"audit\"," + stored.to_json().substr(1));
}

}  // namespace detail_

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

// Writes a sys line redacted whole, with the "sys" envelope.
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
    std::vector<SysField> fields = redact_sys_row_(row);
    const std::string redacted = redacted_event_(fields);
    fields.erase(std::remove_if(fields.begin(), fields.end(), [](const SysField& f) {
        return f.key == "level" || f.key == "event";
    }), fields.end());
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

// The fasten_queue_open config for `cfg`. A setting of 0 is left out, so
// core's default applies.
inline std::string queue_config_json_(const Config& cfg, bool notify_stored) {
    std::string config = std::string("{\"retry_jitter\":") + (cfg.disable_queue_jitter ? "false" : "true");
    const std::pair<const char*, long long> settings[] = {
        {"capacity", static_cast<long long>(cfg.queue_capacity)},
        {"retry_initial_ms", cfg.queue_retry_initial_ms},
        {"retry_max_ms", cfg.queue_retry_max_ms},
        {"max_attempts", static_cast<long long>(cfg.queue_drain_max_attempts)},
    };
    for (const auto& kv : settings) {
        if (kv.second != 0) config += std::string(",\"") + kv.first + "\":" + std::to_string(kv.second);
    }
    if (notify_stored) config += ",\"notify_stored\":true";
    return config + "}";
}

}  // namespace detail_

// Opens the queue for the sink set now. A queue a re-init replaces with a
// new one is retired by fasten-core: flushed for up to 5 s, then closed,
// while its pump still runs here. One left with no replacement (raise mode,
// or no sink) is flushed and closed here before init() returns. A sink from SqliteStore or PostgresStore::sink() gets a
// queue over that store, so rows never leave fasten-core.
inline void install_drainer_(const Config& cfg) {
    auto& g = detail_::globals();
    std::shared_ptr<detail_::Queue> next;
    if (g.strategy() == "queue") {
        std::function<Row(const Row&)> sink_copy;
        struct FastenStore* store = nullptr;
        {
            std::lock_guard<std::mutex> sk(g.sink_mu);
            sink_copy = detail_::store_fn_(g.audit_sink, g.audit_allocator);
            if (auto* cs = g.audit_sink.target<detail_::CoreAuditStore::CoreSink>()) store = cs->store->handle();
        }
        if (sink_copy) {
            uint64_t replaces = 0;
            {
                std::lock_guard<std::mutex> lk(g.drainer_mu);
                if (g.drainer) replaces = g.drainer->id();
            }
            next = std::make_shared<detail_::Queue>(
                std::move(sink_copy), store, detail_::queue_config_json_(cfg, store != nullptr), replaces);
        }
    }
    std::shared_ptr<detail_::Queue> old;
    {
        std::lock_guard<std::mutex> lk(g.drainer_mu);
        auto& r = g.retiring_drainers;
        r.erase(std::remove_if(r.begin(), r.end(),
            [](const std::shared_ptr<detail_::Queue>& q) { return q->done(); }), r.end());
        old = g.drainer;
        g.drainer = next;
        if (old) r.push_back(old);
    }
    if (old && !next) {
        old->flush(std::chrono::seconds(5));
        old->close(detail_::kQueueStopTimeout);
        std::lock_guard<std::mutex> lk(g.drainer_mu);
        auto& r = g.retiring_drainers;
        r.erase(std::remove(r.begin(), r.end(), old), r.end());
    }
}

// Says once per init that rows are not chained (spec chain-replication
// §8.1, §8.2): no sink is set, or a sink from set_audit_sink() that is not
// a bundled store's.
inline void log_chain_unavailable_() {
    auto& g = detail_::globals();
    bool none = false;
    {
        std::lock_guard<std::mutex> sk(g.sink_mu);
        if (g.audit_allocator || g.audit_sink.target<detail_::CoreAuditStore::CoreSink>()) return;
        none = !g.audit_sink;
    }
    detail_::drainer_sys_log("error", "audit_chain_unavailable", {
        {"store", none ? "none" : "AuditSink"},
        {"reason", none
            ? "no audit sink; rows are written to stdout unsealed (spec 8.1)"
            : "the sink does not seal rows (spec 2.1); rows are stored unsealed"},
    });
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
// at least 1 ms, so flush(0) is true when nothing is queued. With a store's
// sink() it also waits, within the timeout, for the rows' sealed lines.
inline bool flush(std::chrono::milliseconds timeout = std::chrono::milliseconds(5000)) {
    auto& g = detail_::globals();
    std::vector<std::shared_ptr<detail_::Queue>> ds;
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

// Stop the drainer within 2 s: rows still queued get one last attempt
// without retries, and rows not stored by then are reported lost. A sink
// call still running then is left to finish, and no other begins.
// Afterwards emit() calls the sink directly. A shutdown() on another thread
// waits for this drainer too.
inline void uninstall_drainer() {
    detail_::globals().stop_queues(detail_::kQueueStopTimeout);
}

// Write queued rows, stop the drainer and drop the audit sink. When it
// returns, nothing calls the sink: it waits for emit() calls already running
// the sink on other threads, and stops the drainer as uninstall_drainer()
// does, with a drainer an init() is replacing. A drainer sink call still
// running 2 s after the flush is left to finish, and no other begins. The
// engine is a static, destroyed after main()'s locals, so call this (or hold
// a ShutdownGuard) before anything the sink writes to is destroyed. Don't
// call it from the sink, or while another thread runs init().
// Returns false if rows were still queued when the timeout passed, were
// dead-lettered while it ran, or were lost when the drainer stopped.
inline bool shutdown(std::chrono::milliseconds timeout = std::chrono::milliseconds(5000)) {
    auto& g = detail_::globals();
    const auto qs = g.queues();
    const auto dead = [&qs] {
        std::size_t n = 0;
        for (const auto& q : qs) n += q->dead_lettered();
        return n;
    };
    const std::size_t dead_before = dead();
    const bool drained = flush(timeout);
    const bool stopped = g.stop_queues(detail_::kQueueStopTimeout) && dead() == dead_before;
    std::unique_lock<std::mutex> lk(g.sink_mu);
    g.audit_sink = nullptr;
    g.audit_allocator = nullptr;
    g.sink_idle.wait(lk, [&g] { return g.sink_calls == 0; });
    return drained && stopped;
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

    // No "meta": core reads the code's Meta from its registry.
    head += ",\"redact\":" + g.redact_options(false);
    head += ",\"detail\":" + fields_to_json(o.fields, code) + "}";
    char* out = nullptr;
    char* err = nullptr;
    int32_t rc = fasten_row_build(head.c_str(), &out, &err);
    const std::string row_json = take_core_str_(out);
    std::string msg = take_core_str_(err);
    if (rc == 0 && row_json.empty()) rc = kErrUnknown;
    if (rc != 0) {
        Meta m;
        if (rc == kErrBadJson && !meta_of_(code, m)) {
            throw std::invalid_argument("fasten: unknown audit code: " + code);
        }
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

    // A queue that has closed takes no row (a re-init or shutdown stopped
    // it): the current queue is tried, else the row is stored below.
    bool queued = false;
    if (strategy == "queue") {
        std::shared_ptr<detail_::Queue> q;
        {
            std::lock_guard<std::mutex> lk(g.drainer_mu);
            q = g.drainer;
        }
        while (q && !queued) {
            queued = q->put(row);
            if (queued) break;
            std::lock_guard<std::mutex> lk(g.drainer_mu);
            q = g.drainer == q ? nullptr : g.drainer;
        }
    }
    if (!queued) {
        std::function<Row(const Row&)> sink_copy;
        {
            std::lock_guard<std::mutex> lk(g.sink_mu);
            sink_copy = detail_::store_fn_(g.audit_sink, g.audit_allocator);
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
                    row = sink_copy(row);
                } catch (const std::exception& e) {
                    throw AuditStoreError(e.what());
                } catch (...) {
                    throw AuditStoreError("unknown exception");
                }
                detail_::write_sealed_line_(row);
            } else {
                // Queue mode with no queue (no sink at init(), or the
                // queue stopped): there is no queue to report a failure,
                // so it is reported here (spec drainer-conformance V-9),
                // with the error types the queue's events name: a store's
                // message can quote row values.
                try {
                    row = sink_copy(row);
                    detail_::write_sealed_line_(row);
                } catch (const InsertRejected&) {
                    detail_::drainer_sys_log("error", "audit_sync_fallback_failed",
                        {{"error_type", "RowRejected"}, {"row_id", row.id}});
                } catch (...) {
                    detail_::drainer_sys_log("error", "audit_sync_fallback_failed",
                        {{"error_type", "Store"}, {"row_id", row.id}});
                }
            }
        }
    }

    return row;
}

// Codes whose rows may carry personal data in detail (spec §7):
// pii_in_detail, or retention class short. Sorted.
inline std::vector<std::string> pii_codes() {
    char* out = nullptr;
    char* err = nullptr;
    fasten_registry_pii_codes(&out, &err);
    detail_::take_core_str_(err);
    return detail_::json_array_strings_(detail_::take_core_str_(out));
}

namespace detail_ {

inline void ensure_redaction_code_() {
    static std::mutex mu;
    std::lock_guard<std::mutex> lk(mu);
    Meta m;
    if (meta_of_(kAuditRowRedacted, m)) return;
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

// The message, level and fields go to the redactor as one sys row, so the
// size cap counts them together and, over it, the row keeps its envelope
// (spec persistent-streams §1.3) and the marker its JSON types.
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
