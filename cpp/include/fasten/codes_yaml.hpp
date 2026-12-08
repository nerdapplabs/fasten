// fasten/codes_yaml.hpp: load audit codes from yaml files.
//
// Optional; only code that includes this header needs yaml-cpp.
//
//   #include "fasten.hpp"
//   #include "fasten/codes_yaml.hpp"
//
//   fasten::codes::load("fleet.codes.yaml");   // throws on error
//   fasten::codes::reload();
//
// reload() re-reads every loaded file and swaps the yaml codes in one step.
// If anything fails, the old catalog stays and the error is thrown. Codes
// removed from the yaml are dropped; codes from register_codes() are kept.
#pragma once

#include "../fasten.hpp"

#include <yaml-cpp/yaml.h>

#include <fstream>
#include <mutex>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace fasten {
namespace codes {
namespace detail_yaml {

inline std::mutex& yaml_mu() { static std::mutex m; return m; }
inline std::vector<std::string>& loaded_paths() {
    static std::vector<std::string> v; return v;
}
inline std::set<std::string>& yaml_codes() {
    static std::set<std::string> s; return s;
}

// Parse and validate every file into a new map. Throws on the first error
// and never touches the live registry.
namespace detail_ {

// Whether a node is a string as YAML 1.2's core schema reads it (the schema
// the Go, JS and Rust loaders use): quoted or tagged !!str, or plain text
// that is not null, a bool or a number.
inline bool yaml_string(const YAML::Node& n) {
    if (!n.IsScalar()) return false;
    const std::string& tag = n.Tag();
    if (tag == "!" || tag == "tag:yaml.org,2002:str") return true;
    if (tag != "?") return false;
    static const std::regex not_a_string(
        R"(~|null|Null|NULL|true|True|TRUE|false|False|FALSE|[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)"
        R"(|[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?|[-+]?\.(inf|Inf|INF)|\.(nan|NaN|NAN))");
    return !n.Scalar().empty() && !std::regex_match(n.Scalar(), not_a_string);
}

}  // namespace detail_

// fasten_catalog_validate's message for a file: "register: " dropped, as
// these codes are not registered yet.
inline void validate_with_core(const std::string& path, const std::string& domain,
                               const std::string& codes_json,
                               std::unordered_map<std::string, Meta>& into) {
    char* out = nullptr;
    char* err = nullptr;
    const int32_t rc = fasten_catalog_validate(domain.c_str(), codes_json.c_str(), &out, &err);
    const std::string normalized = ::fasten::detail_::take_core_str_(out);
    std::string msg = ::fasten::detail_::take_core_str_(err);
    if (rc != 0) {
        if (msg.compare(0, 10, "register: ") == 0) msg.erase(0, 10);
        throw AuditCatalogError(path + ": " + (msg.empty() ? "catalog check failed" : msg));
    }
    for (const auto& kv : ::fasten::detail_::split_json_object_(normalized)) {
        into.emplace(kv.first, ::fasten::detail_::parse_meta_json(kv.second));
    }
}

// Parse every file into a new map. The yaml shape and field types are
// checked here; key, severity, retention and the rest by fasten-core.
// Throws on the first error and never touches the live registry.
inline std::unordered_map<std::string, Meta> build_from_paths(
    const std::vector<std::string>& paths)
{
    using ::fasten::detail_::json_str;
    std::unordered_map<std::string, Meta> fresh;
    std::set<std::string> seen;

    for (const auto& path : paths) {
        std::ifstream in(path);
        if (!in) {
            throw AuditCatalogError("reading " + path + ": cannot open");
        }
        std::stringstream ss;
        ss << in.rdbuf();
        const std::string text = ss.str();

        YAML::Node doc;
        try {
            doc = YAML::Load(text);
        } catch (const YAML::Exception& e) {
            throw AuditCatalogError("parsing " + path + ": " + e.what());
        }
        if (!doc.IsMap()) {
            throw AuditCatalogError(path + ": top-level must be a mapping");
        }

        std::string file_domain, file_emitter;
        try {
            file_domain  = doc["domain"].as<std::string>("");
            file_emitter = doc["emitter"].as<std::string>("");
        } catch (const YAML::Exception&) {
            throw AuditCatalogError(path + ": top-level 'domain' and 'emitter' must be strings");
        }
        if (file_domain.empty()) {
            throw AuditCatalogError(path + ": top-level 'domain' is required");
        }

        const auto codes_node = doc["codes"];
        if (codes_node && !codes_node.IsMap()) {
            throw AuditCatalogError(path + ": 'codes' must be a mapping");
        }

        std::string codes_json = "{";
        for (const auto& kv : codes_node) {
            if (!kv.first.IsScalar()) {
                throw AuditCatalogError(path + ": a code key must be a string");
            }
            const auto code = kv.first.Scalar();
            const std::string where = path + ":" + code + ": ";
            if (!seen.insert(code).second) {
                throw AuditCatalogError(where + "duplicate code in yaml");
            }
            const auto& raw = kv.second;
            if (!raw.IsMap()) {
                throw AuditCatalogError(where + "entry must be a mapping");
            }
            const auto str = [&](const char* field, const std::string& dflt) {
                const auto n = raw[field];
                if (!n.IsDefined() || n.IsNull()) return dflt;
                if (!n.IsScalar()) {
                    throw AuditCatalogError(where + field + " must be a string");
                }
                return n.Scalar().empty() ? dflt : n.Scalar();
            };
            const auto boolean = [&](const char* field) {
                const auto n = raw[field];
                if (!n.IsDefined() || n.IsNull()) return false;
                try {
                    return n.as<bool>();
                } catch (const YAML::Exception&) {
                    throw AuditCatalogError(where + field + " must be a boolean");
                }
            };

            const auto code_domain = str("domain", "");
            if (!code_domain.empty() && code_domain != file_domain) {
                throw AuditCatalogError(where + "domain='" + code_domain +
                    "' disagrees with file-level domain='" + file_domain + "'");
            }
            const bool pii = boolean("pii_in_detail");
            const std::string retention = str("retention_class", "medium");
            // As in register_codes(): core makes a pii_in_detail code short
            // retention, and the SDK says so.
            if (pii && retention != "short") {
                std::cerr << "fasten: code " << code
                          << " has pii_in_detail=true; retention_class forced to short (was "
                          << retention << ").\n";
            }
            // Absent means no keys; null or an empty value is an error, as in
            // the other SDKs.
            std::string keys = "[";
            const auto passthrough = raw["detail_passthrough_keys"];
            if (passthrough.IsDefined()) {
                if (!passthrough.IsSequence()) {
                    throw AuditCatalogError(where + "detail_passthrough_keys must be a list of strings");
                }
                for (const auto& k : passthrough) {
                    if (!detail_::yaml_string(k)) {
                        throw AuditCatalogError(where + "detail_passthrough_keys must be a list of strings");
                    }
                    if (keys.size() > 1) keys += ',';
                    keys += json_str(k.Scalar());
                }
            }
            keys += ']';

            if (codes_json.size() > 1) codes_json += ',';
            codes_json += json_str(code) + ":{";
            codes_json += "\"domain\":" + json_str(file_domain);
            codes_json += ",\"category\":" + json_str(str("category", ""));
            codes_json += ",\"action\":" + json_str(str("action", ""));
            codes_json += ",\"severity\":" + json_str(str("severity", "info"));
            codes_json += ",\"description\":" + json_str(str("description", ""));
            codes_json += ",\"emitter\":" + json_str(str("emitter", file_emitter));
            codes_json += ",\"retention_class\":" + json_str(retention);
            codes_json += ",\"high_volume\":" + std::string(boolean("high_volume") ? "true" : "false");
            codes_json += ",\"pii_in_detail\":" + std::string(pii ? "true" : "false");
            codes_json += ",\"detail_passthrough_keys\":" + keys + "}";
        }
        codes_json += '}';
        validate_with_core(path, file_domain, codes_json, fresh);
    }
    return fresh;
}

// core checked `fresh` against registered codes before reg_mu was taken; a
// register_codes() since then is only in the registry, so check again.
inline void refuse_registered(const std::unordered_map<std::string, Meta>& fresh,
                              const std::unordered_map<std::string, Meta>& registry,
                              const std::string& where) {
    const auto& yc = yaml_codes();
    for (const auto& kv : fresh) {
        if (registry.count(kv.first) && !yc.count(kv.first)) {
            throw AuditCatalogError(where + kv.first +
                ": duplicate code (already registered programmatically)");
        }
    }
}

}  // namespace detail_yaml

// Add the codes in `path` to the catalog and remember the path for
// reload(). Throws on any error without changing the catalog.
inline void load(const std::string& path) {
    std::lock_guard<std::mutex> ylk(detail_yaml::yaml_mu());
    auto fresh = detail_yaml::build_from_paths({path});

    auto& g = ::fasten::detail_::globals();
    std::lock_guard<std::mutex> rlk(g.reg_mu);
    detail_yaml::refuse_registered(fresh, g.registry, path + ":");

    auto& yc = detail_yaml::yaml_codes();
    for (auto& kv : fresh) {
        g.registry[kv.first] = std::move(kv.second);
        yc.insert(kv.first);
    }

    auto& paths = detail_yaml::loaded_paths();
    if (std::find(paths.begin(), paths.end(), path) == paths.end()) {
        paths.push_back(path);
    }
}

// Re-read every loaded path and replace the yaml codes. On error the
// previous catalog stays and the error is thrown.
inline void reload() {
    std::vector<std::string> paths_snapshot;
    {
        std::lock_guard<std::mutex> ylk(detail_yaml::yaml_mu());
        paths_snapshot = detail_yaml::loaded_paths();
    }
    if (paths_snapshot.empty()) return;

    auto fresh = detail_yaml::build_from_paths(paths_snapshot);

    std::lock_guard<std::mutex> ylk(detail_yaml::yaml_mu());
    auto& g = ::fasten::detail_::globals();
    std::lock_guard<std::mutex> rlk(g.reg_mu);
    detail_yaml::refuse_registered(fresh, g.registry, "reload: ");

    auto& yc = detail_yaml::yaml_codes();
    for (const auto& code : yc) {
        g.registry.erase(code);
    }
    yc.clear();
    for (auto& kv : fresh) {
        yc.insert(kv.first);
        g.registry[kv.first] = std::move(kv.second);
    }
}

}  // namespace codes
}  // namespace fasten
