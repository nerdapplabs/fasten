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
// Each code has one source: a file declaring a code that register_codes()
// or another file holds is refused, on load and on reload.
//
// The file is read as YAML 1.2's core schema reads it, as the Go, JS and
// Rust loaders read it, and fasten-core checks the codes and fills in their
// defaults. A file holds one document.
#pragma once

#include "../fasten.hpp"

#include <yaml-cpp/yaml.h>

#include <cmath>
#include <cstdlib>
#include <fstream>
#include <mutex>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace fasten {
namespace codes {
namespace detail_yaml {

inline std::mutex& yaml_mu() { static std::mutex m; return m; }
inline std::vector<std::string>& loaded_paths() {
    static std::vector<std::string> v; return v;
}

namespace detail_ {

// A JSON number for a YAML 1.2 int or float. No catalog field is a number,
// so only the type reaches fasten-core; .inf and .nan, which JSON cannot
// hold, are 0.
inline std::string json_number(const std::string& s) {
    const bool neg = !s.empty() && s[0] == '-';
    const std::string body = (!s.empty() && (s[0] == '-' || s[0] == '+')) ? s.substr(1) : s;
    double v;
    if (body.compare(0, 2, "0x") == 0) {
        v = static_cast<double>(std::strtoull(body.c_str() + 2, nullptr, 16));
    } else if (body.compare(0, 2, "0o") == 0) {
        v = static_cast<double>(std::strtoull(body.c_str() + 2, nullptr, 8));
    } else {
        v = std::strtod(body.c_str(), nullptr);
    }
    if (neg) v = -v;
    if (!std::isfinite(v)) return "0";
    std::ostringstream out;
    out.precision(17);
    out << v;
    return out.str();
}

// A scalar as JSON, typed as YAML 1.2's core schema types it: quoted or
// tagged !!str is a string, and plain text is null, a bool, a number or
// else a string.
inline std::string scalar_json(const YAML::Node& n) {
    const std::string& text = n.Scalar();
    const std::string& tag = n.Tag();
    if (tag == "!" || tag == "tag:yaml.org,2002:str") return ::fasten::detail_::json_str(text);
    static const std::regex null_re(R"(|~|null|Null|NULL)");
    static const std::regex true_re(R"(true|True|TRUE)");
    static const std::regex false_re(R"(false|False|FALSE)");
    static const std::regex number_re(
        R"([-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)"
        R"(|[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?|[-+]?\.(inf|Inf|INF)|\.(nan|NaN|NAN))");
    if (std::regex_match(text, null_re)) return "null";
    if (std::regex_match(text, true_re)) return "true";
    if (std::regex_match(text, false_re)) return "false";
    if (std::regex_match(text, number_re)) return json_number(text);
    return ::fasten::detail_::json_str(text);
}

// Bounds on a document's nesting, node count and JSON size. An alias
// repeats the node it names, so a self-referencing or many-times-nested
// alias would otherwise recurse without end or grow without bound, and a
// long scalar repeated through aliases would grow the JSON past memory
// within the node bound.
constexpr int         kMaxDepth = 64;
constexpr std::size_t kMaxNodes = 1000000;
constexpr std::size_t kMaxBytes = 8 * 1024 * 1024;

// Nodes and scalar and key bytes written so far.
struct Budget {
    std::size_t nodes = 0;
    std::size_t bytes = 0;
};

inline void spend_bytes(Budget& b, std::size_t n, const std::string& path) {
    b.bytes += n;
    if (b.bytes > kMaxBytes) {
        throw AuditCatalogError(path + ": over " + std::to_string(kMaxBytes) +
                                " bytes once its aliases are expanded");
    }
}

// A YAML node as JSON. A mapping key must be a scalar and appear once, as
// in a JSON object.
inline std::string node_json(const YAML::Node& n, const std::string& path,
                             int depth, Budget& budget) {
    using ::fasten::detail_::json_str;
    if (depth > kMaxDepth) {
        throw AuditCatalogError(path + ": nested deeper than " + std::to_string(kMaxDepth) + " levels");
    }
    if (++budget.nodes > kMaxNodes) {
        throw AuditCatalogError(path + ": more than " + std::to_string(kMaxNodes) + " nodes");
    }
    if (!n.IsDefined() || n.IsNull()) return "null";
    if (n.IsScalar()) {
        spend_bytes(budget, n.Scalar().size(), path);
        return scalar_json(n);
    }
    std::string out;
    if (n.IsSequence()) {
        out = "[";
        for (const auto& item : n) {
            if (out.size() > 1) out += ',';
            out += node_json(item, path, depth + 1, budget);
        }
        return out + "]";
    }
    std::set<std::string> keys;
    out = "{";
    for (const auto& kv : n) {
        if (!kv.first.IsScalar()) throw AuditCatalogError(path + ": a mapping key must be a scalar");
        const std::string key = kv.first.Scalar();
        if (!keys.insert(key).second) throw AuditCatalogError(path + ": duplicate key '" + key + "'");
        spend_bytes(budget, key.size(), path);
        if (out.size() > 1) out += ',';
        out += json_str(key) + ':' + node_json(kv.second, path, depth + 1, budget);
    }
    return out + "}";
}

}  // namespace detail_

// The yaml file at `path` as a JSON catalog document.
inline std::string read_doc(const std::string& path) {
    std::ifstream in(path);
    if (!in) throw AuditCatalogError("reading " + path + ": cannot open");
    std::stringstream ss;
    ss << in.rdbuf();
    std::vector<YAML::Node> docs;
    try {
        docs = YAML::LoadAll(ss.str());
    } catch (const YAML::Exception& e) {
        throw AuditCatalogError("parsing " + path + ": " + e.what());
    }
    if (docs.size() > 1) throw AuditCatalogError(path + ": holds more than one yaml document");
    detail_::Budget budget;
    return docs.empty() ? "null" : detail_::node_json(docs[0], path, 0, budget);
}

}  // namespace detail_yaml

// Add the codes in `path` to the catalog and remember the path for
// reload(). Loading a path again replaces its codes. Throws on any error
// without changing the catalog.
inline void load(const std::string& path) {
    std::lock_guard<std::mutex> ylk(detail_yaml::yaml_mu());
    const std::string doc = detail_yaml::read_doc(path);
    char* out = nullptr;
    char* err = nullptr;
    const int32_t rc = fasten_catalog_load_doc(path.c_str(), doc.c_str(), &out, &err);
    ::fasten::detail_::catalog_call_(rc, out, err);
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

    std::string docs = "[";
    for (const auto& path : paths_snapshot) {
        if (docs.size() > 1) docs += ',';
        docs += "{\"source\":" + ::fasten::detail_::json_str(path) +
                ",\"doc\":" + detail_yaml::read_doc(path) + "}";
    }
    docs += ']';

    std::lock_guard<std::mutex> ylk(detail_yaml::yaml_mu());
    char* out = nullptr;
    char* err = nullptr;
    const int32_t rc = fasten_catalog_reload(docs.c_str(), &out, &err);
    ::fasten::detail_::catalog_call_(rc, out, err);
}

}  // namespace codes
}  // namespace fasten
