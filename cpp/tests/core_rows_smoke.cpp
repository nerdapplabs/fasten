// Rows, ids, redaction options and catalog checks come from fasten-core:
// fasten_row_build, fasten_mint_id, fasten_redact_opts and
// fasten_catalog_validate. These check what the C++ SDK writes through them.
#include "fasten.hpp"

#include <cassert>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <regex>
#include <sstream>
#include <string>
#include <vector>

namespace {

std::vector<std::string> g_lines;

void setup(const char* max_bytes = nullptr) {
    fasten::detail_::globals().reset_for_tests();
    fasten_registry_clear();
    fasten::detail_::globals().registry.clear();
    if (max_bytes) setenv("FASTEN_MAX_DETAIL_BYTES", max_bytes, 1);
    else unsetenv("FASTEN_MAX_DETAIL_BYTES");
    fasten::Meta m;
    m.domain = "user"; m.category = "account"; m.action = "create";
    m.severity = fasten::Sev::Warn; m.description = "x"; m.emitter = "t";
    fasten::Meta pii = m;
    pii.pii_in_detail = true;
    pii.detail_passthrough_keys = {"region"};
    fasten::register_codes("user", {{"USER_CREATED", m}, {"USER_PII", pii}});
    g_lines.clear();
    fasten::Config c{"svc", "node", ""};
    c.audit_store_failure_strategy = "raise";
    c.output = [](const std::string& line) { g_lines.push_back(line); };
    fasten::init(c);
}

std::string last_line() {
    assert(!g_lines.empty());
    return g_lines.back();
}

std::string member(const std::string& json, const std::string& key) {
    for (auto& kv : fasten::detail_::split_json_object_(json)) {
        if (kv.first == key) return kv.second;
    }
    return "<absent>";
}

std::string read_file(const std::string& path) {
    std::ifstream in(path);
    assert(in && "spec file");
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Every field spec/row-schema.json requires is on the audit line, with the
// id pattern it gives, and the unsealed chain fields are empty.
void row_matches_row_schema() {
    setup();
    auto row = fasten::emit("USER_CREATED", fasten::target("u-1"),
        fasten::detail({{"plan", "pro"}}));
    const std::string line = last_line();
    const std::string schema = read_file(std::string(FASTEN_SPEC_DIR) + "/row-schema.json");
    const auto required = fasten::detail_::json_array_strings_(member(schema, "required"));
    assert(required.size() > 10);
    for (const auto& k : required) {
        if (member(line, k) == "<absent>") {
            std::cerr << "missing required field " << k << "\n";
            assert(false);
        }
    }
    const std::string id_pattern = fasten::detail_::json_value_text_(
        member(member(member(schema, "properties"), "id"), "pattern"));
    assert(!id_pattern.empty());
    assert(std::regex_search(row.id, std::regex(id_pattern)));
    assert(row.origin_id == row.id);
    assert(member(line, "prev_hash") == "\"\"");
    assert(member(line, "hash") == "\"\"");
    assert(member(line, "severity") == "\"warn\"");
    assert(member(line, "detail") == "{\"plan\":\"pro\"}");
    assert(std::regex_match(row.request_id, std::regex("[0-9a-f]{12}")));
    std::cout << "row matches row-schema: PASS\n";
}

// method("") stores "sdk", core's default.
void empty_method_stores_sdk() {
    setup();
    auto row = fasten::emit("USER_CREATED", fasten::target("u-1"), fasten::method(""));
    assert(row.method == "sdk");
    assert(member(last_line(), "method") == "\"sdk\"");
    std::cout << "empty method stores sdk: PASS\n";
}

// A detail over FASTEN_MAX_DETAIL_BYTES is the truncation marker, with its
// JSON types on the line and through Row::to_json().
void oversize_detail_is_the_truncation_marker() {
    setup("64");
    fasten::Row stored;
    fasten::set_audit_sink([&](const fasten::Row& r) { stored = r; });
    auto row = fasten::emit("USER_CREATED", fasten::target("u-1"),
        fasten::detail({{"blob", std::string(200, 'x')}}));
    assert(row.detail.count("blob") == 0);
    assert(row.detail["_truncated"] == "true");
    assert(row.detail["_max_detail_bytes"] == "64");
    const std::string d = member(last_line(), "detail");
    assert(d.find("\"_truncated\":true") != std::string::npos);
    assert(d.find("\"_max_detail_bytes\":64") != std::string::npos);
    assert(d.find("\"_truncated_bytes\":" + row.detail["_truncated_bytes"]) != std::string::npos);
    assert(std::stoi(row.detail["_truncated_bytes"]) > 200);
    const std::string js = stored.to_json();
    assert(js.find("\"_truncated\":true") != std::string::npos);
    assert(js.find("\"_max_detail_bytes\":64") != std::string::npos);
    assert(js.find(std::string(200, 'x')) == std::string::npos);
    std::cout << "oversize detail is the truncation marker: PASS\n";
}

// For a pii_in_detail code the kept keys are what counts, and the PII
// markers are set beside the truncation marker.
void oversize_pii_detail_keeps_pii_markers() {
    setup("64");
    auto row = fasten::emit("USER_PII", fasten::target("u-1"),
        fasten::detail({{"region", std::string(200, 'r')}, {"city", "Pune"}}));
    assert(row.pii_in_detail);
    assert(row.detail["_truncated"] == "true");
    assert(row.detail["_redacted"] == fasten::kRedactReplacement);
    assert(row.detail["_pii_in_detail"] == "true");
    assert(row.detail.count("region") == 0);
    const std::string js = row.to_json();
    assert(js.find("\"_pii_in_detail\":true") != std::string::npos);
    assert(js.find("\"_truncated\":true") != std::string::npos);
    std::cout << "oversize pii detail keeps pii markers: PASS\n";
}

// A FASTEN_MAX_DETAIL_BYTES that is junk, negative, zero or past int64 gives
// the 64 KiB default and breaks neither emit nor log lines.
void bad_cap_values_give_the_default() {
    for (const char* v : {"junk", "-5", "0", "99999999999999999999", "18446744073709551616",
                          "9223372036854775808", "12abc", ""}) {
        setup(v);
        auto small = fasten::emit("USER_CREATED", fasten::target("u-1"),
            fasten::detail({{"plan", "pro"}}));
        assert(small.detail["plan"] == "pro");
        auto big = fasten::emit("USER_CREATED", fasten::target("u-1"),
            fasten::detail({{"blob", std::string(70 * 1024, 'x')}}));
        assert(big.detail["_max_detail_bytes"] == "65536");
        fasten::log::info("tick", {{"k", "v"}});
        assert(member(last_line(), "k") == "\"v\"");
    }
    setup(" 128 ");
    auto row = fasten::emit("USER_CREATED", fasten::target("u-1"),
        fasten::detail({{"blob", std::string(200, 'x')}}));
    assert(row.detail["_max_detail_bytes"] == "128");
    setup("9223372036854775807");
    row = fasten::emit("USER_CREATED", fasten::target("u-1"),
        fasten::detail({{"blob", std::string(200, 'x')}}));
    assert(row.detail["blob"] == std::string(200, 'x'));
    unsetenv("FASTEN_MAX_DETAIL_BYTES");
    std::cout << "bad cap values give the default: PASS\n";
}

// A log line whose fields are over the cap keeps its envelope beside the
// marker (spec persistent-streams §1.3).
void oversize_log_line_keeps_its_envelope() {
    setup("64");
    fasten::log::warn("disk_full", {{"dump", std::string(200, 'd')}});
    const std::string line = last_line();
    assert(member(line, "event") == "\"disk_full\"");
    assert(member(line, "level") == "\"warn\"");
    assert(member(line, "service_id") == "\"svc\"");
    assert(member(line, "_truncated") == "true");
    assert(member(line, "_max_detail_bytes") == "64");
    assert(line.find(std::string(200, 'd')) == std::string::npos);
    assert(fasten::query_syslog(1)[0]["_truncated"] == "true");
    std::cout << "oversize log line keeps its envelope: PASS\n";
}

// A log line is redacted whole: the message and the fields count toward the
// cap together, and over it the message is put back cut to 256 code points,
// or "<truncated>" when it is over the cap on its own.
void oversize_log_line_is_redacted_whole() {
    setup();
    fasten::log::info(std::string(40000, 'e'), {{"f", std::string(40000, 'f')},
                                                {"logger", "app"}});
    std::string line = last_line();
    assert(line.size() < 2048);
    assert(member(line, "_truncated") == "true");
    assert(member(line, "event") == "\"" + std::string(256, 'e') + "\"");
    assert(member(line, "logger") == "\"app\"");
    assert(member(line, "level") == "\"info\"");
    assert(member(line, "f") == "<absent>");
    assert(fasten::query_syslog(1)[0]["event"] == std::string(256, 'e'));

    std::string accented;
    for (int i = 0; i < 20000; ++i) accented += "\xc3\xa9";
    fasten::log::warn(accented, {{"f", std::string(40000, 'f')}});
    std::string cut;
    for (int i = 0; i < 256; ++i) cut += "\xc3\xa9";
    assert(fasten::query_syslog(1)[0]["event"] == cut);

    setup("64");
    fasten::log::info(std::string(200, 'e'), {{"k", "v"}});
    line = last_line();
    assert(member(line, "event") == "\"<truncated>\"");
    assert(member(line, "_truncated") == "true");
    assert(member(line, "k") == "<absent>");
    fasten::log::info("tick", {{"k", "v"}});
    assert(member(last_line(), "event") == "\"tick\"");
    assert(member(last_line(), "k") == "\"v\"");
    std::cout << "oversize log line is redacted whole: PASS\n";
}

// A fasten::log message is redacted and capped as a shim's message is.
void log_message_is_redacted_and_capped() {
    setup("64");
    fasten::log::info(std::string(200, 'e'));
    assert(member(last_line(), "event") == "\"<truncated>\"");
    assert(fasten::query_syslog(1)[0]["event"] == "<truncated>");
    setup();
    const std::string jwt =
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    fasten::log::info("token " + jwt);
    assert(last_line().find(jwt) == std::string::npos);
    assert(fasten::query_syslog(1)[0]["event"].find(jwt) == std::string::npos);
    std::cout << "log message is redacted and capped: PASS\n";
}

// When core refuses the redaction options every value is replaced, and the
// size cap still holds, on emit and on log lines.
void refused_options_keep_the_cap() {
    setup();
    fasten::detail_::globals().reset_for_tests();
    setenv("FASTEN_MAX_DETAIL_BYTES", "64", 1);
    g_lines.clear();
    fasten::Config c{"svc", "node", ""};
    c.audit_store_failure_strategy = "raise";
    c.output = [](const std::string& line) { g_lines.push_back(line); };
    // Too long for core's key pattern, so core refuses every redaction.
    c.extra_redact_keys = {std::string(200000, 'k')};
    fasten::init(c);
    const std::string big(200, 'K');

    auto row = fasten::emit("USER_CREATED", fasten::target("u-1"), fasten::detail({{big, "v"}}));
    assert(row.detail["_truncated"] == "true");
    assert(last_line().find(big) == std::string::npos);
    row = fasten::emit("USER_CREATED", fasten::target("u-1"), fasten::detail({{"plan", "pro"}}));
    assert(row.detail["plan"] == fasten::kRedactReplacement);

    fasten::log::info("tick", {{big, "v"}});
    assert(member(last_line(), "_truncated") == "true");
    assert(last_line().find(big) == std::string::npos);

    // Replaced, the message is under the cap.
    assert(fasten::detail_::redact_event_(big) == fasten::kRedactReplacement);
    unsetenv("FASTEN_MAX_DETAIL_BYTES");
    std::cout << "refused options keep the cap: PASS\n";
}

// Audit details are redacted with core's detail depth, one level stricter
// than other JSON, since a detail sits one level down inside its row.
void detail_depth_limit() {
    setup();
    const auto& cfg = fasten::detail_::globals().redaction();
    const auto run = [&](int depth, bool detail) {
        const std::string in = std::string(depth, '[') + std::string(depth, ']');
        char* out = nullptr;
        char* err = nullptr;
        const int32_t rc = fasten_redact_opts(("{\"a\":" + in + "}").c_str(),
            fasten::detail_::redact_options_json_(cfg, detail).c_str(), &out, &err);
        fasten::detail_::take_core_str_(err);
        assert(rc == 0);
        return fasten::detail_::take_core_str_(out);
    };
    const std::string marker = "{\"_redact_failed\":true,\"_summary\":\"<unredactable>\"}";
    assert(run(127, true) != marker);
    assert(run(128, true) == marker);
    assert(run(128, false) != marker);
    assert(run(129, false) == marker);
    std::cout << "detail depth limit: PASS\n";
}

// Ids come from fasten_mint_id.
void ids_come_from_core() {
    setup();
    assert(std::regex_match(fasten::mint_id(), std::regex("[0-9a-f]{12}")));
    assert(fasten::mint_id() != fasten::mint_id());
    {
        auto scope = fasten::scheduler::job_run();
        assert(std::regex_match(scope.id(), std::regex("sched-svc-[0-9a-f]{12}")));
    }
    fasten::log::info("boot line");
    assert(std::regex_match(fasten::query_syslog(1)[0]["request_id"],
                            std::regex("boot-svc-[0-9a-f]{12}")));
    std::cout << "ids come from core: PASS\n";
}

fasten::Meta meta(const std::string& domain) {
    fasten::Meta m;
    m.domain = domain; m.category = "c"; m.action = "a";
    m.description = "d"; m.emitter = "t";
    return m;
}

// Catalog refusals are AuditCatalogError; a refused batch registers none of
// its codes, and a good code from it registers afterwards.
void catalog_refusals() {
    setup();
    const auto refused = [](std::function<void()> fn, const std::string& needle) {
        try {
            fn();
        } catch (const fasten::AuditCatalogError& e) {
            if (std::string(e.what()).find(needle) == std::string::npos) {
                std::cerr << "unexpected message: " << e.what() << "\n";
                assert(false);
            }
            return;
        }
        assert(false && "expected AuditCatalogError");
    };
    refused([] { fasten::register_codes("cat", {{"CAT_GOOD", meta("cat")}, {"bad_key", meta("cat")}}); },
            "UPPER_SNAKE_CASE");
    assert(fasten::registry().count("CAT_GOOD") == 0);
    char* out = nullptr;
    fasten_meta_of("CAT_GOOD", &out, nullptr);
    assert(fasten::detail_::take_core_str_(out) == "{}");
    fasten::register_codes("cat", {{"CAT_GOOD", meta("cat")}});
    assert(fasten::registry().count("CAT_GOOD") == 1);

    refused([] { fasten::register_codes("cat", {{"CAT_OTHER", meta("dog")}}); }, "domain");
    refused([] { fasten::register_codes("cat", {{"CAT_NEW", meta("cat")}, {"CAT_GOOD", meta("cat")}}); },
            "duplicate code");
    assert(fasten::registry().count("CAT_NEW") == 0);
    fasten::register_codes("cat", {{"CAT_NEW", meta("cat")}});
    std::cout << "catalog refusals: PASS\n";
}

}  // namespace

int main() {
    row_matches_row_schema();
    empty_method_stores_sdk();
    oversize_detail_is_the_truncation_marker();
    oversize_pii_detail_keeps_pii_markers();
    bad_cap_values_give_the_default();
    oversize_log_line_keeps_its_envelope();
    oversize_log_line_is_redacted_whole();
    log_message_is_redacted_and_capped();
    refused_options_keep_the_cap();
    detail_depth_limit();
    ids_come_from_core();
    catalog_refusals();
    fasten_registry_clear();
    std::cout << "\nALL CORE ROWS TESTS PASSED\n";
    return 0;
}
