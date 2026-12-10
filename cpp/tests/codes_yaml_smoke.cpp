// Local smoke test for fasten/codes_yaml.hpp.
//
// Build (requires libyaml-cpp-dev):
//   g++ -std=c++14 -I../include codes_yaml_smoke.cpp -lyaml-cpp -o smoke
//
// Run inside the same dir; tests write yaml files to $TMPDIR.
#include "fasten.hpp"
#include "fasten/codes_yaml.hpp"

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <chrono>
#include <string>
#include <thread>
#include <vector>

namespace {

const char* FLEET_YAML = R"(
domain: fleet
emitter: fleet-service
codes:
  FLEET_NODE_REGISTERED:
    category: node.lifecycle
    action: registered
    severity: info
    description: Node claimed and registered
  FLEET_DEPLOY_FAILED:
    category: deploy
    action: failed
    severity: error
    retention_class: long
    description: Deployment failed on node
)";

std::string write_yaml(const std::string& contents, const std::string& name) {
    const char* tmp = std::getenv("TMPDIR");
    std::string path = std::string(tmp ? tmp : "/tmp") + "/fasten-cpp-test-" + name;
    std::ofstream f(path);
    f << contents;
    return path;
}

void reset_state() {
    fasten_registry_clear();
    fasten::codes::detail_yaml::loaded_paths().clear();
}

void test_load_round_trip() {
    reset_state();
    auto path = write_yaml(FLEET_YAML, "round.yaml");
    fasten::codes::load(path);

    auto reg = fasten::registry();
    assert(reg.count("FLEET_NODE_REGISTERED") == 1);
    assert(reg["FLEET_NODE_REGISTERED"].action == "registered");
    assert(reg["FLEET_NODE_REGISTERED"].severity == fasten::Sev::Info);
    assert(reg["FLEET_DEPLOY_FAILED"].severity == fasten::Sev::Error);
    assert(reg["FLEET_DEPLOY_FAILED"].retention_class == fasten::Retention::Long);
    std::cout << "load_round_trip: PASS\n";
}

// A yaml pii_in_detail code is short retention and keeps its passthrough
// keys, as one from register_codes() does.
void test_load_pii_code() {
    reset_state();
    auto path = write_yaml(
        "domain: user\ncodes:\n  USER_PII_SEEN:\n    pii_in_detail: true\n"
        "    retention_class: long\n    detail_passthrough_keys: [tenant]\n",
        "pii.yaml");
    fasten::codes::load(path);
    auto reg = fasten::registry();
    assert(reg["USER_PII_SEEN"].pii_in_detail);
    assert(reg["USER_PII_SEEN"].retention_class == fasten::Retention::Short);
    assert(reg["USER_PII_SEEN"].detail_passthrough_keys == std::vector<std::string>{"tenant"});

    auto bad = write_yaml(
        "domain: x\ncodes:\n  BAD_PASS:\n    detail_passthrough_keys: tenant\n",
        "badpass.yaml");
    try {
        fasten::codes::load(bad);
        assert(false && "expected throw");
    } catch (const fasten::AuditCatalogError& e) {
        assert(std::string(e.what()).find("detail_passthrough_keys") != std::string::npos);
    }
    // Null or an empty value is absent and takes the default; a non-string
    // item is an error.
    for (const char* v : {"null", ""}) {
        fasten::codes::load(write_yaml(
            std::string("domain: x\ncodes:\n  NULL_PASS:\n    detail_passthrough_keys: ") + v + "\n",
            "nullpass.yaml"));
        assert(fasten::registry()["NULL_PASS"].detail_passthrough_keys.empty());
    }
    for (const char* v : {"[1, true]", "[tenant, 1.5]", "[tenant, ~]"}) {
        auto p = write_yaml(
            std::string("domain: x\ncodes:\n  BAD_PASS:\n    detail_passthrough_keys: ") + v + "\n",
            "badpass2.yaml");
        try {
            fasten::codes::load(p);
            std::cerr << "expected a throw for: " << v << "\n";
            assert(false);
        } catch (const fasten::AuditCatalogError& e) {
            assert(std::string(e.what()).find("BAD_PASS: detail_passthrough_keys") != std::string::npos);
        }
    }
    // Quoted values are strings; a list shared through an anchor is followed.
    reset_state();
    fasten::codes::load(write_yaml(
        "domain: user\ncodes:\n  USER_Q:\n    detail_passthrough_keys: [\"1\", 'true', tenant]\n",
        "quoted.yaml"));
    assert((fasten::registry()["USER_Q"].detail_passthrough_keys ==
            std::vector<std::string>{"1", "true", "tenant"}));
    reset_state();
    fasten::codes::load(write_yaml("domain: user\ncodes:\n  USER_A:\n    pii_in_detail: true\n    detail_passthrough_keys: &pt [tenant, region]\n  USER_B:\n    pii_in_detail: true\n    detail_passthrough_keys: *pt\n", "alias.yaml"));
    assert((fasten::registry()["USER_B"].detail_passthrough_keys ==
            std::vector<std::string>{"tenant", "region"}));
    std::cout << "load_pii_code: PASS\n";
}

void test_load_invalid_severity() {
    reset_state();
    auto path = write_yaml(
        "domain: x\ncodes:\n  BAD_CODE:\n    severity: huge\n",
        "badsev.yaml");
    try {
        fasten::codes::load(path);
        assert(false && "expected throw");
    } catch (const fasten::AuditCatalogError& e) {
        std::string msg = e.what();
        assert(msg.find("BAD_CODE") != std::string::npos);
        assert(msg.find("severity=\"huge\" is not one of") != std::string::npos);
        std::cout << "load_invalid_severity: PASS\n";
    }
}

void test_load_lowercase_key() {
    reset_state();
    auto path = write_yaml(
        "domain: x\ncodes:\n  lowercase_bad:\n    severity: info\n",
        "badkey.yaml");
    try {
        fasten::codes::load(path);
        assert(false && "expected throw");
    } catch (const fasten::AuditCatalogError& e) {
        std::string msg = e.what();
        assert(msg.find("UPPER_SNAKE_CASE") != std::string::npos);
        std::cout << "load_lowercase_key: PASS\n";
    }
}

void test_reload_removes_codes() {
    reset_state();
    auto path = write_yaml(FLEET_YAML, "rm.yaml");
    fasten::codes::load(path);
    assert(fasten::registry().count("FLEET_DEPLOY_FAILED") == 1);

    // rewrite without DEPLOY_FAILED
    {
        std::ofstream f(path);
        f << "domain: fleet\ncodes:\n  FLEET_NODE_REGISTERED:\n"
             "    severity: info\n    description: x\n";
    }
    fasten::codes::reload();
    assert(fasten::registry().count("FLEET_DEPLOY_FAILED") == 0);
    assert(fasten::registry().count("FLEET_NODE_REGISTERED") == 1);
    std::cout << "reload_removes_codes: PASS\n";
}

void test_reload_fault_tolerant() {
    reset_state();
    auto path = write_yaml(FLEET_YAML, "ft.yaml");
    fasten::codes::load(path);
    auto before = fasten::registry().size();

    {
        std::ofstream f(path);
        f << "domain: fleet\ncodes:\n  FLEET_NODE_REGISTERED:\n"
             "    severity: completely_bogus\n";
    }
    bool threw = false;
    try { fasten::codes::reload(); } catch (...) { threw = true; }
    assert(threw && "expected reload to throw");

    // Live registry untouched
    assert(fasten::registry().size() == before);
    assert(fasten::registry().count("FLEET_NODE_REGISTERED") == 1);
    assert(fasten::registry().count("FLEET_DEPLOY_FAILED") == 1);
    std::cout << "reload_fault_tolerant: PASS\n";
}

void test_reload_preserves_programmatic() {
    reset_state();
    auto path = write_yaml(FLEET_YAML, "prog.yaml");
    fasten::codes::load(path);

    fasten::register_codes("extra", {
        {"EXTRA_PROG_CODE", {
            "" /* id filled by SDK */, "extra", "x", "x",
            fasten::Sev::Info, "x", "t",
        }},
    });
    assert(fasten::registry().count("EXTRA_PROG_CODE") == 1);

    {
        std::ofstream f(path);
        f << "domain: fleet\ncodes:\n  FLEET_NODE_REGISTERED:\n"
             "    severity: info\n    description: x\n";
    }
    fasten::codes::reload();

    assert(fasten::registry().count("EXTRA_PROG_CODE") == 1);
    assert(fasten::registry().count("FLEET_NODE_REGISTERED") == 1);
    assert(fasten::registry().count("FLEET_DEPLOY_FAILED") == 0);
    std::cout << "reload_preserves_programmatic: PASS\n";
}

void test_reload_no_op_without_load() {
    reset_state();
    fasten::codes::reload();   // must not throw
    std::cout << "reload_no_op_without_load: PASS\n";
}


// fasten-core checks the codes: its message names the file and code, a
// field of the wrong type names the field, and a refused file adds nothing.
void test_load_checked_by_core() {
    reset_state();
    const auto refused = [](const std::string& yaml, const std::string& name,
                            std::vector<std::string> needles) {
        auto path = write_yaml(yaml, name);
        try {
            fasten::codes::load(path);
        } catch (const fasten::AuditCatalogError& e) {
            const std::string msg = e.what();
            needles.push_back(path);
            for (const auto& n : needles) {
                if (msg.find(n) == std::string::npos) {
                    std::cerr << "message " << msg << " lacks " << n << "\n";
                    assert(false);
                }
            }
            return;
        }
        assert(false && "expected AuditCatalogError");
    };
    refused("domain: x\ncodes:\n  X_OK:\n    severity: info\n  X_BAD:\n    retention_class: forever\n",
            "badret.yaml", {"X_BAD", "retention_class=\"forever\""});
    assert(fasten::registry().empty());
    refused("domain: x\ncodes:\n  X_HV:\n    high_volume: sometimes\n",
            "badbool.yaml", {"X_HV", "high_volume must be a bool"});
    refused("domain: x\ncodes:\n  X_CAT:\n    category: [a, b]\n",
            "badstr.yaml", {"X_CAT", "category must be a string"});
    assert(fasten::registry().empty());

    fasten::Meta m;
    m.domain = "x"; m.category = "c"; m.action = "a"; m.description = "d"; m.emitter = "t";
    fasten::register_codes("x", {{"X_PROG", m}});
    refused("domain: x\ncodes:\n  X_PROG:\n    severity: info\n",
            "dupprog.yaml", {"X_PROG", "duplicate code"});
    std::cout << "load_checked_by_core: PASS\n";
}

// Each code has one source. A yaml code is not registered again in code,
// and reload keeps working after that refusal; a file holding a code that
// register_codes() or another file holds is refused, on load and on reload.
void test_one_source_per_code() {
    reset_state();
    const auto path = write_yaml(FLEET_YAML, "onesource.yaml");
    fasten::codes::load(path);
    fasten::Meta m;
    m.domain = "fleet"; m.category = "node"; m.action = "registered";
    m.description = "d"; m.emitter = "t";
    bool threw = false;
    try {
        fasten::register_codes("fleet", {{"FLEET_NODE_REGISTERED", m}});
    } catch (const fasten::AuditCatalogError& e) {
        threw = std::string(e.what()).find("duplicate code") != std::string::npos &&
                std::string(e.what()).find(path) != std::string::npos;
    }
    assert(threw);
    fasten::codes::reload();
    assert(fasten::registry()["FLEET_NODE_REGISTERED"].action == "registered");

    // A second file declaring the same code fails the load, then the code
    // moves once the first file drops it and reload runs.
    const auto other = write_yaml(
        "domain: fleet\ncodes:\n  FLEET_DEPLOY_FAILED:\n    severity: warn\n", "onesource2.yaml");
    threw = false;
    try { fasten::codes::load(other); } catch (const fasten::AuditCatalogError& e) {
        threw = std::string(e.what()).find("duplicate code") != std::string::npos;
    }
    assert(threw);
    assert(fasten::registry()["FLEET_DEPLOY_FAILED"].severity == fasten::Sev::Error);
    {
        std::ofstream f(path);
        f << "domain: fleet\ncodes:\n  FLEET_NODE_REGISTERED:\n    severity: info\n";
    }
    fasten::codes::reload();
    fasten::codes::load(other);
    assert(fasten::registry()["FLEET_DEPLOY_FAILED"].severity == fasten::Sev::Warn);
    std::cout << "one_source_per_code: PASS\n";
}

// The file is read with YAML 1.2's core schema: a number or a YAML 1.1
// boolean word where a string or bool belongs is refused by fasten-core, and
// a key given twice is refused here.
void test_yaml_core_schema() {
    reset_state();
    const auto refused = [](const std::string& yaml, const std::string& name, const std::string& needle) {
        try {
            fasten::codes::load(write_yaml(yaml, name));
        } catch (const fasten::AuditCatalogError& e) {
            if (std::string(e.what()).find(needle) == std::string::npos) {
                std::cerr << "message " << e.what() << " lacks " << needle << "\n";
                assert(false);
            }
            return;
        }
        assert(false && "expected AuditCatalogError");
    };
    refused("domain: x\ncodes:\n  X_NUM:\n    category: 12\n", "num.yaml", "category must be a string");
    refused("domain: x\ncodes:\n  X_YES:\n    high_volume: yes\n", "yes.yaml", "high_volume must be a bool");
    refused("domain: x\ncodes:\n  X_DUP:\n    severity: info\n  X_DUP:\n    severity: warn\n",
            "dupkey.yaml", "duplicate key 'X_DUP'");
    // A second document would be dropped unread, and an alias repeats the
    // node it names, so these are refused rather than loaded in part or
    // expanded without end.
    refused("domain: x\ncodes:\n  X_ONE:\n    severity: info\n---\ndomain: y\n", "multi.yaml",
            "more than one yaml document");
    refused("domain: x\ncodes: &a [*a]\n", "selfalias.yaml", "nested deeper than");
    std::string laughs = "domain: x\nl0: &l0 [a, a, a, a, a, a, a, a, a, a]\n";
    for (int i = 1; i < 8; ++i) {
        const std::string prev = "*l" + std::to_string(i - 1);
        laughs += "l" + std::to_string(i) + ": &l" + std::to_string(i) + " [";
        for (int j = 0; j < 10; ++j) laughs += (j ? ", " : "") + prev;
        laughs += "]\n";
    }
    refused(laughs, "laughs.yaml", "nodes");
    // Few nodes, but a long scalar repeated through aliases: the JSON size
    // is bounded too.
    std::string wide = "domain: x\ns: &s " + std::string(64 * 1024, 'w') + "\n";
    for (int i = 1; i < 4; ++i) {
        const std::string prev = i == 1 ? "*s" : "*w" + std::to_string(i - 1);
        wide += "w" + std::to_string(i) + ": &w" + std::to_string(i) + " [";
        for (int j = 0; j < 10; ++j) wide += (j ? ", " : "") + prev;
        wide += "]\n";
    }
    refused(wide, "wide.yaml", "bytes once its aliases are expanded");
    assert(fasten::registry().empty());
    fasten::codes::load(write_yaml(
        "domain: x\ncodes:\n  X_QUOTED:\n    category: \"12\"\n    high_volume: True\n", "quoted.yaml"));
    assert(fasten::registry()["X_QUOTED"].category == "12");
    assert(fasten::registry()["X_QUOTED"].high_volume);
    std::cout << "yaml_core_schema: PASS\n";
}

// A merge key takes the aliased defaults, and the entry's own fields win.
void test_load_merge_key() {
    reset_state();
    fasten::codes::load(write_yaml(
        "domain: billing\ndefaults: &defaults\n  severity: warn\n  category: billing\ncodes:\n"
        "  BILLING_CHARGED:\n    <<: *defaults\n    action: charged\n"
        "  BILLING_REFUNDED:\n    <<: *defaults\n    severity: error\n",
        "merge.yaml"));
    auto reg = fasten::registry();
    assert(reg["BILLING_CHARGED"].severity == fasten::Sev::Warn);
    assert(reg["BILLING_CHARGED"].category == "billing");
    assert(reg["BILLING_REFUNDED"].severity == fasten::Sev::Error);
    std::cout << "load_merge_key: PASS\n";
}

// A register_codes() racing a load of the same code: fasten-core checks and
// installs each under one lock, so exactly one wins and the catalog holds
// the winner's Meta.
void test_register_racing_load_has_one_winner() {
    fasten::Meta m;
    m.domain = "race"; m.category = "c"; m.action = "a"; m.description = "prog"; m.emitter = "t";
    for (int round = 0; round < 50; ++round) {
        reset_state();
        const auto path = write_yaml(
            "domain: race\ncodes:\n  RACE_X:\n    severity: info\n    description: yaml\n",
            "race.yaml");
        bool loaded = false;
        bool registered = false;
        std::thread loader([&] {
            try { fasten::codes::load(path); loaded = true; } catch (const fasten::AuditCatalogError&) {}
        });
        std::thread registrar([&] {
            try { fasten::register_codes("race", {{"RACE_X", m}}); registered = true; }
            catch (const fasten::AuditCatalogError&) {}
        });
        loader.join();
        registrar.join();
        assert(loaded != registered);
        assert(fasten::registry()["RACE_X"].description == (loaded ? "yaml" : "prog"));
    }
    std::cout << "register_racing_load_has_one_winner: PASS\n";
}

}  // anonymous namespace

int main() {
    test_load_round_trip();
    test_load_invalid_severity();
    test_load_lowercase_key();
    test_load_pii_code();
    test_reload_removes_codes();
    test_reload_fault_tolerant();
    test_reload_preserves_programmatic();
    test_reload_no_op_without_load();
    test_load_checked_by_core();
    test_one_source_per_code();
    test_yaml_core_schema();
    test_load_merge_key();
    test_register_racing_load_has_one_winner();
    std::cout << "\nALL CPP CODES_YAML TESTS PASSED\n";
    return 0;
}
