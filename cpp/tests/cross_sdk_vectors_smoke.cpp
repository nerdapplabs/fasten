// Rows sealed by Python, Go, JS and Rust (the vector files in spec/ and
// go/) verify through fasten::verify_chain_json, and a tampered one breaks.
#include "fasten.hpp"

#include <cassert>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#ifndef FASTEN_SPEC_DIR
#error "FASTEN_SPEC_DIR must point at the repo's spec/ directory"
#endif

// fasten.hpp keeps this to Sealer; the test seals vectors with it directly.
extern "C" int32_t fasten_chain_seal(
    const char* prev_hash, const char* row_json, char** out_row_json, char** out_err);

namespace {

using fasten::detail_::json_array_objects_;
using fasten::detail_::json_member_;
using fasten::detail_::split_json_object_;

std::string read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    assert(in && "vector file missing");
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::string spec(const std::string& name) { return read_file(std::string(FASTEN_SPEC_DIR) + "/" + name); }

std::string array(const std::vector<std::string>& rows) {
    std::string out = "[";
    for (const auto& r : rows) {
        if (out.size() > 1) out += ',';
        out += r;
    }
    return out + "]";
}

// `row` with member `key` set to the JSON text `value`.
std::string with_member(const std::string& row, const std::string& key, const std::string& value) {
    std::string out = "{";
    bool found = false;
    for (const auto& kv : split_json_object_(row)) {
        if (out.size() > 1) out += ',';
        const bool hit = kv.first == key;
        found = found || hit;
        out += fasten::detail_::json_str(kv.first) + ':' + (hit ? value : kv.second);
    }
    if (!found) out += (out.size() > 1 ? "," : "") + fasten::detail_::json_str(key) + ':' + value;
    return out + "}";
}

std::string text_of(const std::string& row, const char* key) {
    return fasten::detail_::json_value_text_(json_member_(row, key));
}

void assert_breaks_at(const std::vector<std::string>& rows, int64_t seq, const std::string& reason) {
    const auto v = fasten::verify_chain_json(array(rows));
    if (v.ok || v.first_break_at != seq || v.reason.find(reason) == std::string::npos) {
        std::cerr << "want a break at " << seq << " (" << reason << "), got ok=" << v.ok
                  << " at " << v.first_break_at << ": " << v.reason << "\n";
        assert(false);
    }
}

// fasten-core seals the row again with its own salt: the same hash.
std::string reseal(const std::string& row) {
    char* out = nullptr;
    char* err = nullptr;
    const int32_t rc = fasten_chain_seal(text_of(row, "prev_hash").c_str(), row.c_str(), &out, &err);
    const std::string sealed = fasten::detail_::take_core_str_(out);
    const std::string msg = fasten::detail_::take_core_str_(err);
    if (rc != 0) std::cerr << "seal: " << msg << "\n";
    assert(rc == 0);
    return text_of(sealed, "hash");
}

void python_sealed_forms_verify() {
    const std::string file = spec("python-sealed-forms.json");
    assert(text_of(file, "current_form") == "2");
    const auto cases = json_array_objects_(json_member_(file, "cases"));
    assert(cases.size() == 12);
    for (const auto& c : cases) {
        const std::string row = json_member_(c, "row");
        const auto v = fasten::verify_chain_json(array({row}));
        if (!v.ok) std::cerr << text_of(c, "label") << ": " << v.reason << "\n";
        assert(v.ok && v.sealed_rows == 1);
        assert_breaks_at({with_member(row, "target", "\"order/9999\"")}, 1, "hash mismatch");
    }
    std::cout << "spec/python-sealed-forms.json: PASS\n";
}

void sealed_form2_files_verify() {
    const std::pair<const char*, size_t> files[] = {
        {"go-sealed-form2.json", 2}, {"go-sealed-numbers.json", 1},
        {"rust-sealed-form2.json", 4}, {"js-sealed-form2.json", 6},
        {"swift-sealed-form2.json", 4},
    };
    for (const auto& f : files) {
        const auto rows = json_array_objects_(spec(f.first));
        assert(rows.size() == f.second);
        for (const auto& row : rows) {
            assert(text_of(row, "canonical_form_id") == "2");
            if (json_member_(row, "detail") != "null") assert(reseal(row) == text_of(row, "hash"));
        }
        const auto v = fasten::verify_chain_json(array(rows));
        if (!v.ok) std::cerr << f.first << ": " << v.reason << "\n";
        assert(v.ok && v.sealed_rows == static_cast<int64_t>(f.second));

        auto tampered = rows;
        tampered[0] = with_member(rows[0], "detail", "{\"half\":76.5}");
        assert_breaks_at(tampered, 1, "detail does not match its commitment");
        std::cout << "spec/" << f.first << ": PASS\n";
    }
}

void go_xlang_form2_with_tampering() {
    const auto cases = json_array_objects_(read_file(std::string(FASTEN_SPEC_DIR) + "/../go/xlang_form2.json"));
    assert(cases.size() == 4);
    for (const auto& c : cases) {
        const std::string row = json_member_(c, "row");
        assert(fasten::verify_chain_json(array({row})).ok);
        if (json_member_(row, "detail") == "null") continue;
        assert_breaks_at({with_member(row, "detail", "{\"qty\":999,\"sku\":\"STOLEN\"}")}, 1,
                         "detail does not match its commitment");
        assert_breaks_at({with_member(row, "detail_salt", "null")}, 1, "detail_salt is missing");
    }
    std::cout << "go/xlang_form2.json, with tampering: PASS\n";
}

void js_stdout_lines_verify() {
    std::stringstream lines(spec("js-sealed-stdout.jsonl"));
    std::vector<std::string> rows;
    std::string line;
    while (std::getline(lines, line)) {
        if (!line.empty()) rows.push_back(line);
    }
    assert(rows.size() == 12);
    const auto v = fasten::verify_chain_json(array(rows));
    assert(v.ok && v.sealed_rows == 6);
    std::cout << "spec/js-sealed-stdout.jsonl: PASS\n";
}

// The row with the detail values SDKs have rendered differently, sealed
// with Python's salt, has the hash Python's chain.seal gives it.
void computes_the_python_hash() {
    const std::string row =
        "{\"wire_version\":\"1\",\"id\":\"evt-1\",\"origin_id\":\"evt-1\",\"monotonic_seq\":1,"
        "\"timestamp\":\"2026-06-15T10:30:41.000000Z\",\"code\":\"ORDER_PLACED\",\"action\":\"create\","
        "\"severity\":\"info\",\"service_id\":\"gateway\",\"source_node_id\":\"node-1\","
        "\"tenant_id\":\"t\xc3\xa9nant\",\"actor\":\"alice\",\"actor_kind\":\"user\","
        "\"target\":\"order/\xf0\x9f\x98\x80\",\"category\":\"order\",\"domain\":\"sales\",\"method\":\"http\","
        "\"request_id\":\"req-1\",\"detail\":{\"whole\": 75.0, \"tiny\": 5e-5, \"big\": 1e16, "
        "\"bigint\": 12345678901234567890, \"neg\": -0.0, \"text\": \"caf\xc3\xa9 \xe2\x9c\x93 <&>\", "
        "\"del\": \"a\\u007fb\", \"nested\": {\"l\": [1, 2.5, null, true]}}}";
    std::string salt;
    for (int i = 0; i < 32; ++i) salt += "cd";
    const std::string input = with_member(row, "detail_salt", "\"" + salt + "\"");
    char* out = nullptr;
    char* err = nullptr;
    const int32_t rc = fasten_chain_seal("genesis", input.c_str(), &out, &err);
    const std::string sealed = fasten::detail_::take_core_str_(out);
    fasten::detail_::take_core_str_(err);
    assert(rc == 0);
    assert(text_of(sealed, "hash") == "83308165fea44c3454672df0845679fb19d6d7878ad3ba71867dd9b2dd6e65f0");
    assert(fasten::verify_chain_json(array({sealed})).ok);
    std::cout << "computes the hash Python gives: PASS\n";
}

}  // namespace

int main() {
    python_sealed_forms_verify();
    sealed_form2_files_verify();
    go_xlang_form2_with_tampering();
    js_stdout_lines_verify();
    computes_the_python_hash();
    std::cout << "cross_sdk_vectors_smoke: all PASS\n";
}
