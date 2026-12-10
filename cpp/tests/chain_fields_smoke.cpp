// Rows a fasten-core store seals come back with their chain fields, and the
// chain they form verifies.
#include "fasten.hpp"
#include "fasten_store_sqlite.hpp"

#include <cassert>
#include <fstream>
#include <iostream>
#include <sstream>
#include <regex>
#include <string>
#include <vector>

#ifndef FASTEN_SPEC_DIR
#error "FASTEN_SPEC_DIR must point at the repo's spec/ directory"
#endif

namespace {

fasten::Row make_row(const std::string& id) {
    fasten::Row r;
    r.id             = id;
    r.origin_id      = id;
    r.timestamp      = "2026-05-07T00:00:00.000000Z";
    r.code           = "TEST_CHAIN";
    r.action         = "test_action";
    r.severity       = "info";
    r.service_id     = "test-svc";
    r.source_node_id = "node-1";
    r.actor          = "tester";
    r.actor_kind     = "user";
    r.target         = "resource-1";
    r.category       = "test";
    r.domain         = "test";
    r.method         = "sdk";
    r.request_id     = "req-" + id;
    r.detail["key"]  = "value-" + id;
    return r;
}

bool is_hash(const std::string& s) {
    static const std::regex hex("[0-9a-f]{64}");
    return std::regex_match(s, hex);
}

void an_inserted_row_comes_back_sealed() {
    fasten::SqliteStore store(":memory:");
    const fasten::Row first = store.insert(make_row("evt-chain-1"));
    assert(first.monotonic_seq == 1);
    assert(first.prev_hash == "genesis");
    assert(is_hash(first.hash));
    assert(first.canonical_form_id == "2");
    assert(is_hash(first.detail_salt));
    assert(is_hash(first.detail_commitment));
    assert(first.detail.at("key") == "value-evt-chain-1");

    const fasten::Row second = store.insert(make_row("evt-chain-2"));
    assert(second.monotonic_seq == 2);
    assert(second.prev_hash == first.hash);

    // The same row again returns the stored row.
    const fasten::Row again = store.insert(make_row("evt-chain-1"));
    assert(again.monotonic_seq == 1 && again.hash == first.hash);

    const auto v = fasten::verify_chain({first, second});
    assert(v.ok && v.total_rows == 2 && v.sealed_rows == 2 && v.first_break_at == -1);
    std::cout << "inserted rows carry seq, prev_hash and hash: PASS\n";
}

void a_read_back_chain_verifies_and_an_edit_breaks_it() {
    fasten::SqliteStore store(":memory:");
    for (int i = 1; i <= 3; ++i) store.insert(make_row("evt-rb-" + std::to_string(i)));
    auto rows = store.chain_rows("node-1");
    assert(rows.size() == 3);
    auto v = fasten::verify_chain(rows);
    assert(v.ok && v.sealed_rows == 3);
    assert(store.chain_rows().size() == 3 && store.chain_rows("node-2").empty());

    rows[1].detail["key"] = "changed";
    v = fasten::verify_chain(rows);
    assert(!v.ok && v.first_break_at == 2 && v.first_break_node == "node-1");
    assert(v.reason.find("detail") != std::string::npos);

    rows = store.chain_rows("node-1");
    rows[2].target = "resource-9";
    v = fasten::verify_chain(rows);
    assert(!v.ok && v.first_break_at == 3);
    std::cout << "read-back chain verifies, an edit breaks it: PASS\n";
}

void a_redacted_row_still_verifies() {
    fasten::SqliteStore store(":memory:");
    store.insert(make_row("evt-red-1"));
    store.insert(make_row("evt-red-2"));
    store.redact_rows({"evt-red-1"});
    const auto rows = store.chain_rows("node-1");
    assert(rows[0].detail.empty() && rows[0].detail_salt.empty() && !rows[0].hash.empty());
    assert(rows[0].to_json().find("\"detail\":null") != std::string::npos);
    const auto v = fasten::verify_chain(rows);
    assert(v.ok && v.sealed_rows == 2);
    std::cout << "a redacted row still verifies: PASS\n";
}

void verify_chain_json_refuses_text_that_is_not_rows() {
    bool threw = false;
    try { fasten::verify_chain_json("{"); } catch (const std::invalid_argument&) { threw = true; }
    assert(threw);
    const auto v = fasten::verify_chain_json("[]");
    assert(v.ok && v.total_rows == 0);
    std::cout << "verify_chain_json refuses non-rows: PASS\n";
}

// Go wrote these with numbers in their detail. Row::detail holds strings,
// so the Rows chain_rows() returns hash differently; the JSON text does not.
void rows_another_sdk_wrote_verify_through_chain_rows_json() {
    std::ifstream in(std::string(FASTEN_SPEC_DIR) + "/go-sealed-form2.json", std::ios::binary);
    std::stringstream text;
    text << in.rdbuf();
    fasten::SqliteStore store(":memory:");
    const auto rows = fasten::detail_::json_array_objects_(text.str());
    assert(rows.size() == 2);
    for (const auto& row : rows) {
        char* out = nullptr;
        char* err = nullptr;
        const int32_t rc = fasten_store_insert_returning(store.handle(), row.c_str(), &out, &err);
        fasten_store_free_str(out);
        fasten_store_free_str(err);
        assert(rc == 0);
    }
    const auto v = fasten::verify_chain_json(store.chain_rows_json("node-1"));
    assert(v.ok && v.sealed_rows == 2);

    const auto as_rows = store.chain_rows("node-1");
    assert(as_rows[0].detail.at("qty") == "3");
    assert(as_rows[0].to_json().find("\"qty\":\"3\"") != std::string::npos);
    const auto broken = fasten::verify_chain(as_rows);
    assert(!broken.ok && broken.first_break_at == 1);
    std::cout << "rows Go wrote verify through chain_rows_json, not as Rows: PASS\n";
}

}  // namespace

int main() {
    an_inserted_row_comes_back_sealed();
    a_read_back_chain_verifies_and_an_edit_breaks_it();
    a_redacted_row_still_verifies();
    verify_chain_json_refuses_text_that_is_not_rows();
    rows_another_sdk_wrote_verify_through_chain_rows_json();
    std::cout << "chain_fields_smoke: all PASS\n";
}
