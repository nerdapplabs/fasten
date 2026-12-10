// An audit store of your own seals its rows through fasten-core: an
// AllocatingAuditSink gets a Sealer bound to the row the engine built, and
// an edit the store makes to that row is not sealed.
#include "fasten.hpp"
#include "fasten_store_sqlite.hpp"

#include <cassert>
#include <iostream>
#include <mutex>
#include <string>
#include <vector>

namespace {

// The rows a store holds and the stdout lines the engine wrote.
struct Captured {
    std::mutex mu;
    std::vector<fasten::Row> rows;
    std::vector<std::string> lines;

    std::vector<fasten::Row> all() {
        std::lock_guard<std::mutex> lk(mu);
        return rows;
    }
    std::size_t sealed_lines() {
        std::lock_guard<std::mutex> lk(mu);
        std::size_t n = 0;
        for (const auto& l : lines) {
            if (l.find("\"shape\":\"audit\"") != std::string::npos &&
                fasten::detail_::json_value_text_(fasten::detail_::json_member_(l, "hash")).size() == 64) ++n;
        }
        return n;
    }
};

// Numbers and seals each row as spec chain-replication §2.1 has a store
// do it, after `edit` has had the row the engine handed over.
fasten::AllocatingAuditSink sealing_store(Captured& c, std::function<void(fasten::Row&)> edit = nullptr) {
    return [&c, edit](const fasten::Row& row, const fasten::Sealer& seal) {
        std::lock_guard<std::mutex> lk(c.mu);
        for (const auto& r : c.rows) {
            if (r.id == row.id) return r;
        }
        if (edit) edit(const_cast<fasten::Row&>(row));
        const std::string prev = c.rows.empty() ? "genesis" : c.rows.back().hash;
        fasten::Row sealed = seal.seal(prev, static_cast<int64_t>(c.rows.size()) + 1);
        c.rows.push_back(sealed);
        return sealed;
    };
}

// A fresh engine whose audit sink `set_sink` sets.
void init(Captured& c, const std::string& strategy, const std::function<void()>& set_sink) {
    fasten::detail_::globals().reset_for_tests();
    set_sink();
    fasten_registry_clear();
    fasten::Meta m;
    m.domain = "user"; m.category = "account"; m.action = "create";
    m.severity = fasten::Sev::Info; m.description = "x"; m.emitter = "t";
    fasten::register_codes("user", {{"USER_CREATED", m}});
    fasten::Config cfg;
    cfg.service_id = "svc";
    cfg.node_id = "node-c";
    cfg.audit_store_failure_strategy = strategy;
    cfg.output = [&c](const std::string& line) {
        std::lock_guard<std::mutex> lk(c.mu);
        c.lines.push_back(line);
    };
    fasten::init(cfg);
}

void queued_rows_are_sealed_and_verify() {
    Captured c;
    init(c, "queue", [&] { fasten::set_allocating_audit_sink(sealing_store(c)); });
    for (int i = 0; i < 3; ++i) {
        fasten::emit("USER_CREATED", fasten::target("u-" + std::to_string(i)),
                     fasten::detail({{"n", std::to_string(i)}}));
    }
    assert(fasten::flush(std::chrono::seconds(5)));
    const auto rows = c.all();
    assert(rows.size() == 3);
    assert(rows[0].prev_hash == "genesis" && rows[1].prev_hash == rows[0].hash);
    assert(rows[2].monotonic_seq == 3 && rows[2].canonical_form_id == "2");
    const auto v = fasten::verify_chain(rows);
    assert(v.ok && v.sealed_rows == 3);
    // flush() waited for each row's sealed line.
    assert(c.sealed_lines() == 3);
    assert(fasten::shutdown());
    std::cout << "queued rows are sealed and verify: PASS\n";
}

void raise_mode_returns_the_sealed_row() {
    Captured c;
    init(c, "raise", [&] { fasten::set_allocating_audit_sink(sealing_store(c)); });
    const fasten::Row r = fasten::emit("USER_CREATED", fasten::target("u-1"));
    assert(r.monotonic_seq == 1 && r.hash.size() == 64 && r.hash == c.all()[0].hash);
    assert(c.sealed_lines() == 1);
    assert(fasten::verify_chain(c.all()).ok);
    std::cout << "raise mode returns the sealed row: PASS\n";
}

void an_edit_before_seal_is_not_sealed() {
    Captured c;
    init(c, "raise", [&] {
        fasten::set_allocating_audit_sink(sealing_store(c, [](fasten::Row& r) {
            r.detail["n"] = "forged";
            r.detail["extra"] = "added";
            r.target = "u-forged";
        }));
    });
    const fasten::Row r = fasten::emit("USER_CREATED", fasten::target("u-1"), fasten::detail({{"n", "1"}}));
    assert(r.detail.at("n") == "1" && r.detail.count("extra") == 0 && r.target == "u-1");
    assert(fasten::verify_chain(c.all()).ok);

    // The edited content under the hash seal gave does not verify.
    fasten::Row forged = r;
    forged.detail["n"] = "forged";
    assert(!fasten::verify_chain({forged}).ok);
    std::cout << "an edit before seal is not sealed: PASS\n";
}

void seal_refuses_an_empty_prev_hash() {
    Captured c;
    bool refused = false;
    init(c, "raise", [&] {
        fasten::set_allocating_audit_sink([&](const fasten::Row& row, const fasten::Sealer& seal) {
            try { seal.seal("", 1); } catch (const std::invalid_argument&) { refused = true; }
            return row;
        });
    });
    const fasten::Row r = fasten::emit("USER_CREATED", fasten::target("u-1"));
    assert(refused && r.hash.empty() && c.sealed_lines() == 0);
    std::cout << "seal refuses an empty prev_hash: PASS\n";
}

void a_plain_sink_replaces_an_allocating_one() {
    Captured c;
    std::vector<fasten::Row> plain;
    init(c, "raise", [&] {
        fasten::set_allocating_audit_sink(sealing_store(c));
        fasten::set_audit_sink([&](const fasten::Row& r) { plain.push_back(r); });
    });
    const fasten::Row r = fasten::emit("USER_CREATED", fasten::target("u-1"));
    assert(plain.size() == 1 && c.all().empty() && r.hash.empty());
    std::cout << "a plain sink replaces an allocating one: PASS\n";
}

void a_core_store_sink_in_raise_mode_returns_the_stored_row() {
    Captured c;
    fasten::SqliteStore store(":memory:");
    init(c, "raise", [&] { fasten::set_audit_sink(store.sink()); });
    const fasten::Row r = fasten::emit("USER_CREATED", fasten::target("u-1"));
    assert(r.monotonic_seq == 1 && r.prev_hash == "genesis" && r.hash.size() == 64);
    assert(c.sealed_lines() == 1);
    fasten::detail_::globals().reset_for_tests();
    std::cout << "a core store sink in raise mode returns the stored row: PASS\n";
}

std::vector<fasten::Fields> chain_unavailable() {
    std::vector<fasten::Fields> out;
    for (const auto& e : fasten::query_syslog(1000)) {
        if (e.count("event") && e.at("event") == "audit_chain_unavailable") out.push_back(e);
    }
    return out;
}

// Spec chain-replication §8.1 and §8.2: init says so when rows go unsealed.
void init_logs_audit_chain_unavailable_unless_the_sink_seals() {
    Captured c;
    init(c, "queue", [] {});
    auto ev = chain_unavailable();
    assert(ev.size() == 1 && ev[0].at("level") == "error" && ev[0].at("store") == "none");
    assert(ev[0].at("reason").find("8.1") != std::string::npos);

    init(c, "queue", [] { fasten::set_audit_sink([](const fasten::Row&) {}); });
    ev = chain_unavailable();
    assert(ev.size() == 1 && ev[0].at("store") == "AuditSink");
    assert(ev[0].at("reason").find("2.1") != std::string::npos);

    init(c, "queue", [&] { fasten::set_allocating_audit_sink(sealing_store(c)); });
    assert(chain_unavailable().empty());

    fasten::SqliteStore store(":memory:");
    init(c, "raise", [&] { fasten::set_audit_sink(store.sink()); });
    assert(chain_unavailable().empty());
    fasten::detail_::globals().reset_for_tests();
    std::cout << "init logs audit_chain_unavailable unless the sink seals: PASS\n";
}

}  // namespace

int main() {
    queued_rows_are_sealed_and_verify();
    raise_mode_returns_the_sealed_row();
    an_edit_before_seal_is_not_sealed();
    seal_refuses_an_empty_prev_hash();
    a_plain_sink_replaces_an_allocating_one();
    a_core_store_sink_in_raise_mode_returns_the_stored_row();
    init_logs_audit_chain_unavailable_unless_the_sink_seals();
    fasten::detail_::globals().reset_for_tests();
    std::cout << "custom_store_smoke: all PASS\n";
}
