// Drainer conformance vectors V-1 to V-12 (spec/drainer-conformance.md §7),
// plus re-init under load (#138).
//
// The core drainer writes its sys events to stderr, so the vectors that check
// them capture file descriptor 2.
#include "fasten.hpp"

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <unistd.h>

namespace {

using std::chrono::milliseconds;

void reset_state() {
    fasten::detail_::globals().reset_for_tests();
    fasten_registry_clear();
    fasten::Meta m;
    m.domain = "user"; m.category = "account"; m.action = "create";
    m.severity = fasten::Sev::Info; m.description = "x"; m.emitter = "t";
    fasten::register_codes("user", { {"USER_CREATED", m} });
}

fasten::Config cfg(const std::string& strategy) {
    fasten::Config c{"svc", "node", ""};
    c.audit_store_failure_strategy = strategy;
    return c;
}

void emit_one(const std::string& target = "u-1") {
    fasten::emit("USER_CREATED", fasten::target(target));
}

// Captures what is written to file descriptor 2 between start() and stop().
struct Stderr {
    int saved = -1;
    std::FILE* f = nullptr;
    void start() {
        std::cerr.flush(); std::fflush(stderr);
        f = std::tmpfile();
        saved = dup(2);
        dup2(fileno(f), 2);
    }
    std::string stop() {
        std::cerr.flush(); std::fflush(stderr);
        dup2(saved, 2); close(saved);
        std::string out;
        std::rewind(f);
        char buf[4096];
        size_t n;
        while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) out.append(buf, n);
        std::fclose(f);
        return out;
    }
};

size_t count(const std::string& text, const std::string& event) {
    const std::string needle = "\"event\":\"" + event + "\"";
    size_t n = 0;
    for (size_t p = text.find(needle); p != std::string::npos; p = text.find(needle, p + 1)) ++n;
    return n;
}

bool syslog_has(const std::string& event) {
    for (auto& r : fasten::query_syslog(1000)) {
        auto it = r.find("event");
        if (it != r.end() && it->second == event) return true;
    }
    return false;
}

// The queue's pump thread passes on core's sys events after the call that
// caused them returns, so a test waits for them before it reads stderr.
void await_events(std::initializer_list<const char*> events) {
    const auto deadline = std::chrono::steady_clock::now() + milliseconds(3000);
    for (const char* e : events) {
        while (!syslog_has(e) && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(milliseconds(5));
        }
    }
    std::this_thread::sleep_for(milliseconds(50));
}

void v1_happy_path() {
    reset_state();
    std::atomic<int> n{0};
    fasten::set_audit_sink([&](const fasten::Row&) { ++n; });
    fasten::init(cfg("queue"));
    emit_one("u-1"); emit_one("u-2");
    { bool flushed = fasten::flush(milliseconds(1000)); assert(flushed); (void)flushed; }
    assert(n == 2);
    std::cout << "V-1: PASS\n";
}

void v2_raise_throws() {
    reset_state();
    fasten::set_audit_sink([](const fasten::Row&) { throw std::runtime_error("store down"); });
    fasten::init(cfg("raise"));
    bool caught = false;
    try { emit_one(); } catch (const fasten::AuditStoreError& e) {
        caught = std::string(e.what()).find("store down") != std::string::npos;
    }
    assert(caught);
    std::cout << "V-2: PASS\n";
}

void v3_raise_no_drainer() {
    reset_state();
    fasten::set_audit_sink([](const fasten::Row&) {});
    fasten::init(cfg("raise"));
    assert(fasten::queue_stats() == nullptr);
    std::cout << "V-3: PASS\n";
}

void v4_outage_then_recovery() {
    reset_state();
    std::atomic<int> attempts{0}, ok{0};
    fasten::set_audit_sink([&](const fasten::Row&) {
        if (++attempts <= 2) throw std::runtime_error("transient");
        ++ok;
    });
    auto c = cfg("queue");
    c.queue_retry_initial_ms = 10; c.queue_retry_max_ms = 50; c.disable_queue_jitter = true;
    Stderr err; err.start();
    fasten::init(c);
    emit_one();
    bool drained = fasten::flush(milliseconds(2000));
    err.stop();
    assert(drained);
    assert(ok == 1);
    assert(attempts >= 3);
    std::cout << "V-4: PASS\n";
}

void v5_stats_after_drain() {
    reset_state();
    fasten::set_audit_sink([](const fasten::Row&) {});
    fasten::init(cfg("queue"));
    emit_one();
    { bool flushed = fasten::flush(milliseconds(1000)); assert(flushed); (void)flushed; }
    auto s = fasten::queue_stats();
    assert(s);
    assert(s->depth == 0);
    assert(s->capacity == 100);
    assert(s->high_water >= 1);
    assert(s->drained_total == 1);
    assert(s->retry_count_active == 0);
    assert(s->last_error.empty());
    std::cout << "V-5: PASS\n";
}

void v6_flush_noop_in_raise() {
    reset_state();
    fasten::set_audit_sink([](const fasten::Row&) {});
    fasten::init(cfg("raise"));
    emit_one();
    { bool flushed = fasten::flush(milliseconds(100)); assert(flushed); (void)flushed; }
    std::cout << "V-6: PASS\n";
}

void v7_high_water_monotonic() {
    reset_state();
    fasten::set_audit_sink([](const fasten::Row&) {});
    auto c = cfg("queue");
    c.queue_capacity = 10;
    fasten::init(c);
    for (int i = 0; i < 5; ++i) emit_one();
    { bool flushed = fasten::flush(milliseconds(1000)); assert(flushed); (void)flushed; }
    auto hw1 = fasten::queue_stats()->high_water;
    emit_one();
    { bool flushed = fasten::flush(milliseconds(1000)); assert(flushed); (void)flushed; }
    assert(fasten::queue_stats()->high_water >= hw1);
    std::cout << "V-7: PASS\n";
}

void v8_threshold_debounce() {
    reset_state();
    fasten::set_audit_sink([](const fasten::Row&) {
        std::this_thread::sleep_for(milliseconds(20));
    });
    auto c = cfg("queue");
    c.queue_capacity = 10;
    Stderr err; err.start();
    fasten::init(c);
    std::vector<std::thread> ts;
    for (int i = 0; i < 8; ++i) ts.emplace_back([] { emit_one(); });
    for (auto& t : ts) t.join();
    fasten::flush(milliseconds(5000));
    auto out = err.stop();
    assert(count(out, "audit_queue_high_water") <= 1);
    assert(count(out, "audit_queue_near_full") <= 1);
    std::cout << "V-8: PASS\n";
}

void v9_sync_fallback_logs_failure() {
    reset_state();
    fasten::set_audit_sink([](const fasten::Row&) { throw std::runtime_error("down"); });
    fasten::init(cfg("queue"));
    fasten::uninstall_drainer();
    Stderr err; err.start();
    emit_one();
    err.stop();
    assert(syslog_has("audit_sync_fallback_failed"));
    std::cout << "V-9: PASS\n";
}

void v10_dead_letter() {
    reset_state();
    fasten::set_audit_sink([](const fasten::Row&) { throw std::runtime_error("down"); });
    auto c = cfg("queue");
    c.queue_drain_max_attempts = 3;
    c.queue_retry_initial_ms = 1; c.queue_retry_max_ms = 5; c.disable_queue_jitter = true;
    Stderr err; err.start();
    fasten::init(c);
    emit_one();
    fasten::flush(milliseconds(2000));
    auto s = fasten::queue_stats();
    await_events({"audit_drain_dead_letter"});
    auto out = err.stop();
    assert(s->dead_lettered_total == 1);
    assert(s->depth == 0);
    assert(count(out, "audit_drain_dead_letter") == 1);
    // The core's drainer events join the sys stream.
    assert(syslog_has("audit_drain_dead_letter"));
    std::cout << "V-10: PASS\n";
}

void v11_events_in_order() {
    reset_state();
    std::atomic<int> attempts{0};
    fasten::set_audit_sink([&](const fasten::Row&) {
        if (++attempts <= 5) throw std::runtime_error("transient");
    });
    auto c = cfg("queue");
    c.queue_retry_initial_ms = 10; c.queue_retry_max_ms = 20; c.disable_queue_jitter = true;
    Stderr err; err.start();
    fasten::init(c);
    emit_one();
    fasten::flush(milliseconds(5000));
    await_events({"audit_drain_failed", "audit_drain_degraded", "audit_drain_recovered"});
    auto out = err.stop();
    assert(count(out, "audit_drain_failed") == 1);
    assert(count(out, "audit_drain_degraded") == 1);
    assert(count(out, "audit_drain_recovered") == 1);
    auto f = out.find("audit_drain_failed");
    auto d = out.find("audit_drain_degraded");
    auto r = out.find("audit_drain_recovered");
    assert(f < d && d < r);
    std::cout << "V-11: PASS\n";
}

const char* kQueueConfig = "{\"capacity\":10,\"retry_initial_ms\":10,"
                           "\"retry_max_ms\":50,\"retry_jitter\":false}";

// A queue that has closed takes no row and reports nothing (spec §11): the
// caller stores the row itself.
void v12_abandoned_after_stop() {
    reset_state();
    fasten::init(cfg("raise"));
    fasten::detail_::Queue d([](const fasten::Row& r) { return r; }, nullptr, kQueueConfig, 0);
    d.close(milliseconds(1000));
    fasten::Row row;
    row.id = "evt-abandoned";
    Stderr err; err.start();
    assert(!d.put(row));
    const std::string out = err.stop();
    assert(count(out, "audit_drain_abandoned") == 0);
    std::cout << "V-12: PASS\n";
}

// An emit while the queue is closing has its row refused and stored
// synchronously: the refusal is reported once, followed by the inline store.
void refused_row_is_stored_synchronously() {
    reset_state();
    std::mutex mu;
    std::vector<std::string> stored;
    std::atomic<bool> held{false}, release{false};
    fasten::set_audit_sink([&](const fasten::Row& r) {
        if (r.target == "u-held") {
            held = true;
            while (!release) std::this_thread::sleep_for(milliseconds(5));
        }
        std::lock_guard<std::mutex> lk(mu);
        stored.push_back(r.target);
    });
    fasten::init(cfg("queue"));
    Stderr err; err.start();
    emit_one("u-held");
    while (!held) std::this_thread::sleep_for(milliseconds(5));
    std::shared_ptr<fasten::detail_::Queue> q;
    {
        auto& g = fasten::detail_::globals();
        std::lock_guard<std::mutex> lk(g.drainer_mu);
        q = g.drainer;
    }
    std::thread closer([&] { q->close(milliseconds(5000)); });
    std::this_thread::sleep_for(milliseconds(100));
    emit_one("u-refused");
    release = true;
    closer.join();
    await_events({"audit_drain_abandoned", "audit_drain_stored_inline"});
    std::string out = err.stop();
    {
        std::lock_guard<std::mutex> lk(mu);
        assert(stored.size() == 2 && stored[0] == "u-refused" && stored[1] == "u-held");
    }
    assert(count(out, "audit_drain_abandoned") == 1);
    assert(count(out, "audit_drain_stored_inline") == 1);
    assert(out.find("audit_drain_abandoned") < out.find("audit_drain_stored_inline"));
    std::cout << "refused row stored synchronously: PASS\n";
}

// A flush() while a re-init is flushing the old drainer waits for the old
// drainer's rows too (§10).
void flush_during_reinit_waits_for_old_drainer() {
    reset_state();
    std::atomic<int> stored{0};
    fasten::set_audit_sink([&](const fasten::Row&) {
        std::this_thread::sleep_for(milliseconds(1000));
        ++stored;
    });
    fasten::init(cfg("queue"));
    emit_one();
    auto c = cfg("queue");
    c.queue_capacity = 7;
    std::thread reinit([&] { fasten::init(c); });
    // The new drainer is in place once its capacity shows.
    auto deadline = std::chrono::steady_clock::now() + milliseconds(3000);
    for (;;) {
        auto s = fasten::queue_stats();
        if (s && s->capacity == 7) break;
        assert(std::chrono::steady_clock::now() < deadline);
        std::this_thread::sleep_for(milliseconds(5));
    }
    bool drained = fasten::flush(milliseconds(5000));
    int seen = stored;
    reinit.join();
    assert(drained);
    assert(seen == 1);
    std::cout << "flush during re-init waits for the old drainer: PASS\n";
}

// Runs fn on a thread and fails the test if it takes longer than limit.
template <typename Fn>
void within(milliseconds limit, Fn fn) {
    std::atomic<bool> done{false};
    std::thread t([&] { fn(); done = true; });
    auto deadline = std::chrono::steady_clock::now() + limit;
    while (!done && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(milliseconds(10));
    }
    assert(done && "timed out");
    t.join();
}

// A put() blocked on a full queue during a store outage must not hold
// close() up: the core's close wakes it.
void shutdown_with_a_put_blocked_on_a_full_queue() {
    reset_state();
    fasten::init(cfg("raise"));
    fasten::detail_::Queue d([](const fasten::Row&) -> fasten::Row {
        throw std::runtime_error("down");
    }, nullptr, "{\"capacity\":1,\"retry_initial_ms\":10,\"retry_max_ms\":50,\"retry_jitter\":false}", 0);
    fasten::Row a; a.id = "evt-a";
    fasten::Row b; b.id = "evt-b";
    Stderr err; err.start();
    d.put(a);
    std::thread blocked([&] { d.put(b); });
    std::this_thread::sleep_for(milliseconds(100));
    within(milliseconds(3000), [&] { d.close(milliseconds(1000)); });
    blocked.join();
    err.stop();
    std::cout << "shutdown with a blocked put: PASS\n";
}

// A sink that puts a follow-up row while close() drains the queue must not
// deadlock it; that put is refused and stored inline.
void shutdown_with_a_sink_that_puts() {
    reset_state();
    fasten::init(cfg("raise"));
    fasten::detail_::Queue* self = nullptr;
    std::atomic<int> follow_ups{0};
    fasten::detail_::Queue d([&](const fasten::Row& r) {
        if (r.id == "evt-first") {
            std::this_thread::sleep_for(milliseconds(100));
            fasten::Row next; next.id = "evt-follow-up";
            self->put(next);
        } else if (r.id == "evt-follow-up") {
            ++follow_ups;
        }
        return r;
    }, nullptr, kQueueConfig, 0);
    self = &d;
    fasten::Row first; first.id = "evt-first";
    Stderr err; err.start();
    d.put(first);
    std::this_thread::sleep_for(milliseconds(20));
    within(milliseconds(3000), [&] { d.close(milliseconds(1000)); });
    await_events({"audit_drain_stored_inline"});
    const std::string out = err.stop();
    assert(follow_ups == 1);
    assert(count(out, "audit_drain_stored_inline") == 1);
    std::cout << "shutdown with a re-entrant sink: PASS\n";
}

// Re-init swaps and shuts down the drainer while other threads emit and log.
// Before the fix a put() could pass the stopped check and then use the freed
// store, and a sys line could copy a boot request id init() was freeing.
void reinit_under_load() {
    reset_state();
    std::atomic<int> stored{0};
    fasten::set_audit_sink([&](const fasten::Row&) { ++stored; });
    fasten::init(cfg("queue"));
    std::atomic<bool> stop{false};
    std::vector<std::thread> ts;
    for (int i = 0; i < 4; ++i) {
        ts.emplace_back([&] { while (!stop) emit_one(); });
    }
    // Sys lines read the ids and the boot request id that init() replaces.
    ts.emplace_back([&] { while (!stop) fasten::log::info("tick"); });
    Stderr err; err.start();
    for (int i = 0; i < 30; ++i) fasten::init(cfg("queue"));
    stop = true;
    for (auto& t : ts) t.join();
    fasten::flush(milliseconds(5000));
    err.stop();
    assert(stored > 0);
    std::cout << "re-init under load: PASS\n";
}


// The line on stderr for `event`, or "" if there is none.
std::string line_of(const std::string& text, const std::string& event) {
    const auto p = text.find("\"event\":\"" + event + "\"");
    if (p == std::string::npos) return "";
    const auto b = text.rfind('\n', p);
    const auto e = text.find('\n', p);
    return text.substr(b == std::string::npos ? 0 : b + 1,
                       e == std::string::npos ? std::string::npos : e - (b + 1));
}

// A flush() with under 1 ms to go returns false at once instead of waiting
// for a row the sink is still holding.
void short_flush_does_not_wait_for_a_stuck_row() {
    reset_state();
    std::atomic<bool> release{false};
    fasten::set_audit_sink([&](const fasten::Row&) {
        while (!release) std::this_thread::sleep_for(milliseconds(5));
    });
    fasten::init(cfg("queue"));
    emit_one();
    std::this_thread::sleep_for(milliseconds(50));
    const auto t0 = std::chrono::steady_clock::now();
    bool drained = fasten::flush(milliseconds(1));
    bool zero = fasten::flush(milliseconds(0));
    const auto took = std::chrono::steady_clock::now() - t0;
    release = true;
    assert(!drained && !zero);
    assert(took < milliseconds(500));
    { bool flushed = fasten::flush(milliseconds(2000)); assert(flushed); (void)flushed; }
    std::cout << "short flush does not wait for a stuck row: PASS\n";
}

// flush(0) with nothing queued is true: the target is reached at call time.
void zero_flush_with_idle_drainer() {
    reset_state();
    fasten::set_audit_sink([](const fasten::Row&) {});
    fasten::init(cfg("queue"));
    assert(fasten::queue_stats());
    { bool flushed = fasten::flush(milliseconds(0)); assert(flushed); (void)flushed; }
    std::cout << "zero flush with an idle drainer: PASS\n";
}

// The core's drainer events keep their JSON types on stderr.
void core_events_keep_json_types() {
    reset_state();
    fasten::set_audit_sink([](const fasten::Row&) { throw std::runtime_error("down"); });
    auto c = cfg("queue");
    c.queue_drain_max_attempts = 6;
    c.queue_retry_initial_ms = 1; c.queue_retry_max_ms = 5; c.disable_queue_jitter = true;
    Stderr err; err.start();
    fasten::init(c);
    emit_one();
    fasten::flush(milliseconds(2000));
    await_events({"audit_drain_dead_letter", "audit_drain_degraded"});
    auto out = err.stop();
    const auto dead = line_of(out, "audit_drain_dead_letter");
    const auto degraded = line_of(out, "audit_drain_degraded");
    assert(dead.find("\"attempt_count\":6") != std::string::npos);
    assert(degraded.find("\"retry_count\":5") != std::string::npos);
    assert(degraded.find("\"in_backoff_seconds\":\"") == std::string::npos);
    assert(degraded.find("\"in_backoff_seconds\":") != std::string::npos);
    std::cout << "core events keep JSON types: PASS\n";
}

// A drain event's error names the sink's error type, never its message.
void drain_event_errors_name_the_type() {
    reset_state();
    const std::string jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1In0.c2lnbmF0dXJl";
    const std::string secret = "insert failed: bearer " + jwt;
    fasten::set_audit_sink([&](const fasten::Row&) { throw std::runtime_error(secret); });
    auto c = cfg("queue");
    c.queue_drain_max_attempts = 6;
    c.queue_retry_initial_ms = 1; c.queue_retry_max_ms = 5; c.disable_queue_jitter = true;
    Stderr err; err.start();
    fasten::init(c);
    emit_one();
    fasten::flush(milliseconds(2000));
    await_events({"audit_drain_failed", "audit_drain_degraded", "audit_drain_dead_letter"});
    auto out = err.stop();
    assert(line_of(out, "audit_drain_failed").find("\"error\":\"Store\"") != std::string::npos);
    assert(line_of(out, "audit_drain_degraded").find("\"last_error\":\"Store\"") != std::string::npos);
    assert(line_of(out, "audit_drain_dead_letter").find("\"last_error\":\"Store\"") != std::string::npos);
    for (const char* ev : {"audit_drain_failed", "audit_drain_degraded", "audit_drain_dead_letter"}) {
        assert(line_of(out, ev).find("insert failed") == std::string::npos);
    }
    assert(out.find(jwt) == std::string::npos);
    for (auto& r : fasten::query_syslog(1000)) {
        for (auto& kv : r) assert(kv.second.find(jwt) == std::string::npos);
    }
    std::cout << "drain event errors name the type: PASS\n";
}

// A failed sink insert writes its message to stderr, redacted.
void sink_failure_message_goes_to_stderr_redacted() {
    reset_state();
    std::atomic<int> calls{0};
    fasten::set_audit_sink([&](const fasten::Row&) {
        if (++calls == 1) throw std::runtime_error("disk full");
        throw std::runtime_error("connect to postgres://app:hunter2@db.internal/audit failed");
    });
    auto c = cfg("queue");
    c.queue_drain_max_attempts = 2;
    c.queue_retry_initial_ms = 1; c.queue_retry_max_ms = 5; c.disable_queue_jitter = true;
    Stderr err; err.start();
    fasten::init(c);
    emit_one();
    fasten::flush(milliseconds(2000));
    await_events({"audit_drain_dead_letter"});
    auto out = err.stop();
    assert(out.find(" not stored: disk full\n") != std::string::npos);
    assert(out.find(" not stored: ***URL_CREDENTIALS***\n") != std::string::npos);
    assert(out.find("hunter2") == std::string::npos);
    std::cout << "sink failure message goes to stderr redacted: PASS\n";
}

// A row dead-lettered while shutdown runs is not stored, so shutdown is
// false.
void shutdown_is_false_for_a_row_dead_lettered_while_it_runs() {
    reset_state();
    std::atomic<int> calls{0};
    fasten::set_audit_sink([&](const fasten::Row&) { ++calls; throw std::runtime_error("down"); });
    auto c = cfg("queue");
    // The second, last attempt comes once shutdown has begun.
    c.queue_drain_max_attempts = 2;
    c.queue_retry_initial_ms = 200; c.queue_retry_max_ms = 200; c.disable_queue_jitter = true;
    Stderr err; err.start();
    fasten::init(c);
    emit_one();
    const bool ok = fasten::shutdown(milliseconds(2000));
    err.stop();
    assert(!ok);
    assert(calls == 2);
    std::cout << "shutdown is false for a row dead-lettered while it runs: PASS\n";
}

// Core event values still go through the redactor, and only strings change.
void core_event_fields_are_redacted() {
    reset_state();
    fasten::init(cfg("raise"));
    auto f = fasten::detail_::redact_sys_row_({
        {"level", "\"info\""}, {"event", "\"audit_drain_failed\""},
        {"depth", "1"}, {"in_backoff_seconds", "0.25"}, {"flushed", "true"},
        {"row_id", "null"}, {"password", "\"hunter2\""}, {"row_ids", "[\"a\",\"b\"]"}});
    std::string line;
    for (auto& x : f) line += x.key + "=" + x.json + ";";
    assert(line.find("depth=1;") != std::string::npos);
    assert(line.find("in_backoff_seconds=0.25;") != std::string::npos);
    assert(line.find("flushed=true;") != std::string::npos);
    assert(line.find("row_id=null;") != std::string::npos);
    assert(line.find("row_ids=[\"a\",\"b\"];") != std::string::npos);
    assert(line.find("event=\"audit_drain_failed\";") != std::string::npos);
    assert(line.find("hunter2") == std::string::npos);
    std::cout << "core event fields are redacted: PASS\n";
}

// Fields nested deeper than the core reads make the row its unredactable
// marker, with its JSON types and its envelope put back.
void core_event_fields_unredactable_marker() {
    reset_state();
    fasten::init(cfg("raise"));
    const std::string deep = std::string(200, '[') + std::string(200, ']');
    auto f = fasten::detail_::redact_sys_row_({
        {"level", "\"info\""}, {"event", "\"e\""}, {"rows", deep}, {"flushed", "true"}});
    std::string line;
    for (auto& x : f) line += x.key + "=" + x.json + ";";
    assert(line.find("_redact_failed=true;") != std::string::npos);
    assert(line.find("_summary=\"<unredactable>\";") != std::string::npos);
    assert(line.find("level=\"info\";") != std::string::npos);
    assert(line.find("rows=") == std::string::npos);
    assert(line.find("flushed=") == std::string::npos);
    assert(fasten::detail_::redacted_event_(f) == "e");
    std::cout << "core event fields unredactable marker: PASS\n";
}

// The sys line names the sink's error type, never its message.
void sync_fallback_error_is_redacted() {
    reset_state();
    const std::string jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1In0.c2lnbmF0dXJl";
    fasten::set_audit_sink([&](const fasten::Row&) {
        throw std::runtime_error("insert failed: bearer " + jwt);
    });
    fasten::init(cfg("queue"));
    fasten::uninstall_drainer();
    Stderr err; err.start();
    emit_one();
    auto out = err.stop();
    assert(count(out, "audit_sync_fallback_failed") == 1);
    assert(out.find(jwt) == std::string::npos);
    assert(out.find("insert failed") == std::string::npos);
    assert(out.find("\"error_type\":\"Store\"") != std::string::npos);
    fasten::set_audit_sink([](const fasten::Row&) { throw fasten::InsertRejected("id taken"); });
    err.start();
    emit_one();
    out = err.stop();
    assert(out.find("\"error_type\":\"RowRejected\"") != std::string::npos);
    assert(out.find("id taken") == std::string::npos);
    for (auto& r : fasten::query_syslog(1000)) {
        for (auto& kv : r) assert(kv.second.find(jwt) == std::string::npos);
    }
    std::cout << "sync fallback error is redacted: PASS\n";
}

// A re-init whose old drainer holds a row it could not store reports it (§10).
void reinit_reports_unstored_rows() {
    reset_state();
    fasten::set_audit_sink([](const fasten::Row&) { throw std::runtime_error("down"); });
    auto c = cfg("queue");
    c.queue_drain_max_attempts = 3;
    c.queue_retry_initial_ms = 100; c.queue_retry_max_ms = 100; c.disable_queue_jitter = true;
    Stderr err; err.start();
    fasten::init(c);
    emit_one();
    // The old queue's flush sees the row dead-lettered.
    fasten::init(cfg("queue"));
    await_events({"audit_drain_install_incomplete"});
    auto out = err.stop();
    const auto line = line_of(out, "audit_drain_install_incomplete");
    assert(line.find("\"flushed\":true") != std::string::npos);
    assert(line.find("\"unstored\":1") != std::string::npos);
    assert(syslog_has("audit_drain_install_incomplete"));
    std::cout << "re-init reports unstored rows: PASS\n";
}

// A flush() while close() is still making its last attempts waits for it,
// and returns false if it does not finish in time.
void flush_during_shutdown_waits_for_close() {
    reset_state();
    fasten::init(cfg("raise"));
    std::atomic<bool> in_sink{false};
    fasten::detail_::Queue d([&](const fasten::Row& r) {
        in_sink = true;
        std::this_thread::sleep_for(milliseconds(800));
        return r;
    }, nullptr, kQueueConfig, 0);
    fasten::Row a; a.id = "evt-a";
    d.put(a);
    while (!in_sink) std::this_thread::sleep_for(milliseconds(5));
    std::thread stopper([&] { d.close(milliseconds(2000)); });
    std::this_thread::sleep_for(milliseconds(20));
    bool early = d.flush(milliseconds(100));
    bool later = d.flush(milliseconds(3000));
    stopper.join();
    assert(!early);
    assert(later);
    std::cout << "flush during shutdown waits for close: PASS\n";
}

}  // namespace

int main() {
    v1_happy_path();
    v2_raise_throws();
    v3_raise_no_drainer();
    v4_outage_then_recovery();
    v5_stats_after_drain();
    v6_flush_noop_in_raise();
    v7_high_water_monotonic();
    v8_threshold_debounce();
    v9_sync_fallback_logs_failure();
    v10_dead_letter();
    v11_events_in_order();
    v12_abandoned_after_stop();
    refused_row_is_stored_synchronously();
    flush_during_reinit_waits_for_old_drainer();
    shutdown_with_a_put_blocked_on_a_full_queue();
    shutdown_with_a_sink_that_puts();
    reinit_under_load();
    short_flush_does_not_wait_for_a_stuck_row();
    zero_flush_with_idle_drainer();
    core_events_keep_json_types();
    drain_event_errors_name_the_type();
    sink_failure_message_goes_to_stderr_redacted();
    shutdown_is_false_for_a_row_dead_lettered_while_it_runs();
    core_event_fields_are_redacted();
    core_event_fields_unredactable_marker();
    sync_fallback_error_is_redacted();
    reinit_reports_unstored_rows();
    flush_during_shutdown_waits_for_close();
    return 0;
}
