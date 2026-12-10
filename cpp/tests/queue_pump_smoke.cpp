// The queue pump (spec/drainer-conformance.md §11): a C++ thread takes a
// fasten-core queue's items, stores pull-mode inserts through the sink and
// settles them, writes a core store's sealed rows as a second audit line,
// and keeps shutdown()'s promise that no sink call begins after it returns.
#include "fasten.hpp"
#include "fasten_store_sqlite.hpp"

#include <atomic>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <unistd.h>

namespace {

using std::chrono::milliseconds;
using Clock = std::chrono::steady_clock;

void reset_state() {
    fasten::detail_::globals().reset_for_tests();
    fasten_registry_clear();
    fasten::Meta m;
    m.domain = "user"; m.category = "account"; m.action = "create";
    m.severity = fasten::Sev::Info; m.description = "x"; m.emitter = "t";
    fasten::register_codes("user", { {"USER_CREATED", m} });
}

fasten::Config cfg() {
    fasten::Config c{"svc", "node", ""};
    c.audit_store_failure_strategy = "queue";
    return c;
}

fasten::Row emit_one(const std::string& target = "u-1") {
    return fasten::emit("USER_CREATED", fasten::target(target));
}

std::shared_ptr<fasten::detail_::Queue> current_queue() {
    auto& g = fasten::detail_::globals();
    std::lock_guard<std::mutex> lk(g.drainer_mu);
    return g.drainer;
}

// True once the queue `id` names no queue: its pump was handed "closed".
bool gone_within(uint64_t id, milliseconds limit) {
    const auto deadline = Clock::now() + limit;
    while (Clock::now() < deadline) {
        char* out = nullptr;
        const int32_t rc = fasten_queue_stats_json(id, &out, nullptr);
        fasten::detail_::take_core_str_(out);
        if (rc == fasten::kErrDrainerStopped) return true;
        std::this_thread::sleep_for(milliseconds(10));
    }
    return false;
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
        if (r["event"] == event) return true;
    }
    return false;
}

// The pump passes on core's sys events after the call that caused them
// returns, so a test waits for one before it reads stderr.
void await_event(const char* event) {
    const auto deadline = Clock::now() + milliseconds(3000);
    while (!syslog_has(event) && Clock::now() < deadline) std::this_thread::sleep_for(milliseconds(5));
    std::this_thread::sleep_for(milliseconds(50));
}

// A close while the sink holds a row waits for that row: it is stored, not
// reported lost.
void close_while_insert_in_flight() {
    reset_state();
    std::atomic<bool> entered{false};
    std::atomic<int> stored{0};
    fasten::set_audit_sink([&](const fasten::Row&) {
        entered = true;
        std::this_thread::sleep_for(milliseconds(300));
        ++stored;
    });
    fasten::init(cfg());
    emit_one();
    while (!entered) std::this_thread::sleep_for(milliseconds(5));
    auto q = current_queue();
    Stderr err; err.start();
    const bool clean = q->close(milliseconds(2000));
    const std::string out = err.stop();
    assert(clean);
    assert(stored == 1);
    assert(q->done());
    assert(count(out, "audit_drain_lost_at_stop") == 0);
    fasten::uninstall_drainer();
    std::cout << "close while an insert is in flight: PASS\n";
}

// A sink that hangs past the deadline: shutdown() returns by it (the flush
// timeout plus the 2 s stop), reports the rows lost, and no sink call
// begins after it returns. The stuck call's late settle lets the queue
// finish, and the engine takes rows again after init().
void store_hangs_past_close_deadline() {
    reset_state();
    std::atomic<bool> release{false}, returned{false};
    std::atomic<int> entered{0}, entered_after{0};
    fasten::set_audit_sink([&](const fasten::Row&) {
        ++entered;
        if (returned) ++entered_after;
        while (!release) std::this_thread::sleep_for(milliseconds(5));
    });
    fasten::init(cfg());
    emit_one("u-1");
    emit_one("u-2");
    while (entered == 0) std::this_thread::sleep_for(milliseconds(5));
    const uint64_t id = current_queue()->id();
    Stderr err; err.start();
    const auto t0 = Clock::now();
    const bool ok = fasten::shutdown(milliseconds(100));
    const auto took = Clock::now() - t0;
    returned = true;
    const int at_return = entered;
    release = true;
    const bool gone = gone_within(id, milliseconds(3000));
    std::this_thread::sleep_for(milliseconds(100));
    const std::string out = err.stop();
    assert(!ok);
    assert(took < milliseconds(3000));
    assert(at_return == 1);
    assert(entered == at_return);
    assert(entered_after == 0);
    assert(gone);
    assert(count(out, "audit_drain_lost_at_stop") >= 1);
    assert(count(out, "audit_drain_recovered_at_stop") >= 1);

    std::atomic<int> n{0};
    fasten::set_audit_sink([&](const fasten::Row&) { ++n; });
    fasten::init(cfg());
    emit_one("u-3");
    { bool flushed = fasten::flush(milliseconds(2000)); assert(flushed); (void)flushed; }
    assert(n == 1);
    fasten::shutdown();
    std::cout << "a store that hangs past the close deadline: PASS\n";
}

// A row a closing queue refuses is stored by emit through the sink, and
// shutdown() waits for that call as for any emit's: when it returns the
// call has ended.
void shutdown_waits_for_a_refused_rows_sink_call() {
    reset_state();
    std::atomic<bool> inline_running{false};
    fasten::set_audit_sink([&](const fasten::Row& r) {
        if (r.target == "blocked") {
            inline_running = true;
            std::this_thread::sleep_for(milliseconds(2500));
            inline_running = false;
        } else {
            std::this_thread::sleep_for(milliseconds(600));
        }
    });
    auto c = cfg();
    c.queue_capacity = 2;
    fasten::init(c);
    emit_one("u-1");
    emit_one("u-2");
    std::thread blocked([] { emit_one("blocked"); });
    std::this_thread::sleep_for(milliseconds(100));
    Stderr err; err.start();
    fasten::shutdown(milliseconds(1));
    const bool running_at_return = inline_running;
    blocked.join();
    err.stop();
    assert(!running_at_return);
    std::cout << "shutdown waits for a refused row's sink call: PASS\n";
}

// A sink that throws is retried, whatever it throws; one that throws
// InsertRejected has its row dead-lettered at once.
void store_that_throws() {
    reset_state();
    std::atomic<int> attempts{0};
    fasten::set_audit_sink([&](const fasten::Row&) {
        if (++attempts <= 2) throw 42;
    });
    auto c = cfg();
    c.queue_retry_initial_ms = 1; c.queue_retry_max_ms = 5; c.disable_queue_jitter = true;
    Stderr err; err.start();
    fasten::init(c);
    emit_one();
    { bool flushed = fasten::flush(milliseconds(2000)); assert(flushed); (void)flushed; }
    assert(attempts == 3);
    assert(fasten::queue_stats()->drained_total == 1);

    attempts = 0;
    fasten::set_audit_sink([&](const fasten::Row&) {
        ++attempts;
        throw fasten::InsertRejected("a different row holds this id");
    });
    fasten::init(c);
    emit_one();
    fasten::flush(milliseconds(2000));
    const auto s = fasten::queue_stats();
    await_event("audit_drain_dead_letter");
    const std::string out = err.stop();
    assert(attempts == 1);
    assert(s->dead_lettered_total == 1);
    assert(s->unstored_total == 1);
    assert(count(out, "audit_drain_dead_letter") == 1);
    fasten::shutdown();
    std::cout << "a store that throws: PASS\n";
}

// A re-init replaces the queue: core retires the old one while its pump
// here keeps storing its rows, and flush() waits for both.
void reinit_replaces_the_queue() {
    reset_state();
    std::mutex mu;
    std::vector<std::string> stored;
    fasten::set_audit_sink([&](const fasten::Row& r) {
        std::this_thread::sleep_for(milliseconds(20));
        std::lock_guard<std::mutex> lk(mu);
        stored.push_back(r.target);
    });
    fasten::init(cfg());
    for (int i = 0; i < 5; ++i) emit_one("old-" + std::to_string(i));
    const uint64_t old_id = current_queue()->id();
    fasten::init(cfg());
    const uint64_t new_id = current_queue()->id();
    assert(new_id != old_id);
    for (int i = 0; i < 3; ++i) emit_one("new-" + std::to_string(i));
    { bool flushed = fasten::flush(milliseconds(5000)); assert(flushed); (void)flushed; }
    {
        std::lock_guard<std::mutex> lk(mu);
        assert(stored.size() == 8);
    }
    assert(gone_within(old_id, milliseconds(3000)));
    fasten::shutdown();
    std::cout << "re-init replaces the queue: PASS\n";
}

// A queue id whose pump was handed "closed" names no queue: every call on
// it is FASTEN_ERR_DRAINER_STOPPED, and the C++ queue reports a row not
// taken, nothing to flush and empty stats.
void stale_handle_use() {
    reset_state();
    fasten::init(cfg());
    fasten::detail_::Queue q([](const fasten::Row& r) { return r; }, nullptr, "{}", 0);
    const uint64_t id = q.id();
    assert(q.close(milliseconds(1000)));
    assert(q.done());
    const fasten::Row row = emit_one();
    assert(!q.put(row));
    assert(q.flush(milliseconds(10)));
    assert(q.stats().capacity == 0);
    char* out = nullptr;
    assert(fasten_queue_submit(id, row.to_json().c_str(), &out, nullptr) == fasten::kErrDrainerStopped);
    assert(fasten_queue_next(id, 0, &out, nullptr) == fasten::kErrDrainerStopped);
    assert(fasten_queue_settle(id, 1, "{\"ok\":true}", nullptr) == fasten::kErrDrainerStopped);
    assert(q.close(milliseconds(10)));
    std::cout << "stale handle use: PASS\n";
}

// With a SqliteStore sink, rows go to the store inside fasten-core, and each
// sealed row is written as a second audit line with its seq and hash (spec
// chain-replication §8).
void core_store_writes_the_sealed_line() {
    reset_state();
    std::mutex mu;
    std::vector<std::string> lines;
    char path[] = "/tmp/fasten-pump-XXXXXX";
    const int fd = mkstemp(path);
    assert(fd >= 0);
    close(fd);
    {
        fasten::SqliteStore store(path);
        fasten::set_audit_sink(store.sink());
        auto c = cfg();
        c.output = [&](const std::string& line) {
            std::lock_guard<std::mutex> lk(mu);
            lines.push_back(line);
        };
        fasten::init(c);
        fasten::ShutdownGuard guard;
        const fasten::Row row = emit_one();
        { bool flushed = fasten::flush(milliseconds(2000)); assert(flushed); (void)flushed; }
        assert(fasten::queue_stats()->drained_total == 1);
        std::lock_guard<std::mutex> lk(mu);
        std::vector<std::string> mine;
        for (const auto& l : lines) {
            if (l.find("\"shape\":\"audit\"") != std::string::npos &&
                l.find("\"id\":\"" + row.id + "\"") != std::string::npos) mine.push_back(l);
        }
        assert(mine.size() == 2);
        assert(mine[0].find("\"hash\":\"\"") != std::string::npos);
        assert(mine[1].find("\"hash\":\"\"") == std::string::npos);
        assert(mine[1].find("\"monotonic_seq\":1") != std::string::npos);
    }
    std::remove(path);
    std::cout << "core store writes the sealed line: PASS\n";
}

// Runs `body` on a thread of its own and fails the test if it has not
// returned within `limit`: a stall shows as a failure, not a hung test.
void within(milliseconds limit, const char* what, const std::function<void()>& body) {
    std::atomic<bool> done{false};
    std::thread t([&] { body(); done = true; });
    const auto deadline = Clock::now() + limit;
    while (!done && Clock::now() < deadline) std::this_thread::sleep_for(milliseconds(10));
    if (!done) {
        std::cerr << what << ": stalled\n";
        std::_Exit(1);
    }
    t.join();
}

bool is_sealed_line(const std::string& line) {
    return line.find("\"shape\":\"audit\"") != std::string::npos &&
           line.find("\"hash\":\"\"") == std::string::npos;
}

std::string temp_db(char* path) {
    const int fd = mkstemp(path);
    assert(fd >= 0);
    close(fd);
    return path;
}

// flush() returns once the pump has written the sealed lines of the rows it
// waited for, not only once core has stored them.
void flush_waits_for_sealed_lines() {
    reset_state();
    std::mutex mu;
    std::vector<std::string> sealed;
    char path[] = "/tmp/fasten-pump-XXXXXX";
    temp_db(path);
    {
        fasten::SqliteStore store(path);
        fasten::set_audit_sink(store.sink());
        auto c = cfg();
        c.output = [&](const std::string& line) {
            if (!is_sealed_line(line)) return;
            std::this_thread::sleep_for(milliseconds(300));
            std::lock_guard<std::mutex> lk(mu);
            sealed.push_back(line);
        };
        fasten::init(c);
        fasten::ShutdownGuard guard;
        emit_one("u-1");
        emit_one("u-2");
        { bool flushed = fasten::flush(milliseconds(3000)); assert(flushed); (void)flushed; }
        std::lock_guard<std::mutex> lk(mu);
        assert(sealed.size() == 2);
    }
    std::remove(path);
    std::cout << "flush waits for sealed lines: PASS\n";
}

// flush() is false when its timeout passes before the sealed lines are
// written, though core has stored the rows.
void flush_is_false_without_the_sealed_lines() {
    reset_state();
    std::atomic<int> sealed{0};
    char path[] = "/tmp/fasten-pump-XXXXXX";
    temp_db(path);
    {
        fasten::SqliteStore store(path);
        fasten::set_audit_sink(store.sink());
        auto c = cfg();
        c.output = [&](const std::string& line) {
            if (!is_sealed_line(line)) return;
            std::this_thread::sleep_for(milliseconds(500));
            ++sealed;
        };
        fasten::init(c);
        fasten::ShutdownGuard guard;
        emit_one("u-1");
        emit_one("u-2");
        const bool early = fasten::flush(milliseconds(200));
        assert(!early);
        (void)early;
        { bool flushed = fasten::flush(milliseconds(3000)); assert(flushed); (void)flushed; }
        assert(sealed == 2);
    }
    std::remove(path);
    std::cout << "flush is false without the sealed lines: PASS\n";
}

// The stored items an audit_queue_events_dropped line names, by id or by
// count, are the ones flush() no longer waits for; the other rows it names
// and the lines it only counts are not.
void dropped_stored_items_are_counted() {
    using fasten::detail_::stored_items_dropped_;
    assert(stored_items_dropped_(
        "{\"level\":\"warn\",\"event\":\"audit_queue_events_dropped\",\"dropped\":40,"
        "\"row_ids\":[\"a\"],\"stored_row_ids\":[\"b\",\"c\"],\"stored_row_ids_omitted\":4,"
        "\"row_ids_omitted\":9}") == 6);
    assert(stored_items_dropped_(
        "{\"level\":\"warn\",\"event\":\"audit_queue_events_dropped\",\"dropped\":40}") == 0);
    assert(stored_items_dropped_(
        "{\"level\":\"info\",\"event\":\"audit_drain_recovered_at_stop\",\"stored_row_ids\":[\"b\"]}") == 0);
    std::cout << "dropped stored items are counted: PASS\n";
}

// flush() is false when the outbox drops stored items while the pump is
// held writing a sealed line, as those rows' sealed lines are never written,
// and true again for a later flush that drops none.
void flush_is_false_when_stored_items_drop() {
    reset_state();
    std::mutex mu;
    std::condition_variable cv;
    bool held = false;
    bool release = false;
    std::atomic<int> sealed{0};
    char path[] = "/tmp/fasten-pump-XXXXXX";
    temp_db(path);
    {
        fasten::SqliteStore store(path);
        fasten::set_audit_sink(store.sink());
        auto c = cfg();
        c.output = [&](const std::string& line) {
            if (!is_sealed_line(line)) return;
            ++sealed;
            std::unique_lock<std::mutex> lk(mu);
            held = true;
            cv.notify_all();
            cv.wait(lk, [&] { return release; });
        };
        fasten::init(c);
        fasten::ShutdownGuard guard;
        within(milliseconds(120000), "flush with stored items dropped", [&] {
            for (int i = 0; i < 10100; ++i) emit_one("u-" + std::to_string(i));
            {
                std::unique_lock<std::mutex> lk(mu);
                cv.wait(lk, [&] { return held; });
            }
            std::thread releaser([&] {
                std::this_thread::sleep_for(milliseconds(500));
                std::lock_guard<std::mutex> lk(mu);
                release = true;
                cv.notify_all();
            });
            const bool dropped_flush = fasten::flush(milliseconds(60000));
            releaser.join();
            assert(!dropped_flush);
            (void)dropped_flush;
            assert(fasten::queue_stats()->events_dropped > 0);
            assert(sealed < 10100);
            const int before = sealed;
            emit_one("after");
            const bool undisturbed = fasten::flush(milliseconds(10000));
            assert(undisturbed);
            (void)undisturbed;
            assert(sealed == before + 1);
        });
    }
    std::remove(path);
    std::cout << "flush is false when stored items drop: PASS\n";
}

// An emit made from a sealed line's output while the queue is full does not
// wait on the row that line belongs to: core frees a core store's slot when
// it stores the row, before the pump writes the line.
void output_emits_from_sealed_line_with_queue_full() {
    reset_state();
    std::atomic<int> sealed{0};
    char path[] = "/tmp/fasten-pump-XXXXXX";
    temp_db(path);
    {
        fasten::SqliteStore store(path);
        fasten::set_audit_sink(store.sink());
        auto c = cfg();
        c.queue_capacity = 1;
        c.output = [&](const std::string& line) {
            if (!is_sealed_line(line)) return;
            ++sealed;
            if (line.find("\"target\":\"parent\"") != std::string::npos) emit_one("child");
        };
        fasten::init(c);
        fasten::ShutdownGuard guard;
        within(milliseconds(10000), "output emitting from a sealed line", [&] {
            emit_one("parent");
            const auto deadline = Clock::now() + milliseconds(5000);
            while (sealed < 2 && Clock::now() < deadline) {
                fasten::flush(milliseconds(500));
            }
        });
        assert(sealed == 2);
        assert(fasten::queue_stats()->drained_total == 2);
    }
    std::remove(path);
    std::cout << "output emitting from a sealed line with the queue full: PASS\n";
}

// A sink that emits while its own row holds the only slot gets the new row
// back on the pump thread and stores it inline, without waiting.
void sink_emits_with_queue_full() {
    reset_state();
    std::mutex mu;
    std::vector<std::string> stored;
    fasten::set_audit_sink([&](const fasten::Row& r) {
        if (r.target == "parent") emit_one("child");
        std::lock_guard<std::mutex> lk(mu);
        stored.push_back(r.target);
    });
    auto c = cfg();
    c.queue_capacity = 1;
    fasten::init(c);
    within(milliseconds(10000), "sink emitting with the queue full", [&] {
        emit_one("parent");
        bool flushed = fasten::flush(milliseconds(5000));
        assert(flushed);
        (void)flushed;
    });
    {
        std::lock_guard<std::mutex> lk(mu);
        assert(stored.size() == 2);
        assert(stored[0] == "child" && stored[1] == "parent");
    }
    fasten::shutdown();
    std::cout << "sink emitting with the queue full: PASS\n";
}

// A sink that only wraps a store's insert is a custom sink: it returns no
// row, so its rows get no sealed line.
void custom_sink_writes_no_sealed_line() {
    reset_state();
    std::mutex mu;
    std::vector<std::string> lines;
    char path[] = "/tmp/fasten-pump-XXXXXX";
    temp_db(path);
    {
        fasten::SqliteStore store(path);
        fasten::set_audit_sink([&store](const fasten::Row& r) { store.insert(r); });
        auto c = cfg();
        c.output = [&](const std::string& line) {
            std::lock_guard<std::mutex> lk(mu);
            lines.push_back(line);
        };
        fasten::init(c);
        fasten::ShutdownGuard guard;
        const fasten::Row row = emit_one();
        { bool flushed = fasten::flush(milliseconds(2000)); assert(flushed); (void)flushed; }
        assert(fasten::queue_stats()->drained_total == 1);
        fasten::shutdown();
        std::lock_guard<std::mutex> lk(mu);
        std::size_t mine = 0;
        for (const auto& l : lines) {
            if (l.find("\"id\":\"" + row.id + "\"") != std::string::npos) ++mine;
        }
        assert(mine == 1);
    }
    std::remove(path);
    std::cout << "custom sink writes no sealed line: PASS\n";
}

FILE* g_exit_file = nullptr;

// Runs in a child process: rows still queued when the process exits are
// written by the queue's close at static destruction.
int exit_child(const char* path) {
    g_exit_file = std::fopen(path, "w");
    if (!g_exit_file) return 2;
    reset_state();
    fasten::set_audit_sink([](const fasten::Row& r) {
        std::this_thread::sleep_for(milliseconds(20));
        std::fprintf(g_exit_file, "%s\n", r.target.c_str());
        std::fflush(g_exit_file);
    });
    fasten::init(cfg());
    for (int i = 0; i < 5; ++i) emit_one("exit-" + std::to_string(i));
    std::exit(0);
}

void exit_with_rows_queued(const char* self) {
    char path[] = "/tmp/fasten-exit-XXXXXX";
    const int fd = mkstemp(path);
    assert(fd >= 0);
    close(fd);
    const std::string cmd = std::string("'") + self + "' exit-child '" + path + "'";
    const int rc = std::system(cmd.c_str());
    assert(rc == 0);
    std::ifstream in(path);
    std::string line;
    int rows = 0;
    while (std::getline(in, line)) ++rows;
    std::remove(path);
    assert(rows == 5);
    std::cout << "process exit with rows queued: PASS\n";
}

}  // namespace

std::atomic<int> next_failures{0};
std::atomic<Clock::rep> first_failure{0};
std::atomic<Clock::rep> first_take{0};

int32_t failing_next(uint64_t id, uint64_t timeout_ms, char** out, char** err) {
    Clock::rep none = 0;
    if (next_failures.fetch_sub(1) > 0) {
        first_failure.compare_exchange_strong(none, Clock::now().time_since_epoch().count());
        return fasten::kErrBadJson;
    }
    first_take.compare_exchange_strong(none, Clock::now().time_since_epoch().count());
    return fasten_queue_next(id, timeout_ms, out, err);
}

// Settles twice, so fasten-core refuses the second.
int32_t double_settle(uint64_t id, uint64_t token, const char* result, char** err) {
    fasten_queue_settle(id, token, result, nullptr);
    return fasten_queue_settle(id, token, result, err);
}

int32_t failing_flush(uint64_t, uint64_t, int* drained, char**) {
    if (drained) *drained = 1;
    return fasten::kErrBadJson;
}

// A failed take while the queue is open is reported, rate limited, and the
// pump takes again after 100 ms: the row is stored and flush() is true.
void pump_keeps_taking_after_a_next_error() {
    reset_state();
    std::atomic<int> stored{0};
    fasten::set_audit_sink([&](const fasten::Row&) { ++stored; });
    next_failures = 3;
    first_failure = 0;
    first_take = 0;
    auto& next = fasten::detail_::queue_next_fn_();
    const auto orig = next.exchange(&failing_next);
    Stderr err; err.start();
    fasten::init(cfg());
    emit_one();
    const bool flushed = fasten::flush(milliseconds(3000));
    fasten::shutdown();
    const std::string out = err.stop();
    next.store(orig);
    assert(flushed);
    assert(stored == 1);
    const std::string line = "fasten: audit queue pump failed: fasten-core error 3";
    const size_t first = out.find(line);
    assert(first != std::string::npos);
    assert(out.find(line, first + 1) == std::string::npos);
    const auto retried = Clock::duration(first_take - first_failure);
    assert(retried >= milliseconds(300));
    (void)flushed; (void)first; (void)retried;
    std::cout << "the pump keeps taking after a failed take: PASS\n";
}

// flush() is false when fasten-core's flush fails on an open queue.
void flush_is_false_when_core_flush_fails() {
    reset_state();
    fasten::set_audit_sink([](const fasten::Row&) {});
    fasten::init(cfg());
    emit_one();
    auto& flush = fasten::detail_::queue_flush_fn_();
    const auto orig = flush.exchange(&failing_flush);
    Stderr err; err.start();
    const bool flushed = fasten::flush(milliseconds(1000));
    const std::string out = err.stop();
    flush.store(orig);
    fasten::shutdown();
    assert(!flushed);
    assert(out.find("fasten: audit queue flush failed: fasten-core error 3") != std::string::npos);
    (void)flushed;
    std::cout << "flush is false when fasten-core's flush fails: PASS\n";
}

// A settle fasten-core refuses is reported on stderr by its code.
void a_refused_settle_is_reported() {
    reset_state();
    fasten::set_audit_sink([](const fasten::Row&) {});
    auto& settle = fasten::detail_::queue_settle_fn_();
    const auto orig = settle.exchange(&double_settle);
    Stderr err; err.start();
    fasten::init(cfg());
    emit_one();
    fasten::flush(milliseconds(2000));
    fasten::shutdown();
    const std::string out = err.stop();
    settle.store(orig);
    assert(out.find("fasten: audit queue settle failed: fasten-core error ") != std::string::npos);
    std::cout << "a settle fasten-core refuses is reported: PASS\n";
}

int main(int argc, char** argv) {
    if (argc == 3 && std::string(argv[1]) == "exit-child") return exit_child(argv[2]);
    exit_with_rows_queued(argv[0]);
    close_while_insert_in_flight();
    store_hangs_past_close_deadline();
    shutdown_waits_for_a_refused_rows_sink_call();
    store_that_throws();
    reinit_replaces_the_queue();
    stale_handle_use();
    core_store_writes_the_sealed_line();
    flush_waits_for_sealed_lines();
    flush_is_false_without_the_sealed_lines();
    dropped_stored_items_are_counted();
    flush_is_false_when_stored_items_drop();
    output_emits_from_sealed_line_with_queue_full();
    sink_emits_with_queue_full();
    custom_sink_writes_no_sealed_line();
    flush_is_false_when_core_flush_fails();
    pump_keeps_taking_after_a_next_error();
    a_refused_settle_is_reported();
    std::cout << "\nALL QUEUE PUMP TESTS PASSED\n";
    return 0;
}
