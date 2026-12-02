// Config::output receives each NDJSON line instead of stdout: audit rows and
// the sys lines written through fasten::log, one JSON object per call
// without a newline. A throwing output costs only the line. SDK
// self-reports stay on stderr.

#include "fasten.hpp"

#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <unistd.h>

namespace {

int failures = 0;

void expect(bool ok, const std::string& what) {
    if (!ok) {
        std::cerr << "FAIL: " << what << "\n";
        ++failures;
    }
}

// Captures what is written to file descriptor fd between start() and stop(),
// whatever writes it: std::cout, printf or write(2).
struct Capture {
    int fd;
    int saved = -1;
    std::FILE* f = nullptr;
    explicit Capture(int which) : fd(which) {}
    void start() {
        std::cout.flush(); std::cerr.flush(); std::fflush(nullptr);
        f = std::tmpfile();
        saved = dup(fd);
        dup2(fileno(f), fd);
    }
    std::string stop() {
        std::cout.flush(); std::cerr.flush(); std::fflush(nullptr);
        dup2(saved, fd); close(saved);
        std::string out;
        std::rewind(f);
        char buf[4096];
        size_t n;
        while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) out.append(buf, n);
        std::fclose(f);
        return out;
    }
};

struct Sink {
    std::mutex mu;
    std::vector<std::string> lines;
    std::function<void(const std::string&)> fn() {
        return [this](const std::string& line) {
            std::lock_guard<std::mutex> lk(mu);
            lines.push_back(line);
        };
    }
};

std::size_t count(const std::string& hay, const std::string& needle) {
    std::size_t n = 0;
    for (auto p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + 1)) ++n;
    return n;
}

void setup() {
    fasten::detail_::globals().reset_for_tests();
    fasten_registry_clear();
    fasten::detail_::globals().registry.clear();
    fasten::Meta m;
    m.domain = "test";
    m.category = "output";
    m.action = "emit";
    m.severity = fasten::Sev::Info;
    m.description = "output";
    m.emitter = "t";
    m.retention_class = fasten::Retention::Short;
    fasten::register_codes("test", {{"OUTPUT_T", m}});
}

fasten::Config config(std::function<void(const std::string&)> output) {
    fasten::Config cfg{"svc", "n"};
    cfg.audit_store_failure_strategy = "raise";
    cfg.output = std::move(output);
    return cfg;
}

void lines_go_to_the_output_not_stdout() {
    setup();
    Sink sink;
    fasten::init(config(sink.fn()));
    Capture out(1);
    out.start();
    fasten::Row row = fasten::emit("OUTPUT_T", fasten::target("u-1"));
    fasten::log::info("worker_tick", {{"n", "1"}});
    const std::string stdout_text = out.stop();

    expect(stdout_text.empty(), "nothing on fd 1, got: " + stdout_text);
    expect(sink.lines.size() == 2, "two lines, got " + std::to_string(sink.lines.size()));
    if (sink.lines.size() != 2) return;
    expect(sink.lines[0].rfind("{\"shape\":\"audit\",", 0) == 0, "audit line first: " + sink.lines[0]);
    expect(sink.lines[0].find("\"id\":\"" + row.id + "\"") != std::string::npos, "audit line has the row id");
    expect(sink.lines[1].rfind("{\"shape\":\"sys\",", 0) == 0, "sys line second: " + sink.lines[1]);
    expect(sink.lines[1].find("\"event\":\"worker_tick\"") != std::string::npos, "sys line has the event");
    for (const auto& l : sink.lines) expect(l.empty() || l.back() != '\n', "no trailing newline: " + l);
}

void a_throwing_output_costs_only_the_line() {
    setup();
    std::vector<std::string> stored;
    fasten::set_audit_sink([&](const fasten::Row& r) { stored.push_back(r.id); });
    fasten::init(config([](const std::string&) { throw std::runtime_error("sink down"); }));
    Capture err(2);
    err.start();
    fasten::Row a = fasten::emit("OUTPUT_T", fasten::target("u-2"));
    fasten::Row b = fasten::emit("OUTPUT_T", fasten::target("u-3"));
    fasten::log::info("still_logging");
    const std::string stderr_text = err.stop();

    expect(stored == std::vector<std::string>{a.id, b.id}, "both rows stored");
    // Once per process, so only if no earlier test in this binary failed a write.
    expect(count(stderr_text, "fasten: output write failed") == 1,
           "one warning, stderr: " + stderr_text);
}

void init_again_without_output_goes_back_to_stdout() {
    setup();
    Sink sink;
    fasten::init(config(sink.fn()));
    fasten::log::info("first");
    const auto seen = sink.lines.size();
    fasten::init({"svc", "n"});  // no setup(): init itself must drop the output
    Capture out(1);
    out.start();
    fasten::log::info("second");
    const std::string stdout_text = out.stop();
    expect(sink.lines.size() == seen, "the old output got a line after re-init");
    expect(stdout_text.find("\"event\":\"second\"") != std::string::npos,
           "second line on fd 1, got: " + stdout_text);
}

void self_reports_stay_on_stderr() {
    setup();
    Sink sink;
    fasten::init(config(sink.fn()));
    Capture err(2);
    err.start();
    // The core cannot parse invalid UTF-8 here, so redact_failed is logged.
    fasten::detail_::redact_all_values_({{"name", "al\xff" "ice"}}, "***", 4);
    const std::string stderr_text = err.stop();
    expect(stderr_text.find("\"event\":\"redact_failed\"") != std::string::npos,
           "redact_failed on stderr, got: " + stderr_text);
    for (const auto& l : sink.lines)
        expect(l.find("redact_failed") == std::string::npos, "self-report reached the output: " + l);
}

void threads_emitting_at_once_each_get_their_lines() {
    setup();
    Sink sink;
    fasten::init(config(sink.fn()));
    const int threads = 8, each = 25;
    std::vector<std::thread> pool;
    for (int t = 0; t < threads; ++t)
        pool.emplace_back([] {
            for (int i = 0; i < each; ++i) fasten::emit("OUTPUT_T", fasten::target("u"));
        });
    for (auto& t : pool) t.join();
    expect(sink.lines.size() == static_cast<std::size_t>(threads * each),
           "lines = " + std::to_string(sink.lines.size()));
}

}  // namespace

int main() {
    lines_go_to_the_output_not_stdout();
    a_throwing_output_costs_only_the_line();
    init_again_without_output_goes_back_to_stdout();
    self_reports_stay_on_stderr();
    threads_emitting_at_once_each_get_their_lines();
    fasten::detail_::globals().reset_for_tests();
    if (failures) return 1;
    std::cout << "output_smoke: ok\n";
    return 0;
}
