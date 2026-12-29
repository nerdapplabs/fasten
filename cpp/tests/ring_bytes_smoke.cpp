// A sys or api ring keeps its newest rows within its byte cap,
// FASTEN_RING_MAX_BYTES or 64 MiB, and refuses a read limit below 1.

#include "fasten.hpp"

#include <cassert>
#include <cstdlib>
#include <stdexcept>
#include <string>

int main() {
    using fasten::detail_::RingBuffer;
    using fasten::detail_::ring_row_bytes_;

    unsetenv("FASTEN_RING_MAX_BYTES");
    RingBuffer ring;
    const std::string big(10000000, 'x');
    for (int n = 0; n < 10; ++n) ring.push({{"n", std::to_string(n)}, {"event", big}});
    auto rows = ring.query(100);
    assert(rows.size() == 6);
    assert(rows.front().at("n") == "9" && rows.back().at("n") == "4");
    size_t total = 0;
    for (const auto& r : rows) total += ring_row_bytes_(r);
    assert(total <= (size_t{64} << 20));

    setenv("FASTEN_RING_MAX_BYTES", "110", 1);
    RingBuffer small;
    for (int n = 0; n < 10; ++n) small.push({{"n", std::to_string(n)}, {"event", std::string(30, 'x')}});
    rows = small.query(100);
    assert(rows.size() == 2 && rows.front().at("n") == "9");
    unsetenv("FASTEN_RING_MAX_BYTES");

    // The same row measures 52 bytes in every SDK: two fit in 104, not in 103.
    for (const auto& c : {std::pair<uint64_t, size_t>{104, 2}, {103, 1}}) {
        RingBuffer ring(2000, c.first);
        for (int n = 0; n < 3; ++n) ring.push({{"event", "a\nb\x01\xc3\xa9\xe2\x80\xa8\xe2\x80\xa9"}, {"path", "/q?a=1&b=<x>"}});
        assert(ring.size() == c.second);
    }

    // spec persistent-streams §4: a limit below 1 is refused, not one row.
    bool refused = false;
    try {
        small.query(0);
    } catch (const std::invalid_argument&) {
        refused = true;
    }
    assert(refused);
    assert(small.query(1).size() == 1);

    // init() reads the cap again after a shutdown().
    fasten::init("svc", "node");
    fasten::shutdown();
    setenv("FASTEN_RING_MAX_BYTES", "110", 1);
    fasten::init("svc", "node");
    auto& api = fasten::detail_::globals().api_ring;
    for (int n = 0; n < 10; ++n) api.push({{"n", std::to_string(n)}, {"path", std::string(30, 'x')}});
    assert(api.size() == 2);
    fasten::shutdown();
    unsetenv("FASTEN_RING_MAX_BYTES");
    return 0;
}
