// A sys or api ring keeps its newest rows within its byte cap,
// FASTEN_RING_MAX_BYTES or 64 MiB.

#include "fasten.hpp"

#include <cassert>
#include <cstdlib>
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
    return 0;
}
