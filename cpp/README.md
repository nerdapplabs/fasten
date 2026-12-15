# fasten for C++14

Audit and correlation SDK for C++14 and later. v1.0.0-beta.

The SDK is header-only. The audit store, which seals each row into the hash
chain, the audit queue's drainer, redaction, the code catalog and its
checks, row building and id minting live in `libfasten_core` (the Rust
library in [`fasten-core/`](../fasten-core)), so programs must link with
`-lfasten_core`.

Redaction settings (`extra_redact_keys`, `redact_replacement`,
`redact_numbers`, and the `FASTEN_REDACT_*` variables they win over) are
checked by fasten-core when `init()` runs, which throws `fasten::InitError`
for settings it refuses. A `detail`, or a log line with its message and
fields, over `FASTEN_MAX_DETAIL_BYTES` (default 64 KiB, read at each
redaction) is written as a truncation marker (`_truncated`,
`_truncated_bytes`, `_max_detail_bytes`, `_summary`) instead; a log line
keeps its level, message and logger beside it (spec persistent-streams
§1.3). `Fields`
values are strings, so a detail holding a marker's keys (`_summary` with
`_truncated` `"true"` and the two byte counts as digits, or `_summary` with
`_redact_failed` `"true"`) is written with those values as a JSON boolean
and numbers, as the marker is.

## Install

You need the headers in [`include/`](include/) and `libfasten_core`, built
with `--features all`. A program that only includes `fasten.hpp` compiles
with `-std=c++14` (or later) and links `-lfasten_core -pthread`. The
stores in `fasten_store_sqlite.hpp` and `fasten_store_postgres.hpp` are
fasten-core's, so they need nothing more. Add `-lyaml-cpp` for
`include/fasten/codes_yaml.hpp` (it loads code catalogs from YAML).

fasten-core carries its own SQLite. Do not open the audit database file
with another SQLite library in the same process (the system libsqlite3,
say): two SQLite libraries in one process do not see each other's file
locks, and a write can land under another's read. Read it from another
process, or through the store.
`fasten_core.h` is not needed; `fasten.hpp` declares the functions it calls.

### From a GitHub release

Each `vX.Y.Z` release has two files for C++:

- `fasten-cpp-vX.Y.Z.tar.gz`: the headers, under
  `fasten-cpp-vX.Y.Z/cpp/include/`.
- `fasten-core-vX.Y.Z-linux-x86_64.tar.gz`: `lib/libfasten_core.so`,
  `lib/libfasten_core.a` and `include/fasten_core.h`. It needs glibc 2.34 or
  later and OpenSSL 3 (`libssl3`) at run time.

The release has a prebuilt library for Linux x86_64 only. On macOS or
another target, build it from a clone (below). `SHA256SUMS` on the release
lists the checksum of each file.

From the directory with your `app.cpp` and the two downloaded files:

```bash
V=vX.Y.Z
tar xzf fasten-cpp-$V.tar.gz
tar xzf fasten-core-$V-linux-x86_64.tar.gz
g++ -std=c++14 -O2 -I fasten-cpp-$V/cpp/include app.cpp \
    -L fasten-core-$V-linux-x86_64/lib -lfasten_core -pthread -o app
LD_LIBRARY_PATH=$PWD/fasten-core-$V-linux-x86_64/lib ./app
```

To skip
`LD_LIBRARY_PATH`, copy `libfasten_core.so` to a directory the loader
searches (for example `/usr/local/lib`, then run `ldconfig`).

### From a clone

Building `libfasten_core` needs Rust (the version in
[`rust-toolchain.toml`](../rust-toolchain.toml)), `pkg-config` and the
OpenSSL headers (`libssl-dev` on Debian).

```bash
git clone https://github.com/nerdapplabs/fasten.git
(cd fasten/fasten-core && cargo build --release --locked --features all)
g++ -std=c++14 -O2 -I fasten/cpp/include app.cpp \
    -L fasten/fasten-core/target/release -lfasten_core -pthread -o app
LD_LIBRARY_PATH=$PWD/fasten/fasten-core/target/release ./app
```

On macOS the library is `libfasten_core.dylib`; use `DYLD_LIBRARY_PATH`
instead of `LD_LIBRARY_PATH`.

With CMake, add the clone's `cpp/` directory and link the `fasten`
target. It finds `libfasten_core` in `fasten-core/target/release` of the
same clone (set `FASTEN_CORE_LIB_DIR` to use another directory):

```cmake
cmake_minimum_required(VERSION 3.18)
project(app LANGUAGES CXX)
set(FASTEN_BUILD_EXAMPLES OFF CACHE BOOL "")
add_subdirectory(fasten/cpp fasten)
find_package(Threads REQUIRED)
add_executable(app app.cpp)
target_link_libraries(app PRIVATE fasten Threads::Threads)
```

## Quickstart

```cpp
#include "fasten.hpp"

int main() {
    fasten::register_codes("node", {
        {"CONN_UP", {
            "CONN_UP", "node", "connector", "connected",
            fasten::Sev::Info, "Connection established", "edge-svc",
        }},
    });

    // Optional: register a sink that persists rows to your store.
    fasten::set_audit_sink([](const fasten::Row& r) {
        // r.id, r.code, r.detail, r.request_id, ...
    });

    fasten::init({"edge-svc", "host-01"});

    {
        fasten::RequestScope scope("req-a1b2c3");          // RAII; restores prev
        fasten::emit("CONN_UP",
            fasten::target("modbus://192.168.1.10"),
            fasten::detail({{"host", "192.168.1.10"}, {"port", "502"}}));
        fasten::log::info("poll_started", {{"interval_ms", "1000"}});
    }

    fasten::shutdown();   // write pending audit rows, stop the drainer
    return 0;
}
```

The engine is a static, destroyed after `main()`'s locals. If the sink
writes to a local store, call `fasten::shutdown()` before the store goes
out of scope, or declare a `fasten::ShutdownGuard` after it:

```cpp
fasten::SqliteStore store("audit.db");
fasten::set_audit_sink(store.sink());
fasten::init({"edge-svc", "host-01"});
fasten::ShutdownGuard guard;   // runs before store is destroyed
```

Both lines go to stdout as NDJSON with the same `request_id`.

To send the lines somewhere else, such as a file or a log shipper, pass a
function that takes each line: one JSON object, without a newline. It runs
on the thread that wrote the row. If it fails, only that line is lost; the
row is still stored. It must be safe to call from several threads. SDK
self-reports stay on stderr. Keep it fast: it runs inside the call that
wrote the line.

```cpp
fasten::Config cfg{"api", "node-1"};
cfg.output = [](const std::string& line) { shipper.send(line); };
fasten::init(cfg);
```

## Worked examples

Two complete examples are in [`examples/`](examples/):

- [`connector.cpp`](examples/connector.cpp): a Modbus TCP stub showing
  `RequestScope`, `emit`, and retry-with-context wiring.
- [`reader_example.cpp`](examples/reader_example.cpp): the reader
  endpoints, the `fasten::reader::handle_*` functions in
  [`include/fasten_reader.hpp`](include/fasten_reader.hpp). To serve them over HTTP, use
  [`include/fasten_reader_simplehttp.hpp`](include/fasten_reader_simplehttp.hpp),
  the Simple-Web-Server adapter.

Build them with the project's CMakeLists, after building `libfasten_core`.
`FASTEN_CORE_LIB_DIR` defaults to `../fasten-core/target/release`:

```bash
cd cpp && mkdir -p build && cd build
cmake -DFASTEN_BUILD_TESTS=ON ..
cmake --build .
./connector
```

Or as a single file, without CMake:

```bash
g++ -std=c++14 -O2 -I include examples/connector.cpp \
    -L ../fasten-core/target/release -lfasten_core -lpthread -o connector
FASTEN_SERVICE_ID=modbus-tcp FASTEN_NODE_ID=edge-01 ./connector
```

On Linux, add `fasten-core/target/release` to `LD_LIBRARY_PATH` when running.

## Audit-store failure handling

When you register an audit sink and call `fasten::init()` with the default
`audit_store_failure_strategy = "queue"`, rows go to a fasten-core queue,
which retries with exponential backoff (100 ms to 60 s, plus or minus 20 %
jitter), and a background `std::thread` passes each row to the sink and the
queue's events to stderr and `query_syslog()`. Sink exceptions stay off the
request path. Set `audit_store_failure_strategy = "raise"` for synchronous
writes that throw `fasten::AuditStoreError`. `fasten::queue_stats()` and
`fasten::flush(timeout)` complete the public surface.
`queue_drain_max_attempts` (default 50) sets how many inserts a row gets
before it is dead-lettered.

`emit()` returns the row with `monotonic_seq` 0. The bundled
`SqliteStore` and `PostgresStore`, which are fasten-core's, give it the
node's next seq and seal it into the node's hash chain in the insert's
transaction (spec §2.1), so `fasten verify` can check the table. With
`store.sink()` as the audit sink the queue writes to the store inside
fasten-core, and each sealed row goes to stdout (or `Config::output`) as a
second audit line with its seq and hash (spec chain-replication §8), which
`flush()` waits for: it returns false when they are not all written in
time, as when the queue drops one it could not hand over
(`audit_queue_events_dropped` with `stored_row_ids`). In raise mode `emit()`
returns the row as stored and writes its sealed line itself.

## Hash chain

A `Row` carries the chain fields: `canonical_form_id`, `prev_hash`, `hash`,
`detail_salt` and `detail_commitment`, empty until a store seals the row.
`store.insert(row)` returns the row as stored. `store.chain_rows_json(node)`
reads a node's chain back as fasten-core's JSON text, and
`fasten::verify_chain_json(text)` verifies it in fasten-core, whatever SDK
sealed the rows, with each detail value as written:

```cpp
fasten::SqliteStore store("audit.db");
auto v = fasten::verify_chain_json(store.chain_rows_json("host-01"));
if (!v.ok) std::cerr << "break at seq " << v.first_break_at << ": " << v.reason << "\n";
```

`store.chain_rows(node)` returns `Row`s, whose `detail` holds strings, so
`fasten::verify_chain(rows)` verifies rows whose detail values are all
strings, such as rows C++ wrote. A row another SDK wrote with a number, bool
or nested value in its detail breaks there.

A store of your own seals its rows through fasten-core with
`fasten::set_allocating_audit_sink`. Its sink gets each row and a
`fasten::Sealer` bound to it, and, for a row with `monotonic_seq` 0, does
in one transaction what spec chain-replication §2.1 says: take the node's
lock, read its highest seq and its last sealed row's hash (`"genesis"` when
there is none), seal, store and return the sealed row:

```cpp
fasten::set_allocating_audit_sink([&](const fasten::Row& row, const fasten::Sealer& seal) {
    auto tx = db.begin_locked(row.source_node_id);   // your store's transaction
    fasten::Row sealed = seal.seal(tx.last_hash_or("genesis"), tx.max_seq() + 1);
    tx.insert(sealed);
    tx.commit();
    return sealed;
});
```

The `Sealer` seals a copy of the row taken before the sink saw it, so an
edit the sink makes is not sealed. No fasten SDK API seals a row its caller
hands it; fasten-core's C ABI exports `fasten_chain_seal`, and checkpoints
are what detect a chain rebuilt with it.
The engine writes the sealed row as the row's second audit line. A sink set
with `fasten::set_audit_sink` stores rows unsealed, and `init()` logs
`audit_chain_unavailable`, as it does with no sink.

A re-init that opens a new queue hands the old one to fasten-core, which
flushes it for up to 5 s and then closes it; `flush()` waits for its rows
too. A re-init to raise mode or with no sink flushes and closes the old
queue before `init()` returns. A row offered while a queue closes is
reported as `audit_drain_abandoned` and stored at once, and `shutdown()`
waits for that store. `shutdown()` and `uninstall_drainer()` give the
queue 2 s for its last attempts and report rows still unstored as
`audit_drain_lost_at_stop`; a sink call still running then is left to
finish, and no other begins. A row it stores is reported as
`audit_drain_recovered_at_stop`.

## PII retention

Rows of a code with `pii_in_detail` (or retention class short) can be
redacted once they are older than your PII period:

```cpp
fasten::SqliteStore store("audit.db");
auto ids = fasten::redact_expired(store,
    std::chrono::system_clock::now() - std::chrono::hours(24 * 30));
```

Each row keeps its place, and its `detail` becomes `null`. An
`AUDIT_ROW_REDACTED` row naming it is written to the store first. fasten
runs no background job for this, so call it on a schedule. C++ rows are
sealed under canonical form `"2"`, which keeps `detail` out of the hash, so
they can be redacted and still verify. A row sealed under form `"1"` by
another SDK is left alone and counted on the sys stream.

## Reader routes

`fasten::reader::simplehttp::start()` and `mount()` serve these routes under
the prefix, each through a `fasten::reader::handle_*` function that any
other server can call. Responses are JSON, `{"error": "..."}` on a 4xx or
5xx.

| Route | Handler | Serves | Errors |
|---|---|---|---|
| `/sys` | `handle_sys` | sys rows from the ring (`level`, `request_id`, `limit`) | with `q=`: 400 beside a structured filter, 422 for a bad `limit`, `since` or `until` |
| `/api` | `handle_api` | api rows from the ring (`method`, `path`, `request_id`, `limit`) | 400 for `q=` |
| `/audit` | `handle_audit` | audit rows (`request_id`, `code`, `domain`, `source_node_id`, `tenant_id`, `actor`, `target`, `since`, `until`, `limit`, `offset`, `after`) with `total`, `limit`, `offset`, `next_after` and `completeness` | 400 for a filter a query callback cannot take, 422 for a bad `limit`, `offset`, `after`, `since` or `until`, 500 when the store or callback fails |
| `/audit/doctor` | `handle_audit_doctor` | audit store, queue, rings, init settings, and a verify of this node's latest 50 rows by seq | none: a failed check is reported in the body |
| `/correlate` | `handle_correlate` | the audit, api and sys rows of one `request_id`, with `counts`, `totals` and `truncated` | 400 without `request_id`, 422 for a bad `limit`, 500 when the store or callback fails |
| `/search` | `handle_search` | free-text search (`q`, `since`, `until`, `streams`, `limit`) | 400 for an unknown stream, 422 for a bad `limit`, `since` or `until`, 500 when the store fails |
| `/topology` | `handle_topology` | the nodes, services and tenants writing audit rows (`since`, `until`) | 422 for a bad `since` or `until`, 500 when the store fails |

`limit` on `/sys` and `/api` is clamped to 1..1000 rather than refused.
`/audit` pages by `offset` or by `after`, a `monotonic_seq` cursor: pass
back `next_after`, the smallest seq on the page, to read the rows below it.
Under a scope its `?tenant_id=` is ignored. `/search` without `q=` or `since=`, or with search off, and
`/topology` with no store answer 200 with an `"error"` member. Every route
answers 401 when the auth function refuses the caller or the tenant is
empty. On the Simple-Web-Server adapter a throw from the auth function, the
tenant function or a handler answers 500 `{"error":"internal error"}` and is
logged as `reader_query_failed`, as a store error is: with the fasten-core
call and its `rc`, never the store's message.

`/audit` and `/correlate` read the query callback set with
`set_audit_query()` or `set_scoped_audit_query()`, else the `SqliteStore` or
`PostgresStore` set as the audit sink. `/search`, `/topology` and the
doctor read that store even when a callback is set, and the audit totals of
`/audit` and `/correlate` come from it only when no callback is set; a
callback cannot be counted, searched or probed, so those totals are null and
the doctor reports it as `reachable: null`. A callback gets `request_id`,
`code`, `domain`, `limit` and, for `set_scoped_audit_query()`, the tenant,
so `/audit` answers 400 for its other filters and for `offset` and `after`.
When the audit sink is a sink of your own, a wrapper around a store's
`sink()`, or one from `set_allocating_audit_sink()`, the routes that read the
store say they cannot read it. The store must outlive the reader server, as
it must outlive the sink. C++ keeps api and sys rows in memory only (the
rings behind `query_api()` and `query_syslog()`), so their `completeness` is
`"ring"`, `/correlate` reads them from the rings, and `/search` lists them in
`errors`, as the other readers do for a stream with no store. `/search` and
`/sys?q=` need `Config::search_enabled` or `FASTEN_SEARCH_ENABLED`.

## Reader authentication

`fasten::reader::simplehttp::start(port, prefix, auth)` and `mount()` serve
every reader route, and need an auth function: it gets the request
headers and returns whether the caller may read. An empty function throws
`std::invalid_argument`; `fasten::reader::simplehttp::no_auth()` serves the
routes to any caller, for a port only a trusted network can reach. Routes
mounted with `no_auth()` write a `reader_no_auth_exposed` warning to the sys
stream and stderr the first time they serve a request on a non-loopback
address (the connection's local address), naming the address. `start()`
binds every address, so `start()` with `no_auth()` writes the warning when
the server listens, naming `*:port` with the port it got, and not again
on a request. A server that fails to start writes none. With
another server, check the caller before calling the
`fasten::reader::handle_*` functions.

## Reader tenant isolation

On a store shared by several tenants, resolve the caller's tenant from
your own auth and call the reader handlers that take it:

```cpp
auto r = fasten::reader::handle_audit(params, tenant_from_my_auth(req));
fasten::reader::enforce_tenant_isolation();  // handlers without a tenant answer 401
```

Rows are limited to that tenant and `?tenant_id=` is ignored. Register
`set_scoped_audit_query()` to pass the tenant to your store query. Sys
rows carry the engine's `tenant_id`. The Simple-Web-Server adapter takes
a tenant resolver as the fourth argument of `mount()` / `start()`. Routes
mounted without one serve the tenant `/audit?tenant_id=` names and write a
`reader_tenant_unscoped` warning the first time they do.

## Tests

Close to the steps CI runs (see
[`fasten-cpp.yml`](../.github/workflows/fasten-cpp.yml)), from the repo
root. CI also installs `libpq-dev`, configures with
`-DFASTEN_REQUIRE_POSTGRES=ON` and runs the Postgres suite against a live
server (`FASTEN_TEST_POSTGRES_DSN`); it does not install Boost, so
`shim_boost_log_smoke` does not run there.

```bash
(cd fasten-core && cargo build --release --locked --features all)
sudo apt-get install -y cmake g++ libyaml-cpp-dev libsqlite3-dev
cd cpp
cmake -S . -B build -DFASTEN_BUILD_TESTS=ON -DFASTEN_BUILD_EXAMPLES=ON \
  -DFASTEN_CORE_LIB_DIR=$PWD/../fasten-core/target/release
cmake --build build --parallel
LD_LIBRARY_PATH=$PWD/../fasten-core/target/release \
  ctest --test-dir build --output-on-failure
```

ctest suites (27): `pii_in_detail_smoke`, `queue_row_columns_smoke`,
`drainer_conformance_smoke`, `queue_pump_smoke`, `row_fields_smoke`,
`shutdown_order_smoke`,
`reader_scope_smoke`, `reader_no_auth_smoke`, `reader_routes_smoke`,
`redact_substring_smoke`, `redact_env_keys_smoke`, `ring_bytes_smoke`,
`output_smoke`, `redact_invalid_utf8_smoke`, `redact_conformance_smoke`,
`core_rows_smoke`, `chain_fields_smoke`, `cross_sdk_vectors_smoke`,
`custom_store_smoke`, `shim_spdlog_smoke`, `shim_glog_smoke`, and, when
their dependencies are found, `sqlite_store_smoke`, `pii_redaction_smoke`
and `reader_store_errors_smoke` (SQLite3), `postgres_store_smoke`
(PostgreSQL), `codes_yaml_smoke` (yaml-cpp) and `shim_boost_log_smoke`
(Boost.Log).

## Docs and design

Full reference: [https://fasten.sh/docs/](https://fasten.sh/docs/).
Design and cross-language design: [README.md](../README.md).
