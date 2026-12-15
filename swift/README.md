# fasten for Swift

Audit and correlation SDK for Swift apps and services. v1.0.0-beta.

`SQLiteStore` is fasten-core's SQLite store (the Rust library in
[`fasten-core/`](https://github.com/nerdapplabs/fasten/tree/main/fasten-core)),
linked in as a static library. It seals each audit row into its node's hash
chain as it stores it, and the sealed row is written to stdout a second
time. Without a store, or with a store that does not seal, the SDK logs
`audit_chain_unavailable` at start.

A custom `AuditStore` seals its rows through fasten-core by implementing
`allocateAndInsertOriginated(_:seal:)` and returning `true` from `seals`.
The engine writes every row through it with a `Sealer` bound to the row it
built; for a row with `monotonicSeq` 0 the store, in one transaction, takes
the node's lock, reads its highest seq and its last sealed row's hash
(`"genesis"` when there is none), calls
`seal.seal(prevHash:monotonicSeq:)` with the next seq, stores the row it
returns and returns it (spec chain-replication §2.1). The `Sealer` holds
its own copy of the row, so a change the store makes is not sealed. No
fasten SDK API seals a row its caller hands it; fasten-core's C ABI
exports `fasten_chain_seal`, and checkpoints are what detect a chain
rebuilt with it. The default
`allocateAndInsertOriginated` calls `insert`, which stores rows unsealed.

## Requirements

- Swift 5.10 or later. CI builds and tests with Swift 5.10 on Ubuntu 24.04.
- macOS 13+ or iOS 16+ on Apple platforms.
- Rust, to build `libfasten_core.a` (below). No system SQLite: fasten-core
  carries its own.

## Install

`Package.swift` lives in `swift/`, not at the repo root, so SwiftPM cannot
add the package by repo URL. Clone the repo and add it as a local package:

```bash
git clone https://github.com/nerdapplabs/fasten.git
```

In your `Package.swift`, with your package next to the clone:

```swift
dependencies: [
    .package(path: "../fasten/swift"),
],
targets: [
    .executableTarget(
        name: "myapp",
        dependencies: [.product(name: "Fasten", package: "swift")]
    ),
]
```

For a local package, SwiftPM names it after its directory, so the package
name here is `swift`.

On Linux, build fasten-core's static library, and pass its directory to
the linker. Keep only the `.a` in that directory, so the linker cannot pick
the shared library instead:

```bash
cd fasten && (cd fasten-core && cargo build --release --no-default-features --features sqlite)
mkdir -p swift/.core && cp fasten-core/target/release/libfasten_core.a swift/.core/
cd ../myapp && swift build -Xlinker -L"$PWD/../fasten/swift/.core"
```

On macOS, for macOS and iOS apps, build `swift/CFastenCore.xcframework`
once (it needs Xcode and rustup); the package links it with no linker
flags:

```bash
fasten/swift/scripts/build-xcframework.sh
```

fasten-core carries its own SQLite. Don't open the store's database file
through another SQLite library in the same process (the system
`libsqlite3`, GRDB, SQLite.swift) while the store is open: two SQLite
libraries in one process don't see each other's file locks, and closing the
other connection drops the store's, which then fails and can corrupt the
file. Read it from another process, or close the store first.

## Quickstart

Verified to build and run as-is on Linux (Swift 5.10):

```swift
import Fasten

try Fasten.register("user", codes: [
    "USER_CREATED": Meta(id: "USER_CREATED", domain: "user",
                         category: "account", action: "create",
                         description: "New user", emitter: "auth-svc"),
])

let store = try SQLiteStore(path: "./fasten-audit.db")
try Fasten.configure(serviceID: "auth-svc", nodeID: "host-01", store: store)

try Fasten.withRequestID(Fasten.mintID()) {
    try Fasten.emit("USER_CREATED", target: "u-42", actor: "admin",
                    detail: ["email": "alice@example.com"])
    Fasten.log.info("signup_complete", fields: ["user_id": "u-42"])
}

Fasten.flush(timeout: 5.0)
Fasten.close()
```

The audit row and the log line go to stdout with the same `request_id`.
The audit row is also stored in the `audit_log` table of
`./fasten-audit.db`.

To send the lines somewhere else, such as a file or a log shipper, pass a
function that takes each line: one JSON object, without a newline. It
receives every line the SDK would print, its own events included, on the
thread that wrote the line: the emitting thread for a row, the queue's
background threads for its sealed lines and events. Keep it fast: a slow
one holds up that thread. An emit from it while the queue is full waits
for a free slot when called for a sealed line, and is stored inline when
called for an event.

```swift
try Fasten.configure(serviceID: "api", nodeID: "node-1", output: { shipper.send($0) })
```

`Fasten.queueStats()` returns the audit queue's depth, peak, rows stored,
retries and dead letters, or nil in raise mode, with no store, or after
`close()`. It throws when the queue's snapshot cannot be read.

## Tests

The same steps CI runs (see
[`fasten-swift.yml`](../.github/workflows/fasten-swift.yml)):

```bash
(cd fasten-core && cargo build --release --locked --no-default-features --features sqlite)
mkdir -p swift/.core && cp fasten-core/target/release/libfasten_core.a swift/.core/
cd swift
swift build -Xlinker -L"$PWD/.core"
swift test -Xlinker -L"$PWD/.core"
```

The tests run raw SQL on store files with the `sqlite3` command-line tool,
in another process.

## Docs and design

Full reference: [https://fasten.sh/docs/](https://fasten.sh/docs/).
Design: [README.md](../README.md).
