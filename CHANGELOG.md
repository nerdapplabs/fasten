# Changelog

All notable changes to fasten are documented here.
Format: [Keep a Changelog 1.1](https://keepachangelog.com/en/1.1.0/).
Versioning: [Semantic Versioning 2.0](https://semver.org/).

## [Unreleased]

### Added: a warning when a reader without a tenant scope serves a named tenant

- Python, Go, JS, Rust and C++: a reader built without a tenant scope
  serves the tenant `?tenant_id=` names on `/audit`. It now writes a
  `reader_tenant_unscoped` warning to the sys stream and stderr, with the
  request's full path, the first time it answers such a request with rows
  from an audit store. A 401, a 422 or a reader without an audit store does
  not write it. A reader with a tenant scope ignores `?tenant_id=` and never
  writes it. In Go the warning comes from `NewReader`, not from handlers used
  outside it. In C++ it comes from `simplehttp::mount()` and `start()`
  without a tenant function, not while `enforce_tenant_isolation()` is on,
  and not from the `handle_*` functions called directly.

### Changed: Python, JS, Swift and Java Row and Meta fields are generated from the spec

- `spec/codegen.py` generates the fields of Python's `AuditRow` and
  `Meta`, the `Row` and `Meta` interfaces in `js/src/index.d.ts`, Swift's
  `AuditRow` (with its `CodingKeys`) and `Meta`, and Java's `Row` and `Meta`
  records, from `spec/row-schema.json`. Python and Swift keep their field
  order, so a Python dataclass or Swift memberwise init built by position,
  and Python's `to_dict()` key order, are unchanged.
- **Breaking:** Swift: `Severity`, `RetentionClass`, `ActorKind` and
  `Method` are generated from the spec. `Severity` gains `critical`, so a
  `switch` over every case stops compiling. `ActorKind` is `user`,
  `service`, `schedule` and `agent`, and loses `system` and `device`.
  `Method` gains `ui` and `agentTool` (`"agent_tool"`) and loses `grpc`,
  `amqp` and `kafka`, none of which the spec allows on a row. Code that
  names a removed case stops compiling.
- **Breaking:** Java: `Row` gains `wireVersion` and the chain fields
  (`prevHash`, `hash`, `canonicalFormId`, `detailSalt`,
  `detailCommitment`) after `shippedAt`; `Meta` gains
  `detailPassthroughKeys` after `declaredUnused`. The components it had
  keep their positions, but a `new Fasten.Row(...)` or `new Fasten.Meta(...)`
  call must pass the new components.

### Changed: Go, Rust and C++ Row and Meta fields are generated from the spec

- `spec/row-schema.json` declares `Meta` under `$defs`, and every row field
  has a description. `spec/codegen.py` generates the fields of the Go,
  Rust and C++ `Row` and `Meta` types, and Go's `coreMeta`, from it, with
  the descriptions as comments. Each type keeps its field order, so a C++
  `Meta` brace-initialised by position and the key order of a Go or Rust
  row are unchanged. A field the spec adds fails codegen until each of
  them has a type for it.
- C++: a default `Row` has `severity` `"info"`, the spec's default, where
  it was empty.

### Changed: C++ `start()` with `no_auth()` warns once it listens

- C++: `fasten::reader::simplehttp::start(port, prefix, no_auth())` writes
  the `reader_no_auth_exposed` warning once the server listens, naming
  `*:port` with the port it got (the one assigned for port 0), since the
  server it starts binds every address. A server that fails to start
  writes none. Before, it wrote it on the first request. `mount()` still
  warns on the first request it serves on a non-loopback address; Go,
  Python, JS and Rust readers are handlers that do not see their bind
  address before a request, and warn then too.

### Fixed: sys and api rows carry the configured tenant; a read with a limit below 1 is refused

- Every SDK puts its configured `tenant_id` on the sys and api rows it
  writes, on the stdout line, in the ring and in the store, as it does on
  audit rows; the configured tenant wins over one the row carries, and an SDK
  configured without one leaves a row's own `tenant_id` as it is
  (`spec/persistent-streams.md` section 2.1). It goes on after redaction, so
  the redactor never rewrites it and an oversized row keeps it whole.
  Before, no SDK but C++ set it, so under a reader's tenant scope
  `/logs/sys`, `/logs/api` and the sys and api parts of `/correlate` and
  `/search` were always empty. (#135)
- fasten-core: a sys or api row cut to its envelope for being over the size
  cap keeps the `tenant_id` it carried, its first 256 characters as for the
  other envelope text, so a row from an SDK with no tenant configured still
  matches its tenant's scope (`spec/persistent-streams.md` section 1.3).
  (#135)
- These reads raise an error for a limit below 1, as
  `spec/persistent-streams.md` section 4 requires, instead of returning
  rows. go: stream `Query` and `Search`, audit `Search` and the ring (a
  negative `Filter.Limit` too; 0 there still means 100). rust: stream
  `query` and `search` refuse 0; `AuditQuery` and `AuditSearch` with limit
  0 still return every row. js: the ring now throws the `RangeError` the
  stores already did. cpp: the sys and api rings throw
  `std::invalid_argument` for 0. python: the audit and stream stores'
  `query` and `search`, and the in-memory ring, raise `ValueError`. Before,
  the api and sys stores took `-1` as about four billion and returned every
  row, the audit store's `query` and `search` failed with a fasten-core JSON
  error, and the ring dropped only the oldest row. (#135)
- cpp: the reader's `/sys` and `/api` answer a `limit` below 1, over 1000
  or not an integer with 422, as the other routes and the other SDKs'
  readers do. They clamped it into range before. (#135)
- python: `/audit`, `/correlate` and `/search` return an audit row's
  `timestamp` (and `shipped_at`) in the canonical form of section 4.3. A row
  written on a whole second came back as `2026-08-01T12:00:00Z`, without the
  six fraction digits, so it did not sort with the other rows as text. (#135)

### Changed: Swift `register` throws, sys lines carry canonical timestamps, `queueStats()`

- **Breaking:** Swift: `Fasten.register` throws `FastenError` when
  fasten-core refuses the batch (a bad key, an id or domain mismatch, a code
  already registered), as every other SDK does. It printed the reason to
  stderr and returned, so a service started fine and failed at its first
  `emit`. Callers add `try`.
- Swift: a sys line's `timestamp` is the spec 4.3 form
  (`2026-08-21T10:00:00.500000Z`). It was whole seconds, so a line sorted
  after the other SDKs' lines and stream rows from the same second.
- Swift: `Fasten.queueStats()` returns the audit queue's snapshot
  (`spec/drainer-conformance.md` section 5) as a `QueueStats`, and nil in
  raise mode, with no store, or after `close()`. It throws when the snapshot
  cannot be read, so a live queue never reads as no queue. It carries every
  field of the snapshot, `finishedTotal` included.

### Fixed: verify_chain reports a repeated seq whatever the row order

- fasten-core: when two sealed rows on a node share a `monotonic_seq`,
  `verify_chain` gives the repeated seq as the reason in any input order.
  Before, if the other allocator's row came first (a newest-first query),
  the break was at the right seq but read as a `prev_hash` mismatch. Rows at
  one seq are now ordered by `id`. Likewise a forged twin (one of the two
  fails its own hash) now reads as the repeated seq, not `hash mismatch`,
  when it came first; the break seq is the same.

### Fixed: `audit_chain_unavailable` is logged once per init

- Go and Python: `Init` onto an audit store that does not seal logs
  `audit_chain_unavailable`, once per init as spec §8.1 and §8.2 ask and
  as JS, Rust, C++ and Swift do. Before, the first row written to the store
  logged it, once per process in Go, so a re-init onto a second such store,
  or an init with no row written, logged nothing.
- Go: `/audit/doctor`'s chain block has `chain_unavailable`, as Python, JS
  and Rust's do. With a store that does not seal, `verified` is false and
  `breaks` is null.
- Go: `Init` no longer calls `MaxMonotonicSeq` on a custom store that has
  it. The store allocates `monotonic_seq` (spec §2.1); `SeqSeeder` stays.
- `spec/python-sealed-forms.json` has 15 cases: one-microsecond timestamps
  in forms "1" and "2", and a form-"1" row with a tenant and the
  commitment fields set.

### Fixed: a decimal written as a string is no longer read as a card number

- fasten-core: the unbroken digits after a decimal point are a fraction, not
  a card, so `"7.611954372189463"` and a message that quotes it keep their
  text. Before, about 3.5% of float strings, those whose fractional digits
  start like a card and pass Luhn, came back as `***CC***`. A card before a
  decimal point (`"4111111111111111.0"`), or written in groups after one, is
  still redacted. Every SDK gets the fix through fasten-core; nine cases in
  `spec/redact-conformance.json`.

### Added: a Swift-sealed vector, and Swift pins the spec §6 hashes

- `spec/swift-sealed-form2.json` holds four rows the Swift SDK sealed
  through `SQLiteStore`, one redacted after sealing. The Python, Go, JS,
  Rust, C++ and Swift suites verify it, and Swift checks the committed rows
  are what it seals today. `FASTEN_WRITE_SWIFT_SEALED_VECTOR=1 swift test
  --filter CrossSDKVectorTests/testWritesTheSwiftSealedVector` writes it again.
- Swift: a test checks the spec §6 Base and whole-number float vectors
  verify with the hashes the spec lists, as read and as the SDK writes
  them back (other fields re-encoded, the detail text kept as read).

### Added: fasten-core redaction settings, envelope and markers

- fasten-core: `fasten_redact_opts` takes `"max_bytes": "env"`, which reads
  `FASTEN_MAX_DETAIL_BYTES` at each call (an optional `+` and digits for 1
  to 2^64 - 1 after trimming whitespace; anything else is 65536), and
  `"envelope"` (`"sys"`, `"api"` or a list of fields), which keeps a sys
  or api row's envelope beside the truncation or unredactable marker as
  `spec/persistent-streams.md` section 1.3 has it.
- fasten-core: `fasten_redact_config` resolves a host's explicit
  redaction settings over `FASTEN_REDACT_KEYS`,
  `FASTEN_REDACT_REPLACEMENT`, `FASTEN_REDACT_NUMBERS` and
  `FASTEN_MAX_DETAIL_BYTES`, compiles its value patterns once and returns
  the options for `fasten_redact_opts`; a bad pattern or a replacement that
  is not UTF-8 is an error naming the field.
- fasten-core: `fasten_redact_opts_marked` reports which marker, if any,
  the output is, and `fasten_redact_marker` returns the unredactable marker
  and the `"<truncated>"` envelope event.
- fasten-core: `fasten_ring_max_bytes` returns the byte cap for an SDK's
  sys and api rings, `FASTEN_RING_MAX_BYTES` read as
  `FASTEN_MAX_DETAIL_BYTES` is, else 64 MiB.
- fasten-core: a `_buf` call whose buffer is too small cuts its output, or
  its error message, at the end of a whole UTF-8 character.

### Added: fasten-core catalog documents, reload and register results

- fasten-core: `fasten_catalog_load_doc` and `fasten_catalog_reload` take
  catalog documents (a codes yaml file parsed to JSON) and apply the file
  format: a required top-level `domain`, file and per-entry defaults (a
  null field, entry or `codes` takes them as if absent), and refusal of a
  code declared in two files, in a file and a register call, or moved to
  another file in one reload.
  A reload swaps every file code in one step, keeps register codes, drops
  codes no longer in any file, and on error keeps the catalog it had.
- fasten-core: a catalog document's YAML merge keys (`<<: *defaults`) are
  expanded at every level as YAML 1.1 has them, so a codes yaml file loads
  the same in every SDK; a `<<` that is not a mapping or a list of mappings
  is an error.
- fasten-core: a catalog document that names a key twice in one mapping,
  such as a code declared twice, is refused with `FASTEN_ERR_BAD_JSON`
  naming the key and where it is, instead of keeping the last value.
  Python hands core its yaml with every repeat kept, so a codes file that
  declares a code twice fails to load.
- fasten-core: `fasten_register_codes_ex` registers and returns the codes as
  stored with a warning for each code whose `pii_in_detail` forces its
  retention class to `short`; `fasten_registry_pii_codes` lists the codes
  whose rows may carry personal data.
- fasten-core: a code's Meta field of the wrong type, or a required one
  missing, is refused with a message naming the code and the field, as
  `register: code "X": severity must be a string`.
- fasten-core: `fasten_row_build` without `meta` uses the registered Meta
  of `code`, and refuses a code not registered.

### Added: fasten-core queues addressed by id

- fasten-core: `fasten_queue_open`, `fasten_queue_open_pull`,
  `fasten_queue_submit`, `fasten_queue_next`, `fasten_queue_settle`,
  `fasten_queue_flush`, `fasten_queue_stats_json` and `fasten_queue_close`
  run the drainer as a queue named by a `uint64_t` id that is never reused.
  A queue never calls back into the host: sys events, stored rows and
  inserts wait until the host's pump thread takes them with
  `fasten_queue_next`. A call on a closed or unknown id fails with
  `FASTEN_ERR_DRAINER_STOPPED`, as does a call in a forked child on a queue
  its parent opened, so the child opens a queue of its own.
- fasten-core: a pull-mode queue drains into a store in the host language.
  The pump writes each row and settles its token, and fasten-core keeps the
  retry, backoff, dead-letter and drain events. A settle with SQLSTATE
  class 22, 23 or 54, a SQLite constraint or mismatch code, or
  `"rejected":true` dead-letters the row at once. A settle ignores keys it
  does not know, and one that cannot be read fails the insert so the row
  is retried, unless it is an object whose `rejected` is true, which
  dead-letters it. `fasten_queue_submit` with a NULL result pointer fails
  with `FASTEN_ERR_NULL_ARG`.
- fasten-core: a full pull-mode queue in `block` mode refuses a submit, as
  it does on the pump thread, until some thread has called
  `fasten_queue_next`, so a thread that submits and pumps cannot hang
  before its first `next`.
- fasten-core: a row submitted while a queue closes is stored inline, with
  `audit_drain_abandoned` then `audit_drain_stored_inline` or
  `audit_sync_fallback_failed`. `fasten_queue_close` returns by its
  deadline; a row the pump stores after that is reported with
  `audit_drain_recovered_at_stop`. Opening a queue with `replaces_id`
  retires the old one as re-installing a drainer does; a close meanwhile
  reports the rows the old queue loses too.
- fasten-core: `fasten_drainer_stats_json` and `fasten_queue_stats_json`
  report `lost_total` and `unstored_total`; queues add `events_dropped`, the
  sys events dropped once 10000 are waiting for the pump, which the
  `audit_queue_events_dropped` event also reports. Lines that name rows,
  errors and stored rows are dropped last, and the event names the rows of
  any it drops: stored rows in `stored_row_ids`, the others in `row_ids`,
  at most 100 of each, with `row_ids_omitted` and `stored_row_ids_omitted`
  counting the rest.
- fasten-core: a dead-lettered or lost row counts in `dead_lettered_total`
  or `lost_total`, and so `unstored_total`, before its event goes out, so a
  host that reads the stats on the event sees the row. `finished_total`
  counts the rows stored, dead-lettered or lost whose events have gone out,
  and a flush waits on it.
- fasten-core: `fasten_queue_next` returns `{"kind":"timeout"}` early when
  a row is stored, dead-lettered or lost, a flush returns drained, a close
  finishes, a replaced queue finishes retiring, or the host calls
  `fasten_queue_wake`, so a pump waits there with no timer of its own.
- Rust: `queue_stats()` also reports `lost_total` and `unstored_total`.

### Changed: the Rust SDK runs on fasten-core's redaction, catalog and queues

- Rust: the sys and api rings drop their oldest rows while they hold more
  than `FASTEN_RING_MAX_BYTES` of row JSON (64 MiB unset), as well as past
  2000 rows.
- Rust: `Request` carries `local_addr` (`with_local_addr`). A reader built
  with `Auth::None` writes a `reader_no_auth_exposed` warning to the sys
  stream and stderr the first time it serves a request whose `local_addr`
  is not loopback.
- Rust: `close()` returns false when a row is dead-lettered while it runs,
  by its queue or one a re-init still retires, as for a row lost at stop.
- Rust: a `detail` over `FASTEN_MAX_DETAIL_BYTES` (64 KiB by default)
  becomes the truncation marker, and a sys or api line over it keeps its
  envelope beside the marker.
- Rust: `Config::extra_redact_keys`, `redact_replacement` and
  `redact_numbers` left as `None` take `FASTEN_REDACT_KEYS`,
  `FASTEN_REDACT_REPLACEMENT` and `FASTEN_REDACT_NUMBERS` at `init`, as the
  other SDKs do; a variable set later changes nothing. `config_from_env`
  leaves them `None`, and `init` fails when one of those variables is not
  valid UTF-8.
- Rust: `register` and `codes::load` share fasten-core's registry. A code
  declared in two yaml files, or in a yaml file and a `register` call, is
  refused, and loading a file again replaces the codes it gave before.
- **Breaking:** Rust: `codes::load` and `codes::reload` refuse a codes
  file that names a key twice in one mapping, such as a code declared twice
  or two `<<` merge keys, with `Error::YamlInvalid` naming the file.
- Rust: queue events (`audit_drain_*`) carry `service_id`, are redacted
  and reach the sys stream as the SDK's own events do. A queue a re-init
  still retires writes them to the streams that re-init opened.
- Rust: `queue_events_dropped()` returns the sys events the queue dropped
  once 10000 were waiting, and `/audit/doctor` reports them as the queue's
  `events_dropped`.
- Rust: `/audit/doctor` reports `degraded` once a queue reports a row lost
  or dead-lettered, also while a retiring queue still waits on its store.
  Rows lost by a queue of another store leave the current one undegraded,
  though `close` returns false for them.
- Rust: `init` on a running engine returns without waiting for the old
  queue; fasten-core flushes and closes it in the background, and `flush`
  and `close` wait for it.
- Rust: a store that panics on an inline insert while the queue closes
  costs that row, reported with `audit_sync_fallback_failed` and
  `error_type` `"panic"`, and `submit` returns.
- Rust: `init` returns `Error::Io`, with the last init's queue and stores
  as they were, when the queue's pump thread cannot start.
- **Breaking:** Rust: `seal_row` is removed. A custom `AuditStore` gets
  rows fasten-core seals: `allocate_and_insert_originated` takes a
  `&Sealer` bound to the row, and the store stores what
  `seal.seal(prev_hash, seq)` returns. `SqliteStore` and `PostgresStore`
  keep a one-argument `allocate_and_insert_originated`.
- **Breaking:** Rust: `verify_chain` reports a node with rows but no
  sealed row as a break, and `/audit/doctor` reports `chain.verified` as
  `false` and `breaks` as 1 when the sample holds no sealed row (`null` for
  no rows). Rows a store wrote unsealed do not verify.
- Rust: when fasten-core fails to hand the queue's pump an item, the pump
  keeps taking while the queue is open, trying again after 100 ms, and
  writes fasten-core's error code to stderr at most once every 10 seconds,
  so the queue's events still reach the sys stream.
- **Breaking:** Rust: `SqliteStreamStore::open` and `open_with`,
  `PostgresStreamStore::new` and `stream_store_from_dsn` take the
  `StreamKind` the store holds, `Api` or `Sys`, after the table. A sys table
  has no `method`, `path` or `status` columns, and a read filtering on one
  fails.
- **Breaking:** Rust: `StreamFilter` has `tenant_id`, which a
  `StreamStore` of your own must match. A reader with a tenant scope filters
  api and sys reads on it before the limit, so another tenant's newer rows
  do not crowd out the caller's, and `/correlate` totals count the
  caller's rows. Under a scope, `/correlate` totals come from the ring and
  fasten's own stores only: with a `StreamStore` of your own, the api and
  sys totals and their `truncated` are null.
- Rust: under a tenant scope the reader takes audit counts from fasten's
  own stores only: with an `AuditStore` of your own, the scoped `/audit`
  `total`, the `/correlate` audit total and its `truncated`, and the
  `/audit/doctor` store `rows` are null. The scoped `/audit` `next_after`
  pages on past a page that holds none of the caller's rows.
- **Breaking:** Rust: opening a table created before `tenant_id` for writing
  adds the column, empty, and a tenant-scoped query or count of the table
  fails with `Error::TenantUpgradePending`, naming the table, until
  `fasten::upgrade_tenant_column(dsn, table, stream)` has run on it. To upgrade: first upgrade every writer of
  the table, then run it once; on a connection of its own it fills the
  column from each payload, builds the index and returns a `TenantUpgrade`
  with the rows filled, the rows skipped (left without a tenant) and whether
  it built the index. Running it again is safe. Under a tenant scope the
  reader answers that error on `/api`, `/sys` and `/correlate` with a 503
  whose body carries its message (it names only the table), logged as a
  `reader_tenant_upgrade_pending` sys line; any other store error stays a
  500 with a fixed body.

### Changed: Swift redaction, codes and queue run in fasten-core

- Swift: `close(timeout:)` returns false when a row is dead-lettered while
  it runs, as for a row lost at stop.
- Swift: `audit_sync_fallback_failed` for a row stored inline after close
  carries `error_type`, the error's type, and the store's message goes to
  stderr redacted, as for a queued insert.
- Swift: `Fasten.envRedactKeys()`, `envRedactReplacement()` and
  `envRedactNumbers()` return fasten-core's reading of the environment.
  When fasten-core refuses those settings (a value that is not UTF-8),
  they return the defaults and write the reason to stderr, and
  `Fasten.configure` throws `FastenError` with nothing changed.
- Swift: `Meta.retentionClass` holds the class it is given.
  `Fasten.register` makes a `piiInDetail` code short retention and writes
  fasten-core's warning to stderr when another class was given.
- Swift: `Fasten.piiCodes()` lists every code fasten-core holds whose detail
  may carry personal data.
- Swift: the queue's sys events are written on its pump thread, so a store
  that hangs holds none of them up. `flush` and `close` write the events
  they waited for, and the rows' sealed lines, within their timeout;
  `flush` returns false when one is still being written.
- Swift: drain events name the store error's type, such as `FastenError`,
  `RowRejectedError` or `CoreError`, in `error`, `last_error` and
  `error_type`.
- Swift: each failed insert writes the store's error, its type and
  message, redacted, to stderr as `fasten: audit row <id> not stored:
  ...`.
- Swift: re-running `configure` returns without waiting for the old queue,
  which drains into its store in the background; `flush` and `close` wait
  for it. A re-run that drops the queue (the raise strategy or no store)
  flushes and closes the old one, reports each row it could not store
  with `audit_drain_lost_at_stop`, and logs `audit_drain_install_incomplete`
  when the flush timed out or a row was not stored.
- Swift: an emit from the output on the queue's pump thread while the queue
  is full is stored inline, after `audit_drain_abandoned` with reason
  `queue_full_on_pump_thread`.
- Swift: `Fasten.flush` returns false, with the redacted reason on stderr,
  when fasten-core fails the flush.
- Swift: `Fasten.configure` throws `FastenError`, with nothing changed,
  when fasten-core cannot open the queue.
- Swift: when fasten-core fails to hand the queue's pump an item, the pump
  keeps taking while the queue is open, trying again after 100 ms, and
  writes the redacted reason to stderr at most once every 10 seconds, so
  the rows behind it are still stored and `flush` waits for them; `flush`
  and `close` still return by their timeout.
- Swift: the queue's pump waits in fasten-core until it has work, instead
  of waking every 50 ms.
- Swift: a custom `AuditStore` seals its rows. The engine writes every row
  through `allocateAndInsertOriginated(_:seal:)`, whose default calls
  `insert`; its `Sealer`, bound to the row the engine built, seals that row
  in fasten-core, so a change the store makes to the row is not sealed.
- Swift: `Meta` has `highVolume` and `declaredUnused`, the catalog's
  flags, as in the other SDKs.

### Changed: JS redaction, catalog and audit queue run in fasten-core

- JS: the sys and api rings drop their oldest rows while they hold more
  than `FASTEN_RING_MAX_BYTES` of row JSON (64 MiB unset), as well as past
  2000 rows.
- JS: a reader built with `auth: "none"` writes a `reader_no_auth_exposed`
  warning to the sys stream and stderr the first time it serves a request
  on a non-loopback address.
- JS: `close()` resolves false when a row is dead-lettered while it runs,
  as for a row lost at stop.
- JS: a failed store insert in queue mode writes `fasten: audit row <id>
  not stored: <error>` to stderr, redacted; its events name only the
  error's type.
- JS: in queue mode, rows are queued, retried and dead-lettered by a
  fasten-core queue on its own thread, as in the other SDKs. The store's
  `insert()`, a store of your own included, runs on the JS thread.
- JS: `extraRedactKeys: []` reads `FASTEN_REDACT_KEYS` as leaving it out
  does, and each key is trimmed, empty ones dropped, as in the other SDKs.
- JS: a log line, api row or sys row with a field JSON cannot write (a
  cycle) keeps its other fields, with that field as the unredactable
  marker.
- JS: `register()` and `codes.load()` refuse with fasten-core's messages,
  always as `AuditCatalogError`; a yaml file's read `<file>: register: code
  "X": ...` or `<file>:X: ...`. The pii retention warning reads `fasten:
  code X has pii_in_detail=True; retention_class forced to SHORT (was
  LONG).`, as in the other SDKs.
- JS: `codes.load()` refuses a code another loaded file declares, and
  loading a file again drops the codes it no longer has.
- JS: in a yaml file, a `detail_passthrough_keys` that is null or left
  empty takes the default, as any null field, entry or `codes` does.
- JS: `audit_queue_high_water`, `audit_queue_near_full` and
  `audit_drain_abandoned` are logged just after the `emit()` that caused
  them returns. A row `emit()` hands a closing queue is stored at once,
  with `audit_drain_stored_inline` or `audit_sync_fallback_failed`.
- JS: `queueStats()` adds `lost_total`, `unstored_total` and
  `events_dropped`.
- JS: `FASTEN_MAX_DETAIL_BYTES` is read from `process.env` at `init()`, as
  the `FASTEN_REDACT_*` settings are, so a worker thread's own value sets
  its cap; a value set later takes effect at the next `init()`.
- JS: the undocumented `registry()` export is removed; use `metaOf()`,
  `dump()` and `piiCodes()`.
- JS: when fasten-core fails to hand the queue's pump an item, the pump
  writes the redacted reason to stderr, at most once every 10 seconds, and
  tries again after 100 ms while the queue is open, and `flush` and `close` still
  resolve by their timeout. An insert it cannot read is dead-lettered.
- JS: the queue's pump waits in fasten-core until it has work, instead of
  waking every 20 ms while rows are in flight.
- **Breaking:** JS: `seal`, `canonicalJSON` and `detailCommitment` are
  removed; fasten-core hashes and seals every row. A store of your own gets
  rows fasten-core seals: the engine calls `insert(row, seal)`, and the
  store stores what `seal(prevHash, monotonicSeq)` returns.
- **Breaking:** JS: `verifyChain` reports a node with rows but no sealed
  row as a break, unless `partial` is set, and `/audit/doctor` reports
  `chain.verified` as `false` and `breaks` as 1 when the sample holds no
  sealed row (`null` for no rows). Rows a store wrote unsealed do not
  verify.
- **Breaking:** JS: `SqliteStreamStore` and `PostgresStreamStore` take
  `stream`, `'api'` or `'sys'`, in their options. A sys table has no
  `method`, `path` or `status` columns, and a sys store query or count
  filtering on one rejects.
- **Breaking:** JS: a reader with a tenant scope filters api and sys reads
  on the `tenant_id` column before the limit, so another tenant's newer
  rows do not crowd out the caller's, and `/correlate` totals count the
  caller's rows. `StreamFilter` has `tenantId`, which a stream store of
  your own must match. Under a scope, `/correlate` totals come from the
  ring and fasten's own stores only: with a stream store of your own, or
  one whose `countMatching` you override, the api and sys totals and their
  `truncated` are null.
- JS: under a tenant scope the reader takes audit counts from fasten's own
  stores only: with an audit store of your own, or one whose `count` you
  override, the scoped `/audit` `total`, the `/correlate` audit total and
  its `truncated`, and the `/audit/doctor` store `rows` are null. The
  scoped `/audit` `next_after` pages on past a page that holds none of the
  caller's rows.
- **Breaking:** JS: opening a table created before `tenant_id` for writing
  adds the column, empty, and a tenant-scoped query or count of the table
  rejects with `TenantUpgradePendingError` (its `table` names the table)
  until `upgradeTenantColumn({ dsn, table, stream })` has run on it. To upgrade: first upgrade every writer of
  the table, then call it once; on a connection of its own it fills the
  column from each payload, builds the index and resolves to `{ filled,
  skipped, indexBuilt }`, `skipped` being the rows left without a tenant.
  Running it again is safe. Under a tenant scope the reader answers that
  error on `/api`, `/sys` and `/correlate` with a 503 whose body carries its
  message (it names only the table), logged as a
  `reader_tenant_upgrade_pending` sys line; any other store error stays a
  500 with a fixed body.

### Changed: Go redaction, catalog and queue run in fasten-core

- Go: the sys and api rings drop their oldest rows while they hold more
  than `FASTEN_RING_MAX_BYTES` of row JSON (64 MiB unset), as well as past
  their row count.
- Go: a reader built `WithoutAuth()` writes a `reader_no_auth_exposed`
  warning to the sys stream and stderr the first time it serves a request
  on a non-loopback address.
- Go: `Close` returns false when a queue a re-init still retires
  dead-letters a row while it runs.
- Go: `Register`, `Load` and `Reload` hand codes to fasten-core, which
  applies the defaults and checks for every SDK. A code declared in two
  catalog files, or in a file and a `Register` call, is refused by `Load`
  as well as `Reload`. Errors are fasten-core's and name the file, code and
  field, as `fleet.codes.yaml:FLEET_X: high_volume must be a bool`.
- Go: a catalog file's null field loads as absent. An empty `severity`,
  `retention_class` or `domain`, or a field of the wrong type such as
  `category: 2024`, is refused, and an empty `emitter` stays empty instead
  of taking the file's.
- Go: `Register`, `Load` and `Reload` write a warning to stderr for each
  code whose `PiiInDetail` forces its retention class to short.
- Go: the size cap is fasten-core's, `MaxDetailBytesDefault` (64 KiB)
  unless `FASTEN_MAX_DETAIL_BYTES` sets it, which may have surrounding
  whitespace and a leading `+`.
- Go: `Init` fails when `FASTEN_REDACT_KEYS` or `FASTEN_REDACT_REPLACEMENT`
  is not valid UTF-8, and `RedactDetail` before `Init` applies the
  `FASTEN_REDACT_*` variables.
- Go: queue mode runs on a fasten-core queue. Over `SQLiteStore` and
  `PostgresStore` fasten-core writes the rows itself; any other store is
  written by a goroutine that pumps the queue, and a store that panics
  fails that insert. Drain events over the first two carry fasten-core's
  error kind, as `Sqlite`, `Postgres` or `StoreClosed`. Over any other
  store they carry `Store` or `RowRejected`, and the
  `audit_sync_fallback_failed` of a row stored inline carries the store
  error's Go type, as `*errors.errorString`.
- Go: `Close` gives each queued row one more attempt and reports a row
  that fails it lost; the row is not tried again after the queue stops.
  `Close` returns within its timeout; a sealed line the output has not
  taken by then is written after.
- Go: a re-`Init` returns without waiting for the old queue, which
  fasten-core flushes for up to 5 s and closes within 2 s; `Flush` and
  `Close` wait for it, and for any queue it was still retiring. After
  those 7 s the old queue's context is cancelled, so an insert blocked in
  a store that heeds it returns.
- Go: `Flush` returns once the events of the rows it drained, and their
  sealed lines, are written.
- Go: `Flush` is false when fasten-core's flush of the queue fails, and
  writes fasten-core's error code to stderr.
- Go: the queue's pump keeps taking after a failed take while the queue is
  open, trying again after 100 ms, and writes fasten-core's error code to
  stderr at most once every 10 seconds, so the rows behind it are still
  stored and `Flush` waits for them.
- Go: `Config.Output` may emit audit rows: in queue mode a row's sealed
  line is written once its insert is settled, so an emit from it never
  waits on its own row's slot.
- Go: `QueueStats` adds `LostTotal`, `UnstoredTotal` and `EventsDropped`.
- Go: the queue's pump waits in fasten-core until it has work, instead of
  waking every 50 ms while rows are in flight, and logs a replaced queue's
  `audit_drain_install_incomplete` as soon as it is sent.
- **Breaking:** Go: `Seal` is removed. A store of your own gets rows
  fasten-core seals: `AllocateAndInsertOriginated(ctx, row, seal Sealer)`
  is handed a `Sealer` bound to the row, and the store stores what
  `seal(prevHash, seq)` returns. `SQLiteStore` and `PostgresStore` take the
  argument and do not call it, so pass nil. To migrate, add the `seal
  Sealer` parameter and store what it returns: `Init` refuses a store whose
  `AllocateAndInsertOriginated` still takes `(ctx, Row)`.
- Go: `VerifyResult` has `SealedRows`, the rows the walk checked.
- **Breaking:** Go: `VerifyChain` reports a node with rows but no sealed
  row as a break, unless `CheckpointOptions.Partial` is set, so
  `/audit/doctor` reports `verified: false` for a sample with no sealed
  row. Rows a store wrote unsealed do not verify.
- **Breaking:** Go: `NewStreamStore`, `OpenStreamStore` and
  `NewPostgresStreamStore` take the `Stream` the store holds, `StreamAPI` or
  `StreamSys`, after the table name. A sys table has no `method`, `path` or
  `status` columns, and a query or count filtering on one, or on any key
  that is not a column of the store's stream, returns an error.
- **Breaking:** Go: a reader with a tenant scope filters api and sys reads
  on the `tenant_id` column before the limit, so another tenant's newer
  rows do not crowd out the caller's, and `/correlate` totals count the
  caller's rows. `StreamQuery` has `TenantID`, which the reader passes to
  a `StreamRepository` as the `tenant_id` key; a repository of your own
  must match it. Under a scope, `/correlate` totals come from the ring
  and fasten's own stores only: with a repository of your own, the api and
  sys totals and their `truncated` are null.
- Go: a reader with a tenant scope returns only the caller's audit rows,
  even from an `AuditRepository` of your own that ignores `TenantID`, and
  takes audit counts from fasten's own stores only: with a repository of
  your own, the scoped `/audit` `total`, the `/correlate` audit total and
  its `truncated`, and the `/audit/doctor` store `rows` are null. The
  scoped `/audit` `next_after` pages on past a page that holds none of the
  caller's rows.
- **Breaking:** Go: opening a table created before `tenant_id` for writing
  adds the column, empty, and a tenant-scoped query or count of the table
  returns a `*TenantUpgradePendingError` naming the table until
  `fasten.UpgradeTenantColumn(dsn, table, stream)` has run on it. To
  upgrade: first upgrade every writer of the table, then call it once; on a
  connection of its own it fills the column from each payload, builds the
  index and returns a `TenantUpgrade` with the rows filled, the rows skipped
  (left without a tenant) and whether it built the index. Running it again
  is safe. Under a tenant scope the reader answers that error on `/api`,
  `/sys` and `/correlate` with a 503 whose body carries its message (it
  names only the table), logged as a `reader_tenant_upgrade_pending` sys
  line; any other store error stays a 500 with a fixed body.
- Go: `Meta` has `DeclaredUnused`, the catalog's `declared_unused`, as
  in the other SDKs.

### Changed: Python's redaction, code catalog and audit queue run in fasten-core

- Python: the sys and api rings drop their oldest rows while they hold
  more than `FASTEN_RING_MAX_BYTES` of row JSON (64 MiB unset), as well as
  past 2000 rows. `RingBuffer` takes `max_bytes`.
- Python: a router mounted with `dependencies=[]` writes a
  `reader_no_auth_exposed` warning to the sys stream and stderr the first
  time it serves a request on a non-loopback address.
- Python: `FASTEN_REDACT_KEYS`, `FASTEN_REDACT_REPLACEMENT`,
  `FASTEN_REDACT_NUMBERS` and `FASTEN_MAX_DETAIL_BYTES` are read by
  fasten-core. A `Redactor` built without `extra_keys`, `replacement` or
  `check_numbers` takes that setting from `FASTEN_REDACT_KEYS`,
  `FASTEN_REDACT_REPLACEMENT` or `FASTEN_REDACT_NUMBERS`, and its
  `with_extra_keys` copy keeps the keys from `FASTEN_REDACT_KEYS`. A
  `FASTEN_MAX_DETAIL_BYTES` from 2^63 to 2^64 - 1 is the cap.
- Python: `init` raises `RuntimeError: redact config: FASTEN_REDACT_KEYS is
  not valid UTF-8` (or `FASTEN_REDACT_REPLACEMENT`) when that variable is
  not valid UTF-8.
- Python: a sys or api line that cannot be redacted keeps its envelope
  beside the unredactable marker, as a line over the size cap does.
- Python: `fasten.codes.register()` names a field of the wrong type as
  `register: code "X": <field> must be ...`, and refuses a code a catalog
  file holds with `register: duplicate code "X" (already loaded from
  <file>)`.
- Python: a catalog file whose top-level `emitter` is not a string is
  refused, and an empty `emitter:` is `""`. A null field, entry or `codes`
  takes the defaults as if absent, so a null `detail_passthrough_keys` is
  no passthrough keys.
- Python: the audit queue is a fasten-core queue in pull mode. Rows are
  stored on a `fasten-queue` thread, and the sys events of a failed insert
  carry the exception's class name as the error.
- Python: at stop each row still queued gets one more try, and a row that
  try does not store is reported with `audit_drain_lost_at_stop`.
- Python: `audit_drain_install_incomplete` comes from the queue that
  replaced the old one, with its config, and can follow `init()`.
- Python: a row emitted after its queue has closed is stored inline with no
  `audit_drain_abandoned` event; a failed flush is logged to the `fasten`
  logger.
- Python: `fasten.queue_stats()` also reports `lost_total`,
  `unstored_total` and `events_dropped`.
- Python: an emit from the `output` function on the `fasten-queue` thread
  while the queue is full is stored inline rather than queued.
- Python: `fasten.transport.stdout.redact_keeping_envelope` is removed;
  sys and api lines keep their envelope through fasten-core. `describe_error`
  is in `fasten.errors`, also importable from `fasten.redact`.
- Python: when fasten-core fails to hand the `fasten-queue` thread an
  item, the thread keeps taking while the queue is open, trying again
  after 100 ms, and logs the redacted reason to the `fasten` logger at
  most once every 10 seconds, so the rows behind it are still stored and
  `flush()` waits for them.
- Python: the `fasten-queue` thread waits in fasten-core until it has
  work, instead of waking at least once a second.
- **Breaking:** Python: a codes file that declares a code twice fails to
  load.
- **Breaking:** Python: `StreamStore`, `PostgresStreamStore` and
  `PostgresStreamStore.from_dsn` take the `stream` the store holds, `"api"`
  or `"sys"`, after the table. A sys table has no `method`, `path` or
  `status` columns, and a sys store query or count filtering on one raises.
- **Breaking:** Python: a reader with a tenant scope filters api and sys
  reads on the `tenant_id` column before the limit, so another tenant's
  newer rows do not crowd out the caller's, and `/correlate` totals count
  the caller's rows. Stream store and ring queries and counts take
  `tenant_id`, which a stream store of your own must match. It is passed
  only under a tenant scope, so a store whose query and count do not take
  it keeps serving an app without one. Under a scope, `/correlate` totals
  come from the ring and fasten's own stores only: with a store of your
  own, or one whose `count_matching` you override, the api and sys totals
  and their `truncated` are null.
- Python: a router with a tenant scope returns only the caller's audit
  rows, even from an audit store of your own that ignores `tenant_id`, and
  takes audit counts from fasten's own stores only: with a store of your
  own, or one whose `count` you override, the scoped `/audit` `total`, the
  `/correlate` audit total and its `truncated`, and the `/audit/doctor`
  store `rows` are null. The scoped `/audit` `next_after` pages on past a
  page that holds none of the caller's rows.
- **Breaking:** Python: opening a table created before `tenant_id` for
  writing adds the column, empty, and a tenant-scoped query or count of the
  table raises `fasten.store.TenantUpgradePendingError` (a `RuntimeError`
  whose `table` names the table) until the table is upgraded. To
  upgrade: first upgrade every writer of the table, then run `fasten
  upgrade-tenant-column --stream api` (and `sys`; the DSN comes from
  `--dsn`, `FASTEN_API_DSN` or `FASTEN_SYSLOG_DSN`, the table from its
  `?table=`, else `api_log` or `syslog`), or call
  `fasten.upgrade_tenant_column(dsn, table, stream)`. On a connection of its
  own it fills the column from each payload, builds the index and reports
  the rows filled, the rows skipped (left without a tenant) and whether it
  built the index. Running it again is safe. Under a tenant scope the reader
  answers that error on `/api`, `/sys` and `/correlate` with a 503 whose
  body carries its message (it names only the table), logged as a
  `reader_tenant_upgrade_pending` sys line; any other store error stays a
  500 with a fixed body.

### Added: an option to send fasten's output lines somewhere other than stdout

- All SDKs: a new option takes a function that receives each NDJSON line
  fasten would write to stdout (audit rows and the sys and api lines written
  through fasten), one JSON object per call without a newline. Without it,
  lines go to stdout as before. If the function throws (or panics, in Go
  and Rust, or returns a promise that rejects, in JS), only that line is
  lost; the row is still stored. In Rust and Swift the function must not
  emit audit rows: a sealed line is written on a background writer, and
  once the queue is full an emit there waits for that same writer. Go
  writes a row's sealed line once its insert is settled, so its function
  may emit; in Python an emit from it on the queue's thread while the queue
  is full is stored inline.
- Python `fasten.init(output=...)`, Go `Config.Output`, JS
  `init({ output })`, Rust `Config::output`, C++ `Config::output`, Swift
  `Fasten.configure(output:)`. SDK self-reports stay on stderr, except in
  Swift, which writes its own events to stdout and so to the function.
- Rust: a closed stdout no longer panics the caller on a sys line; the line
  is dropped and stderr says so once.

### Fixed: Go opens audit tables another SDK created

- Go: opening an audit table the Python SDK created no longer fails on a
  unique index when the table holds more than one row without a chain
  position. Go's unique constraint on `(source_node_id, monotonic_seq)` is
  now part of a table it creates, and an existing table's indexes are left
  as they are. A table with no usable index on those columns (none, or only
  a partial, BRIN or INCLUDE one) gets a plain btree index, named to fit
  PostgreSQL's 63-byte limit; if an unrelated index already holds that
  name, opening the table fails and says so.
- Go: PostgreSQL tables with an upper-case name, in a named schema, or in
  the first schema of a non-default `search_path` now open. Before, the
  first open failed with "column already exists".
- Go: a Postgres audit table whose `timestamp` and `shipped_at` columns are
  text, as every SDK creates them, keeps those columns, and Go reads and
  writes them in the same form the other SDKs use.
- Go: a timestamp outside the years 1 to 9999 is refused when it would be
  written as text (SQLite, or a PostgreSQL text column): it has no
  canonical text form, and once stored, every later read of the table
  would fail on it. The queue drops such a row at once instead of retrying.
- Go, upgrading: a Python table written before the canonical timestamp
  form may hold timestamps such as `2026-08-21T10:00:00.500+00:00`. Go used
  to convert those columns and could read them; it now reads text
  timestamps only in the canonical form and fails on such rows. Rewrite
  them once before upgrading. Chain hashes are unchanged, since the chain
  hashes the canonical form of the stored time:

  ```sql
  UPDATE audit_log SET timestamp = to_char(timestamp::timestamptz AT TIME ZONE 'UTC',
    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
  WHERE timestamp !~ '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$';
  UPDATE audit_log SET shipped_at = to_char(shipped_at::timestamptz AT TIME ZONE 'UTC',
    'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
  WHERE shipped_at IS NOT NULL
    AND shipped_at !~ '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$';
  ```

### Fixed: Python catalog reads during a reload

- Python: an `emit` that runs while `fasten.codes.reload()` swaps the yaml
  catalog no longer sees a registered code as unknown, and a code passed to
  `register()` during a reload is no longer dropped, and `dump()` no longer
  fails with "dictionary changed size during iteration". A process forked
  while another thread was reading or changing the catalog no longer hangs
  on its first `emit`.
- Python: `load()` and `reload()` take turns. A `reload()` from a signal
  handler that lands during one runs once it finishes, rather than hanging.
- Python and Go: `register()` and `Register` refuse a code already loaded
  from a catalog file, as JS and Rust do, and as `load()` refuses a
  registered code. Before, the call succeeded and a later reload dropped
  the code it added.

### Fixed: log lines over the size cap keep their envelope (Python, Go, JS, Swift)

- A sys or api line whose fields are over the 64 KiB cap
  (`FASTEN_MAX_DETAIL_BYTES`) keeps its envelope beside the truncation
  marker, in the line, the ring and the store, instead of the marker alone:
  `timestamp`, `level`, `event`, `service_id`, `node_id`, `request_id` and
  `logger` on sys lines, and `timestamp`, `method`, `path`, `status`,
  `duration_ms` and `request_id` on api lines. Each is still redacted. A
  text value is cut to 256 code points, a value that is not text, a number,
  a boolean or null is left out, and an event over the cap on its own
  becomes `"<truncated>"`.
- Python: lines from the `logging` bridge keep their envelope and their
  `request_id` too. Go: its own sys lines and the rows pushed with
  `PushSyslog` and `PushAPI`. JS: the rows pushed with `pushSyslog`,
  `writeApi` and `pushApi`, as its sys lines already did. Swift: its sys
  lines keep `logger` too, and a line whose event alone is over the cap
  keeps the rest of its envelope.

### Fixed: Swift ids and stdout lines match the other SDKs

- Swift: audit row ids are `evt-` plus 20 hex characters, as the row schema
  requires. They had 16, so Swift rows failed schema validation.
- Swift: stdout lines carry `shape` (`audit` or `sys`), and log lines always
  carry `request_id`, null when none is set.
- Swift: a line that cannot be written to stdout, such as an audit row with
  a NaN in its detail, is reported on stderr instead of dropped without a
  word. A log field that is not a JSON value no longer crashes the process
  on Apple platforms.
- Swift: a log line whose fields are over the 64 KiB cap keeps its
  `timestamp`, `level`, `event` and `request_id` beside the truncation
  marker, instead of going out with only `shape`.

### Changed: Swift `Fasten.mintID()` returns a request id

- Swift: `Fasten.mintID()` returns a 12-character hex request id, the same
  form the other SDKs mint. It returned an `evt-` row id before, so code
  that stored or matched that form needs updating.

### Added: `fasten verify`, a command that checks an audit table's chain

- Python CLI: `fasten verify --dsn <dsn>` reads an audit table read-only and
  verifies each node's chain, printing rows, sealed rows and the first break
  per node, never a bare "ok". It exits `0` when every node is clean with
  sealed rows, `1` on a break (a node with rows but none sealed is one),
  and `2` when the table, or a node in it, could not be verified (an
  unreachable store, a missing table, no rows, a node with unsealed rows
  the chain does not cover, a chain that does not start at genesis without `--purged-at`
  or, with `--checkpoints`, a node no checkpoint covers). The report gives
  each node's first seq, and escapes control characters in stored names.
- `--checkpoints FILE` also catches a cut-off tail or a chain re-sealed
  from scratch. `--purged-at TIME` accepts a chain that starts after
  genesis and leaves out a checkpoint taken before the latest purge only
  when its seq is below the node's first row, so it cannot hide a cut-off
  tail; the one right below that row must still be what the row links to.
  A node whose rows were all purged is listed as purged, and one whose
  chain restarted after the purge is unverified if an older checkpoint
  does not match. `--node` checks one node and `--json` prints the report as
  JSON. It works on tables any SDK wrote, needs only read access, and
  contacts nothing but the database. For PostgreSQL, the password goes in
  the DSN: the connection is made by fasten-core, not libpq.

### Changed: verifying a large chain no longer holds it in memory

- Python: `fasten verify` reads each node's chain from the store a page at
  a time, and `verify_chain` hands each node to fasten-core in pages, so
  memory no longer grows with the chain. Verifying 100k rows on one node
  peaked at about 1.1 GB and now peaks at about 30 MB. A node's pages are
  read from one snapshot, so a write made while it runs does not show in a
  later page.
- fasten-core: `fasten_store_verify_node` verifies one node's chain from a
  store in pages and gives the result one `fasten_chain_verify` call gives
  for all its rows, along with the node's first sealed row and how many
  seqs below it hold only unsealed rows. `fasten_chain_verifier_new`,
  `_feed`, `_finish` and `_free` do the same for rows the caller holds.
  `fasten_store_chain_nodes` lists a table's nodes, and the query and
  chain-rows filters take `seq_above` and `seq_through`.

### Added: sealing and verifying the chain over the fasten-core C ABI

- fasten-core: `fasten_chain_seal` seals a row and `fasten_chain_verify`
  verifies rows and checkpoints, returning `sealed_rows` with the verdict so
  a chain with nothing sealed is not read as verified. The header lists the
  older encodings verify accepts.
- **Breaking:** fasten-core: `fasten_chain_verify`,
  `fasten_store_verify_node` and the chain verifier report a node with rows
  but no sealed row as a break at its lowest seq, with the reason
  `node '<id>': no sealed row, so the chain covers none of its rows`, so
  rows planted with an empty hash under a node of their own do not verify. A partial verify and an ingested batch skip
  that check, since their rows may all sit below the node's first sealed
  row. `fasten verify` exits 1 for such a node, so a table filled by a store
  that does not seal, or a stream kept only on stdout, does not verify.
- fasten-core: the store's sealed-row methods are exported:
  `fasten_store_insert_sealed`, `fasten_store_insert_replicated`,
  `fasten_store_ingest_replicated`, `fasten_store_chain_rows`,
  `fasten_store_chain_tips` and `fasten_store_list_unshipped_sealed`.
- Rows cross these functions as JSON with every `detail` number token kept
  as hashed, so `75.0` stays `75.0` and long integers keep every digit.
- fasten-core: `fasten_store_ingest_replicated` reports a row it cannot read
  (a field of the wrong type, say) as a break at that row's seq, storing the
  rows below it, as Python's ingest does. A row whose `monotonic_seq` cannot
  be read still refuses the batch.
- fasten-core: a store that refuses a row itself, for example a different
  row under a stored id, returns the new `FASTEN_ERR_ROW_REJECTED` (11)
  instead of `FASTEN_ERR_BACKEND`, and so does a callback store when the
  callback returns `FASTEN_INSERT_REJECTED`. A caller can stop retrying it.
  Some permanent failures still return `FASTEN_ERR_BACKEND`; the header
  lists them.
- fasten-core: sealing a row that carries its own `detail_salt` requires 64
  lowercase hex digits (32 bytes, as every SDK draws them). Any other salt
  is refused rather than kept. An empty `prev_hash` is refused too: a row
  read back with one links to "genesis", so it could never verify.
- fasten-core: `fasten_store_insert_returning` inserts a row and returns
  it as stored, with the seq and hash the store gave it; for an id already
  stored it returns that stored row, its detail null once redacted. A
  different row already stored under the id is an error instead of being
  ignored. `fasten_store_insert` is unchanged.
- fasten-core, Rust and JS: ingesting a replicated batch treats a row it
  cannot read as a break at that row's seq and stores the rows before it,
  instead of refusing the whole batch. That covers a field of the wrong
  type (a numeric `actor`, say), a `pii_in_detail` other than a boolean, 0
  or 1, and a `timestamp` or `shipped_at` that is not RFC 3339. A row whose
  `monotonic_seq` cannot be read as an unsigned integer still refuses the
  batch.

### Changed: Python seals and verifies the chain in fasten-core

- Python: `seal` and `verify_chain` call fasten-core instead of hashing in
  Python, so they give the same result as every other SDK. Hashes are
  unchanged, and rows Python sealed before still verify, except one sealed
  with an empty `prev_hash` or `wire_version`, which fasten-core reads as
  "genesis" and "1".
- Python: `ChainVerifyResult` has `sealed_rows`, the number of rows with a
  hash, and `first_break_node`, the node the first break is on. A node with
  rows but none sealed is a break, unless `partial=True`.
- Python: `verify_chain` raises `ChainInputError`, a `ValueError`, for a
  row fasten-core cannot take as it is: a field of the wrong type, a
  negative `monotonic_seq`, a `detail_salt` that is not 64 lowercase hex
  digits, or `detail` nested past the limit. The `seal` a store of your own
  is handed raises it too. `ingest_replicated` reports such a row as a break at its seq,
  storing the rows before it, and the queue mode drainer drops it at once
  instead of retrying it.
- **Breaking:** Python: `emit` raises `TypeError` when `target`, `actor`,
  `actor_kind` or `method` is not a string or a `uuid.UUID` (taken as its
  text), as JS does for `target`, in every mode and before anything is
  written. Before, such a value was stored as given: on SQLite an integer
  then read back as a hash mismatch.
- Python: `/audit/doctor` reports `chain.verified` as `false` and `breaks`
  as 1 when no row in the sample is sealed, as every SDK does, and both as
  `null` when the sample is empty. The chain block has `sealed_rows`, the
  number checked, and keeps `chain_unavailable` once the check has run.
- **Breaking:** Python: a node with rows but none sealed does not verify, so
  `/audit/doctor` reports `verified: false`, `fasten verify` exits 1, and
  stdout-only streams and stores that do not seal do not verify.
- **Breaking:** Python: `fasten.seal` (`fasten.chain.seal`) is removed. A
  store of your own gets rows fasten-core seals: the engine calls
  `allocate_and_insert_originated(row, seal)`, and the store stores what
  `seal(prev_hash, monotonic_seq)` returns.
- Python: `verify_chain` checks one node at a time, so it holds one node's
  rows as JSON rather than the whole list.

### Removed: `fasten.chain.detail_commitment`

- Python: `fasten.chain.detail_commitment` is gone. fasten-core computes the
  detail commitment when it seals a row; read it from the sealed row's
  `detail_commitment`.

### Added: opening an audit table read-only in fasten-core

- fasten-core: `fasten_store_connect_readonly` opens an existing table without
  creating or altering anything, and every write through it fails, so a
  verifier or an auditor can run with read-only credentials. A missing file
  or table is an error rather than a new empty table, and so is a table
  without the audit columns or, on PostgreSQL, one the role may not read,
  including one with an audit column the role may not read. On PostgreSQL
  the table is found along the `search_path`.
- fasten-core: on SQLite, a database a crashed writer left with a hot
  journal is an error until a read-write open recovers it. For read-only
  media or a snapshot no writer will touch, open
  `file:<path>?immutable=1`, which reads without locks; never on a
  database a writer may open.
- fasten-core: opened read-only, a table another SDK created reads as it
  is: a column fasten-core would add, such as `wire_version` and
  `pii_in_detail` on a Python table, reads as its default.
- fasten-core: a TIMESTAMPTZ `timestamp` or `shipped_at`, as in the Go
  SDK's PostgreSQL tables, reads in the canonical form Go hashed. On such a
  table `since`/`until` filters, the purge cutoff and the redaction cutoff
  compare it as a UTC time, whatever the session's time zone.

### Added: fasten-core writes to the Go SDK's PostgreSQL tables

- fasten-core: a PostgreSQL table with a TIMESTAMPTZ `timestamp` or
  `shipped_at`, as the Go SDK creates, takes every write: inserts, sealed
  and replicated rows, marking rows shipped, redaction and purge. A row's
  times are stored as the instants they name, and the row is sealed and
  read back in the wire form, so its chain verifies whatever the session's
  time zone. On such a table a time that is not RFC 3339 is refused.

### Changed: opening a fasten-core store and installing its drainer (breaking for C callers)

- fasten-core: `fasten_store_connect` replaces `fasten_store_open`. It takes
  an options JSON (`{"wal": false}` turns off SQLite's WAL) and, like
  `fasten_store_connect_readonly`, sets the handle through an out pointer
  and returns an error code:
  `FASTEN_ERR_BAD_TABLE`, `FASTEN_ERR_BAD_BACKEND` or `FASTEN_ERR_BACKEND`
  tell a refused table name, an unknown backend and a database that cannot
  be opened apart. The Java binding follows.
- fasten-core: one `fasten_drainer_start(store, config_json, sys_log,
  sys_log_userdata, on_stored, on_stored_userdata, out_err)` replaces
  `fasten_drainer_install` and `fasten_drainer_install_with_sys_log`. The
  settings are a JSON object (`capacity`, `retry_initial_ms`,
  `retry_max_ms`, `retry_jitter`, `max_attempts`), each above 0 when
  given; an unknown key is an error. `on_stored` receives each row as the
  store sealed it.
- fasten-core: a PostgreSQL store, audit or log, holds up to 4 connections
  (`{"pool_size": n}` when opening sets another, 1 to 64), so overlapping
  reads do not wait for each other or for a write. Connections open as
  calls overlap; when the server refuses another, the call waits for one
  the store already has. Writes on one node still make one chain.
- fasten-core: a bad options JSON when opening a store, such as a
  `pool_size` outside 1 to 64 or an unknown key, is `FASTEN_ERR_BAD_JSON`
  with a message starting `open options: `, as
  `open options: pool_size must be 1 to 64`. Rust's `connect_pooled` on
  either store refuses the same sizes with the same message.

### Changed: fasten-core's tables are declared in `spec/store-schema.json`

- fasten-core: the audit and log tables are declared once, in
  `spec/store-schema.json`, and generated into fasten-core. A new audit
  table also gets
  `idx_<table>_unshipped` (rows not yet shipped) and `idx_<table>_pii`
  (rows with personal data), as the Python, Go and JS tables have.
  Opening an existing SQLite table adds whichever it lacks. Opening an
  existing PostgreSQL table adds them only when it adds a missing column
  or another index too, so a table that lacks only these two opens
  without DDL; its owner creates them with
  `CREATE INDEX idx_<table>_unshipped ON <table>(shipped_at) WHERE shipped_at IS NULL`
  and
  `CREATE INDEX idx_<table>_pii ON <table>(pii_in_detail) WHERE pii_in_detail = 1`.
  A PostgreSQL table whose `pii_in_detail` is a boolean keeps working
  without the `pii` index.

### Fixed: fasten-core stores a row's detail as written

- fasten-core: `fasten_store_insert`, `fasten_store_insert_returning` and
  the drainer's `fasten_drainer_enqueue` seal and store a row's `detail` as
  it is written in the row JSON: an integer past 64 bits and an unpaired
  surrogate are kept. So does the row `fasten_store_insert_returning`
  returns, an insert callback receives and `on_stored` receives.
- fasten-core: `fasten_store_query` and `fasten_store_list_unshipped`
  return such a detail with only what their row JSON cannot hold changed:
  an unpaired surrogate reads as U+FFFD and a number past a double
  (`NaN`, `1e400`) as null; the rest of the detail is kept.
  `fasten_store_read` and `fasten_store_chain_rows` return it as stored.
- fasten-core: the `detail` column holds non-ASCII text as it is, however
  the writer escaped it, for rows inserted and replicated alike, so search
  finds it.
- fasten-core: an insert stores `timestamp`, and `shipped_at` when set, in
  the wire form (UTC, six fractional digits) on every table, and refuses
  one that is not RFC 3339 with `FASTEN_ERR_ROW_REJECTED`.
- fasten-core: several handles opening one SQLite file at once all open,
  without "database is locked".

### Added: Rust stores take a detail as JSON text

- Rust: `Store::insert_text` and `Store::insert_stored_text` take the
  detail as JSON text, sealed and stored with each number token and string
  as written.

### Removed: fasten-core's Python, Go, Node and Swift bindings

- fasten-core: `fasten-core/bindings/python`, `go`, `node` and `swift` are
  removed: use the Python, Go, JS or Swift SDK, which call the store's C
  ABI themselves. The Java binding stays.

### Added: fasten-core caps the size of a value it redacts

- fasten-core: `fasten_redact_opts` takes `max_bytes`: input longer than
  that many bytes comes back as the truncation marker the SDKs write
  (`_truncated`, `_truncated_bytes`, `_max_detail_bytes`, `_summary`), or
  its summary string for a value that is not an object.
- fasten-core: `fasten_redact_opts` takes `unredactable_marker`: input it
  cannot redact comes back as `{"_redact_failed":true,"_summary":"<unredactable>"}`
  (or `"<unredactable>"` for a value that is not an object) instead of an
  error.
- fasten-core: `fasten_redact_opts` and `fasten_redact_full` keep the
  patterns they build for up to 16 sets of options, so redacting every
  event with the same options compiles them once.

### Added: fasten-core checks a code catalog without registering it

- fasten-core: `fasten_catalog_validate(domain, codes_json,
  out_normalized_json, out_err)` returns the verdict and error code
  `fasten_register_codes` would, and on success the codes as
  `fasten_meta_of` would return them. The registry is not changed. Rust:
  `catalog::check_codes` and `CodeRegistry::validate` do the same.
- fasten-core: `fasten_register_codes` registers a batch whole or not at
  all, and a batch with several faults always reports the same one.
- fasten-core: `fasten_register_codes` and `fasten_catalog_validate` refuse
  a severity outside `debug`, `info`, `warn`, `error`, `critical` and a
  `retention_class` outside `short`, `medium`, `long` with
  `FASTEN_ERR_BAD_JSON`, and a code key given twice in the codes JSON with
  `FASTEN_ERR_DUPLICATE_CODE`.
- Go: `fasten.Register` refuses a `Severity` outside `debug`, `info`,
  `warn`, `error`, `critical`, such as `"warning"`. An unset `Severity` is
  `info`, as in a catalog file.

### Added: fasten-core's drainer can take rows past capacity

- fasten-core: `fasten_drainer_start` takes `"on_full": "warn_only"`: an
  enqueue never waits, the queue grows past `capacity`, and capacity only
  sets the `audit_queue_high_water` and `audit_queue_near_full` thresholds,
  as in JS's audit queue. Stats report `"capacity_semantics": "warn_only"`.
  `"block"`, the default, waits for a slot. Rust: `DrainerConfig::on_full`.

### Added: fasten-core closes its drainer within a deadline

- fasten-core: `fasten_drainer_close_within(store, timeout_ms,
  out_report_json, out_err)` closes the drainer as `fasten_drainer_close`
  does but returns by the deadline even when the store is stuck in an
  insert. The rows still queued and the one in that insert are reported
  with `audit_drain_lost_at_stop` (`error_type` `stop_timeout`) and in the
  report's `lost_row_ids`; the thread left behind finishes its insert
  without calling the host again. Until it does, `fasten_drainer_start` on
  that store returns `FASTEN_ERR_DRAINER_STOPPED`. Rust:
  `Drainer::stop_within`.
- fasten-core: a row the drain thread has taken but not begun to insert,
  or is waiting out a retry backoff for, when `fasten_drainer_close_within`
  gives up is not tried, so the only insert after the close has returned
  is the one already begun.
- fasten-core: `fasten_drainer_start` on another thread while
  `fasten_drainer_close_within` is still waiting on a stuck insert returns
  `FASTEN_ERR_DRAINER_STOPPED`, as it does once the close has returned.

### Added: fasten-core mints event ids and sentinel request ids

- fasten-core: `fasten_mint_id(kind, service_id, out_id, out_err)` mints an
  event id (`evt-` and 20 hex digits) or a sentinel request id
  (`boot-`, `sched-`, `bg-`, `lib-` or `orphan-`, then the service id and 12
  hex digits) from the system's cryptographic random source. Rust:
  `row::mint_event_id` and `row::mint_sentinel`.

### Added: fasten-core builds the audit row for an emit

- fasten-core: `fasten_row_build(input_json, out_row_json, out_err)` builds
  the unsealed row an emit produces from the emit's fields, the service's
  identity, the code's meta and the redaction options: ids, timestamp,
  defaults, the PII passthrough and its markers, and redaction with the size
  cap, with the detail's number tokens and strings kept as written. Rust:
  `row::build`, and `redact::redact_with` for the `fasten_redact_opts` path.
- fasten-core: a detail nested deeper than 127 levels, past which its row
  does not seal, gets the truncation marker when over
  `max_bytes`, else the unredactable marker when `unredactable_marker` is
  set, rather than failing the build. For a PII code only the passthrough
  keys count. `fasten_store_insert`, `fasten_store_insert_returning` and
  `fasten_drainer_enqueue` refuse a row holding such a detail with
  `FASTEN_ERR_BAD_JSON`; Rust's `Store::insert`, `insert_stored`,
  `insert_text` and `insert_stored_text` refuse it as `RowRejected`. A sealed row whose detail is
  one level deeper, as a row sealed on another node or stored by an older
  writer can be, still reads back through `chain_rows`,
  `list_unshipped_sealed` and a retried insert, verifies, and is stored by
  `insert_sealed`, `fasten_store_insert_sealed` and
  `fasten_store_ingest_replicated`.
- fasten-core: `fasten_redact_opts` takes `"detail": true` to redact its
  input as a row's detail, with the same 127-level limit, so with
  `unredactable_marker` the result is always a detail a row stores. Rust:
  `RedactOptions::detail`.
- Python, Go: `emit` redacts its detail with that limit. A detail nested
  deeper than 127 levels is the unredactable marker and the row is stored,
  in both raise and queue mode.

### Changed: Rust builds its rows through fasten-core

- Rust: `emit` builds its rows through fasten-core. A detail nested deeper
  than fasten-core redacts is the unredactable marker, and the emit goes
  through.

### Changed: Python builds its rows and checks its catalog through fasten-core

- Python: `emit` builds its rows with `fasten_row_build`, `register` and
  `fasten.codes.load` check codes with `fasten_catalog_validate`, sentinel
  request ids come from `fasten_mint_id`, and redaction takes its size cap
  and markers from `fasten_redact_opts`, so Python writes what Rust writes.
- Python: rows of a `pii_in_detail` code carry `pii_in_detail: true`, on
  stdout and in the store. `AuditRow` has a `pii_in_detail` field.
- Python: `_truncated_bytes` counts the value as compact JSON, with
  non-ASCII text in UTF-8, and the size cap compares that count.
- Python: an unsealed row carries empty `prev_hash` and `hash` and no
  `canonical_form_id`, on stdout and in the row `emit` returns. `AuditRow`
  defaults both fields to `""`.
- Python: `register` and `fasten.codes.load` raise `AuditCatalogError` for a
  `severity` outside `debug`, `info`, `warn`, `error`, `critical` or a
  `retention_class` outside `short`, `medium`, `long`, and a catalog file's
  errors carry fasten-core's message.
- Python: `emit` raises `ValueError` for a `severity` outside that set or a
  `detail` other than a dict or `None` (`[]`, `""` and `0` included).
- Python: the row `emit` returns holds its detail as stored: keys as text,
  and a value JSON cannot encode as its `str()`. A detail with two keys
  that are the same as text (`1` and `"1"`) raises `ValueError`.
- Python: a lone surrogate in `target`, `actor`, `actor_kind`, `method`,
  the request id, `node_id` or `tenant_id` (as `os.fsdecode` gives) is
  written as U+FFFD, so the row is kept.
- Python: the audit row timestamp comes from fasten-core's clock, so
  libraries that freeze or fake Python's time do not change it.
- Python: a `register` or catalog file field of the wrong type, such as a
  `detail_passthrough_keys` that is not a list of strings, raises
  `AuditCatalogError` naming the code and field (and the file).
- Python: `fasten.go()` raises `OSError` in the caller, and starts no
  thread, when it needs a sentinel request id and libfasten_core can't be
  loaded.
- Python: a value fasten-core cannot redact (NaN, Infinity, nesting past the
  limit) becomes the unredactable marker without an error on the `fasten`
  logger, which reports failures inside the redaction path only.

### Changed: Go builds its rows and checks its catalog through fasten-core

- Go: `Emit` builds its rows with `fasten_row_build`, `Load` and `Reload`
  check a catalog file with `fasten_catalog_validate`, `MintSentinel` (and
  so `Background`, `Go` and the boot and orphan request ids) mints through
  `fasten_mint_id`, and redaction takes its size cap and markers from
  `fasten_redact_opts`, so Go writes what Rust writes.
- Go: an unsealed row's stdout line carries empty `prev_hash` and `hash`,
  `shipped_at: null` and no `canonical_form_id`.
- Go: the timestamp of the row `Emit` returns comes from fasten-core's
  clock, in whole microseconds.
- Go: `_truncated_bytes` counts the value as compact JSON with `<`, `>` and
  `&` as one byte each, and the size cap compares that count.
  `RedactDetail` returns the marker's sizes as `float64`.
- Go: `WithMethod("")` stores `sdk`, and `WithDetail(nil)` stores `{}`.
- Go: an `EmitOption` sets only the fields an emit takes: target, actor,
  actor kind, method, severity, request id, service id, node id, tenant id
  and detail. An id, timestamp, sequence, action, category, domain or chain
  field it sets is not used, and a severity it sets outside `debug`,
  `info`, `warn`, `error`, `critical` fails the emit.
- Go: a catalog file's errors carry fasten-core's message with the file
  and code, a field of the wrong type names its code, field and line, and
  `Reload` refuses a file that now holds a code added with `Register`, as
  `Load` does.

### Changed: C++ builds its rows and checks its catalog through fasten-core

- C++: `emit` builds its rows with `fasten_row_build`, `codes::load` and
  `codes::reload` load yaml codes with `fasten_catalog_load_doc` and
  `fasten_catalog_reload`, request
  and sentinel ids come from `fasten_mint_id`, and log lines and details are
  redacted by `fasten_redact_opts` with its size cap and markers, so C++
  writes what Rust writes. The audit timestamp comes from fasten-core's
  clock.
- C++: a `detail`, or a log line with its message and fields, over
  `FASTEN_MAX_DETAIL_BYTES` (default 64 KiB) is written as the truncation
  marker (`_truncated`, `_truncated_bytes`, `_max_detail_bytes`,
  `_summary`), with its JSON types in the row `emit` returns and in
  `Row::to_json()`. A log line keeps its envelope beside the marker, its
  message cut to 256 code points, and a message over the cap on its own
  through `fasten::log` or the spdlog, glog or Boost.Log shim is
  `"<truncated>"`. A missing, malformed or non-positive value, or one
  above 2^64 - 1, gives the default. The cap holds when fasten-core
  refuses the redaction options.
- C++: the message of a `fasten::log` line is redacted, as a shim's is.
- C++: a log line whose fields fasten-core cannot redact (nesting past its
  limit) is the unredactable marker (`_redact_failed`, `_summary`) with its
  envelope.
- C++: the stdout audit line carries empty `prev_hash` and `hash` and a
  null `shipped_at`, with its keys sorted and `detail` last.
- C++: `method("")` stores `"sdk"`.
- C++: `scheduler::job_run()` mints `sched-<service_id>-<12 hex>`, the form
  spec/persistent-streams.md section 7 gives.
- C++: `codes::load` and `codes::reload` errors carry fasten-core's message
  after the file name (for example `severity="huge" is not one of
  {debug,info,warn,error,critical}`), and a yaml field of the wrong type is
  an `AuditCatalogError` naming the file, code and field.
- C++: `emit` throws `std::invalid_argument` or `std::runtime_error`
  ("fasten: emit: ...") when fasten-core refuses to build the row.

### Changed: C++ drains, redacts and keeps its catalog through fasten-core

- C++: the sys and api rings behind `query_syslog()` and `query_api()`
  drop their oldest rows while they hold more than `FASTEN_RING_MAX_BYTES`
  of row JSON (64 MiB unset), read at each `init()`, as well as past 2000
  rows.
- C++: routes mounted with `simplehttp::no_auth()` write a
  `reader_no_auth_exposed` warning to the sys stream and stderr the first
  time they serve a request on a non-loopback address.
- C++: `shutdown()` returns false when a row is dead-lettered while it
  runs, as for a row lost at stop.
- C++: an audit sink that throws in queue mode has its message written to
  stderr as `fasten: audit row <id> not stored: <message>`, redacted; its
  events name only `RowRejected` or `Store`.
- C++: the audit queue is a fasten-core queue. A background thread passes
  each row to the audit sink and settles it, and passes the queue's events
  to stderr and `query_syslog()` just after the call that caused them
  returns. With `SqliteStore::sink()` or `PostgresStore::sink()` as the
  sink, rows go to the store inside fasten-core and each sealed row is
  written as a second audit line with its seq and hash, which `flush()`
  waits for and returns false without, also when the queue drops one
  (`audit_queue_events_dropped` with `stored_row_ids`).
- C++: `shutdown()` and `uninstall_drainer()` give the queue 2 s for its
  last attempts, even when the sink hangs. Rows still unstored are reported
  as `audit_drain_lost_at_stop` and `shutdown()` returns false; a sink call
  still running then is left to finish, and no other begins. A row that
  call stores is reported as `audit_drain_recovered_at_stop`. `shutdown()`
  also waits for `emit` storing a row the closing queue refused.
- C++: a re-init that opens a new queue returns without waiting for the
  old one: fasten-core flushes it for up to 5 s and then closes it,
  reporting `audit_drain_install_incomplete` when rows were not stored, and
  `flush()` waits for its rows too. A row emitted once a queue has closed is stored
  by `emit` with no event; one offered while it closes is reported as
  `audit_drain_abandoned` and stored at once.
- C++: queue events name the error type `Store`, or `RowRejected` for a row
  the sink refuses with `InsertRejected`, in place of `insert callback
  returned non-zero rc=1`. So does `audit_sync_fallback_failed` when `emit`
  stores a row with no queue running, in an `error_type` field in place of
  the store's message.
- C++: `QueueStats` adds `lost_total`, `unstored_total` and
  `events_dropped`.
- C++: `flush()` is false when fasten-core's flush of a queue fails, and
  writes fasten-core's error code to stderr.
- C++: the queue's pump keeps taking after a failed take while the queue
  is open, trying again after 100 ms, and writes fasten-core's error code
  to stderr at most once every 10 seconds, so the rows behind it are still
  stored and `flush()` waits for them.
- C++: `init()` throws `InitError` for redaction settings fasten-core
  refuses, such as an extra key too long for its key pattern or
  `FASTEN_REDACT_KEYS` that is not UTF-8. `FASTEN_MAX_DETAIL_BYTES` is read
  at each redaction, and a value past the int64 range up to 2^64 - 1 is a
  cap, not the default.
- C++: a log line's message, level and fields, and a shim line's message
  and logger, are redacted as one row. Over the size cap the line keeps its
  level, logger and message (cut to 256 code points, or `"<truncated>"`
  when over the cap on its own) beside the truncation marker, without its
  fields.
- C++: `registry()`, `dump()` and `pii_codes()` read fasten-core's
  registry, and the `pii_in_detail` warning on stderr is fasten-core's
  (`retention_class forced to SHORT (was LONG).`).
- C++: each code has one source. `register_codes` for a code a loaded yaml
  file holds throws `AuditCatalogError` (`duplicate code ... (already
  loaded from <path>)`), and `codes::load` or `codes::reload` refuses a
  file declaring a code another file or `register_codes` holds.
- C++: `codes::load` and `codes::reload` read a file as YAML 1.2's core
  schema reads it and fasten-core fills in its defaults, for a null or
  empty field too: a number where a string belongs, or `yes`, `no`, `on`
  or `off` for a bool, is refused (`must be a string`, `must be a bool`),
  as is a key given twice, a file holding more than one document, or one
  nested deeper than 64 levels, over a million nodes or over 8 MiB of
  scalars and keys once its aliases are expanded.
- C++: `Row` carries the chain fields `canonical_form_id`, `prev_hash`,
  `hash`, `detail_salt` and `detail_commitment`. `SqliteStore::insert` and
  `PostgresStore::insert` return the row as stored, with its seq and chain
  fields; `chain_rows_json()` reads a node's chain back as JSON text, which
  `verify_chain_json()` verifies in fasten-core whatever SDK sealed it.
  `chain_rows()` and `verify_chain()` take `Row`s, whose detail holds
  strings, so they verify rows whose detail values are all strings, such
  as rows C++ wrote.
- C++: an audit store of your own seals its rows. `set_allocating_audit_sink()`
  takes a sink that gets each row with a `Sealer` bound to it, which seals,
  in fasten-core, a copy of the row taken before the sink saw it; the
  sealed row the sink returns is written as the row's second audit line,
  which `flush()` waits for. In raise mode, and when `emit` stores a row
  with no queue running, `emit` writes that line and returns the row as
  stored, with `SqliteStore::sink()` and `PostgresStore::sink()` too.
- C++: `init()` logs `audit_chain_unavailable` (error) when no audit sink
  is set, or a sink from `set_audit_sink()` that is not a bundled store's,
  since those rows are not sealed.
- C++: `Meta` has `declared_unused`, the catalog's flag, as in the other
  SDKs.

### Added: the C++ reader serves every reader route

- C++: the reader serves `/correlate` (`handle_correlate`): the audit, api
  and sys rows of one `request_id` with `counts`, `totals`, `truncated` and
  `completeness`, as the other readers do.
- C++: `/audit` reads the `SqliteStore` or `PostgresStore` set as the audit
  sink when no query callback is set, with Go's filters (`source_node_id`,
  `tenant_id`, `actor`, `target`, `since`, `until`), `offset` and `after`
  paging, its 422 for a bad parameter, and `total`, `limit`, `offset`,
  `next_after` and `completeness` in the body. A query callback answers 400
  for the filters it cannot take, and its `total` and `next_after` are null.
- C++: the reader serves `/search` (`handle_search`) when
  `Config::search_enabled` or `FASTEN_SEARCH_ENABLED` turns search on:
  audit matches come from the store set as the audit sink, and api and sys,
  which C++ keeps in memory only, are listed in `errors`. `/sys?q=` answers
  as `/search` does for sys, `/api?q=` is a 400, and `/sys` and `/api`
  carry `completeness`.
- C++: the reader serves `/topology` (`handle_topology`): the nodes,
  services and tenants writing to the store set as the audit sink.
- C++: the reader serves `/audit/doctor` (`handle_audit_doctor`): the
  audit store's reachability and row count, the queue, the rings, the init
  settings and a verify of this node's latest 50 rows by seq. A query
  callback reports `reachable: null`, and before `init()` the chain check
  is skipped (`no node id to check`).
- C++: when the audit sink is not a `SqliteStore` or `PostgresStore`
  `sink()` (a sink of your own, a wrapper, or `set_allocating_audit_sink()`),
  `/audit`, `/search`, `/topology` and the doctor say the reader routes
  cannot read it.
- C++: a store error answers 500 `{"error":"internal error"}` and logs
  `reader_query_failed` with the fasten-core call and its `rc`, never the
  store's message. On the Simple-Web-Server adapter, a throw from the auth
  function, the tenant function or a handler answers the same 500.

### Changed: Swift builds its rows and checks its catalog through fasten-core

- Swift: `emit` builds its rows with `fasten_row_build`, `Fasten.register`
  checks codes with `fasten_catalog_validate` and registers them in
  fasten-core, `Redactor` and log lines redact with `fasten_redact_opts`,
  and the `.queue` strategy runs fasten-core's drainer, so Swift writes
  what Rust writes.
- Swift: audit row timestamps have microsecond precision
  (`2026-06-15T10:30:45.123456Z`) and come from fasten-core's clock.
- Swift: rows carry `pii_in_detail`, on stdout and in the store, and
  `AuditRow` has a `piiInDetail` field.
- Swift: a detail nested 128 levels deep, or holding NaN or an infinite
  number, is stored as the unredactable marker
  (`{"_redact_failed":true,"_summary":"<unredactable>"}`).
- Swift: a detail or log field value with no JSON form, such as a `Date`,
  is written as its description. `Int64`, `UInt64`, `Float`, `CGFloat`
  and other number types are written as numbers, not `null`.
- Swift: nested dictionaries whose keys are not strings are written with
  each key as text, and two keys that are the same as text keep one value.
- Swift: `_truncated_bytes` counts the detail as compact JSON, in UTF-8.
- Swift: `Fasten.register` refuses a code that is already registered, as
  the other SDKs do, and keeps the first `Meta`; the reason goes to stderr.
- Swift: `emit` throws `FastenError` when the service id or node id is
  empty.
- Swift: `Redactor` extra value patterns use fasten-core's regex syntax
  (Rust's `regex` crate). A pattern it refuses, such as one with a
  lookbehind, fails closed: the reason goes to stderr and every string
  value that `Redactor` redacts becomes the pattern's replacement.
- Swift: a custom `AuditStore` receives the row the queue holds as
  fasten-core wrote it, so its detail values are JSON values (`Int`,
  `Double`, `String`, `Bool`, `NSNull`, arrays and dictionaries).
- Swift: a log line whose fields fasten-core cannot redact keeps its
  envelope beside the unredactable marker, as it does beside the
  truncation marker.

### Changed: JS builds its rows and checks its catalog through fasten-core

- JS: `emit` builds its rows with `fasten_row_build`, `register` and
  `codes.load` check codes with `fasten_catalog_validate`, sentinel request
  ids come from `fasten_mint_id`, and the log lines are redacted with their
  size cap and markers by `fasten_redact_opts`, all through the native
  addon, so JS writes what Rust writes. `register`, `codes.load`, `emit`,
  `mintSentinel`, the log lines and the api and sys rows (`writeApi`,
  `pushApi`, `pushSyslog`) need the addon, as the stores do.
- JS: row timestamps carry microseconds.
- JS: detail keys are sorted by code point, in the row `emit` returns, on
  stdout and in the store, and the fields of a sys or api line after its
  `shape` are sorted too.
- JS: the row `emit` returns carries `prev_hash` and `hash` as `""` and
  `shipped_at` as `null`, and the unsealed stdout line carries
  `shipped_at: null`.
- JS: a `null` detail is stored as `{}`.
- JS: `emit` throws `ChainError` for a `detail` that is not an object (an
  array, a string, a number, a boolean) and for a `severity` outside
  `debug`, `info`, `warn`, `error`, `critical`.
- JS: an empty `method` is stored as `sdk`.
- JS: a detail nested deeper than 127 levels, or one JSON cannot write
  (a cycle), is the unredactable marker and the emit goes through. A log
  line nested deeper than 128 levels or holding a cycle is the marker
  beside its envelope fields.
- JS: `register` and `codes.load` throw `AuditCatalogError` for a
  `severity` outside that set, a `retention_class` outside `short`,
  `medium`, `long`, or a field of the wrong type, naming the code and the
  field. A catalog file's errors are `AuditCatalogError` carrying
  fasten-core's message after the file's path.
- JS: a `FASTEN_MAX_DETAIL_BYTES` above 18446744073709551615 keeps the
  default cap of 65536 bytes.

### Fixed: fasten-core redaction keeps number tokens and strings as written

- fasten-core: `fasten_redact`, `fasten_redact_full`, `fasten_redact_opts`
  and their `_buf` variants write every number and string they do not
  redact as it is in the input: an integer past 64 bits keeps its digits,
  `75.0` stays `75.0`, `-0` and `1E+2` are kept, and an unpaired surrogate
  such as `"\udcff"` is kept instead of failing the call. Keys stay sorted
  and non-ASCII text stays unescaped.

### Changed: fasten-core's Java binding is named fasten-core

- Java binding (`fasten-core/bindings/java`): the artifact is
  `sh.fasten:fasten-core`, it loads `libfasten_core`, and
  `FASTEN_CORE_LIB` gives the library's path.

### Changed: Swift's audit store is fasten-core's, and seals rows

- Swift: `SQLiteStore` is fasten-core's SQLite store, linked in as a static
  library. On Linux, build `libfasten_core.a` with Rust and pass its
  directory to the linker; on macOS, for macOS and iOS, build
  `swift/CFastenCore.xcframework` with `swift/scripts/build-xcframework.sh`
  (the README shows both). The package does not link the system
  `libsqlite3`.
- Swift: `SQLiteStore` seals each row into its node's hash chain as it
  stores it, and the sealed row is written to stdout a second time, as in
  the other SDKs (spec §8). `audit_chain_unavailable` is logged only without
  a store, or with a store that does not seal (`AuditStore.seals`). In raise
  mode the first line is written before the store is called.
- Swift: `AuditStore.insert(_:)` returns the row as stored. A custom store
  must return it with its seq: `row.withMonotonicSeq(seq)` when the store
  assigned the seq (`withMonotonicSeq(_:)` is public). A store that
  seals returns the sealed row.
  `AuditRow` has `canonicalFormID`, `detailSalt` and `detailCommitment`,
  set on a sealed row.
- Swift: a row the store refuses (a different row under a stored id, a row
  with its own seq at a taken seq, a timestamp that is not RFC 3339) throws
  `RowRejectedError`, and the drainer dead-letters it without retrying.
  Other fasten-core failures throw `CoreError`. A custom store throws
  `RowRejectedError("...")` from `insert(_:)` for a row it can never store,
  and the drainer dead-letters that row the same way.
- Swift: `SQLiteStore(path:table:wal:)` replaces `busyTimeoutMs` with
  `wal`; a writer waits up to 5 s for another's lock. The table name is a
  plain name: a `schema.table` name is refused. `close()` waits for
  running calls, and a call after it throws.
- Swift: `SQLiteStore.clearLegacySwiftHashes()` is removed. To make rows an
  old Swift release sealed redactable, on a table only Swift wrote, run
  `UPDATE audit_log SET hash = '', prev_hash = '' WHERE canonical_form_id = '1' AND hash <> ''`
  with the `sqlite3` tool before the first run of this release, with the
  store closed, replacing `audit_log` with the store's `table:` name; run
  later, it breaks the node's chain.
- Swift: fasten-core carries its own SQLite. Do not open the store's
  database file through another SQLite library in the same process while
  the store is open: the two do not see each other's file locks.

### Changed: C++'s audit stores are fasten-core's (breaking for C++ callers)

- C++: `SqliteStore` and `PostgresStore` are fasten-core's stores, with the
  same constructors and calls: link `-lfasten_core -pthread` only, without
  sqlite3 or libpq.
- C++: rows are sealed into each node's hash chain as they are stored, so
  `fasten verify` checks a C++ table. They are sealed under form "2", so
  redaction keeps them verifiable.
- C++: a new table enforces one row per node and seq and gets the
  `unshipped` and `pii` indexes; the PostgreSQL store holds up to 4
  connections. A row that can never be stored (a different row under its
  id, a row with its own seq at a taken seq, text the database refuses)
  is `InsertRejected`.
- C++: fasten-core carries its own SQLite. Do not open the audit database
  file with another SQLite library in the same process, such as the system
  libsqlite3: the two do not see each other's file locks.
- C++: `PostgresStore` does not use libpq. It does not read
  `PGHOST`, `PGUSER`, `PGPASSWORD` or the other `PG*` variables, `.pgpass`
  or `service=`, and refuses libpq-only parameters such as `sslrootcert`:
  put everything in the connection string. `sslmode=require` checks the
  server certificate and host name, as `verify-full` does.

### Changed: JS's stores are fasten-core's

- JS: `SqliteStore`, `PostgresStore`, `SqliteStreamStore` and
  `PostgresStreamStore` are fasten-core's stores, through a native addon
  the npm package carries for Linux x64 and arm64 (glibc 2.34 or later,
  and musl) and macOS x64 and arm64. Their calls run on the addon's own
  threads, off the event loop and libuv's thread pool, so a SQLite write
  waiting for another's lock or a stalled Postgres holds up neither
  requests nor `fs`, `dns` or `crypto` work. A store runs as many calls at
  once as it has connections (one for SQLite) and queues the rest. A
  worker thread that ends with store calls in flight drops their results.
  On a glibc older than 2.34 the addon is refused with an error naming the
  version. The package does not use `node:sqlite` or `pg`.
- JS: `PostgresStore` and `PostgresStreamStore` take a connection string
  only; a pg `Pool` is refused with a `TypeError`. They hold up to 4
  connections; `poolSize` sets another number, up to 64. `SqliteStore`
  and `SqliteStreamStore` do not take `busyTimeoutMs`: a write waits up
  to 5 s for another's lock.
- JS: a different row under a stored id, or a row with its own seq at a
  seq another row on its node holds, is refused with
  `AuditRowRejectedError`, and the drainer dead-letters it.
  `query({ tenantId: "" })` matches only rows stored with an empty tenant;
  leave `tenantId` out for every tenant. `redactRows` returns the ids it
  was given. A call after a store's `close()` rejects; one made before it
  runs. A `limit` below 1 throws `RangeError`, and a stream store's `query`
  or `search` returns at most 1000 rows.
- JS: any other failure is a `CoreError` carrying fasten-core's error code
  as `code`. The drainer retries a CoreError. `CoreError` is exported from `fasten-sdk` too, since `verifyChain` can
  throw it.
- JS: a store opened from `FASTEN_AUDIT_DSN`, `FASTEN_API_DSN` or
  `FASTEN_SYSLOG_DSN` opens on its first call, so a SQLite path that cannot
  be opened surfaces there, as a Postgres DSN that cannot connect does,
  rather than making `init()` throw.
- JS: the Postgres stores do not read `PGHOST`, `PGUSER`, `PGPASSWORD`
  or the other `PG*` variables: put everything in the DSN.
- JS: fasten-core carries its own SQLite. Do not open a store's database
  file with `node:sqlite` in the same process while the store is open: the
  two do not see each other's file locks.
- JS: `verifyChain` verifies in fasten-core, through the same addon, so it
  needs the addon even with no store open. A checkpoint fasten-core cannot
  read, such as one with a negative seq, throws `ChainError`.

### Changed: Python's stores are fasten-core's

- Python: `SQLiteStore`, `PostgresStore`, `StreamStore` and
  `PostgresStreamStore` are fasten-core's stores, with the same
  constructors and calls except as listed here. Nothing needs psycopg and
  there is no `postgres` extra: `fasten doctor` probes a Postgres
  `FASTEN_API_DSN` read-only through fasten-core, as `fasten.init` opens
  it.
  `PostgresStore` and `PostgresStreamStore` hold up to 4 connections;
  `pool_size=` sets another number.
- Python: a row the store can never take raises
  `fasten.store.RowRejectedError`, a `ValueError`, and the drainer
  dead-letters it. A different row under a
  stored id, or a row with its own seq at a seq another row on its node
  holds, is refused.
- Python: `max_monotonic_seq()` takes no arguments and covers every node;
  `chain_tail(node, 1)` gives a node's newest row. A store's `close()`
  waits for calls running on other threads, and a call after it raises
  `RuntimeError`. A forked child that has not used a store neither
  closes nor waits on the parent's connections, whether it closes the
  store, drops it or exits.
- Python: `chain_tips()` returns `fasten.store.ChainTip` (node id, seq
  and hash) for each node, not the row; `CheckpointStore.chain_tips` may
  return either.
- Python: `insert(row)` and `insert_originated(row)` with
  `monotonic_seq=0` number and seal the row, as
  `allocate_and_insert_originated` does.
- Python: the Postgres stores do not use libpq, so a DSN that leans on
  libpq fails with `postgres: invalid configuration` or an invalid
  connection string. Put in the DSN what libpq read from elsewhere:
  the user, host, port and database for `PGUSER`, `PGHOST` and the
  other `PG*` variables; the password, URL-encoded, for `PGPASSWORD`
  and `~/.pgpass`; the parameters of the `service=` entry, written out.
  `sslrootcert` is refused: add a private CA to the system's trusted
  roots. `sslmode=require` checks the server certificate and host
  name, as `verify-full` does: for a self-signed server, trust its
  certificate the same way. `sslmode=prefer` skips the check but
  connects unencrypted when the server offers no TLS; only `require`,
  with the server's certificate trusted, guarantees encryption.
- Python: `fasten doctor` probes a Postgres `FASTEN_AUDIT_DSN` through
  fasten-core's read-only open, so it fails on a DSN `fasten.init`
  fails on.
- Python: fasten-core carries its own SQLite. Do not open a store's
  database file with the `sqlite3` module in the same process while the
  store is open: the two do not see each other's file locks.

### Changed: Rust's PostgreSQL audit store runs on fasten-core's

- Rust: `PostgresStore` is fasten-core's PostgreSQL store, as `SqliteStore`
  is SQLite's; the SDK does not depend on the `postgres` crate. It holds up
  to 4 connections; `PostgresStore::with_pool_size`
  sets another number, 1 to 64.
- Rust: a new PostgreSQL table enforces one row per node and seq with
  `uq_<table>_node_seq`, and gets the `unshipped` and `pii` indexes.
- Rust: a write whose connection ends during COMMIT runs once more on a
  new connection, reading first what is stored under its id, so a COMMIT
  that took effect is returned rather than written twice.
- Rust: `PostgresStore::redact_rows` returns the ids it was given, as
  `SqliteStore::redact_rows` does.
- Rust: a failed reconnect reads `audit store: cannot connect again
  (postgres <SQLSTATE>)`, and a failed read `audit store read: ...`.

### Changed: Go's stores are fasten-core's (breaking)

- Go: `SQLiteStore`, `PostgresStore`, `StreamStore` and
  `PostgresStreamStore` are fasten-core's stores, and take a path or a DSN
  instead of a `*sql.DB`: `NewSQLiteStore(path, table, opts...)`,
  `NewPostgresStore(dsn, table, opts...)`, `NewStreamStore(path, table,
  opts...)` and `NewPostgresStreamStore(dsn, table, opts...)`.
  `OpenStreamStore` is unchanged. No `database/sql` driver is needed for
  them, and each has a `Close`; a call after it returns an error.
- Go: a SQLite DSN that is a bare path takes only the `table` and `wal`
  parameters. Any other, such as `_pragma=busy_timeout(100)`, is an error
  that names it.
- Go: a NUL byte in a store path, table name, node or time bound is an
  error.
- Go: an audit store call checks its context's deadline and cancellation
  before it starts, not while it runs.
- Go: `WithoutWAL()` turns off SQLite's WAL; the Postgres stores hold up to
  4 connections, and `WithPoolSize(n)` sets another number from 1 to 64.
- Go: a row the store can never take, such as a different row under a
  stored id, a row with its own seq at a seq another row on its node holds,
  or a value too long for an index, is refused and dead-lettered.
- Go: a new Postgres table keeps `timestamp` and `shipped_at` as text in
  the canonical form, as every SDK's does; a table Go created with
  `TIMESTAMPTZ` columns keeps working.
- Go: `Seal`, `VerifyChain` and `VerifyChainWithCheckpoints` are
  fasten-core's. `Seal` returns `(Row, error)`: a row it cannot seal is an
  error. That is an empty prev hash, a kept
  `DetailSalt` that is not 64 lowercase hex digits, a negative
  `MonotonicSeq`, a timestamp year outside 1 to 9999, or a `Detail` that
  does not encode as JSON. A row `VerifyChain` cannot read, such as one
  with a negative `MonotonicSeq`, is a break.
- Go: `MaxMonotonicSeq` is per node, whatever service wrote the rows, and
  rows from `ChainTips` carry only the node, seq and hash.
- Go: the Postgres stores do not read `PGHOST`, `PGUSER`, `PGPASSWORD`
  or the other `PG*` variables, or `.pgpass`: put everything in the DSN.
  `sslmode=require` checks the server certificate and host name, as
  `verify-full` does.
- Go: fasten-core carries its own SQLite. Do not open a store's database
  file through another SQLite library in the same process, such as
  `modernc.org/sqlite`, while the store is open: the two do not see each
  other's file locks.

### Added: the reader's audit reads in fasten-core

- fasten-core: the reader's audit reads over the C ABI on SQLite and
  PostgreSQL: `fasten_store_read`, `_read_count`, `_search`, `_sources`
  and `_chain_tail`, newest first with the reader's filters and paging.
  On a table the Go SDK created, a time bound compares as a UTC instant
  whatever the session's time zone.

### Added: api and sys log stores in fasten-core

- fasten-core: `fasten_stream_open`, `_insert`, `_query`, `_count`,
  `_search`, `_purge` and `_close` store api and sys rows in SQLite or
  PostgreSQL, in the same table every SDK's log store uses, so a row
  written through one reads back through any other. A row is stored as the
  JSON text given and read back unchanged, so a large integer or a float
  written `1.0` comes back as written. `{"wal": false}` turns off SQLite's
  WAL.
- fasten-core: on PostgreSQL, whose text cannot hold a NUL, a log row whose
  `path`, `event` or other lifted field holds one is stored with that
  column NULL and the value kept in its payload. A filter value, or a
  search's `since` or `until`, holding a NUL matches no row, and so does
  one in an audit read, count, search or sources call.
- Every SDK's stores: search on SQLite, audit and log stores alike,
  ignores case for every letter, as on PostgreSQL: `école` finds `ÉCOLE`.
- Every SDK's stores: a search term holding a NUL matches no row, on
  SQLite and PostgreSQL, audit and log stores alike.
- fasten-core: `fasten_stream_search_json` takes a log search's terms as a
  JSON object, so a term can hold a NUL, which the C string
  `fasten_stream_search` takes cannot.
- fasten-core: `fasten_stream_open_readonly` opens an existing log table
  without creating or altering anything, and refuses inserts and purges, so
  a health check can probe a log table with read-only credentials. A
  missing file or table is an error rather than a new empty table, and so
  is a table without the log columns.
- fasten-core: a PostgreSQL store that loses its connection and cannot
  connect again reports `cannot connect again (postgres <SQLSTATE>)` (or
  `(tls)`), such as `(postgres 53300)` for too many clients, leaving out
  the driver's message, which can name the role. The first connect, when a
  store opens, still says what is wrong.
- fasten-core: a database error a row will always meet (on PostgreSQL a
  data error, a constraint or a size limit, SQLSTATE class 22, 23 or 54;
  on SQLite a constraint or type mismatch) is `FASTEN_ERR_ROW_REJECTED`, so
  a caller drops the row rather than retrying it. So are a row with a seq
  of its own at a seq another row holds, through any insert including
  `fasten_store_insert_sealed`, and, on PostgreSQL, text with a NUL byte, which the
  error names by field. A PostgreSQL error's text ends with its SQLSTATE,
  as `(SQLSTATE 54000)`.
- fasten-core: a PostgreSQL error from the server carries its message, as
  `postgres: db error: <message>`.
- **Breaking:** fasten-core: `fasten_stream_open` and
  `fasten_stream_open_readonly` take the stream, `"api"` or `"sys"`, after
  the table. A sys table has no `method`, `path` or `status` columns, and a
  read filter on one is refused; a sys table that has them still opens and
  takes rows, leaving them NULL.
- fasten-core: a PostgreSQL log store runs no DDL on a table that already
  has its columns and indexes (the `tenant_id` index aside, which the
  upgrade builds), wherever on the `search_path` it is found, so a writer
  role needs only SELECT and INSERT on it and USAGE on its `seq` sequence.
  Opening for writing a table that still needs DDL, with a role that may not
  run it, fails with an error naming the table and the columns and indexes
  it lacks; its owner opens it once for writing.
- Rust: `PostgresStreamStore` runs on fasten-core's store and holds up to
  4 connections. Its errors read as fasten-core's: a database error as
  `stream store: postgres: db error: <message>`, a failed reconnect as
  `stream store: cannot connect again (postgres <SQLSTATE>)` (or `(tls)`). A purge
  that loses its connection fails rather than running again, so its count
  is never a second run's.
- fasten-core: api and sys tables have an indexed `tenant_id` column,
  filled from the row, and stream filters take `tenant_id`. Opening an
  existing table for writing adds the column, empty, and nothing else: no
  fill and no `tenant_id` index. On PostgreSQL adding it waits at most 2 s
  for a lock a long query or transaction holds on the table; past that the
  open fails, saying so, and opening again once the lock is gone succeeds.
- **Breaking:** fasten-core: a table created before `tenant_id` is upgraded
  by `fasten_stream_upgrade(backend, connstr, table, stream, ...)`, which
  takes the table, not a store, and opens a connection of its own. Until it
  has built the table's `tenant_id` index, a store refuses a `tenant_id`
  filter on the table with `FASTEN_ERR_TENANT_UPGRADE_PENDING` (12), its
  message naming the table, rather than miss the rows it has not filled; a
  store opened before the upgrade serves such reads once it is done. The
  Go, Python, JS and Rust readers, which pass the tenant to the store,
  answer a tenant-scoped `/api`, `/sys` or `/correlate` on such a table
  with a 503 that carries this message; the C++ reader keeps the caller's
  rows in memory and is never refused. To upgrade a table: first upgrade every writer
  of it, so none stores rows without the column; then run
  `fasten_stream_upgrade`. It adds the column if missing, fills each row's
  `tenant_id` from its payload in batches of 1000 rows that each commit,
  then builds the index with one more fill pass for the rows an older writer
  stored meanwhile (on PostgreSQL, during the build), and returns the rows
  filled (those included), the rows skipped (left without a tenant: not JSON
  or no string `tenant_id`, rows that never named one included) and whether
  it built the index. A missing table or SQLite file is an error and nothing
  is created. It blocks until done, and running it again is safe. On
  PostgreSQL the index is built with `CREATE INDEX CONCURRENTLY`, so readers
  never wait for it, and during the fill a writer waits for one batch at
  most; adding the column waits at most 2 s for the table's lock, 5 times;
  upgrades of one table wait for each other up to 60 s on a session advisory
  lock, so it needs a direct connection rather than a pooler in transaction
  mode. A run that adds the column or builds or rebuilds the index needs the
  table's owner; once both exist, SELECT and UPDATE suffice. On SQLite a
  writer waits for one fill batch at most, and the index build holds off
  writers in every process while it runs.

### Added: an option to redact card numbers sent as numbers

- With the option on, a detail value that is a number with no fractional
  part (an integer or a whole-number float such as `4111111111111111.0`)
  and that the card rule matches becomes the string `"***CC***"`, as when it
  is sent as a string. It is off by default, so numbers are kept as sent.
- Set it with `FASTEN_REDACT_NUMBERS=1` or the SDK setting: `redact_numbers`
  (Python `fasten.init`, Rust `Config`, C++ `Config`), `RedactNumbers` (Go
  `Config`), `redactNumbers` (JS `init`, Swift `configure`). An explicit
  setting wins over the variable.
- fasten-core: `fasten_redact_opts` and `fasten_redact_opts_buf` take the
  redaction options as one JSON object, including `check_numbers`.

### Fixed: floats in audit details are stored as written

- Python, Go and Rust: a float in an audit row's detail is stored and
  hashed as the value written. Before, a few values were changed to a
  neighbouring double, for example `4111111111111111.5` to
  `4111111111111111.0`, because these SDKs redact details in fasten-core.
  JS was not affected. Rows already stored verify as before.

### Fixed: queue-mode drain events and capacity; Rust Postgres from async code

- All SDKs: a row stored straight after a dead-lettered row now reports
  `audit_drain_recovered`. No recovery was reported before.
- Python, Go, C++, Rust: `in_backoff_until` and `audit_drain_degraded`
  report the wait the drainer actually sleeps.
- Rust: `queue_capacity: Some(0)` takes the default (100). Every emit used to
  block forever.
- JS: `queueCapacity: 0` takes the default (100), as in the other SDKs. It
  turned off the queue warning events.
- Rust: a Postgres audit store, and a Postgres api or sys store such as
  one from `FASTEN_API_DSN` or `FASTEN_SYSLOG_DSN`, can be opened, used and
  dropped from async code. It panicked on a tokio runtime thread with
  "Cannot start a runtime from within a runtime".
- Rust: `close()` returns `false` when a row is lost at shutdown. It
  reported success.

### Fixed: rows lost, hung or changed after emit

- Python: a closed or missing stdout (a broken pipe, `pythonw`) no longer
  stops `emit()` or loses the row. Lost audit lines are logged as an error
  on the `fasten` logger at most once a minute, naming a row and counting
  the lines lost since the last report; for log and API lines, stderr says
  so once.
- Python, Go: a SQLite insert retried after a lost commit returns the row
  that was stored. It printed a row that was never stored, so a capture of
  stdout failed to verify.
- JS: changing the row `emit()` returned no longer changes what is stored,
  and can no longer undo its redaction.
- Go: calling `Load` and `Reload` at the same time no longer deadlocks, and
  `Reload` no longer drops codes a concurrent `Load` added.
- Go: two loggers made from one `SlogHandler` keep their own attributes.

### Fixed: Python redaction patterns

- An `extra_value_redact_patterns` entry the core cannot compile raises
  `ValueError` naming it from `fasten.init()`, before the running config
  changes. Before, every detail became `{"_redact_failed": true}` with no
  warning.
- A detail that fails redaction for any other reason is still replaced by the
  unredactable marker, and the first failure of each kind is now logged as
  an error on the `fasten` logger, without the value.

### Fixed: Python `APILogger` keeps the app's exception

- When the app raised before `fasten.init()` had run, `APILogger` returned
  from its cleanup and the exception never reached the server. It is
  re-raised now.
- A failed API log write is logged as a warning and no longer replaces the
  app's exception or fails a request that was already served.
- When the app raises before its response starts, the API row records
  status 500, the status the server sends, and the request id.

### Changed: Python redacts every detail shape the same way

- A detail dict with a key JSON cannot encode, such as a tuple, is redacted
  with the same settings as any other detail: `extra_value_patterns`, the
  replacement and the size cap all apply. Its keys are kept as they are.
- A value JSON cannot encode, such as a `datetime`, is converted with `str()`
  and then redacted. `fasten.log` calls with such a field no longer raise.
- A value that cannot be encoded at all, such as a dict that contains itself
  or nesting too deep to encode, is replaced by the unredactable marker. A
  value whose `str()` raises becomes `<str failed>`; neither raises.

### Fixed: JS and Python DSN errors

- DSN errors name a scheme only when the DSN has one, that is when `//`
  follows it. A DSN such as `host:5432/db` or `user:password@host/db` gets
  `DSN form not recognised`; an unknown scheme such as `mysql://...` is
  still named.
- JS: a `FASTEN_API_DSN` or `FASTEN_SYSLOG_DSN` read as a file path that
  cannot be opened, such as `user@host/db`, fails with SQLite's error, as
  `FASTEN_AUDIT_DSN` does, instead of an error quoting the DSN.
- `fasten doctor` describes `FASTEN_AUDIT_DSN` as init opens it: a path
  such as `sub/my db=1.db` is a SQLite file, not a libpq keyword DSN.

### Changed: Python store DSNs (breaking for existing callers)

These DSNs opened a local SQLite file before and no longer do:

- `FASTEN_AUDIT_DSN` with a scheme other than `sqlite`, `postgres` or
  `postgresql`, such as `file:f.db` or `mysql://host/app`, which wrote to a
  file named after the URL path. It is refused, as `FASTEN_API_DSN` and
  `FASTEN_SYSLOG_DSN` refuse it, and `fasten doctor` reports it.
- `FASTEN_AUDIT_DSN` with `postgres` or `postgresql` in another case, such
  as `POSTGRES://...`. It opens Postgres, as the stream DSNs do, and
  `fasten doctor` describes it the same way.
- libpq's keyword form, such as `host=db dbname=app` or `tenant=blue.db`, in
  `FASTEN_AUDIT_DSN`, `FASTEN_API_DSN` and `FASTEN_SYSLOG_DSN`. It is
  refused, as JS, Rust and Go refuse it.

A DSN's scheme is read only at its start, as JS, Go and Rust read it:

- ` postgres://...` with a leading space or tab is a file path, not
  Postgres.
- On Python 3.10, `2026:a.db` opens that file instead of being refused.
- A bare path keeps a `;` or a tab: `a;b.db` opens `a;b.db`, not `a`.

### Added: Go stores from the environment

- `Init` opens the audit store from `FASTEN_AUDIT_DSN` when
  `Config.AuditStore` is nil, as Python, JS and Rust do: `postgres://` or
  `postgresql://`, `sqlite:///rel.db`, `sqlite:////abs.db` or a bare path,
  with `?table=` and `?wal=false`. `FASTEN_API_DSN` and `FASTEN_SYSLOG_DSN`
  take the same forms, Postgres included. A store passed in `Config`
  wins.
- `Init` checks every DSN, and everything else it can refuse, before
  opening any store. An unknown scheme, libpq's keyword form, a missing
  path or directory, or an invalid table name is an `Init` error naming the
  variable and no part of the DSN; a DSN error names a scheme only when
  `//` follows it. A store that cannot be opened is reported by the
  variable, scheme and error type; the stores that `Init` opened are closed
  again, and their files are left in place. A failed `Init` keeps the
  stores, retention and drainer it had.
- SQLite DSN paths, in `Init` and `OpenStreamStore`, are used as written:
  `%20` is not decoded, a lone `%` is accepted, and a `#fragment` is
  dropped, as in Python, JS and Rust.
- For existing `OpenStreamStore` callers: `?table=` and `?wal=false` on a
  bare path are now honoured (they used to be passed to the driver), and a
  DSN that starts like a scheme (`name:rest`) is refused, as in Python, JS
  and Rust. That includes a SQLite `file:` URI and a drive letter
  (`C:/x.db`); use `sqlite:///` or a bare path instead.
- `Init` again with the same DSN keeps its store; with another DSN, the old
  store is closed once the writes running on it have returned, and later
  rows go to the new store. A `SlogHandler` follows `Init` and `Close`: it
  writes to the stores of the latest `Init`, not those it was created with.
  `Init` can run while other goroutines emit and log.
- `Close` now also stops retention and closes the stores opened from the
  environment, within its timeout: a purge or write still running is left
  to finish, its stores are closed once it returns, and `Close` returns
  false. Emits do not wait for it, and a later `Close` waits for those
  stores up to its own timeout. Until the next `Init`, rows for those
  stores go to stdout or the in-memory rings only, and are not counted as
  store failures. Stores passed in `Config` are not closed and still
  receive rows.
- A set `FASTEN_*` variable named like a DSN that `Init` does not read (for
  example `FASTEN_AUDIT_DNS`) is reported once as `env_dsn_not_read`.

### Fixed: fasten tui

- The sys pane shows a row's `event` when the row has no `message`, as
  `fasten tail` does. Sys rows from every SDK carry `event`, so the column
  showed `—` before.

### Changed: JS (breaking for existing callers)

- `PostgresStore.query()` and `listUnshipped()` return rows with the wire's
  snake_case keys (`origin_id`, `monotonic_seq`, `source_node_id`,
  `tenant_id`, `pii_in_detail`, `shipped_at`, `prev_hash`, ...), the shape of
  `Row` and of what `insert()` returns, instead of camelCase. They also carry
  `wire_version`, `canonical_form_id`, `detail_salt` and
  `detail_commitment`, and `verifyChain` reads them.
- An integer in `detail` that a number cannot hold exactly reads back from
  `query()` as a `BigInt`. `JSON.stringify` throws on it without a replacer.
- `emit()` throws `ChainError` when `target` is not a string, or a row field
  is not a string or holds an unpaired surrogate, in both modes and before
  anything is written.
- A string `detail` given to `PostgresStore.insert()` must be JSON text of
  an object; other text is rejected with `AuditRowRejectedError`.
- `PostgresStore.insert()` and `insertSealed()` reject a row with its own
  `monotonic_seq` when another row holds that seq on its node.
- `AuditRepository.purge` is typed `purge({ before, respectUnshipped })`, as
  `PostgresStore` implements it.
- A failed write of the first stdout line is logged as
  `audit_stdout_failed`, not thrown.
- The drainer's `last_error`, `audit_drain_failed`, `audit_drain_degraded`
  and `audit_drain_dead_letter` record the error type only, as the other
  SDKs do. `audit_sync_fallback_failed` reports it as `error_type` (was
  `error`).
- `apiStore` is now used: it is the api stream's store (`StreamStore`). It
  was typed as an audit store and ignored; remove an audit store passed
  there.
- `init()` now opens the audit store from `FASTEN_AUDIT_DSN` when no
  `auditStore` is passed, so an app with that variable set starts writing
  to that store. An audit or stream DSN with an unknown scheme, or in
  libpq's keyword form, makes `init()` throw, naming the scheme only.
- `close()` waits for api and sys store writes and resolves false when they
  do not finish in its timeout, then closes the stores it opened from
  `FASTEN_*_DSN`.
- `init()` now reads `FASTEN_PERSIST_STREAMS`, `FASTEN_RETENTION_API` and
  `FASTEN_RETENTION_SYSLOG` when the matching option is not passed, and
  throws on a value it cannot use: a stream name other than `api` or
  `sys`, a stream named without a store or a store attached but not named,
  or a retention that is not a positive whole number of `s`, `m`, `h` or
  `d` (checked even when that stream has no store). A retention for a
  store without `purge()` throws too. An app with these variables set can
  now fail to start.

### Added: JS SQLite store, replication, reader and stored logs

- `SqliteStore` (`fasten-sdk/store/sqlite`) seals rows into the per-node
  hash chain as `PostgresStore` does, and shares one file with every SDK's
  SQLite store, adding the columns their tables lack.
- Replication on both stores: `ingestReplicated(rows, { localNodeId })`
  verifies a replicated batch, checks it against the stored rows, stores the
  verified prefix as it was sealed, and returns `{ inserted,
  rejectedFromSeq, reason }` (Python's and Go's `IngestResult`).
  `insertReplicated(row)` stores one sealed row.
  `listUnshipped(limit, { serviceId, sourceNodeId, exact })` can list only
  the rows an identity originated, with detail numbers exact for shipping.
  The engine adds `listUnshipped()`, `markShipped(ids)` and
  `ingestReplicated(rows)`, which throw `TypeError` without a store that
  has the method. A store's `listUnshipped` throws `TypeError` when only
  one of `serviceId` and `sourceNodeId` is given.
- HTTP reader (`fasten-sdk/reader`): `reader({ auth, ... })` serves
  `/audit`, `/audit/doctor`, `/correlate`, `/search`, `/sys`, `/api` and
  `/topology` with the Python and Go readers' parameters, responses and
  limits, over either store. `auth` is required (`{ bearer }`,
  `requireBearer()`, `{ verify }` or `"none"`), and `tenantScope` /
  `enforceTenantIsolation` scope every route.
- Stored sys and api logs: `PostgresStreamStore` and `SqliteStreamStore` on
  the stream tables the other SDKs use, `init({ apiStore, syslogStore,
  persistStreams, searchEnabled, retentionApi, retentionSyslog })`,
  `apiLogger()`, `writeApi`, `pushApi`, `pushSyslog`, `mintSentinel` and
  `isSentinel`. `SqliteStreamStore` methods return promises, and it creates
  its table on `init()` or first use.
- Both audit stores gain `search`, `sources`, `chainTail` and
  `query({ afterSeq })`.
- `init()` opens the audit, api and sys stores from `FASTEN_AUDIT_DSN`,
  `FASTEN_API_DSN` and `FASTEN_SYSLOG_DSN` when none is passed, with
  Python's DSN forms (`postgres://`, `postgresql://`, `sqlite:///rel.db`,
  `sqlite:////abs.db`, a bare path, `?table=`, `?wal=false`).
- `PostgresStore` and `PostgresStreamStore` recover when the database drops
  their connections: a dead idle connection no longer ends the process, and
  a read or transaction that meets one runs again on a new connection. A
  stream INSERT is not run again, so a lost connection cannot store a
  stream row twice; it counts as a failed write.
- `apiLogger({ path })` can rewrite the stored path. A request aborted
  before its response finished is recorded with status 499 and
  `aborted: true`. A request id that looks like a sentinel is not taken
  from the client.
- The reader matches the request path as sent, applies the tenant scope to
  every row it returns, and a scoped doctor reports only the caller's data.
  It resolves the tenant scope before reading query parameters, so a
  caller without a tenant gets 401, not 422.
  The doctor's chain block reports `sealed_rows` and gives `verified: null`
  when no sealed row was checked.
- `purge({ before })` on both audit stores takes a `Date` or a timestamp in
  any offset.
- A set `FASTEN_*` variable named like a DSN variable but not read is
  reported once at init (`env_dsn_not_read`).

### Added: the JS SDK seals and verifies rows

- The JS `PostgresStore` seals each row into the node's hash chain when it
  stores it, as Python, Go and Rust do. Writers in any of them share one
  chain per node on one table, and each verifies the others' rows.
- When the store returns a row with a hash, the engine writes it to stdout
  a second time, sealed; in raise mode `emit()` returns it. A retry of a
  stored id returns the stored row. A store whose `seals()` is true but
  that returns no hashed row is logged once as `audit_chain_row_unsealed`.
  `audit_chain_unavailable` is logged with no store, or a store whose
  `seals()` does not return true. A failed stdout write, or an `error`
  event on stdout, is logged as `audit_stdout_failed` with `error_code`.
- A row a store cannot seal as given is rejected with
  `AuditRowRejectedError` and dead-lettered at once; `AuditSealError`
  (retried) is left for other seal failures. When a COMMIT fails the store
  reads the row back once; `AuditOutcomeUnknownError` says it could not.
- `verifyChain(rows, {checkpoints, partial})` reports `sealedRows`,
  `checkpointsChecked` and the node of the first break. `seal`,
  `detailCommitment`, `canonicalJSON` and `parseJson` give the same bytes
  as the other SDKs; `parseJson` keeps each number as written.
- Checkpoints: `publishCheckpoints`, `FileCheckpointSink`,
  `HttpCheckpointSink`, `loadCheckpoints` and `checkpointsSince`, with the
  other SDKs' file format. `loadCheckpoints` throws `PartialLastLineError`,
  carrying the checkpoints read so far, when the last line was cut short.
- `PostgresStore` gains `chainRows`, `allChainRows`, `chainTips` and
  `insertSealed`, adds the columns a Python or Go table lacks, and has
  TypeScript types (`fasten-sdk/store/postgres`).
- A `BigInt` in `detail` keeps its digits.
- `spec/js-sealed-form2.json` and `spec/js-sealed-stdout.jsonl`, written by
  `scripts/gen_js_vectors.mjs` from the JS engine and store, hold sealed
  rows and the stdout lines for them; the Python and Go suites verify both.

### Added: Rust replication, recovery, stored logs, the HTTP reader and stores from the environment

- Replication in fasten-core and the Rust SDK: `ingest_replicated` verifies
  a batch of rows sealed on other nodes, checks it against the stored rows,
  stores the verified prefix exactly as sealed in one transaction, and
  reports the first break in `IngestResult { inserted, rejected_from_seq,
  reason }`, as the Python, Go and JS stores do; a custom store builds one
  with `IngestResult::stored` or `IngestResult::cut`, so the break's seq and
  reason are always set together. `list_unshipped_sealed` lists the rows an
  identity originated, `ReplicatedRow::to_json` and `from_json` carry them,
  and `mark_shipped` marks them. The engine has `fasten::list_unshipped`,
  `mark_shipped` and `ingest_replicated`, scoped to its service and node
  id; a row from its own node is a break. The SDK re-exports
  `ReplicatedRow`, `IngestResult` and `BatchError`.
- `insert_replicated`, the replicated insert of spec §5, on the stores.
- `purge(before, respect_unshipped)` on the Rust SDK stores. A failure is
  `Error::AuditStorePurge`. A purge is never run a second time on its own:
  when the connection is lost while it runs, the error says how many rows
  it deleted is unknown. The engine never purges audit rows; it purges only
  the sys and api stores, by `retention_api` and `retention_syslog`.
- `PostgresStore` (Rust SDK) connects again after losing its connection
  (SQLSTATE class 08 or 57 other than 57014, a socket error or a closed
  client) and runs a read or a whole transaction once more. A COMMIT cut
  short is never run again; an insert reads its row back once. A purge is
  not run again.
  `PostgresStreamStore` follows the same rule for reads and purges, and
  never runs an INSERT again.
- `init` opens the audit store from `FASTEN_AUDIT_DSN`, and the sys and api
  stores from `FASTEN_SYSLOG_DSN` and `FASTEN_API_DSN`, when the config has
  none, in the Python SDK's DSN forms. `init` again with the same DSN keeps
  the store it opened; with another one, the old store is closed.
  `fasten::close` releases the stores opened from DSNs, as the JS SDK's
  close does. `fasten::parse_dsn`, `audit_store_from_dsn` and
  `stream_store_from_dsn` are public. A set `FASTEN_*` variable named like
  a DSN that init does not read is reported once as `env_dsn_not_read`.
- DSN errors name a scheme only when the DSN has one (`//` follows it).
- A DSN that repeats `table` or `wal` uses the first value that is not
  empty, as Python's `parse_qs` does.
- Stored sys and api logs: `SqliteStreamStore` (`store-sqlite`) and
  `PostgresStreamStore` (`store-postgres`) on the table the Python, Go and
  JS stream stores use; `Config::api_store`, `syslog_store`,
  `persist_streams`, `retention_api`, `retention_syslog`,
  `search_enabled`; `FASTEN_PERSIST_STREAMS`, `FASTEN_RETENTION_API`,
  `FASTEN_RETENTION_SYSLOG`, `FASTEN_SEARCH_ENABLED`. Writes run in order on
  one thread per stream, at most 10,000 waiting; a failed write keeps the
  stdout line, marks the stream degraded and is reported by error type
  only.
- `fasten::log::api` for api rows, and `fasten::close`; `fasten::flush` also
  waits for stream writes. After `close`, log lines and api rows go to
  stdout only until the next `init`.
- A `limit` of 0 means no limit in every read: `StreamStore::query` and
  `search`, `AuditQuery::limit`, `AuditSearch::limit` and `list_unshipped`.
- HTTP reader, `fasten::reader`: `/audit`, `/audit/doctor`, `/correlate`,
  `/search`, `/sys`, `/api`, `/topology` from a plain request value, with a
  required auth choice (`Auth::bearer`, `require_bearer`, `Auth::verify`,
  `Auth::None`) and an optional tenant scope applied to every row. Where
  the Python and JS readers differ it follows JS; `rust/README.md` lists
  the differences. A `Response` carries `Content-Type` and leaves
  `Content-Length` to the server, and a `Request`'s `Debug` leaves out
  credential headers. No new dependency; `examples/reader.rs` runs it
  behind tiny_http.
- `AuditStore::query`, `count`, `search`, `sources`, `chain_tail` and
  `kind`, implemented by `SqliteStore` and `PostgresStore`.
- fasten-core: `store::stream`, `store::stream_sqlite::SqliteStreamStore`,
  `AuditQuery`, `AuditSearch`, `Source`, and the matching `SqliteStore` read
  methods. `ReplicatedRow`, `IngestResult`, `BatchError`, `Source`,
  `reader::Response`, `reader::Auth` and the `Dsn` variants are
  `#[non_exhaustive]`; `ReplicatedRow::new`, `Source::new` and
  `Response::new` build them. `AuditQuery`, `AuditSearch`,
  `StreamFilter` and `reader::Request` stay open to struct literals with
  `..Default::default()`.

### Changed: Rust and fasten-core

- `init` now opens a store when `FASTEN_AUDIT_DSN`, `FASTEN_API_DSN` or
  `FASTEN_SYSLOG_DSN` is set and the config has no store for it. An unknown
  scheme, a libpq keyword DSN, or a scheme whose store feature is not built
  makes `init` fail with `Error::InvalidConfig`, naming the variable and the
  scheme only, and leaves the stores of the last `init` as they were. So
  does a store from one of them that cannot be opened:
  `<variable>: cannot open the <scheme> store (<error type>)`, without the
  driver's text.
- A sys line without a request id now carries a sentinel id (`boot-…`, then
  `orphan-…`) instead of an empty string, as in Python and Go.
- After `init`, SDK sys events (such as `audit_chain_unavailable`) are also
  kept in the sys stream and its store.
- `insert_sealed` refuses a row whose `timestamp` or `shipped_at` is not an
  RFC 3339 timestamp the Python and Go stores can read, and stores both in
  the canonical form.
- fasten-core `mark_shipped` writes `shipped_at` with six fractional digits.
- fasten-core's `PostgresStore` treats SQLSTATE class 08 and 57 (other than
  57014) and socket errors as a lost connection, not only a closed client.
- fasten-core's drainer, which Python and Go use, records the error type in
  `last_error`, `audit_drain_failed`, `audit_drain_degraded` and
  `audit_drain_dead_letter`, not the error's text, as
  spec/drainer-conformance.md asks; a store error or row rejection that
  fasten-core builds itself is recorded as `Store` or `RowRejected`, and one
  that carries a type name, such as the Rust SDK's `AuditStoreRejected`,
  under that name. An insert callback's failure still reads
  `insert callback returned non-zero rc=<n>`.
- fasten-core's `PostgresStore::purge` is not run a second time after a
  lost connection; it returns a `Store` error saying the outcome is
  unknown.

### Added: the Rust SDK and fasten-core seal and verify rows

- The Rust SDK's `PostgresStore`, and a new `SqliteStore` behind the
  `store-sqlite` feature, seal each row into the node's hash chain when
  they store it, as Python and Go do. Rust, Python and Go writers on one
  table share one chain per node, and each verifies the others' rows.
- `fasten::verify_chain` checks a chain. Its result has `sealed_rows`, so
  a result with nothing sealed is visible, and the node and seq of the
  first break. The stores' `chain_rows` and `all_chain_rows` read rows
  with their detail exactly as stored; both load every row into memory.
- Chain checkpoints: `publish_checkpoints`, `FileCheckpointSink`,
  `load_checkpoints`, `checkpoints_since` and
  `verify_chain_with_checkpoints` (`CheckpointOptions::whole()` or
  `partial()`), with Python's and Go's file format and failure reasons.
  `load_checkpoints` returns `CheckpointFileError::PartialLastLine`, with
  the checkpoints read so far, when the last line was cut short. There is
  no HTTP sink yet; implement `CheckpointSink` for one.
- A stored row is written to stdout twice, unsealed and then sealed, and a
  synchronous `submit()` returns the sealed row. If the sealed line can't
  be written, `audit_stdout_failed` is logged and the row is still
  returned.
- A row with `monotonic_seq` 0 must have `origin_id` equal to `id`. A
  different row under an id that is already stored is rejected.
- `insert_sealed` stores a row sealed elsewhere with its detail text
  unchanged, so it keeps its hash. `seal_row` and `GENESIS` let an adopter
  store seal rows; such a store overrides both `AuditStore::seals` and
  `AuditStore::allocate_and_insert_originated`.
- New `Error` variants: `Seal`, `AuditStoreRead`, `Chain`,
  `CheckpointFile` and `Custom` (for a sink or store implementer's own
  errors). Read failures are no longer reported as insert failures.
- `PostgresStore::redact_rows` clears the salt to an empty string, where
  it wrote NULL before, as Python and Go do.
- Breaking: the Rust `Row` has three new public fields,
  `canonical_form_id`, `detail_salt` and `detail_commitment`. `Row` now
  implements `Default`, so a struct literal can end in
  `..Default::default()`.
- fasten-core: the `chain` and `checkpoint` modules give the same hashes
  as Python and Go, including detail holding lone surrogates, `NaN` or
  `Infinity`. `SqliteStore` and `PostgresStore` seal a row inserted with
  `monotonic_seq` 0, which also applies to `fasten_store_insert`; a row
  with its own sequence number is stored as given and stays unsealed
  unless it already carries a hash. New: `Store::insert_sealed`,
  `Store::chain_rows`, `Store::chain_tips` (returning `ChainTip`),
  `ChainRow::from_row` and `Error::Seal`.
- `spec/rust-sealed-form2.json` holds rows sealed by the Rust SDK; the
  Python, Go and Rust test suites verify it.
- A float exactly halfway between two shortest decimal forms, such as
  `1000000000000000.25`, is written with the even last digit, as CPython
  and Go write it.
- The core SQLite and Postgres stores open a table the Python SDK created,
  adding the `wire_version` and `pii_in_detail` columns it lacks.
- A row with its own seq at a node and seq another row already holds is
  rejected, also on tables without a unique `(source_node_id,
  monotonic_seq)` index such as those Python creates.

### Fixed: `spec/row-schema.json` accepts the rows five SDKs write

- The schema now lists `canonical_form_id`, `detail_salt`,
  `detail_commitment` and `pii_in_detail`, allows a `null` `detail` (a
  redacted row), and takes any non-empty `request_id`. Before, it rejected
  every sealed row and any row whose `request_id` was not 12 hex
  characters.
- Rows from the Python, Go, JS, Rust and C++ SDKs now pass. Swift rows
  still fail: Swift writes ids of `evt-` plus 16 hex characters where the
  schema has 20.
- The `timestamp` description says microseconds, as those five SDKs write.

### Fixed: JS keeps a detail key named `__proto__`

- A `__proto__` key in a detail parsed from JSON is kept and redacted like
  any other key. Before, redaction dropped it and its value.

### Fixed: Go reads rows with a NULL salt or commitment

- The Go SQLite and Postgres stores read a row whose `detail_salt` or
  `detail_commitment` is NULL as empty. Before, one such row made the whole
  query fail. Tables created by another SDK allow NULL there, and the Rust
  SDK writes it when it redacts a row.
- `NewPostgresStore` opens a table the Python SDK created. Before, it
  failed with `column "pii_in_detail" does not exist`, because it built an
  index on that column before adding the column.

### Added: Python wheels on the GitHub release

- Each `vX.Y.Z` GitHub release carries the Python wheels, for Linux (glibc
  2.34 or later, x86-64 and arm64) and macOS 11 or later. They are listed in
  `SHA256SUMS` and attested like the other release files. A beta is not on
  PyPI, so this is where its wheels are: download one and
  `pip install` the file. A wheel bundles `libfasten_core`.

### Fixed: Go keeps detail numbers exact

- A row read from the Go SQLite or Postgres store keeps each detail number
  as it was written. Before, `75.0` came back as `75`, so `VerifyChain`
  reported "detail does not match its commitment" on an unaltered row that
  Python had sealed, and an integer above 2^53 came back rounded.
- `Emit` stores and seals an integer above 2^53 with every digit. Before,
  `1234567890123456789` was sealed as `1234567890123456800`.
- Numbers in `Row.Detail` are now `json.Number` on rows returned by `Emit`
  and by the stores, as they already were on rows decoded from JSON. Code
  that asserts `float64` on a detail value needs `.Float64()` or `.Int64()`.

### Fixed: Python `Redactor` reports a missing `libfasten_core`

- `Redactor.redact()` raises `OSError` when `libfasten_core` can't be
  loaded. Before, it returned `{"_redact_failed": true}`, the marker for a
  value that can't be redacted, so a missing library looked like a
  redaction. `fasten.init()` already failed in this case; this covers a
  `Redactor` used on its own.
- Log calls still don't raise: the structlog processor and `fasten.log`
  before `init()` replace the values with `<unredactable>` as before, and
  now write one warning to stderr saying the library didn't load.

### Added: Rust request_id follows tokio tasks

- With the `async` feature, `fasten::scope_request_id(rid, fut)` keeps the
  request_id across every `.await`, and `fasten::spawn(fut)` carries the
  current id into a new task. Before, the id was thread-local only and was
  lost when a task moved threads.
- Inside a task, an id set by `with_request_id` wins over the task's id. An
  id the caller left on the thread does not.
- `with_request_id` restores the previous id when its closure panics. Before,
  the id stayed set on the thread.

### Changed: Rust SDK Postgres store supports TLS

- `PostgresStore` connects through native-tls, with `sslmode` working as in
  libpq: the default, `prefer`, uses TLS when the server offers it without
  checking the certificate; `sslmode=require` and `sslmode=verify-full`
  use TLS and check the certificate and host name; `sslmode=verify-ca`
  checks the certificate but not the host name; `sslmode=disable` uses
  plaintext.
- The `store-postgres` feature needs `pkg-config` and the OpenSSL headers
  on Linux.

### Changed: fasten-core Postgres store under `sslmode=prefer`

- With `sslmode` unset or `prefer`, the fasten-core store
  (`fasten_store_connect`) connects to a server whose certificate it can't
  verify, as libpq does. Use `sslmode=verify-full`
  (or `require`) to check the certificate and host name; `verify-full` is
  the value that is strict in every SDK.
- `sslmode=verify-ca` and `sslmode=verify-full` are accepted, as in libpq.
- A DSN with only `hostaddr` uses that address as the TLS host name, as
  libpq does, instead of failing the TLS handshake.

### Changed: store DSN errors

- Python, Go and C++ errors for an unsupported DSN scheme, a DSN with no
  path, or a Postgres connection string that can't be parsed name no part
  of the DSN. A Go sqlite DSN that can't be parsed as a URL gets a fixed
  message.
- The C++ fallback that calls the audit sink directly logs the first line
  of a store error.

### Fixed: Python verifies Go-sealed rows with small floats

- Go hashed `detail` numbers as Go's encoder writes them (`0.00005`, `1e-7`,
  `-0`), while Python, reading the stored row, hashes them as CPython renders
  them (`5e-05`, `1e-07`, `0`). Python then reported an untampered Go row as
  a commitment mismatch. Go now hashes every number as CPython renders it
  (spec `chain-replication.md` §1.3), so rows it seals from this release on
  verify in Python. Rows an older Go release sealed with such numbers still
  verify in Go, but not in Python.
- New cross-SDK vectors: `spec/go-sealed-numbers.json` (Go seals, Python
  verifies) and a `form2_numbers` case in `spec/python-sealed-forms.json`
  (Python seals, Go verifies).

### Fixed: `fasten tail`, `fasten-tui` and `fasten dump`

- `fasten tail` and the TUI send the reader token as `Authorization: Bearer`,
  which `fasten.reader.require_bearer` checks. They read it from
  `FASTEN_READER_TOKEN` or `--token`; `fasten tail` used `X-Fasten-Key`
  from `FASTEN_READER_KEY` / `--key`, and every request got a 401.
- A 401 says to set the token, instead of "reader unreachable" (tail) or an
  empty "(no rows)" table (TUI, which now shows fetch errors in its footer).
- The TUI draws its frame again: the key hints in its footer were read as
  markup and every frame failed to render. Its header and footer show their
  text instead of only a top border.
- `fasten dump --catalog PATH` loads a codes YAML file first. With no codes
  registered it exits 1 instead of printing nothing. A catalog that can't be
  read, isn't valid YAML or isn't UTF-8 is reported on one line.

### Fixed: C++ build and README

- Configuring with `-DSIMPLE_WEB_SERVER_DIR` no longer fails: the
  `reader_simplehttp` example target pointed at a file that doesn't exist,
  and is removed. Serve the reader with `fasten_reader_simplehttp.hpp`.
- `cmake_minimum_required` is 3.18, which `find_library(... REQUIRED)` needs.
- The README names the reader API (`fasten::reader::handle_*`), and
  `fasten_store_sqlite.hpp` names the right CMake target, `SQLite::SQLite3`.

### Fixed: Rust quickstart, severity on stdout, empty tenant

- The README quickstart compiles: `submit()?` now converts into
  `fasten::Error`.
- Audit rows on stdout carry `"severity": "info"`, lowercase like the store
  and `spec/row-schema.json`, not `"Info"`. Reading accepts either case.
- An empty `FASTEN_TENANT_ID` is treated as unset (null), as in Python.
  JS does the same.
- Removed the `store-sqlite` and `shim-tracing` features: they added
  dependencies (`sqlx`, `tracing`) but no code used them.

### Added: C++ `fasten::shutdown()` and `ShutdownGuard`

- `fasten::shutdown()` writes queued audit rows, stops the drainer, drops
  the audit sink and waits for sink calls still running on other threads.
  `fasten::ShutdownGuard` calls it at scope exit. The engine is a static,
  destroyed after `main()`'s locals, so a sink that writes to a store local
  to `main()` needs one of them before the store goes out of scope. Two
  `shutdown()` calls at once both wait for the drainer to stop.

### Fixed: closing a fasten-core store handle while it is in use

- `fasten_store_close` waits for calls running on other threads before it
  frees the handle. The caller still calls it once and starts no call once
  it has begun; a later call usually gets `FASTEN_ERR_NULL_ARG`.
- `fasten_store_from_callback` returns NULL, with an error, for a NULL
  callback.
- A string argument that isn't UTF-8 returns `FASTEN_ERR_NULL_ARG`; an
  invalid optional query filter used to be read as no filter.
- A redaction replacement that isn't UTF-8 is treated as unset (`***`) in
  fasten-core, so C++ and Go behave like Rust instead of failing every
  redaction.

### Fixed: C++ stores no longer drop rows while reporting success

- Row ids come from a generator seeded with 256 bits instead of one 32-bit
  `random_device` value, so two processes no longer draw the same ids. It
  is reseeded in a forked child, so the workers of a prefork server don't
  share ids either.
- The SQLite and PostgreSQL stores insert with `OR IGNORE` /
  `ON CONFLICT (id) DO NOTHING`. A different row whose id is already stored
  was dropped while the insert succeeded; it now throws
  `fasten::InsertRejected`. The same row inserted again still succeeds. On
  SQLite, a row another unique index refuses (such as a taken node seq) is
  rejected too, with a message saying so.
- Text with a NUL byte was stored cut at the NUL. The SQLite store now
  keeps it whole, as the Python, Go and fasten-core stores do; the
  PostgreSQL store, which can't store a NUL in text, throws
  `fasten::InsertRejected`.
- The PostgreSQL store throws `fasten::InsertRejected` for a row the server
  refuses (SQLSTATE class 22, 23 or 54), as the other SDKs dead-letter it.
- A SQLite error while checking a stored row (such as `SQLITE_BUSY`) is
  retried instead of rejecting the row.
- The drainer dead-letters a rejected row at once instead of retrying it.
- The SQLite store's next seq no longer falls back to 1 when its query
  fails; the insert fails instead.

### Fixed: fasten-core purge and mark_shipped

- `purge` reads the cutoff as an RFC 3339 timestamp (any offset) or a date
  (midnight UTC) and compares it in the stored UTC form. It was compared as
  given, as text: `"tomorrow"` sorted after every row and deleted the whole
  table, and an offset like `+05:30` or a lowercase `t` deleted rows up to a
  day newer than the cutoff. Any other cutoff, including a timestamp with
  no timezone, is now an error (`FASTEN_ERR_NULL_ARG` over the C ABI).
  The redaction cutoff is read the same way.
- `mark_shipped` takes any number of ids. It failed above 32,766 ids on
  SQLite and 65,535 on PostgreSQL.

### Fixed: C++ sys lines keep the SDK's own keys

- A log field named `shape`, `level`, `event`, `service_id` or `timestamp`
  is left out of the sys line and the sys ring, which hold the SDK's
  values. Before, the line could carry the key twice.
- A `request_id` field is the line's request_id, as in the other SDKs, and
  is written once.
- The engine's `tenant_id` wins over a `tenant_id` field; with no engine
  tenant, the field's tenant is used, as in Go and Python.
- Sys ring rows carry `service_id` and `timestamp`, as the line does.

### Changed: a row the database refuses is dead-lettered at once

- In queue mode, a store error that means the row itself can never be
  stored is no longer retried: Postgres SQLSTATE classes 22 (data
  exception), 23 (integrity violation) and 54 (program limit, such as a
  value too long for an index), and SQLite constraint and datatype-mismatch
  errors. The row is dead-lettered after one attempt, with the usual
  dead-letter event, and the rows behind it are stored. This applies to the
  fasten-core stores and to the Python, Go, JS and Rust SDKs; other errors,
  including class 42 (a revoked grant, a renamed table), are retried as
  before. The C++ PostgreSQL store rejects the same classes (see "C++
  stores no longer drop rows" above); Swift still retries a refused row.
- Rust: a custom `AuditStore` can return the new
  `Error::AuditStoreRejected` to say the same.
- Python: the Postgres stores reconnect only when the connection was lost,
  not on every `OperationalError`.
- Python and Go: `RequestIDMiddleware` / `RequestID` use a client's
  `X-Request-ID` only when it is 1 to 128 characters of letters, digits,
  `.`, `_` and `-`; otherwise the request gets a new id. The Python MQTT
  shim applies the same rule to `_req`.

### Changed: the Go and C++ readers need an auth choice

- Go: `NewReader` takes `WithAuth(middleware)`, which puts every reader
  route behind the middleware (for example `WithAuth(RequireBearer(""))`),
  or `WithoutAuth()` when the routes are authenticated outside the reader.
  With neither it panics. Code that calls `NewReader()` needs one of the
  two options.
- C++: `simplehttp::mount()` and `simplehttp::start()` no longer default
  the prefix and the auth function, and an empty auth function throws
  `std::invalid_argument`. `simplehttp::no_auth()` serves the routes
  without one.
- Python already requires `dependencies=` on the reader router.
- The Python FastAPI example has no default reader token: set
  `DEMO_READER_TOKEN`, or the reader answers 401.

### Docs: security scope and reader authentication

- `docs/security.md` and the README say which SDKs seal audit rows (Python
  and Go, with a bundled audit store), what verification detects, and what
  needs external checkpoints. Replication ingest is listed as a trust
  boundary, here and in `spec/chain-replication.md` §4.
- Reader authentication is documented for Go (`RequireBearer`) and C++ (the
  `simplehttp::start` auth function), with the routes each SDK serves.
- `SECURITY.md` says which dependency scans run in CI and which are run by
  hand.

### Changed: `pii_in_detail` codes behave the same in every SDK

- Swift: `emit` on a code with `piiInDetail` stores
  `{"_redacted": "***", "_pii_in_detail": true}` plus the keys in the new
  `Meta.detailPassthroughKeys`, as the other SDKs do.
- Go and JS: a code loaded from YAML with `pii_in_detail: true` is handled
  like one from `Register` / `register()`.
- YAML codes in every SDK that loads them (Python, Go, JS, Rust, C++) accept
  `detail_passthrough_keys`, a list of strings, and a `pii_in_detail` code
  is always short retention. Null, an empty value or a non-string item is a
  load error in all five.
- A passthrough key named `_redacted` or `_pii_in_detail` no longer replaces
  the marker.
- Swift: a `Meta` with `piiInDetail` is short retention, and a nested
  dictionary or array in `detail` is written as JSON instead of `null`.
- JS: `metaOf()` returns the same camelCase fields for a YAML code as for a
  registered one (`retentionClass`, `piiInDetail`, `highVolume`,
  `declaredUnused`, `detailPassthroughKeys`). Code that read
  `retention_class` from a YAML code's meta needs `retentionClass`.

### Changed: redaction covers more keys and value shapes

Every SDK now masks more by default, so values that were stored before may
be replaced now.

- Key names: `access-key` / `accessKey`, `session-id` / `sessionId`,
  `passphrase`, a key ending in `_pwd` or `-pwd`, and a key ending in `dsn`.
  A bare `key`, `auth` or `pwd` is not matched; add those with
  `extra_redact_keys`.
- Value shapes: encrypted PEM private keys, `github_pat_` tokens, Slack
  tokens, `scheme://user:password@` in a URL (`***URL_CREDENTIALS***`), and
  `Bearer` / `Basic` Authorization values (`***AUTH_HEADER***`).
- Card numbers are found anywhere in a string, unbroken or in a card layout
  (4-4-4-4 with an optional short tail, 4-6-5, 4-6-4) split by any
  whitespace or dashes. A number must start like a card (for example 3,
  4, 5 or 6, 2221-2720, 8600 or 9860), so a list of years or a dashed id
  is kept. A layout is tried only at the start or end of a run of digit
  groups, so a list of 4-digit values such as ports is kept.
- OpenAI keys match only when `sk-` is not part of a longer word, so an id
  such as `task-<uuid>` is kept.
- JS and Swift: a `detail` or log line over `FASTEN_MAX_DETAIL_BYTES`
  (default 64 KiB) is replaced by a truncation marker, as in Python and Go.

### Added: Python wheels with libfasten_core inside

- When fasten is published to PyPI (from the 1.0 release), PyPI gets one
  wheel per platform, each with `libfasten_core` in the package: Linux
  x86_64 and aarch64 (`manylinux_2_34`, glibc 2.34 or later, OpenSSL
  bundled by auditwheel) and macOS arm64 and x86_64 (11.0 or later).
  `pip install fasten-sdk` then needs no Rust build and no
  `FASTEN_CORE_LIB`. Other platforms get no wheel, so pip reports no
  matching distribution.

### Fixed: the Apache-2.0 licence ships with every package

- `LICENSE` now holds the full Apache-2.0 text; the copyright line moved to
  `NOTICE`. GitHub recognised the old file as no licence.
- The npm package, the wheel, both crates, the Go module and the GitHub
  release files include `LICENSE` and `NOTICE`.
- The npm package ships `src/` only, without `test/` and `examples/`.
- `fasten-core` has a README for its crates.io page.

### Fixed: Python `init()` fails when libfasten_core can't be loaded

- `fasten.init()` started without the core library when no drainer was
  needed (stdout-only, or a store with `audit_store_failure_strategy="raise"`),
  and every `fasten.log.*` line was then replaced by
  `{"_redact_failed": true, "_summary": "<unredactable>"}`, with no error.
  It now raises `OSError` saying how to install or build the library.
- A library that exists but can't be loaded (wrong platform, bad file, an
  older build missing a function) raises `OSError` naming its path.

### Changed: PyPI page shows the Python README

- `python/pyproject.toml` sets `readme = "README.md"`, so the PyPI page has
  a description. `twine check` no longer warns about it.
- `python/README.md` links point at github.com, since relative links lead
  nowhere on PyPI.

### Docs: C++ install steps

- `cpp/README.md` Install covers the release files (`fasten-cpp-vX.Y.Z.tar.gz`
  and the Linux x86_64 `fasten-core` library), a build from a clone, and a
  CMake project, with the compile and link flags each header needs.

### Changed: PyPI gets wheels only, no sdist

- An sdist would hold only the Python files: it installed, then the first
  `register()` or `emit()` failed with `libfasten_core not found`. Without
  one, pip on a platform with no wheel says there is no matching
  distribution.

### Docs: Go and Swift install steps

- `go/README.md`: `go get` alone does not build the Go SDK, since its cgo
  flags need `fasten-core` next to `go/`. The install section now clones the
  repo, builds `fasten-core`, and uses a `replace` directive.
- New `swift/README.md`: requirements, install as a local package
  (`.package(path: "../fasten/swift")`), and a quickstart.

### Changed: how releases ship

- A `vX.Y.Z` tag runs the Python, JS, Rust, C++ and Swift tests and the
  integration smokes, and a `go/vX.Y.Z` tag runs the Go tests, before
  anything is released.
- A beta tag such as `v1.0.0-beta.0` is a GitHub prerelease, with the
  release files below; PyPI, npm and crates.io get fasten from the 1.0
  release.
- Python versions follow PEP 440, so `v1.0.0-beta.0` is `1.0.0b0` in
  Python.
- On npm, a release goes under the `latest` dist-tag only when it is above
  every published release; a backport such as 1.0.1 after 1.1.0 goes under
  `release-1.0`.
- On npm, a release is staged by the workflow and becomes installable when
  a maintainer approves it with two-factor authentication.
- The Rust SDK needs Rust 1.90 (`rust-version`), as fasten-core does.

### Changed: Python, Rust and npm packages are named `fasten-sdk`

- `fasten` is taken on PyPI, crates.io and npm by unrelated projects, so
  the package has one name on all three: `pip install fasten-sdk`,
  `fasten-sdk = "..."` in `Cargo.toml`, `npm install fasten-sdk`.
- Python still imports `fasten`, Rust still uses `fasten::`, and the
  `fasten` and `fasten-tui` commands keep their names.
- JS imports change from `'@nerdapplabs/fasten'` to `'fasten-sdk'`, and
  the Postgres store from `'@nerdapplabs/fasten/store/postgres'` to
  `'fasten-sdk/store/postgres'`.
- Go (`github.com/nerdapplabs/fasten/go`) and `fasten-core` keep their
  names.

### Fixed: remaining log lines go through the redactor (Python, C++)

- Python: `fasten.log.*` before `init()` redacts the line before handing it
  to the stdlib logger. If libfasten_core can't load, the values are dropped.
- C++: the SDK's own sys lines on stderr are redacted, including the sink
  error text in `audit_sync_fallback_failed` and the core's message in
  `audit_drain_abandoned`.
- Python: fasten's own error log lines (drainer, retention, Postgres
  reconnect) give the exception type and traceback frames with the message
  redacted, instead of the raw message and traceback. The exceptions it was
  raised from are listed the same way. Drainer and retention lines use the
  engine's redaction settings; `start_purger()` takes a `redactor`.
- Python: before `init()`, the event is redacted on its own, so an
  oversize field doesn't drop it. An event that can't be redacted is
  replaced by the marker.

### Fixed: SQLite store files are created 0600 (Python, Go, Rust, C++, Swift)

- A new database file is now created owner-only (0600) instead of with the
  process umask: the Python `SQLiteStore` and `StreamStore`, Go
  `OpenStreamStore`, the fasten-core `SqliteStore` used by Rust, the C++
  `fasten_store_sqlite.hpp` `SqliteStore` and the Swift `SQLiteStore`. SQLite
  gives its -wal and -shm files the same mode. An existing file keeps its
  mode, and `:memory:` is left alone. A symlink to a missing file is
  followed, as SQLite follows it, and the file it names is created 0600.
- The stores that take a `file:` URI (Python `StreamStore`, Go
  `OpenStreamStore`, fasten-core, C++, Swift) treat the file it names the
  same way, unless it sets `mode=memory`, `mode=ro`, `mode=rw`, a true
  `immutable` or a `vfs`, or names another host. The path is decoded as
  SQLite decodes it, ending at a `%00`. These stores open a `file:` path as
  a URI even when SQLite is built without URI support, so the file SQLite
  opens is the one created 0600. Python `SQLiteStore` makes its path
  absolute, so it never reads a URI.
- Go `NewSQLiteStore` and `NewStreamStore` take a `*sql.DB` the caller opened,
  so the caller's driver creates that file.

### Fixed: an age purge no longer leaves a hole in a chain (all stores)

- `purge(before)` deletes, per `source_node_id`, only the rows below the
  lowest seq it keeps (a row at or after the cutoff, or an unshipped row when
  `respect_unshipped` is set). A row's timestamp is taken at emit and its seq
  at insert, so seq N+1 can be older than seq N; deleting by timestamp alone
  could remove N+1, keep N and N+2, and break `verify_chain` at N+2. An old
  row above a kept one now stays until that row ages out too (spec §2.3).
- Same SQL in the Python and Go SQLite and Postgres stores, the fasten-core
  stores (Rust, C++, Swift) and the JS `PostgresStore`.
- With `respect_unshipped`, a shipped row above an older unshipped row is no
  longer deleted.
- Rows at seq 0 (not chained) are still purged by age alone.
- A purge can now delete and report fewer rows than before. Each node's
  lowest kept seq is one walk up the (source_node_id, monotonic_seq) index,
  so the purge costs about what the old delete did.

### Added: chain checkpoints (Python + Go)

- A checkpoint records a node's latest sealed row (`source_node_id`,
  `monotonic_seq`, `hash`, `anchored_at`). Checked against checkpoints
  published earlier outside the store, verification now reports rows cut off
  the end of a chain and a chain re-sealed from genesis (spec §9).
- Python: `fasten.checkpoints` with `Checkpoint`, `FileCheckpointSink`,
  `HttpCheckpointSink`, `CheckpointStore`, `take_checkpoints`,
  `publish_checkpoints`, `load_checkpoints` and `checkpoints_since`, and
  `verify_chain(rows, checkpoints=..., partial=False)`. `SQLiteStore` and
  `PostgresStore` gain `chain_tips()`.
- Go: `Checkpoint`, `FileCheckpointSink`, `HTTPCheckpointSink`,
  `TakeCheckpoints`, `PublishCheckpoints`, `LoadCheckpoints`,
  `CheckpointsSince`, `ErrPartialLastLine`, `CheckpointOptions` and
  `VerifyChainWithCheckpoints`; `VerifyChain` is unchanged. `SQLiteStore`
  and `PostgresStore` gain `ChainTips`.
- A verify with checkpoints covers the whole chain by default: a
  checkpointed node with no rows, or whose rows start after or end before
  any of its checkpoints, fails. A partial verify (a page, one node) skips
  those checkpoints, so only a whole-chain verify detects a cut-off tail. With
  retention, pass only the checkpoints taken since the latest purge
  (`checkpoints_since` / `CheckpointsSince`): older ones fail.
- The file sinks drop an unfinished last line, left by a crash mid-append,
  before the next append, so the file keeps loading.
- The HTTP sinks send userinfo in the URL as Basic auth, treat a redirect
  as a failed publish, time out after 10 s by default, and leave userinfo
  and query out of error messages.
- `spec/checkpoint-vectors.json` holds cases both SDKs must agree on.

### Added: release provenance

- Each `vX.Y.Z` GitHub release carries Swift, C++ and Rust source archives
  and the fasten-core library for Linux x86_64; each `go/vX.Y.Z` release
  carries the Go module zip. Every file is listed in `SHA256SUMS` and has a
  GitHub artifact attestation. Only the highest
  `vX.Y.Z` tag is marked as the repo's latest release; `go/` tags,
  prereleases and backports are not.
- The source archives and the Go module zip are reproducible: rebuilding
  them from the tag with GNU tar, GNU gzip and the stock Python zlib gives
  the same bytes.
- PyPI uploads (from the 1.0 release) carry PEP 740 attestations.
- SECURITY.md lists the commands to verify a release for each SDK, including
  how to match the Go zip's `h1:` hash with `go.sum`.

### Fixed: ingest of repeated and unsealed rows, rows without a form id (Python, Go)

- A row sent twice in one batch on the same node, with the same hash, is a
  re-delivery: ingest stores it once instead of rejecting the batch from it.
- An unsealed row below a node's first sealed row, in the batch and in the
  store, is left out of the insert. Ingest no longer raises (Python) or fails
  the batch (Go) on it. One above a sealed row the store already holds for its
  node is a break at that row (spec §4).
- Python reads a sealed row with an empty or missing `canonical_form_id` as
  form "1" and stores it as "1", as Go does (spec §1.5), so it verifies in
  both SDKs. SQLite no longer skips such a row and Postgres no longer rejects it.

### Fixed: drainer stop, re-init and sys events (Swift)

- A row the drainer refuses because it has stopped (a re-init or `close()`
  raced the emit) is stored inline, with `audit_drain_abandoned` then
  `audit_drain_stored_inline`. Before, it was dropped without a log line.
- `configure()` on a running engine swaps in the new drainer under the engine
  lock before stopping the old one, so an emit during re-init always reaches a
  drainer. It logs `audit_drain_install_incomplete` when the old drainer's
  rows were not stored, counting from the swap, so a dead letter from
  earlier is not counted and one right after the swap is.
- New `Fasten.close(timeout:)` flushes for up to half the timeout, as Python,
  Go and JS do, then stops the drainer per spec §10. Queued rows get one
  attempt each, an insert in progress is waited for, and rows not stored are
  logged as `audit_drain_lost_at_stop` and make `close()` return false. It
  also stops old drainers a re-init is still retiring, all within the one
  timeout, and returns false if any of them lost a row, counting from before
  any of them stopped.
- An insert still running at the close deadline is reported lost but keeps
  running. If it then stores its row, `audit_drain_recovered_at_stop` with
  `row_ids` follows, as in Python. A lost report can be a false alarm; a
  loss is never missed. The drain thread keeps the drainer alive until that
  insert returns.
- The drainer now logs the spec §4 events: `audit_queue_high_water`,
  `audit_queue_near_full`, `audit_drain_failed`, `audit_drain_degraded`,
  `audit_drain_recovered`, `audit_drain_dead_letter` and
  `audit_drain_abandoned`, through the redacted log path.
- `flush()` counts dead-lettered and lost rows as settled (spec §6), so it no
  longer times out on a row that was dead-lettered while pending. It returns
  only after the row's event is logged and the depth is updated.
- `last_error` in the drainer stats is `"<ErrorType>: <message>"`.
- Rows and sys log lines read the service id, node id and redactor under
  the engine lock, so a concurrent `configure()` can't tear them.

### Fixed: queued rows, sys and log lines, re-init report (Rust)

- `submit()` stores a row inline when the drainer is stopping and refuses it,
  then emits `audit_drain_stored_inline`. If that insert fails too, it emits
  `audit_sync_fallback_failed {error_type, row_id}` and returns `Ok`, as
  Python and Go do. Before, such a row was dropped.
- With no drainer installed in queue mode, a failed inline insert also emits
  `audit_sync_fallback_failed` and returns `Ok`. Before, it returned the
  error with no sys event. Raise mode still returns the error.
- Redact sys and log lines (`fasten::log::*` included) with the configured
  extra keys and replacement, as the other SDKs do.
- SDK sys events (`audit_chain_unavailable`, `retention_purge_failed`,
  `pii_redaction_skipped_legacy_form`) go to stderr, as spec
  drainer-conformance §4 asks. `fasten::log::*` lines stay on stdout.
- Re-init emits `audit_drain_install_incomplete {flushed, unstored}` when the
  old drainer's flush timed out or rows it held were not stored (spec §10).
- A failed insert through the drainer is retried and reported by the store
  error's type (e.g. `AuditStoreInsert`) in `audit_drain_failed.error`,
  `audit_drain_dead_letter.last_error`, `audit_drain_lost_at_stop.error_type`
  and `queue_stats().last_error`. Before, it was reported as
  `InvalidTableName`.
- fasten-core: `Drainer::unstored_total` is now public, and the new
  `Error::Store(String)` is a store error that carries only its type. The
  drainer retries it, and it maps to `ErrBackend`. The C ABI is unchanged.
- `PostgresStore::redact_rows` returns only the ids it redacted.

### Fixed: `fasten doctor` absolute SQLite paths and structlog redaction after init (Python)

- `fasten doctor` reads the audit DSN path as the SQLite store does, so
  `sqlite:////abs/audit.db` and a bare `/abs/audit.db` are checked at that
  path instead of being reported as not found. The api DSN check takes its
  path from the same helper as the stream store, so a DSN such as
  `./api;v2.db` is checked at `./api`. The path it prints is the path it
  checks.
- `fasten.shim.structlog.configure()` uses the engine's current redactor for
  each event, so redaction settings from an `init()` that runs after
  `configure()` apply to structlog output and the stdlib bridge.

### Fixed: re-init drainer handoff and idle drainer (JS)

- Re-`init()` keeps the old drainer visible to `flush()` and `close()` until
  it has stopped. `close()` stops it within its own timeout and resolves
  false if it lost rows, and re-init emits `audit_drain_install_incomplete`
  when the old drainer's flush timed out or rows were not stored.
- A re-`init()` to raise mode, or with no store, flushes the old drainer for
  up to 5 s too, instead of giving a row in backoff one try. Rows it loses
  are reported with `audit_drain_lost_at_stop` and
  `audit_drain_install_incomplete`; a later `close()` reports only rows lost
  during that close, as in Python and Go.
- `resetForTests()` also stops the drainers a re-init is retiring, and
  resolves once they have stopped.
- An idle drainer waits for the next row instead of polling, so it no longer
  uses CPU or keeps the process from exiting.
- The phase-1 stdout audit line carries `prev_hash: ""` and `hash: ""`.
- `index.d.ts` adds `redactReplacement` and `queueDrainMaxAttempts` to
  `InitOptions`, the dead-letter and `capacity_semantics` fields to
  `QueueStats`, and `wire_version` to `Row`.

### Fixed: form-2 rows read back from stdout and the reader verify (Go)

- The sealed stdout line and the `/audit`, `/correlate` and `/search`
  responses now carry `detail_salt` and `detail_commitment`. Without them a
  form-2 row read back from either place failed `VerifyChain` in Go and
  Python and could not be ingested again.
- Canonical JSON writes DEL (0x7f) as `\u007f`, as Python's `json.dumps`
  does, so a row holding that byte hashes the same in Go and Python.
- Rows Go sealed earlier with DEL left raw still verify, in Go and Python:
  when the commitment or hash misses, the check is retried with DEL raw
  (spec §1.2).

### Fixed: redact values when the core can't parse the input (C++)

- Strings are now written as valid UTF-8 JSON: bytes that are not valid
  UTF-8 become U+FFFD, so the core can redact detail and log fields that
  contain them. Before, such fields were returned unredacted.
- If the core still returns an error, every value is replaced with the
  redaction token (keys are kept) and a `redact_failed` sys event with
  `error_type` is written to stderr and the sys ring.
- `fasten::flush()` during a re-init also waits for the drainer being
  replaced, not only the new one.
- The core drainer's sys events (`audit_drain_*`, `audit_queue_*`) now go
  through the SDK's sys log, redacted, so they reach `query_syslog()` as
  well as stderr. Their numbers and booleans stay JSON numbers and
  booleans on the stderr line.
- `fasten::flush()` with under 1 ms left, including `flush(0)`, no longer
  waits with no timeout: each drainer gets at least 1 ms, so it returns
  true at once when nothing is queued and false after 1 ms when rows are
  still pending.
- `fasten::flush()` while a re-init is stopping the old drainer waits for
  the stop to finish, and returns false if it does not finish in time.
- A re-init whose old drainer did not flush in time, or held rows that
  were not stored, emits `audit_drain_install_incomplete` with `flushed`
  and `unstored`.
- When the core returns an error, an `AUDIT_ROW_REDACTED` row keeps its
  numeric `redacted_seq`.

### Changed: Go SDK requires Go 1.26

- The Go module now declares `go 1.26.0`, up from `go 1.22`. It moves to
  modernc.org/sqlite v1.61.1 (from v1.34.4) for a current SQLite engine, and
  that release requires Go 1.26. Go 1.26 is the oldest Go release still
  supported upstream.
- Adopters on Go 1.25 or older need to upgrade Go before taking this release.

### Fixed: Swift `FastenStore` binding (#149)

- `close()` can be called more than once, and `deinit` goes through it. Calls
  after `close()` throw `FastenStoreError` instead of using a stale handle.
- The binding builds again: the status check compares with `FASTEN_OK`, the
  module map links `fasten_core`, and the build points at
  `fasten-core/target/release`.

### Fixed: Swift store-assigned monotonic_seq, no non-spec hash, PII redaction (#124)

- **Breaking:** the store assigns `monotonic_seq` inside the insert
  transaction (`BEGIN IMMEDIATE` on SQLite, spec §2.1), so two engines on one
  file and node no longer write duplicate seqs. `emit` hands the store a row
  with `monotonic_seq` 0, so a custom `AuditStore` must assign it, and the
  stdout line carries 0 too. `hash` and `prev_hash` are now empty. The old
  Swift hash did not follow spec §1, so `verify_chain` in Python and Go
  reported those rows as tampered. Rows are written unsealed, and `configure`
  logs `audit_chain_unavailable` once. A store given a non-zero seq writes it
  as given.
- `SQLiteStore` sets a 5 s busy timeout (`busyTimeoutMs`), adds the
  `pii_in_detail`, `canonical_form_id`, `detail_salt` and `detail_commitment`
  columns, and indexes `(source_node_id, monotonic_seq)` so the seq lookup on
  insert does not scan the table. `pii_in_detail` is set from the code's
  `Meta`. `init` throws if adding a column fails for any reason other than
  the column already existing.
- `Fasten.redactExpired(before:codes:reason:)` sets `detail` to null on rows
  of `codes` older than `before`, after writing an `AUDIT_ROW_REDACTED` row
  for each one (spec §7). `codes` defaults to `Fasten.piiCodes()`, which only
  holds codes registered in this process; a retention job that never calls
  `register` passes them. With no codes it logs `pii_redaction_no_codes` and
  redacts nothing. Rows are never deleted, and sealed form-"1" rows are not
  touched; their count is logged as `pii_redaction_skipped_legacy_form`. The
  SDK runs no retention loop, so call it on a schedule. `Meta` gains
  `piiInDetail`. A custom `AuditStore` that supports redaction implements
  `listRedactionCandidates`, `redactRows` and `countRefusedLegacyRows`; the
  default implementations throw.
- Rows written by the previous Swift release are form "1" with a hash that
  never covered `detail`, so `redactExpired` refuses them. If only Swift has
  written to the table, call `SQLiteStore.clearLegacySwiftHashes()` once to
  unseal them and let `redactExpired` reach them. Do not call it on a table Go
  or Python also write: their form "1" hashes do cover `detail`.
- The swift-crypto dependency is gone. `SQLiteStore.ping` and
  `maxMonotonicSeq` take the store lock, so calling them while the drainer
  inserts no longer crashes. The connection is opened with
  `SQLITE_OPEN_NOMUTEX`, so that lock is what serializes it on every platform.
- `AuditStore.maxMonotonicSeq(sourceNodeID:)` returns one node's highest seq,
  or the table's with nil; `maxMonotonicSeq()` is the table-wide shorthand.
  A custom `AuditStore` implements the new requirement.

### Fixed: Swift `SQLiteStore.insert` reports SQLite errors

- `insert` throws when prepare or step fails. Raise mode reports the error and
  the queue drainer retries the row; before, the row was dropped silently.
- `FastenError` conforms to `LocalizedError`, so `localizedDescription` carries
  the store's message.

### Fixed: C++ PII redaction (#124)

- `fasten::redact_expired(store, before, reason)` redacts rows of the codes in
  `pii_codes()` (`pii_in_detail`, or retention class short) older than
  `before`, as Python and Go do (spec §7). `detail` becomes the JSON literal
  `null`; rows are never deleted. An `AUDIT_ROW_REDACTED` row is inserted
  into the store before each row is redacted. There is no background loop:
  the adopter calls it on a schedule.
- `SqliteStore` and `PostgresStore` gain `list_redaction_candidates()` and
  `redact_rows()`, and the `prev_hash`, `hash`, `canonical_form_id`,
  `detail_salt` and `detail_commitment` columns. They are added to existing
  tables, with `pii_in_detail` for a table the Python store made; `SqliteStore`
  adds them under one write lock, so stores opening an old file at once don't
  fail. A sealed form-"1" row is never redacted.
- `redacted_seq` is a JSON number only in an `AUDIT_ROW_REDACTED` row's
  `detail`. In any other code's `detail` it stays a string, so the redactor's
  value checks still see it.
- Test for #92: two `SqliteStore`s on one file and one node get seqs 1..N.

### Changed: C++ seq, request ids, tenant_id on sys rows, `/audit` errors (#138)

- **Breaking for existing callers** who read these values:
  - `emit()` returns `monotonic_seq` 0 instead of a process counter that
    started at 1 on every run (spec §2.1, §8). The store allocates the seq.
  - `scheduler::job_run()` mints `sched-<id>`, not `scheduler-<id>`.
  - Sys rows carry the engine's `tenant_id`.
  - An `/audit` 500 answers `internal error` and logs the error type; it
    returned the store's message.

### Fixed: C++ drainer shutdown race, seq, request ids, reader scope (#138)

- `put()` could pass the stopped check and then use a store handle that a
  concurrent re-`init()` had just freed. put, stats and flush are now counted
  while they use the handle. `shutdown()` closes the core drainer first, which
  wakes a `put()` blocked on a full queue and drains the rest, then waits for
  those calls before freeing the handle. A row put on a stopped drainer
  (including one the sink puts during the drain), or refused by the core, is
  reported once as `audit_drain_abandoned`, and `emit()` stores it
  synchronously, logging `audit_drain_stored_inline` when the sink takes it;
  it used to vanish.
- `init()` builds its settings first and publishes them under one lock, which
  every reader takes, so a re-init no longer races an emit or a log line on
  another thread for the ids, the strategy or the redact config.
- `SqliteStore` and `PostgresStore` allocate the node's next seq in the
  insert's transaction (Postgres under the same advisory lock as the other
  SDKs), using a new `(source_node_id, monotonic_seq)` index. `PostgresStore`
  runs its schema setup under the Python store's bootstrap advisory lock, so
  stores opening an existing table at once no longer fail creating the index. `SqliteStore`
  waits up to 5 s for a lock held elsewhere, and rolls back when a statement
  or COMMIT fails, so the next insert can run.
- Timestamps use the canonical form with six fractional digits (§4.3).
- Sys rows always carry a `request_id`: the one in scope, else a
  `boot-<service>-<id>` sentinel until the first real id, else a fresh
  `orphan-<service>-<id>` one (persistent-streams §7).
- The JSON decoder writes `\uXXXX` escapes (and surrogate pairs) as UTF-8,
  and decodes `\b`, `\f` and `\/`; it used to keep the `u` and drop the
  backslash.
- The reader can be scoped to a tenant: `handle_sys/api/audit(params,
  tenant)`, `set_scoped_audit_query()`, `enforce_tenant_isolation()`, and a
  tenant resolver on the Simple-Web-Server adapter.
- New `Config::queue_drain_max_attempts` (spec §2, default 50).
- Tests cover drainer vectors V-1 to V-12. `sqlite_store_smoke` is built
  again: CMake looked for `SQLite3::SQLite3`, but FindSQLite3 names the
  target `SQLite::SQLite3`, so it was always skipped.

### Fixed: JS async store errors, drainer stop and `PostgresStore` (#137)

- Raise mode with a store whose `insert` returns a promise (such as
  `PostgresStore`): `emit()` returns a promise for the row that rejects with
  `AuditStoreError`. It used to return normally, and the rejection ended the
  process as an `unhandledRejection`. A sync store still throws from `emit()`.
  The TypeScript return type is now `Row | Promise<Row>`.
- The queue-mode fallback with no drainer logs `audit_sync_fallback_failed`
  for a rejected async insert too.
- Stopping the drainer (re-`init()`, uninstall) no longer drops rows
  silently. It cuts any backoff short and gives each row still queued one
  more attempt (spec §10). A row that fails it, or is still unstored when the
  timeout (5 s) passes, is reported as `audit_drain_lost_at_stop`, as in Go
  and Python, and `stop(timeoutMs)` resolves false. `flush()` counts a
  dead-lettered or lost row as done.
- New `close(timeoutMs)` (and `Engine.close()`) for shutdown: it flushes for
  up to half the timeout, then stops the drainer, and resolves false if a row
  was lost. A second `close()` while one runs waits for the same result.
- `audit_drain_degraded` reports the backoff about to start in
  `in_backoff_seconds`; it was always 0.
- `emit()` no longer makes up `monotonic_seq` from a per-process counter that
  restarted at 1 (spec §2.1, §8). It returns `monotonic_seq: 0`, and
  `PostgresStore` allocates the node's next seq in the insert transaction
  under the same advisory lock as Python and Go, using a new
  `(source_node_id, monotonic_seq)` index. Rows are still unsealed;
  `init()` logs `audit_chain_unavailable` (error) once to say so (§8.1).
  The first start after upgrading builds that index while the column
  ALTERs hold the table's exclusive lock, so on a large table create it
  beforehand (for the default table: `CREATE INDEX CONCURRENTLY IF NOT EXISTS
  idx_audit_log_node_seq ON audit_log (source_node_id, monotonic_seq)`).
- Audit row timestamps and `shipped_at` use the canonical form (§4.3).
- `PostgresStore` can share a table with the Python and Go stores: it inserts
  with a column list, adds the chain columns (and `pii_in_detail` on a table
  Python made), writes `shipped_at` in the canonical form instead of `NOW()`,
  reads `TIMESTAMPTZ` columns back in that form with their microseconds, filters on `tenantId`, and
  orders `query()` by timestamp.
- A table the JS store creates has the Python store's column order (Python
  reads by position) and empty, not NULL, `detail_salt` / `detail_commitment`
  (Go reads them as strings). A table an older JS store created keeps its old
  column order, with `pii_in_detail` before `shipped_at`; Postgres can't move
  a column, so recreate it before pointing a Python store at it.

### Fixed: JS PII redaction (#124)

- `fasten.redactExpired({ before })` clears `detail` (to `null`) on rows of
  the PII codes (`piiCodes()`: `piiInDetail` or SHORT) older than `before`,
  as Python and Go do (spec §7). It writes an `AUDIT_ROW_REDACTED` row for
  each one first, straight to the store, then clears it. Rows are never
  deleted, and a row sealed under form "1" is left alone and counted in
  `pii_redaction_skipped_legacy_form`.
- `init({ retentionPii: '30d' })` or `FASTEN_RETENTION_PII` runs it on init
  and then hourly. A re-`init()` during a pass runs the new config once that
  pass ends.
- `PostgresStore` retries its table setup on the next call when it fails,
  such as when Postgres isn't up yet; it used to fail every call until a
  restart.
- `PostgresStore` has `listRedactionCandidates()` and `redactRows()`, and
  takes an advisory lock while it creates its table, so two stores starting
  on a new table no longer fail with a duplicate-key error.

### Fixed: log output goes through the redactor (JS, Swift, Python)

- JS and Swift log lines, and JS drainer lines on stderr, are redacted as a
  whole, the message included, as Go and Python already do.
- Python: the structlog processor redacts the event too, and `configure()`
  gives the stdlib bridge the same `extra_redact_keys`.
- JS `extraRedactKeys` are matched as case-insensitive literal substrings,
  as in the other SDKs, in `emit()` as well as logs. They were regexes, so a
  key like `^ssn$` or `card_?num` no longer matches; list the plain names.
- `fasten doctor` no longer prints the DSN: `--json` reports
  `detail.backend` where it reported `detail.dsn`. It opens stores
  read-only, so it no longer creates a missing SQLite file or runs
  CREATE/ALTER TABLE, and it does not open a libpq `key=value` DSN.

### Fixed: Go `/audit/doctor` tenant scope and 500 bodies (#150)

- `/audit/doctor` uses the resolved tenant. A scoped caller gets its own row
  count, no host `tenant_id`, and on a chain break the verdict without
  `first_break_at` or a `reason` naming another tenant's row.
- The row count uses `CountFiltered`, so the Postgres store reports `rows` too.
  A custom store with only `Count` still reports `rows` to an unscoped caller.
- The chain sample is the node's newest 50 rows by `monotonic_seq`, through the
  new `ChainTail` on both built-in stores. The timestamp-ordered sample skipped
  seqs after a clock step back and reported a break on a clean chain.
- Reader 500s answer `internal error` and log a `reader_query_failed` sys line
  with the request id and the error type. The doctor's `last_error` and chain
  `reason` carry fixed text and log a `doctor_check_failed` sys line.

### Changed: replication ingest refuses the receiving node's own rows (Python + Go)

- A node's own rows come from its emit path, so ingest now stops at the
  first row whose `source_node_id` is the receiving node and reports it as
  the break, unless an earlier break is found. As with a stored conflict,
  other nodes' rows from that seq on are left for the sender to resend.
- Python: `Engine.ingest_replicated` and `fasten.ingest_replicated` check
  against the engine's `node_id`, and raise if it is empty.
  `replication.ingest`, `SQLiteStore.ingest_replicated` and
  `PostgresStore.ingest_replicated` take an optional `local_node_id`.
- Go: `SQLiteStore.IngestReplicated` and `PostgresStore.IngestReplicated`
  are unchanged.

### Added: engine-level replication ingest (Go)

- `Engine.IngestReplicated` and `fasten.IngestReplicated` ingest into the
  engine's audit store and check against its `NodeID`.
- `SQLiteStore.IngestReplicatedFor(ctx, localNode, rows)` and the same on
  `PostgresStore`, behind the new `LocalIngester` interface. A local-node
  row with `MonotonicSeq` below 1 is an error, since `RejectedFromSeq` 0
  means no break.

### Changed: replication ingest checks the stored rows (Python + Go)

- `ingest` / `IngestReplicated` now check a batch against the rows the store
  already holds, and reject from the first row that disagrees, where they
  used to keep the stored version and report the row as inserted: a row
  whose id, or node and seq, is stored with other content; a row that does
  not link to the stored row before or after it; an id repeated within the
  batch, on one node or two. A row
  stored with the same hash is still a re-delivery.
- Go SQLite stores raise `busy_timeout` to 5 s only while they write, and put
  back the pool connection's own value afterwards.

### Fixed: Python audit DSN path and `/audit/doctor` (#135, items 1–3)

- `SQLiteStore.from_dsn` keeps `sqlite:////abs/path.db` absolute, as the
  stream store already did. It used to create the file under the working
  directory. A relative path is made absolute when the store is built, so a
  thread that opens its connection after an `os.chdir()` uses the same file.
- `/audit/doctor` samples the node's newest 50 rows by `monotonic_seq` through
  the new `chain_tail()` on both built-in stores. The timestamp-ordered sample
  skipped seqs after a clock step back and reported a break on a clean chain.
  A store without `chain_tail()` keeps the old sample. Both stores add a
  `(source_node_id, monotonic_seq)` index, which this sample and the seq
  allocation use; it is not unique, since unchained rows all sit at seq 0.
  On an existing table the first `init()` after upgrading builds the index
  while holding the write lock, a couple of seconds at a million SQLite rows,
  so a busy node may want to create it beforehand.
- A scoped caller no longer sees the host `tenant_id`, or the row a chain break
  is on. The doctor's `last_error` and chain `reason` carry fixed text and log
  a `doctor_check_failed` sys line with the error type.
- `init()` sets the chain-unavailable flag from the new store: a store without
  `allocate_and_insert_originated` reports `verified: false` from the start,
  not only after its first emit.

### Fixed: Python stores on a table the Go SDK created

- Rows without a salt (unsealed, or form "1") now store an empty
  `detail_salt` and `detail_commitment` instead of SQL NULL. Go creates both
  columns `NOT NULL`, so on Postgres these inserts failed, and on SQLite
  `INSERT OR IGNORE` dropped the row without an error. Both stores read an
  empty value back as `None`, so rows read the same as before.
- The Postgres store selects its columns by name instead of `SELECT *`. Go's
  table orders them differently, so reads on it read the wrong column for
  most fields.
- The Postgres store reads Go's `TIMESTAMPTZ` timestamp and `shipped_at`
  columns, and `sources()` returns them in the canonical form.

### Changed: Python and Go redact unsealed rows (spec §7.1)

- PII redaction now covers unsealed rows (an empty `hash`) as well as form
  "2" rows: no hash covers their `detail`, so destroying it breaks nothing.
  These are the rows the core, Rust, JS, C++ and Swift SDKs write to a shared
  table. Python and Go used to skip them and count them as legacy rows on
  every pass, so their personal data outlived the horizon.
- Sealed form "1" rows are still skipped, and are now the only rows counted in
  the `pii_redaction_skipped_legacy_form` event and the Python warning.
- Adopters relying on unsealed rows keeping their `detail` past the PII
  horizon: it is now set to null after an `AUDIT_ROW_REDACTED` record, as for
  form "2" rows.
- Python's `fasten.chain.redact()` accepts unsealed rows too, matching the
  stores; it still raises on a sealed form "1" row.
- Python redaction now writes an empty `detail_salt` instead of SQL NULL, as
  Go does. On a table the Go store created the column is `NOT NULL`, so the
  update failed after the redaction record was written: on Postgres every pass
  added another record and the row was never blanked, and on SQLite the
  connection stayed in its transaction and other writers got "database is
  locked". The SQLite store now rolls back when the update fails, and both
  stores read an empty salt back as `None`.

### Changed: chain verification (Python + Go)

- A row with no hash is skipped only below its node's first sealed row; one
  at or above it is a break. The sealed row right after an unsealed one must
  link to `"genesis"`.
- A row given more than once is checked once, with its sealed copy
  preferred over an unsealed one (a stdout capture has both). Two sealed
  copies must have the same hash, and each must verify.
- Go now walks each node's chain separately, as Python does, so rows from
  several nodes no longer break on interleaving. Both SDKs report a
  duplicate `monotonic_seq` on one node, and `first_break_at` is the lowest
  seq that breaks on any node.

### Fixed: `mark_shipped` no longer breaks a row's hash (#123, Python + Go)

- Every canonical form hashes `shipped_at` as null (spec §1.1). Setting it
  after sealing changed the hash, so `verify_chain` failed on untouched rows.
- Emit always sealed with `shipped_at` null, so existing hashes don't change.
  A row sealed by calling `seal()` or `allocate_and_insert_originated` with
  `shipped_at` already set still verifies, over its stored value.

### Fixed: Rust SDK store-assigned monotonic_seq and PII redaction (#124)

- **Breaking:** `emit()` returns `monotonic_seq: 0`. The per-engine counter
  restarted at 1, so two engines on one node wrote duplicate seqs (spec §2.1).
  `PostgresStore` now gives a seq-0 row the node's next seq in the insert
  transaction, under the same advisory lock as the Python, Go and JS stores.
  Rows are not sealed, and `init()` logs `audit_chain_unavailable` (error)
  once to say so (§8.1).
- **Breaking:** `Row` gains public fields `prev_hash` and `hash` (both empty),
  so `Row { .. }` literals that list every field stop compiling.
- **Breaking:** `timestamp` and `shipped_at` use the canonical form
  `YYYY-MM-DDTHH:MM:SS.ffffffZ` (§4.3) in `PostgresStore`, in `Row`'s serde
  output (stdout audit lines included) and in sys-line `timestamp`s, which
  were milliseconds.
- `PostgresStore` can share a table with the Python and Go stores: it inserts
  with a column list, adds the chain columns, writes `''` for `detail_salt` /
  `detail_commitment`, and writes into `TIMESTAMPTZ` columns, mixed-case
  table names included. Store bootstrap
  takes the same advisory lock as Python, so stores starting together no
  longer fail on concurrent `CREATE TABLE`. Bootstrap adds a non-unique
  `(source_node_id, monotonic_seq)` index so the next-seq lookup stays cheap.
- Index names for tables whose `idx_{table}_{suffix}` would pass 63 bytes
  (table names of about 50 characters or more) now cut the table part and add
  a hash of the full name. Postgres truncated the old names to one, so only
  the first index was made and the seq index was missing. Shorter names keep
  their index names.
- PII retention: set `Config::retention_pii` (or `FASTEN_RETENTION_PII`), e.g.
  `"30d"`. A background thread redacts expired rows whose code is in
  `pii_codes()` (`pii_in_detail` or retention class Short): `detail` becomes
  `null` and an `AUDIT_ROW_REDACTED` row is written first (§7). Rows are never
  deleted. `redact_expired()` runs it by hand. `AuditStore` gains
  `list_redaction_candidates` and `redact_rows`, which default to
  `Error::Unsupported`, and `count_skipped_legacy_form`, which defaults to 0.
  `Config` gains `retention_pii`, so `Config { .. }` literals without
  `..Default::default()` stop compiling.
- `PostgresStore` redacts unsealed rows (`hash = ''`) whatever their
  `canonical_form_id` (spec §7.1). A sealed form-`"1"` row is never redacted:
  its detail is inside the hash. Such rows past the cutoff are counted and
  logged as `pii_redaction_skipped_legacy_form` (warn).
- Stopping the purger (`init()` again, `reset_for_tests()`) waits at most 2 s.
  The purger stops after the row it is on. Dropping an `Engine` stops its
  purger too.
- **Breaking:** `Error` gains `Unsupported` and `InvalidRetention` and is now
  `#[non_exhaustive]`, so `match`es on `Error` need a wildcard arm. Later
  variants will not be breaking.

### Fixed: fasten-core stores keep the chain fields (#139, item 1)

- `SqliteStore` and `PostgresStore` store `prev_hash`, `hash`,
  `canonical_form_id`, `detail_salt` and `detail_commitment` and read them
  back. A sealed row passed to `fasten_store_insert` used to be stored without
  its hash, so every `fasten-core/bindings/*` package lost the chain.
  A row sent with `monotonic_seq: 0` gets a store-allocated seq and is stored
  unsealed: its chain fields are dropped, as Python and Go overwrite them on
  allocation, since a hash sealed over another seq could never verify.
- `Row` has these as typed optional fields instead of leaving them in
  `extra`. A row passed through the C interface or the drainer keeps an
  absent field absent. A row read back from a store carries `prev_hash` and
  `hash` (`""` when unsealed) and `canonical_form_id` (`"1"` by default), as
  Python's rows do; salt and commitment only on a form "2" row.
- Opening a store adds the five columns to a table an older fasten-core
  created. It checks the table first and only alters what is missing, so
  opening an up-to-date table takes no write lock (SQLite) and runs no
  `ALTER TABLE` (Postgres). Salt and commitment are written as `''` when absent, so a table the
  Go store created (NOT NULL there) accepts the row; both read back as absent.
- Every table now has the chain columns, so redaction always applies the
  spec §7.1 rule: unsealed and sealed form-"2" rows are redacted, sealed
  form-"1" rows are refused.

### Fixed: fasten-core stores assign monotonic_seq; PII redaction (#124)

- `SqliteStore` and `PostgresStore` now allocate `monotonic_seq` when a row
  arrives with `monotonic_seq: 0`: next seq for its `source_node_id`, in the
  insert transaction (`BEGIN IMMEDIATE` on SQLite, the shared
  `pg_advisory_xact_lock` on Postgres). Two handles on one store no longer
  write duplicate seqs (#92). Rows stay unsealed (spec §8.2). A non-zero seq
  is written as given, under the same lock on Postgres, so it cannot take
  the seq a concurrent seq-0 insert has just picked.
- **Breaking:** fresh tables get `UNIQUE (source_node_id, monotonic_seq)`.
  A row that reuses a node's seq there now fails with the new
  `Error::SeqClash`, and the drainer dead-letters a row with an explicit
  seq at once instead of retrying (a seq-0 row is retried, as it gets a
  fresh seq); before, the row was stored with the duplicate seq. A repeated
  `id` is still a no-op (`ON CONFLICT (id) DO NOTHING`).
- Opening a table created before this release adds a non-unique
  `idx_<table>_node_seq` index, so seq allocation does not scan the table.
  The first open builds it while holding the write lock (SQLite) or a
  `SHARE` lock on the table (Postgres); create it beforehand on a big,
  busy table. Opening a table that is already up to date runs no DDL and
  takes no write lock.
- PII retention by redaction (spec §7.1): `list_redaction_candidates` and
  `redact_rows` on the `Store` trait, exported as
  `fasten_store_list_redaction_candidates` / `fasten_store_redact_rows`.
  `detail` becomes JSON `null` (and `detail_salt`, when the table has one,
  `''`); rows are never deleted. On a table shared with a sealing SDK,
  sealed form-`"1"` rows are left alone and `list_redaction_candidates`
  reports how many it left out (`skipped`; the C export's `out_skipped`, may
  be NULL); sealed form-`"2"` rows are redacted. The SQLite store binds ids and codes
  in chunks of 500 inside one transaction, so long lists stay under SQLite's
  bound-variable limit.
- `PostgresStore` takes the `fasten.bootstrap.<table>` advisory lock (same key
  as Python) around its schema bootstrap, so stores opening a fresh database
  at once no longer fail on a duplicate `pg_type` key.
- Spec: §8.2 (allocation without sealing), §2 and §2.1 state `prev_hash`
  comes from the node's last sealed row, §2.1 makes the node-keyed
  `pg_advisory_xact_lock` the required Postgres lock, and §7.1 makes
  redacting unsealed rows the rule for every SDK.

### Changed: shared drainer stop, install and close (fasten-core C ABI)

- `fasten_drainer_start` on a handle that already has a drainer flushes
  the old one (up to 5 s) before stopping it, and reports rows it could
  not write in an `audit_drain_install_incomplete` sys event.
- `fasten_drainer_close` and `fasten_store_close` wait for the drain thread,
  including a store callback in progress, and for an old drainer a
  concurrent install is still stopping. A slow stop emits
  `audit_drain_stop_slow` instead of returning early.
- `fasten_drainer_enqueue` returns the new `FASTEN_ERR_DRAINER_STOPPED` (10)
  when the drainer is stopping and the row was not queued.
- An insert callback can return `FASTEN_INSERT_REJECTED` (any negative code)
  for a row the store will never accept; it is dead-lettered at once
  instead of being retried for the whole retry budget.
- A row that fails its one attempt at stop is now reported with
  `audit_drain_lost_at_stop` (`error_type`, `row_id`) instead of
  `audit_drain_dead_letter`, and no longer counts in `dead_lettered_total`
  or the dead-letter ring. `audit_drain_install_incomplete` reports
  `unstored` (rows dead-lettered or lost at stop) in place of
  `dead_lettered`.
- The queue is no longer allocated up front, so a large `capacity` costs
  nothing until rows arrive.

### Changed: Python queue mode stores rows in the background

- In queue mode (the default), `emit()` hands the row to a fasten-core
  queue and returns it before it is stored: `monotonic_seq` is 0 and
  `hash` is empty, and the store seals the row when it lands. Use
  `audit_store_failure_strategy="raise"` to get the sealed row back.
- A failed insert is retried with backoff and dead-lettered after
  `queue_drain_max_attempts`. A row the store rejects outright (DB-API
  `DataError` / `IntegrityError`) is dead-lettered at once.
- `emit()` blocks while the queue is full.
- A forked child (gunicorn `--preload`, Celery prefork) opens its own
  queue. `fork()` waits up to 1 s for an in-flight store insert, so a
  child does not inherit SQLite mid-insert, and an insert stuck on a
  database lock does not hold up `fork()`; the parent then emits
  `audit_drain_fork_during_insert`, stored from another thread so a
  stalled syslog store does not hold up `fork()` either. A child that
  cannot open its queue emits `audit_drain_reinstall_failed`.
- `fasten.close(timeout=5.0)` (and `Engine.close`) flushes for up to half
  of `timeout`, then closes the queue, which gives each row it still holds
  one more try. It returns within about `timeout`: no store call starts
  after that, one still running is left behind, and rows not stored are
  reported as `audit_drain_lost_at_stop`. It returns False only if a row
  was lost, including one an emit racing `close` failed to store inline,
  and every row counted lost is reported before it returns.
  Sys events past the deadline go to stderr and the ring but not the
  syslog store, which is then marked degraded. A row reported lost and
  stored later, by a left-behind call, retire or an inline emit, gets
  `audit_drain_recovered_at_stop`, unless the process exits first, so a
  row reported lost may still have been stored. The exit hook calls
  `close(5.0)`, so a hanging store does not hold interpreter exit, and
  the process exits normally: exit status and other atexit hooks are
  unaffected.
- Re-`init` waits at most 10 s for the queue it replaces, which
  fasten-core flushes for up to 5 s, and reports rows still held then as
  `audit_drain_lost_at_stop`, so a hanging store does not block
  `fasten.init()`, and a store call stuck in the old store does not hold
  up the new queue's inserts. If the old queue's flush timed out or a row
  it held was not stored, the new queue emits
  `audit_drain_install_incomplete` (`flushed`, `unstored`). While the old
  queue retires, `flush()` also waits for its rows, and `close()` waits for
  it within its own timeout and reports the rows it still holds then as
  lost. Rows the old queue loses keep the engine's
  `audit_write_swallowed()` flag set when re-init builds a new store over
  the same database (the same SQLite file or Postgres DSN and table, as
  `FASTEN_AUDIT_DSN` does); only a different store clears it.
- Only Python code runs on the queue's thread, so a store call left
  behind at exit cannot abort the process during interpreter finalization
  (CPython before 3.14 on Linux).
- The queue's sys events are written to stderr before the syslog store,
  so a hung syslog store can't hold them back.

### Changed: Go queue mode stores rows in the background

- In queue mode (the default), `Emit` hands the row to a fasten-core
  queue and returns it before it is stored: `MonotonicSeq` and `Hash`
  are zero, and the store seals the row when it lands. Use
  `AuditStoreFailureStrategy: "raise"` to get the sealed row back.
- A failed insert is retried with backoff and dead-lettered after
  `QueueDrainMaxAttempts`. A row the store rejects outright (Postgres
  SQLSTATE class 22/23, a SQLite constraint) is dead-lettered at once.
- `Emit` blocks while the queue is full, and that wait does not observe
  `ctx`.
- `fasten.Close(timeout)` flushes and stops the queue; call it on
  shutdown instead of `Flush` so a row still being retried is stored or
  reported. It returns within about `timeout`, even when a store call
  ignores `ctx` (a store of your own waiting on a server that stopped
  answering);
  that call finishes in the background. It reports rows not stored by
  then as `audit_drain_lost_at_stop`, and returns false only if a row
  was lost. A second `Close` while one runs waits for it and returns the
  same result. Emits after `Close` are stored inline without an
  `audit_drain_abandoned` event.

### Fixed: C++ queue mode reads columns from the row, not from `detail` (#147)

- The drainer hands each row to the sink as JSON, and every column was found
  by a substring search over it. A `detail` key named like a column that is
  null or left out (`tenant_id` with no engine tenant, `shipped_at`) set that
  column on the stored row, and a `detail` key `pii_in_detail` could clear
  that flag. Columns are now read from the row's own members.
- `detail` is bounded by the same scan, so a value containing `}` no longer
  cuts it short (#138, point 1).

### Changed: reworded messages (all SDKs)

- Reader error bodies (Python and Go): `search requires sys persistence:
  configure a syslog store`, and the same shape for `requires api
  persistence` and `requires an audit store with a search method`. The
  em dash and the `(FR1)` suffix are gone.
- These errors read `x: y` where they read `x — y`: the catalog loaders,
  init, reader auth and table names; Go's unknown audit code at emit;
  Python's `requires an audit store` from `verify` and `redact`; the
  core's `sslmode` TLS error; and Java's not-implemented message. Others
  still use the dash, such as Go's `NewReader` tenant panic, the
  search-disabled and transport-not-initialised bodies, Python's
  durable-storage DSN error and Swift's `register` errors.
- Python `fasten.reader.router` and Go `NewReader` config errors drop
  their `P1-44` / `P1-45` references.
- JS: the `_clearRustRegistry` test hook is now `_clearCoreRegistry`.
- Spec: `drainer-conformance.md` now says a dip into the 50–80 % band
  re-arms neither threshold flag, which is what the drainer does; it said
  both.

### Added: canonical form "2", PII retention by redaction, store-side sequencing in Go (#95, Python + Go)

- Rows are sealed in canonical form `"2"`: the hash covers a salted
  commitment to `detail` (`detail_salt`, `detail_commitment`) instead of
  `detail` itself, so `detail` can be destroyed later without moving the
  row's hash (`spec/chain-replication.md` §1.4). The columns are added to
  existing SQLite and Postgres tables; form `"1"` rows keep their hashes and
  still verify. `verify_chain` checks the commitment whenever `detail` is
  present, and a row with `detail` but no salt fails. A row whose `detail` is
  cleared skips the check.
- PII retention: the codes that carry personal data are derived from the
  catalog (`pii_in_detail`, or retention class `short`). With a PII horizon
  set (`retention_pii` in Python, `RetentionPII` in Go, or
  `FASTEN_RETENTION_PII` in either), the purger redacts those rows' `detail`
  once they pass it. It never deletes audit rows, and without a PII horizon
  audit rows are not purged at all.
- Each redaction writes an `AUDIT_ROW_REDACTED` row (spec §7.2), one per
  redacted row, through a path that raises: if that record cannot be
  stored, the row keeps its `detail` and is redacted on a later run.
- Go allocates `monotonic_seq` and `prev_hash` in the store's insert
  transaction (SQLite `BEGIN IMMEDIATE`, Postgres an advisory lock on the
  node), as Python does, and Go's SQLite and Postgres stores add
  `UNIQUE(source_node_id, monotonic_seq)`, so two engines writing for one
  node make one chain.
- CI builds fasten-core with Rust 1.90, read from `rust-toolchain.toml` by
  every job; a check keeps it equal to fasten-core's `rust-version`. The
  Cargo lockfiles are committed and every `cargo` call uses `--locked`.

### Fixed: reader tenant scope and auth, Postgres TLS, store-side sequencing in Python (#85, Python + Go + fasten-core)

- Reader tenant scope: `router(tenant_scope=...)` (Python) and
  `NewReader(WithTenantScope(...))` (Go) resolve the caller's tenant, ignore
  any `?tenant_id=` and scope every route to it, `/correlate`, `/search`,
  `/topology` and the `/audit/doctor` row count included. A scope that
  resolves to no tenant, or to an empty one, is a 401.
  `enforce_tenant_isolation=True` / `EnforceTenantIsolation()` refuses to
  build a reader without the hook.
- Reader auth: Python's `router()` requires `dependencies=` (`[]` mounts it
  without auth); `require_bearer()` and Go's `RequireBearer()` check a
  bearer token from an environment variable and fail at startup when it is
  unset.
- Size caps: a `detail` over `FASTEN_MAX_DETAIL_BYTES` (default 64 KiB) is
  replaced by a truncation marker before it reaches the ring or the store;
  `q=` is capped at 1024 characters; a `detail` too deeply nested to redact
  is written as an `_redact_failed` marker instead of as sent.
- fasten-core Postgres: built with TLS by default; with `sslmode=require`
  it no longer falls back to plaintext, and a build without TLS refuses a
  DSN that asks for it.
- Python allocates `monotonic_seq` and `prev_hash` in the store's insert
  transaction, so several engines on one node make one chain, and
  `verify_chain` names a duplicate sequence number as a duplicate
  allocation rather than tampering. A retried Postgres insert returns the
  row that was stored; concurrent schema setup on one table is serialised.
- Python hashes form `"1"` timestamps as `+00:00`, as Go does, so Go
  verifies Python-sealed rows (#91).

### Fixed: sys and api rows are redacted on every path (#84, Python + Go)

- Rows pushed straight to the sys and api streams, Go's `LogSys`, the slog
  handler's rows in fasten's ring, and the drainer's own sys events now go
  through the redactor before they reach stdout, the ring or a store. The
  slog handler still passes the original record to the handler it wraps.
- When storing a row fails, the stderr line names the error type only, not
  its message, which can quote the row.

### Added: unified correlation, search and stream persistence (gh #58, Python + Go)

- **Stream persistence**: opt-in durable `api`/`sys` streams (SQLite +
  Postgres), written through behind the ring, with per-stream retention
  (`purge(before=...)`) and a background retention loop that calls purge on a
  schedule when `retention_api` / `retention_syslog` (config, or env
  `FASTEN_RETENTION_API` / `FASTEN_RETENTION_SYSLOG`) is set. Durations look
  like `"7d"` / `"24h"`.
- **`persist_streams` allowlist**: an explicit config knob (Python
  `fasten.init(persist_streams=...)` / Go `Config.PersistStreams` / env
  `FASTEN_PERSIST_STREAMS`) that must exactly match the streams with stores
  attached. A mismatch fails Init in either direction: a stream named
  without a store, or an attached store missing from the allowlist. When
  unset, persistence follows store attachment (the default).
- **Correlation**: `GET /logs/correlate?request_id=X` fans out to audit, api
  and sys in one call, and signals truncation with `counts`/`totals`.
- **Search**: `GET /logs/search?streams=audit,api,sys` (comma-separated
  subset; default `sys`), plus a gated `q=` on `/logs/sys`. `since=` is
  mandatory, results are hard-capped and unranked, and the feature is opt-in
  via `search.enabled` / `FASTEN_SEARCH_ENABLED`. Each named stream must have
  a store; ring-only streams report `errors.<stream>` instead of an empty
  match list. Results come back in stream order sys, api, audit, the same as
  `/correlate`.
- **Completeness**: every read reports `store` / `ring` / `store-degraded`
  per stream.
- **Structured field indexes** on `api`/`sys` (`method`/`path`/`status`,
  `level`/`service_id`/`event`) for fast, indexed lookups.
- **Sentinel `request_id` invariant**: `boot`/`orphan` (automatic) plus the
  `sched`/`bg`/`lib` namespaces, so every persisted stream row can be
  correlated. Covered by a conformance test that runs boot, request,
  background work and shutdown in sequence.
- **Query translator** (`fasten.query`): turns natural-language or smart-box
  text into structured chips plus a bounded `q=`. It is an interface with a
  deterministic reference parser, not a new endpoint.
- **Reader parity**: Go gains `/topology`, the `tenant_id`/`actor`/`target`
  filters on `/audit`, and `redactor`/`chain`/`worker_pid` in
  `/audit/doctor`.
- `spec/persistent-streams.md`: the normative contract for schema,
  completeness, sentinels, retention and constrained search.

### Changed: canonical UTC timestamp form on both SDKs

- Every outbound fasten timestamp now uses the canonical form named in
  spec §4.3: **RFC3339 with exactly six microsecond digits and always `Z`**
  (`2026-08-21T10:00:00.500000Z`, 27 chars). This covers audit
  `timestamp`/`shipped_at`, stream `timestamp`, purge cutoffs, drainer sys
  events, `/audit/doctor` `last_verified_at`, and the retention-loop cutoff:
  every place the two SDKs used to disagree.
- **Fixes** the cross-SDK window truncation that skipped Python rows 0.5 s
  after a Go `since` bound (Python emitted `…:00.500+00:00`; Go emitted
  `…:00Z` because `RFC3339Nano` strips trailing zeros), and the Go-only
  same-second inversion where whole-second rows sorted above fractional rows
  in the same second (`'Z'` 0x5A > `'.'` 0x2E).
- **One form, one parser.** The reader parsers (`parseCanonicalTS` in Go,
  `parse_canonical` in Python) are strict. Any other form is a bug at the
  source and fails loudly instead of being silently converted.
- Pinned by matching conformance tests in each SDK
  (`python/tests/test_canonical_ts.py`, `go/canonical_ts_test.go`) that
  assert byte-identical output for the same instant and reject every
  non-canonical form.

### Changed: ring filter semantics now match the store (gh #58, Python)

- `python/fasten/store/ring.py` filter comparisons switched from lax to
  strict to match the store (`spec/persistent-streams.md` §4). This closes a real divergence
  between ring and store:
  - `level` is now case-sensitive (`level == "ERROR"` no longer matches `error`).
  - `method` is now case-sensitive (`method == "GET"` no longer matches `get`).
  - `path` now requires an exact match, not a substring (`path == "/users"` no
    longer matches `/users/42`).
- **Breaking for existing callers** who relied on the lax behaviour without
  persistence attached. If a dashboard calls `/logs/sys?level=ERROR` and rows
  were logged with `error`, or `/logs/api?path=/users` for prefix matches, the
  query now returns zero rows. Match the case of your query values to what
  the emitter writes, or switch to an indexed store-backed read.

### Fixed: reader hardening (gh #58, Python + Go)

- `/sys`, `/api`, `/audit` and `/correlate` reject a non-positive `limit` (a
  negative limit became `LIMIT -1`, an unbounded read on SQLite and a 500 on
  Postgres).
- `completeness.audit` no longer reports `store` in stdout-only mode (no
  audit store); it reports `ring`.
- The ring treats a `None`/absent timestamp the same way the store does
  (`COALESCE`), so ring and store agree on `since`/`until`.
- Go `LogSys`/`drainerSysLog` no longer mutate the row shared with the ring.
  This fixes a `concurrent map read and map write` crash and a `shape`
  mismatch between store and ring.

### Fixed: PostgresStore idle-in-transaction deadlock (Python)

- `PostgresStore` read methods (`query`, `count`, `list_unshipped`, `sources`,
  `max_monotonic_seq`) no longer leave their connection *idle in
  transaction*. A bare `SELECT` holds an `ACCESS SHARE` lock until the
  transaction ends. The engine's startup hash-chain seed reads
  (`max_monotonic_seq` + `query`) left such a transaction open, which
  blocked a concurrent store-init `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`
  (`ACCESS EXCLUSIVE`, even as a no-op) indefinitely. Adopters that
  initialize the audit store from two processes (e.g. api + worker) against
  the same Postgres table would hang.
  `_execute_with_retry` now rolls back any transaction a read leaves open,
  whether the read returned (`INTRANS`) or raised (`INERROR`, which
  otherwise keeps the lock and leaves the connection unusable). Committed
  writes are already `IDLE` and are not touched. The cleanup is guarded so
  it cannot hide a stale-connection error during the reconnect retry, and
  the retry now logs. Regression coverage: `tests/test_store_idle_in_tx.py`
  (Postgres deadlock and error-path cases, plus a no-database
  reconnect/cleanup unit test). Downstream adopters no longer need the
  `idle_in_transaction_session_timeout` reaper workaround.

### Changed: README

- New "Where it fits" section linking to Membrane and fasten fleet.
- "What it solves" table moved above the install and quickstart.
- Opening paragraphs tightened.
- Install, Quickstart and reference sections (CLI + TUI, Languages,
  C++ logger bridges, wire schema) replaced with pointers to
  fasten.sh/docs, where the same material is at the top of the page.

### Added: redaction conformance corpus

- `spec/redact-conformance.json`: a 48-case cross-language test corpus
  covering 13 of the 14 key patterns (no key matches `cert[_-]?private`), 6
  value-shape rules (JWT/PEM/AWS/GH/OpenAI/CC-Luhn), priority ordering (key
  pattern wins over value shape), nested dicts, arrays, and safe values
  passing through. Stripe live keys are tested at run time in each SDK,
  since a literal key trips GitHub push protection. Five SDKs ran it then,
  Rust not among them (fasten-core runs it now): Python
  (`test_redact_conformance.py`), Go (`redact_conformance_test.go`), JS
  (`redact_conformance.test.mjs`), Swift (`RedactConformanceTests.swift`),
  C++ (`redact_conformance_smoke.cpp`).
- **JS `core_ffi.js`** (renamed `core.js`; redaction has since moved into fasten-core): value-shape redaction added (it was key-pattern
  only): JWT, PEM private key, AWS AKIA/ASIA, GitHub ghp/gho/ghu/ghs/ghr
  tokens, Stripe live key, OpenAI legacy/proj keys, CC/Luhn. The patterns
  and Luhn algorithm match `fasten-core/src/redact.rs` exactly.
  Also fixed the `password`, `passwd` and `cookie` key patterns: removed
  incorrect `^...$` anchors so they match substrings (e.g. `user_password`),
  consistent with Rust/Python/Go.
- **Swift `Redactor.swift`**: value-shape patterns aligned with the
  canonical Rust ones. Removed `^...$` anchors (substring matching), added
  the ASIA variant for AWS, added the gho/ghu/ghr GitHub token types,
  updated the OpenAI pattern to include `sk-proj-...` with a 32-char
  threshold, restricted Stripe to `sk_live_` only (matches Rust), and
  extended the CC range to 13 to 19 digits (was 13 to 16).

### Added: value-shape redaction (all SDKs)

- JS, Go, Rust and C++ now match Python and Swift: string values that match
  known secret shapes are replaced with a type-hinting token before the
  row is written. Covered patterns: JWT (`***JWT***`), PEM private key
  (`***PRIVATE_KEY***`), AWS access key (`***AWS_KEY***`), GitHub token
  (`***GH_TOKEN***`), Stripe live secret (`***STRIPE_KEY***`), OpenAI
  key (`***OPENAI_KEY***`), and credit-card numbers that pass the Luhn
  checksum (`***CC***`). Runs after key-pattern redaction, so values that
  are already redacted are never processed twice.
- JS: also fixes a syntax bug where `REDACT_REPLACEMENT` was assigned
  as `` x"***" `` (an invalid JS literal); it is now `"***"`.

### Added: C++ logger bridges

Three opt-in, header-only shims in `cpp/include/fasten/shim/`:

- `fasten/shim/spdlog.hpp`: `spdlog_sink_mt` / `spdlog_sink_st`.
  Add one to an spdlog logger's sink list and each `LOG()` call also
  writes a syslog row to fasten's `/logs/sys` ring.
- `fasten/shim/glog.hpp`: call `fasten::shim::glog::install()` once and
  every `LOG(INFO/WARNING/ERROR/FATAL)` also writes to the ring.
  `install()` is idempotent; `uninstall()` is provided for tests.
- `fasten/shim/boost_log.hpp`: a `sink_mt` backend. Add it to
  `boost::log::core::get()` to mirror `BOOST_LOG_TRIVIAL` records.

All three shims apply key-pattern and value-shape redaction to the log
message before pushing it to the ring, and carry a per-thread recursion
guard so fasten's own internal log writes cannot re-enter them.
Per-shim integration tests: `shim_spdlog_smoke` and `shim_glog_smoke` use
stub headers (no install required); `shim_boost_log_smoke` is guarded by
`find_package(Boost COMPONENTS log)`.

### Added: Go `/logs/audit/doctor` health endpoint (parity with Python)

- `GET /api/v1/logs/audit/doctor` is now available in the Go reader
  (`NewReader`).
  It returns the same `store` / `queue` / `transport` / `init` JSON shape
  as Python's reader, so k8s liveness probes and compliance health checks
  work without a Python dependency.
- Added the `Transport.SyslogDepth()` / `APIDepth()` ring-depth accessors.
- Added `SQLiteStore.Count(ctx)`, used by the doctor endpoint to check that
  the store is reachable and to count rows.

### Changed: audit-store failure handling (Python), new default behaviour

- `fasten.emit()` is now **asynchronous by default**: rows go onto a
  bounded in-memory queue, drained by a background thread with exponential
  backoff (100 ms to 60 s, plus or minus 20 % jitter). A locked or down
  audit store no longer turns into 5xx responses on the request path.
- Adopters who relied on the old synchronous-raise contract opt back in
  with `audit_store_failure_strategy="raise"` (or
  `FASTEN_AUDIT_STORE_FAILURE_STRATEGY=raise`). Test fixtures that emit
  and then immediately query the store should switch to `raise` mode or
  call `flush()`.

### Added: audit-store failure handling (Python)

- `fasten.init(audit_store_failure_strategy="queue" | "raise", queue_capacity=100, queue_retry_initial_ms=100, queue_retry_max_ms=60_000, queue_retry_jitter=True)`:
  the full set of drainer tuning options.
- `fasten.flush(timeout=5.0)`: block until pending rows drain. Useful
  for deterministic shutdown (k8s preStop hook, CLI exit) and test
  setup/teardown. Returns True only if fully drained. In `raise` mode it
  does nothing and returns True, so shutdown code works in either mode.
- `fasten.queue_stats()`: a snapshot of queue depth, capacity, high-water
  mark, drained total, retry count, current backoff window, and last
  error. Returns `None` in `raise` mode.
- `fasten.AuditStoreError`: the one fasten exception type raised by
  `emit()` in `raise` mode. It wraps the underlying store exception so
  callers don't depend on sqlite3 / psycopg types.
- `GET /logs/audit/doctor` reader endpoint: a JSON health snapshot
  covering store reachability and row count, queue stats, transport ring
  depths, redactor state, and the current init parameters. Inherits the
  router's `dependencies=[Depends(...)]` for auth.
- The drainer reports state changes to the sys stream, so existing log
  aggregation catches audit-pipeline problems without polling:
  `audit_drain_failed` (warn), `audit_drain_degraded` (error, after 5 or
  more consecutive failures), `audit_drain_recovered` (info),
  `audit_queue_high_water` (warn, at 50 % capacity or more), and
  `audit_queue_near_full` (error, at 80 % or more).
- Capacity counts queued **and** in-flight retry rows. A row waiting out
  a retry backoff still occupies a slot, so `emit()` blocks once the
  audit pipeline is really saturated instead of silently dropping rows.

### Added: catalog YAML loader (Python)

- `fasten.codes.load("path.yaml")`: reads a YAML catalog into the
  registry. `pyyaml` is imported lazily, so adopters who only use
  programmatic `register()` don't need it.
- `fasten.codes.reload()`: atomic and fault-tolerant. It parses and
  validates into a fresh dict, then swaps it in under a lock. If anything
  fails (YAML parse error, invalid severity, missing field), the previous
  catalog stays active. Reload is **not additive**: codes removed from the
  file become unknown after the swap (stored audit rows stay readable; the
  wire `code` field is a free string).
- Validation errors include file:key context. Programmatic registrations
  survive a reload (they are tracked separately from YAML-loaded codes).

### Added: catalog ergonomics (Go, JS, Rust, C++)

- `Meta.id` (Go) / `meta.id` (JS) / `Meta.id` (Rust) / `Meta.id` (C++)
  is now optional and is filled from the registry key at register time.
- An explicit id that doesn't match raises with a message saying how to
  fix it (Go and Rust used to overwrite it silently).
- Key shape (`UPPER_SNAKE_CASE`) is validated everywhere.
- New error variants: `Error::IdMismatch`, `Error::InvalidKey` (Rust);
  matching error messages in Go / JS / C++.

### Added: Python logging ergonomics

- `fasten.shim.structlog.configure(json=True, debug=False, ...)`: one-call
  setup for structlog plus the stdlib bridge. Installs the redactor
  processor, `make_fasten_processor()`, a renderer (JSON or Console), and a
  stdlib `LoggingHandler` so `import logging` calls also reach the ring.
  The equivalent of Go's `slog.New(fasten.NewSlogHandler(base))`.
- `fasten.shim.stdlib.LoggingHandler`: a standalone bridge for adopters
  who don't use structlog. Pushes every stdlib `LogRecord` to the ring,
  applies redaction to extras, and includes a recursion guard for fasten's
  own pre-init fallback path.
- `fasten.log.bound(name=..., **fields)`: a per-module logger. Its log
  lines carry `logger=<name>` plus any bound fields. Chained `.bound()`
  calls compose, and explicit fields on `.info()` override bound fields.
  The Python counterpart of slog's `Logger.With`.

### Added: catalog ergonomics (Python)

- `fasten.codes.register("user", {"USER_CREATED": Meta(...)})`: dict
  form. Saves repeating `id="USER_CREATED"` for each code; the SDK fills
  `Meta.id` from the key at registration time.
- Validation: the key must be `UPPER_SNAKE_CASE`, and an explicit `Meta.id`
  must match the key (a mismatch raises; it is always a typo).
- `Meta.id` is now optional (default `""`). Existing code that passes `id=`
  still works as long as it matches the key.
- The legacy tuple-list form `register("user", [("X", Meta(...))])`
  is still supported.

### Added: Python public-API parity

- `fasten.transport()`: public accessor for the active StdoutTransport,
  so adopter middleware can push api/sys rows without reaching into
  `fasten.emit._get_stdout()`.
- `fasten.redactor()`: public accessor for the active Redactor, so
  adopter logging layers can apply the same key-pattern scrubbing
  fasten applies on emit.
- `fasten.shim.http.APILogger`: ASGI middleware that pushes one api
  row per request (`method`, `path`, `status`, `duration_ms`,
  `request_id`, `timestamp`). The counterpart of Go's
  `fasten.APILogger(skipPaths...)`, with a configurable `skip` set for
  paths like `/health` and `/metrics`.
- `AuditRepository.count(...)`: total rows matching a filter, for
  pagination on top of `query()`.
- `/audit` reader: `actor` and `target` filters and an `offset` query
  param; the response now includes `total`, `limit` and `offset`.

### Changed: Python public-API parity

- `fasten.reader.router()` now fetches the audit store and transport
  from `fasten.init()` at request time. Pass `store=` / `transport=`
  to `router()` to override them (tests, read replica).
- The `fasten.reader.router()` docstring leads with the `Depends(...)`
  gated example; trusted-network usage is the secondary example.
- The `fasten.init()` docstring lists `FASTEN_AUDIT_DSN` (and related
  variables) explicitly, split into required and optional env vars.
- Added `fasten.audit_store()` to complete the public accessor trio
  (`transport`, `redactor`, `audit_store`).

### Removed: Python public-API parity

- `fasten.emit._get_stdout`, `_get_redactor`, `_get_audit_store`.
  Use `fasten.transport()`, `fasten.redactor()` and
  `fasten.audit_store()` instead. (Pre-1.0 surface; clean break.)
- `fasten.reader.init(store, transport)`: redundant with the
  `router(store=, transport=)` keyword arguments. Remove the call;
  the router fetches from `fasten.init()` by default.

### Added: the SDKs

The API each SDK has had since before this changelog's first entry:

- **Python**: `init`, `emit`, `log.*`, `register`; SQLite and Postgres
  stores; the mountable reader; the `fasten` CLI and `fasten-tui`.
- **Go**: `Register`, `Init`, `Emit`, `LogInfo`/`LogWarn`/`LogError`/
  `LogDebug`, `RedactDetail`; SQLite and Postgres stores; the slog handler
  and the HTTP reader.
- **Node / TypeScript**: `init`, `emit`, `log.*`, `register`,
  `withRequestID`.
- **Rust**: `init`, `register`, `EmitBuilder`, `with_request_id`,
  `fasten::log::info`/`warn`/`error`/`debug`.
- **C++14**: `fasten::init`, `emit`, `log::*`, `RequestScope`; SQLite and
  Postgres stores; the reader.
- **Swift**: `Fasten.configure`, `emit`, `log.*`, `withRequestID`; the
  SQLite store.
- **Java**: a placeholder. The types compile; `emit` throws
  `UnsupportedOperationException`.

[Unreleased]: https://github.com/nerdapplabs/fasten/commits/main
