# fasten for Node / TypeScript

Audit and correlation SDK for Node services. v1.0.0-beta.

## Install

Install from source for now; the npm package will be published with the
v1.0 GA tag.

```bash
npm install ./js
# or, once published:
npm install fasten-sdk
```

Requires Node 24 or later (uses `AsyncLocalStorage`, `node:test`, ESM).

Rows, redaction and its settings, the code catalog, the audit queue and the
stores are fasten-core's (the Rust library in
[`fasten-core/`](https://github.com/nerdapplabs/fasten/tree/main/fasten-core)),
through a native addon, so `register`, `codes.load`, `emit`, `mintSentinel`,
the log lines and the api and sys rows need it as much as a store does. The npm package carries a prebuilt addon for Linux
x64 and arm64 (glibc 2.34 or later, and musl) and macOS x64 and arm64. From
a source checkout, build it first (needs Rust):

```bash
cd js && npm run build:native
```

`FASTEN_NATIVE_ADDON` names another addon file to load.

## Quickstart

Verified to run as-is on Node 24+:

```js
import fasten, { register, withRequestID, Severity, RetentionClass } from 'fasten-sdk';

register('user', {
    USER_CREATED: {
        domain: 'user', category: 'account', action: 'create',
        severity: Severity.INFO,
        description: 'New user account',
        emitter: 'auth-service',
        retentionClass: RetentionClass.LONG,
    },
});

// Optional: a sync audit-store sink. Without one, rows print to stdout only.
// A store of your own writes rows unsealed unless it stores the rows
// fasten-core seals (see "A store of your own" below); SqliteStore and
// PostgresStore seal them.
const auditStore = {
    insert(row) { /* persist row to your DB / queue / file */ },
};

fasten.init({
    serviceId: 'auth-service',
    nodeId:    'host-01',
    auditStore,
});

await withRequestID('req-a1b2c3', async () => {
    fasten.emit({ code: 'USER_CREATED', target: 'u-42',
                  actor: 'admin',
                  detail: { email: 'alice@example.com' } });
    fasten.log.info('signup_complete', { user_id: 'u-42' });
});

await fasten.close();   // on shutdown: store pending audit rows, stop the drainer
```

Both lines go to stdout as NDJSON with the same `request_id`.

To send the lines somewhere else, such as a file or a log shipper, pass a
function that takes each line: one JSON object, without a newline. It runs
on the thread that wrote the row. If it fails, only that line is lost; the
row is still stored, and the same goes for a returned promise that rejects.
SDK self-reports stay on stderr. Keep it fast: it runs inside the call that
wrote the line.

```js
init({ serviceId: 'api', nodeId: 'node-1', output: (line) => shipper.send(line) });
```

## Worked example: node:http service

A minimal HTTP service with `X-Request-ID` propagation and one audit row per
request: see [`examples/server.mjs`](examples/server.mjs). It has no external
dependencies and uses Node's built-in `http`.

```bash
cd js/examples
FASTEN_SERVICE_ID=demo FASTEN_NODE_ID=host-01 node server.mjs
# in another shell
curl -X POST http://localhost:8080/users -d '{"email":"alice@example.com"}'
curl http://localhost:8080/users/u-42
```

## Audit-store failure handling

`fasten.emit()` defaults to **queue mode**: rows go onto a fasten-core
in-memory queue, whose pump thread hands each one to the store's `insert()`
on the JS thread; fasten-core retries a failed insert with exponential
backoff (100 ms to 60 s, plus or minus 20 % jitter). Sink failures stay off
the request path. Set `auditStoreFailureStrategy: 'raise'` for synchronous
writes that throw `AuditStoreError`. With an async store such as
`PostgresStore`, raise-mode `emit()` returns a promise for the row; `await`
it to see the `AuditStoreError`. `queueStats()`, `flush(timeoutMs)` and
`close(timeoutMs)` complete the public surface. Call `close()` on shutdown:
it flushes, then stops the drainer, giving rows still queued one more
attempt each. A row that fails it, or is still unstored at the timeout, is
reported as `audit_drain_lost_at_stop`, and `close()` resolves false.
Re-`init()` flushes the old drainer for up to 5 s, then stops it the same
way, also when the new config is raise mode or has no store. `flush()` and
`close()` wait for it, rows it could not store are reported with
`audit_drain_install_incomplete`, and a `close()` while it is still stopping
resolves false if it lost rows. `close()` also waits, within its timeout, for api and sys
rows still being written to their stores (those of streams a re-init
replaced included), resolves false if they did not finish, and then closes
the stores it opened from `FASTEN_*_DSN` (a later `init()` opens them
again). `flush()` waits for those writes too, including rows pushed while
it waits. An idle drainer does not
keep the process alive. `queueStats().last_error` and the drainer's sys
events (`audit_drain_failed`, `audit_drain_degraded`,
`audit_drain_dead_letter`, `audit_sync_fallback_failed`'s `error_type`)
record the error type, such as `CoreError`, as the other SDKs do.

**Dropped connections.** `PostgresStore` and `PostgresStreamStore` recover
when the database drops their connections (a restart, a failover,
`pg_terminate_backend`): a call that meets a dead connection reconnects
once and runs again, as the other SDKs' stores do. A write that still
fails is retried by the drainer in queue mode; in raise mode that `emit()`
rejects with `AuditStoreError` and the next one works. After a COMMIT
whose answer was lost, the second run returns the row the first may have
stored rather than storing it again, so a retried row takes no new seq. A
stream store's INSERT is not run again after a lost connection, since it
may have committed: the write fails and is counted as a failed write
(below), so a lost connection cannot store a stream row twice. Nor is a
purge's DELETE, whose count a second run would change. Reads are run
again.

**Chain.** `emit()` returns the row with `monotonic_seq: 0`.
`PostgresStore` and `SqliteStore` seal it into its node's hash chain in
the insert transaction, under the same per-node lock as every SDK's
store: the node's next seq, `prev_hash` from the node's latest sealed row,
a detail salt and commitment, and the hash (canonical form "2",
[spec §1.4](../spec/chain-replication.md)). Writers of every SDK can share
a node in one table, since every SDK's store is fasten-core's.

What `insert()` returns decides the rest. When it returns (or resolves to)
a row with the same `id` as the row given, raise-mode `emit()` returns that
row, and if it has a non-empty `hash` the engine writes it to stdout a
second time (spec §8). Otherwise `emit()` returns the row as built and
there is no second line. Queue-mode `emit()` always returns the unsealed
row at once. A retry of a row whose id is already stored returns the
stored row.

`emit()` throws `ChainError` at once, in both modes, for a `target` that is
not a string, a row field that is not a string or holds an unpaired
surrogate, a `severity` outside `debug`, `info`, `warn`, `error`,
`critical`, or a `detail` that is not an object: no store could take such a
row. A `detail` JSON cannot write (a cycle) is stored as the unredactable
marker, as is one nested deeper than 127 levels. In a log line or an api or
sys row, a field JSON cannot write is that marker and the rest is kept. A store that refuses a row
throws `AuditRowRejectedError`, and the drainer dead-letters it without
retrying.

**One allocator per node.** A row with a `monotonic_seq` of its own is
stored as given, unsealed unless it carries a hash, and its seq must be
free on its node. An unsealed row at or above a node's first sealed seq
breaks `verifyChain` for that node, so do not write rows with their own
seqs on a node id that a sealing store writes for. Use `insertSealed` for a
row sealed elsewhere.

**A store of your own.** The engine calls `insert(row, seal)`, where
`seal(prevHash, monotonicSeq)` returns `row` sealed by fasten-core. It seals
only the row the engine handed over. A store that stores sealed rows has a
`seals()` method that returns true; otherwise `init()` logs
`audit_chain_unavailable` and rows are stored unsealed. In one transaction
per row it does what `PostgresStore.insert` does:

1. Take a lock per `source_node_id` that every writer on the node shares.
2. If the row's `id` is stored, return the stored row.
3. Read the node's highest seq, counting unsealed rows, and the hash of
   its latest sealed row, or `GENESIS`.
4. `const sealed = seal(prev, highest + 1)`.
5. Store `sealed`, its `detail` as JSON text with each number as written
   (`JSON.stringify(sealed.detail, (_, v) => typeof v === 'bigint' ?
   JSON.rawJSON(String(v)) : v)`), and read it back with `parseJson`, so
   the numbers stay the ones that were hashed.
6. Return `sealed` from `insert()`.

A store whose `seals()` returns true but whose `insert()` returns no row
with a hash gets one `audit_chain_row_unsealed` error on stderr.

**Numbers in `detail`.** The hash covers numbers as CPython writes them
([spec §1.3](../spec/chain-replication.md)). A JS number is taken as the
text `String(n)` gives (what `JSON.stringify` writes) and hashed as CPython
renders the value that text reads back as: `75` as `75`, `75.5` as `75.5`,
`1e-7` as `1e-07`. JS has no float `75.0`; send it as `75`, an int. A
`BigInt` is an exact integer, so pass one for an integer above 2^53.
The stores write `detail` as the same canonical text, so what is stored is
what was hashed. A string `detail` given to a store's `insert` is read as
JSON text and must be an object.

**Reading rows.** A store's `query()` and `listUnshipped()` return rows
with the wire's snake_case keys, the shape of `Row` and of what `insert()`
returns. Their `detail` is parsed with `JSON.parse`, and an integer a
number cannot hold exactly is a `BigInt`. `JSON.stringify` throws on a
`BigInt`; pass a replacer such as
`(k, v) => typeof v === 'bigint' ? JSON.rawJSON(String(v)) : v`.

**PII retention.** `redactExpired({ before })` clears `detail` (to `null`)
on rows of the PII codes older than `before`: codes with `piiInDetail` or
`retentionClass: SHORT` (`piiCodes()`). Each redacted row gets an
`AUDIT_ROW_REDACTED` row naming it, written before the row is cleared. Rows
are never deleted. Set `retentionPii: '30d'` (or `FASTEN_RETENTION_PII`) in
`init()` to run it on init and then hourly; the store must implement
`listRedactionCandidates` and `redactRows`, as both bundled stores do.

**Age purge.** The engine never deletes audit rows, as in Python and Go:
`retentionApi` and `retentionSyslog` purge only the api and sys stores. To
drop old audit rows, call the store's `purge({ before, respectUnshipped })`
yourself; `before` is a `Date` or a timestamp in any offset, which the
bundled stores turn into the canonical form the stored timestamps are
compared in. Per node it deletes only a seq prefix
([spec §2.3](../spec/chain-replication.md)), and by default keeps unshipped
rows and every row above them, so the rows left still verify: the chain
starts at a purged head. Publish checkpoints again after each purge and
verify with `checkpointsSince` (see "Chain checkpoints").

**Differs from the other SDKs:** Node is single-threaded, so `emit()` cannot
block on a counting semaphore the way Python, Go, Rust and C++ do.
`queueCapacity` is a warning threshold (it drives the
`audit_queue_high_water` / `audit_queue_near_full` sys events), not a hard
cap. 0 means the default, 100, as in the other SDKs.

## SQLite store

`SqliteStore` keeps the audit rows in a SQLite file:

```js
import fasten from 'fasten-sdk';
import { SqliteStore } from 'fasten-sdk/store/sqlite';

const auditStore = new SqliteStore('./audit.db');   // or { table, wal }
fasten.init({ serviceId: 'auth-service', nodeId: 'host-01', auditStore });
```

It does what `PostgresStore` does, with the same methods and row shapes:
it seals rows into the chain, returns the stored row on a retry, rejects a
different row under a stored id or at a taken seq, and has `insertSealed`,
`chainRows`, `allChainRows`, `chainTips`, `query` (with `afterSeq`),
`count`, `search`, `sources`, `chainTail`, `listUnshipped`, `markShipped`,
`purge`, the redaction methods and replication (below), so the reader
serves it as it serves `PostgresStore`. `search` ignores case for every
letter, on SQLite as on PostgreSQL: `école` finds `ÉCOLE`. Several processes and threads can write one file and still
get one chain per node: a writer waits up to 5 s for another's write lock.
A new file is created owner-only (0600), and so are its WAL and
shared-memory files. A relative path is resolved when the store is
constructed, so a later `process.chdir` does not move it.

The table is fasten-core's, which every SDK's SQLite store uses, so they
can share one file.

The calls run on the addon's own threads, off the event loop and libuv's
thread pool, so a wait for a write lock or a stalled database holds up
neither requests nor `fs`, `dns` or `crypto` work. A store runs as many
calls at once as it has connections (one for SQLite, `poolSize` for
Postgres) and queues the rest.

fasten-core carries its own SQLite. Don't open a store's file with
`node:sqlite` (or another SQLite library) in the same process while the
store is open: two SQLite libraries in one process don't see each other's
locks, and closing the other connection drops the store's, which then
fails with "disk I/O error" and can corrupt the file. Read it from another
process, or through the store.

## Stores from the environment

Without `auditStore`, `apiStore` or `syslogStore`, `init()` opens one from
`FASTEN_AUDIT_DSN`, `FASTEN_API_DSN` or `FASTEN_SYSLOG_DSN`, with the DSN
forms of the Python SDK:

| DSN | Store |
|---|---|
| `postgres://...` or `postgresql://...` | `PostgresStore`, or `PostgresStreamStore` for the streams |
| `sqlite:///./rel.db`, `sqlite:////abs/path.db`, `/abs/path.db` | `SqliteStore`, or `SqliteStreamStore` |

`?table=` names the table (default `audit_log`, `api_log`, `syslog`; an
empty one is the default, as in Python) and is taken off a Postgres DSN
before connecting, keeping the other parameters in order; `?wal=false`
turns WAL off on SQLite. A store passed to `init()` wins over the
environment. Any other scheme (`mysql://`, `postgresql+psycopg://`,
`file:`), compared in lower case, and libpq's keyword form (`host=db
dbname=app`) are errors, not files, for
every one of the three variables: `init()` throws, naming the scheme but no
other part of the DSN, and creates nothing.

A bad DSN surfaces in one of two places. A scheme or table name `init()`
cannot use makes `init()` throw. A store opens on its first call, so a
SQLite path that cannot be opened (a missing directory, no permission) or
a Postgres DSN that parses but cannot connect (a wrong host or password)
surfaces there, which is the first emit or log line: in queue mode the
drainer retries it and logs `audit_drain_failed`, in raise mode `emit()`
rejects, and a stream write is counted as failed. To fail at startup
instead, open the store yourself, `await store.init()`, and pass it to
`init()`.

A re-init with the same DSN keeps the store it opened; a re-init with
another DSN, or with a store passed in instead, closes the store it no
longer uses once the writes still running on it are done. `close()` closes
the stores opened from the environment, so emits after `close()` need a
new `init()` to reach them.

Without an audit store, the `audit_chain_unavailable` line at init says
that `auditStore` was not passed and `FASTEN_AUDIT_DSN` is unset. A set
variable named like one of these but not read (`FASTEN_AUDIT_DNS`,
`FASTEN_SYSLOG_URL`; any `FASTEN_*` name ending in `DSN`, `DNS` or `URL`)
gets one `env_dsn_not_read` warning per process, naming the variable and
not its value.

Python, JS and Go read all three, for SQLite and Postgres.

## Replication

A node ships the rows it originated to an aggregator, which verifies them
and stores them without sealing them again
([spec §4](../spec/chain-replication.md)). On the node:

```js
const rows = await fasten.listUnshipped(500);   // this node's own rows, oldest first
await send(rows.map((r) => JSON.stringify(r)).join('\n'));
await fasten.markShipped(rows.map((r) => r.id));
```

`fasten.listUnshipped` asks the store for the rows this service and node
originated (`origin_id = id`), so rows ingested from other nodes are not
shipped again, and reads them with `exact: true`: their detail numbers are
the tokens that were hashed, and `JSON.stringify` writes them as they are.
A store's own `listUnshipped(limit, { serviceId, sourceNodeId, exact })`
takes the same options; the bundled stores throw a `TypeError` when only
one of `serviceId` and `sourceNodeId` is given. A store of your own must
honour them (only rows that identity originated, `origin_id = id`), or rows
ingested from other nodes would be shipped again; the engine also drops any
row it gets back whose `origin_id` is not its `id` or whose node or service
is not the engine's. Without a store that has `listUnshipped`,
`markShipped` or `ingestReplicated`, the engine's method throws a
`TypeError`.

On the aggregator, pass each received line as it is, or parsed with
`parseJson` (`JSON.parse` turns `75.0` into `75`, and the row then fails to
verify):

```js
const result = await store.ingestReplicated(lines, { localNodeId: 'aggregator-01' });
// { inserted: 500, rejectedFromSeq: null, reason: null }
```

`ingestReplicated` verifies the batch's chain per node and checks it against
the rows the store already holds, in one transaction: a different row under
a stored id or at a stored (node, seq), a `prev_hash` that does not link to
the stored row before it, or a stored row after it that does not link to it,
is a break. It stores the rows before the first break, with each row's hash
and detail text as they were sealed, and does not throw on a break: the
result says where the batch broke, so the sender resends from there.
Unsealed rows are not stored. A re-delivered batch is a no-op.

| `IngestResult` (JS) | Python | Go | |
|---|---|---|---|
| `inserted` | `inserted` | `Inserted` | rows of the verified prefix passed to the insert, re-deliveries included |
| `rejectedFromSeq` | `rejected_from_seq` | `RejectedFromSeq` | seq of the first broken row; `null` (Go: 0) when none |
| `reason` | `reason` | `Reason` | why it broke there; `null` (Go: "") when it did not |

With `localNodeId`, the batch stops at the first row from that node, which
is reported as the break: a node's own rows come only from its emit path,
and such a row usually means two nodes share a node id. `fasten.ingestReplicated(rows)`
does the same with the default engine's store and node id.
`ingestReplicated` throws `ChainError` for a row it cannot read at all.
`insertReplicated(row)` stores one sealed row from elsewhere without
verifying a batch; it is `insertSealed`.

The transport must authenticate the sender: ingest verifies the chain, not
who sent it.

## Verifying the chain

`verifyChain` checks the hash chain over a set of rows and reports the
first break: an edited, inserted, deleted or reordered row
([spec §3](../spec/chain-replication.md)). A chain sealed by any SDK
verifies in every SDK that verifies. Read stored rows with `chainRows(node)`
or `allChainRows()`: they keep each detail number as the text that was
hashed, which `query()` does not (`JSON.parse` turns `75.0` into `75`).
Captured stdout lines can be passed as they are, one string per line.

```js
import { verifyChain } from 'fasten-sdk';

const result = verifyChain(await store.chainRows('host-01'));
if (!result.ok) {
    console.log(result.firstBreakAt, result.firstBreakNode, result.reason);
}
```

`ok` covers only what was checked: `sealedRows` rows, and with checkpoints
`checkpointsChecked` of them that had a row at their seq. A node with rows
but no sealed row is a break, unless `partial` is set; `ok` is also true for
no rows. `verifyChain` runs in fasten-core. It throws
`ChainError` for a row it cannot read. On its own it cannot tell that rows were deleted from the end
of a chain, that the start of a chain was deleted (that looks like a
purge), or that a whole chain was sealed again; checkpoints catch the
first and the last.

## Chain checkpoints

`verifyChain` cannot tell on its own that rows were cut off the end of a
chain, or that the whole chain was re-sealed. Publish checkpoints (each
node's latest seq and hash) somewhere the store's operator cannot rewrite,
and verify against them later ([spec §9](../spec/chain-replication.md)):

```js
import {
    FileCheckpointSink, loadCheckpoints, publishCheckpoints, verifyChain,
} from 'fasten-sdk';

await publishCheckpoints(store, new FileCheckpointSink('/var/lib/fasten/checkpoints.jsonl'));
// new HttpCheckpointSink(url) POSTs them instead.

const checkpoints = await loadCheckpoints('/var/lib/fasten/checkpoints.jsonl');
const result = verifyChain(await store.allChainRows(), { checkpoints });
```

By default the rows are taken as the whole chain: every checkpointed node
must have rows, and no checkpoint may be below its oldest row or above its
newest. To check a page or one node, pass `partial: true`; checkpoints
below or above its rows, or for nodes not in them, are then skipped, so only
a whole-chain verify detects a cut-off tail: a deleted tail needs
checkpoints. If the file's last line was
cut short by a crash, `loadCheckpoints` throws `PartialLastLineError`,
whose `checkpoints` are the whole lines before it, and the next publish
drops that line with a `checkpoint_unfinished_line_dropped` warning. An
unfinished last line longer than 4 KiB is not a cut-short checkpoint, and
the publish throws instead of dropping it. A store with no sealed rows
publishes nothing and logs `checkpoint_no_sealed_rows`. The
file sink reads and may truncate the file, so it does not work on a path
that only accepts appends. Use one publisher per file. The file lines are
the bytes the Python sink writes, and each SDK reads the others' files.

With retention, checkpoints taken before a purge are below the rows it
left, or belong to a node with no rows left, and they fail a whole-chain
verify. Pass only the checkpoints taken since the latest purge finished,
and publish again after each purge:

```js
import { checkpointsSince } from 'fasten-sdk';

const since = checkpointsSince(await loadCheckpoints(path), purgedAt);
const result = verifyChain(await store.allChainRows(), { checkpoints: since });
```

A whole-chain verify shows rows deleted from the start of a chain when one
of the given checkpoints falls among them. Rows deleted below every given
checkpoint look the same as a purge.

## Stored sys and api logs

`log.info(...)` lines (and fasten's own events) are the `sys` stream; one
row per HTTP request is the `api` stream. Both are kept in an in-memory
ring of 2000 rows, cleared on restart. Attach a stream store to keep them
([spec](../spec/persistent-streams.md)):

```js
import fasten, { apiLogger } from 'fasten-sdk';
import { PostgresStreamStore } from 'fasten-sdk/store/stream_postgres';

fasten.init({
    serviceId: 'auth-service', nodeId: 'host-01',
    apiStore:    new PostgresStreamStore(process.env.DATABASE_URL, { table: 'api_log', stream: 'api' }),
    syslogStore: new PostgresStreamStore(process.env.DATABASE_URL, { table: 'syslog', stream: 'sys' }),
    persistStreams: ['api', 'sys'],   // or FASTEN_PERSIST_STREAMS=api,sys
    retentionApi: '7d', retentionSyslog: '30d',
});

app.use(apiLogger({ skip: ['/healthz'] }));   // Express; see below for node:http
```

- The tables are the Python and Go stream tables (`seq`, the lifted
  `request_id`, `timestamp`, `level`, `service_id`, `event` and `tenant_id`
  columns, on the api table also `method`, `path`, `status`, and the whole
  row as JSON in
  `payload`), so any SDK reads what another wrote. `table` is required, so
  api rows cannot land in the syslog table, and so is `stream`, `'api'` or
  `'sys'`, which decides the columns. `SqliteStreamStore` from `fasten-sdk/store/stream_sqlite`
  is the same on SQLite (WAL, file created 0600).
- A table created before `tenant_id` gains the column, empty, when a store
  opens it for writing. Until the table is upgraded, a tenant-scoped
  query or count of it rejects with `TenantUpgradePendingError` rather
  than miss older rows. Once every writer of the table runs a fasten that
  writes `tenant_id`, call
  `await upgradeTenantColumn({ dsn, table, stream })` from `fasten-sdk`
  once (`table` absent takes the DSN's `?table=`, else `api_log` or
  `syslog`): on a connection of its own, so a store's insert waits for one
  fill batch at most, it fills the column from each row's payload and
  builds its index, and stores already open serve tenant reads once it is
  done.
  Running it again is safe. On PostgreSQL a run that adds the column or
  builds or rebuilds the index needs the table's owner; once both exist,
  SELECT and UPDATE suffice. It needs a direct connection, not a pooler
  in transaction mode.
- `PostgresStreamStore` and `PostgresStore` take a connection string (a pg
  `Pool` is refused) and `poolSize` (at most 64). No store opens its
  database until `init()` or its first call, which creates the table;
  `close()` waits for calls still running.
- `persistStreams` (or `FASTEN_PERSIST_STREAMS`) is optional. When set,
  `init()` throws unless it names exactly the streams with a store: a named
  stream without one, or a store not named, is an error.
- Rows are redacted before they are kept, stored or written. A row without
  a `request_id` gets a `boot-<service>-<id>` id until the first row with a
  real one, then an `orphan-` id. Rows reach the store in the order they
  were logged; `flush()` and `close()` wait for writes still running.
- A failed store write does not lose the stdout line. The stream is marked
  degraded (`store-degraded` in every read from then on), from its own
  count of failed writes, so a store of your own without
  `noteWriteFailure` or `degraded` reads as degraded too. stderr gets
  `fasten: syslog persist failed: <ErrorType>` (`fasten: api persist
  failed: ...` for the api stream), without the row's values. During an
  outage that line comes for the first failure, then once a minute with
  the count since, and once more with the count left when a write
  succeeds again.
- At most 10,000 writes wait on one store. Past that a row is not written
  to the store (the ring and stdout still get it) and counts as a failed
  write with the type `QueueFull`.
- `retentionApi` and `retentionSyslog` are ignored for a stream without a
  store.
- `apiLogger()` records `method`, `path`, `status`, `duration_ms`,
  `request_id` and `timestamp`, writes the row to stdout with shape `api`,
  sets `X-Request-ID` (a usable incoming one, else a new id) and makes that
  id current for the request. With `node:http`:
  `apiLogger()(req, res, () => handler(req, res))`.
- The path is stored as sent, without the query string, ids and tokens in
  its segments included, unless `apiLogger` rewrites it: pass
  `path: (req) => string`, for example
  `apiLogger({ path: (req) => req.route?.path ?? 'unmatched' })` in Express.
  `skip` matches the path as sent.
- A client's `X-Request-ID` is taken as sent and is not authenticated, as
  in Python and Go: it is stored with every row of the request. One longer
  than 128 characters, with other characters than letters, digits, `.`,
  `_` and `-`, or that looks like a sentinel (`boot-`, `sched-`, `bg-`,
  `lib-`, `orphan-`) is not taken from the client; the request gets a new
  id.
- A request whose connection closed before the response finished is
  recorded with status 499 and `aborted: true`. An error while recording
  is logged as `api_log_failed` by error type and does not reach the
  response.
- `pushSyslog(row)` records a row from your own logger, and `pushApi(row)`
  an api row; neither writes a stdout line. `writeApi(row)` writes one too.

With no stream store, reads come from the ring and say `ring`; search needs
a store.

## Serving the reader

`fasten-sdk/reader` serves the audit, api and sys rows over HTTP, with the
routes, parameters and responses of Python's `fasten.reader.router()` and
Go's `NewReader`. It returns raw audit data, so it has no default auth:

```js
import http from 'node:http';
import { reader, requireBearer } from 'fasten-sdk/reader';

const logs = reader({ auth: requireBearer() });   // FASTEN_READER_TOKEN
http.createServer((req, res) => logs(req, res)).listen(9000);

// Express: app.use('/api/v1/logs', logs);
// Fastify: fastify.get('/api/v1/logs/*', (req, reply) => logs(req.raw, reply.raw));
// Or strip a prefix yourself: reader({ auth, prefix: '/api/v1/logs' }).
```

`auth` is `{ bearer: token }`, `{ verify: (req) => boolean | Promise<boolean> }`,
or `"none"` when something in front of the reader authenticates every
request. Anything else throws when the reader is built. With `bearer`, the
`Authorization` header must start with exactly `Bearer ` (that case, one
space) and the rest must equal the token; tokens are compared in constant
time. A `verify` function must return (or resolve to) exactly `true`; any
other value is a 401, and a throw is a 500 whose message is not sent. A
missing or wrong token gets `401 {"detail":"unauthenticated"}`.

Requests are checked in this order: the method (any but GET, HEAD
included, is a 405, as in the Python reader), auth (401), the tenant scope
(401), then the parameters (422).

A reader built with `auth: "none"` writes a `reader_no_auth_exposed`
warning to the sys stream and stderr the first time it serves a request on
a non-loopback address (the socket's local address), naming the address.

The reader matches the request path as sent (`req.url` up to `?`), as
Node and Express pass it, not a normalised form. A path with an empty,
`.` or `..` segment, a backslash, or `%2e`, `%2f` or `%5c` is not one it
serves: it goes to `next`, or gets a 404. So does a trailing slash, the
prefix alone, and any other spelling of a route (`/%61udit`). A guard in
front of the reader sees the same path the reader matches.

| Route | Parameters |
|---|---|
| `GET /audit` | `request_id code domain source_node_id tenant_id actor target since until limit offset after` |
| `GET /audit/doctor` | none: store, queue, rings, init, and a chain check of this node's latest 50 rows |
| `GET /correlate` | `request_id` (required) `limit`: audit, api and sys rows with `counts`, `totals`, `truncated` |
| `GET /search` | `q since` (both required) `until limit streams` (`audit,api,sys`, default `sys`) |
| `GET /sys` | `level request_id service_id event since until limit`, or `q` with `since` |
| `GET /api` | `method path request_id status since until limit` |
| `GET /topology` | `since until`: rows per node, service and tenant |

- `limit` is 1 to 1000 (default 100; `/search` 1 to 200, default 50).
  `offset` and `after` must be integers up to 2^53 - 1. A bad value is a
  422 with `{"detail": "..."}`. A repeated parameter takes its last value.
- `/audit` returns `total`, `limit`, `offset` and `next_after`, the
  `monotonic_seq` of the last row the store returned: pass it back as
  `after=` for the next page until it is `null`. Under a tenant scope a
  page may hold none of the caller's rows and still not be the last.
- `since` and `until` take RFC 3339 in any offset and are compared in the
  canonical form.
- Search is on when the reader's `searchEnabled` option says so; without
  that option, when `init({ searchEnabled: true })` was passed or
  `FASTEN_SEARCH_ENABLED` is `1`, `true` or `yes` (an init option of
  `false` does not turn the variable off). It needs `since`, matches case-insensitive
  substrings of the stored JSON, ignoring case for every letter on SQLite
  as on PostgreSQL, and a
  stream without a store gets an entry in `errors`. `q=` on `/sys` cannot be combined with filters (400), and
  `/api` refuses `q=` (400).
- Each response has `completeness` per stream, as in the Python and Go
  readers: `store` (read from a store, every write reached it),
  `store-degraded` (read from a store that missed writes: rows may be
  missing) or `ring` (no store: the in-memory ring of this process, at most
  2000 rows since it started).
- Rows are the snake_case rows the store's `query()` returns. A `BigInt`
  is written as its digits, a JSON number (no precision lost).
- The doctor verifies this node's latest 50 rows from `chainTail()` (or the
  tail of `chainRows()`), which read the detail text as stored, so rows
  sealed by any SDK verify; it never verifies `query()` rows, whose numbers
  `JSON.parse` has changed. `chain.verified` is `true` when the sampled
  sealed rows verify, `false` when they break, when the sample holds no
  sealed row, or when the store does not seal (`chain_unavailable`), and
  `null` when nothing was checked: no rows, no node id, a store with
  neither method, or a failed check (`error`). `sealed_rows` is how many
  were checked, and `breaks` is `null` whenever `verified` is not a
  verdict. `store.reachable` is true only after a call to the store
  succeeded, and `store.degraded` says audit rows failed to reach it.
- `/topology` rows are `sources()` rows, snake_case because their fields
  are row columns.
- A store error is a 500 `{"detail":"internal error"}`; the service log
  gets `reader_query_failed` with the error type only.

`store` and `streams` read other stores than the engine's, for example a
reader process over tables other services write. `store: null` is no audit
store; a stream left out of `streams` is the engine's, and `null` is no
store:

```js
reader({
    auth: { bearer: process.env.FASTEN_READER_TOKEN },
    store: new PostgresStore(dsn),
    streams: { api: new PostgresStreamStore(dsn, { table: 'api_log', stream: 'api' }),
               sys: new PostgresStreamStore(dsn, { table: 'syslog', stream: 'sys' }) },
    nodeId: 'host-01',   // the node the doctor checks
});
```

On a shared multi-tenant store, pass `tenantScope: (req) => tenant` and
`enforceTenantIsolation: true`. Every route is then limited to the caller's
tenant and ignores `?tenant_id=`; a caller without a tenant gets a 401. A
reader without `tenantScope` serves the tenant `/audit?tenant_id=` names and
writes a `reader_tenant_unscoped` warning the first time it does. The
store is asked for the tenant's audit rows, and the reader applies the
tenant scope to every row it returns as well, so a store of your own that
ignores `tenantId` in `query` or `search` does not widen a read. Only
fasten's own audit stores' counts are trusted under a scope: with an audit
store of your own, the scoped `/audit` `total`, the `/correlate` audit
`totals` and `truncated` and the doctor's `store.rows` are `null`. sys and api
rows are matched on their `tenant_id` field, and rows without one are left
out; the SDK does not add one to the rows it writes, so add `tenant_id` to
the fields you log for a scoped reader to show them.

Under a scope, `/correlate` asks the stream stores for up to `limit` of the
tenant's api and sys rows, filtered on their `tenant_id` column before the
limit, and counts the tenant's rows, so `totals` and `truncated` cover the
caller's rows only. A stream store of your own must match `tenantId` in
`query`; only the ring's and fasten's own stores' counts are trusted under
a scope, so with a store of your own the api and sys `totals` and
`truncated` are `null`. On
`/search` the api and sys `counts` are the rows returned after the scope:
other tenants' rows within the window can leave fewer than `limit`.

A scoped doctor reports only the caller's data: its row count and the
chain verdict (a break without the row it is on). `queue`, `transport`,
`store.kind`, and `init`'s `service_id`, `node_id`, `tenant_id` and
`worker_pid` are `null`.

For a terminal view, the Python CLI's `fasten tail` and `fasten tui` work
against this reader, at whatever prefix you mount it. Install the Python
package ([python/README.md](../python/README.md#install); `fasten tui`
needs the `tui` extra), then run
`fasten tail --url http://host:port/api/v1/logs --token <token>`, with
`--stream sys` or `--stream api`, `--request-id` and `--json` as needed.

## Tests

```bash
docker run --rm -v $PWD/js:/work -w /work node:24 \
  sh -c "npm install --silent && npm test"
```

## Docs and design

Full reference: [https://fasten.sh/docs/](https://fasten.sh/docs/).
Design and cross-language design: [README.md](../README.md).
