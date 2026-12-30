# fasten for Python

Audit and correlation SDK for Python services. v1.0.0-beta.

## Install

Install from source for now; the PyPI package will be published with the
v1.0 GA tag.

```bash
pip install ./python                  # core
pip install "./python[fastapi]"       # + ASGI router for the /logs/* reader
pip install "./python[tui]"           # + fasten tui, the terminal viewer
```

Each `vX.Y.Z` [GitHub release](https://github.com/nerdapplabs/fasten/releases)
also has wheels, for Linux (glibc 2.34 or later, x86-64 and arm64) and macOS
11 or later (Intel and Apple silicon). A wheel bundles `libfasten_core`, so it needs no
Rust build. Download the one for your platform and install the file:

```bash
pip install ./fasten_sdk-1.0.0b0-py3-none-manylinux_2_34_x86_64.whl
```

The audit and log stores, chain sealing and verification, the audit queue's
drainer, redaction and the code catalog run in `libfasten_core`
(the Rust library in [`fasten-core/`](https://github.com/nerdapplabs/fasten/tree/main/fasten-core)), loaded through
ctypes. Build it first:

```bash
cd fasten-core && cargo build --release --features all
```

fasten looks for the library in this order: `FASTEN_CORE_LIB`, next to the
package (wheel), the system library path, then
`fasten-core/target/release/` in a source checkout. For a non-editable
install, set `FASTEN_CORE_LIB=/path/to/libfasten_core.so` (`.dylib` on
macOS).

## Quickstart

Verified to run as-is on Python 3.10+:

```python
import os
os.environ["FASTEN_AUDIT_DSN"] = "sqlite:///./fasten-audit.db"

import fasten
from fasten.codes import register, Meta, Severity, RetentionClass
from fasten.context import with_request_id

register("user", {
    "USER_CREATED": Meta(
        domain="user", category="account", action="create",
        severity=Severity.INFO, description="New user account",
        emitter="auth-service", retention_class=RetentionClass.LONG,
    ),
})

fasten.init(service_id="auth-service", node_id="host-01")

with with_request_id():
    fasten.emit(code="USER_CREATED", target="u-42",
                actor="admin", detail={"email": "alice@example.com"})
    fasten.log.info("signup_complete", user_id="u-42")

fasten.flush()  # block until the audit row reaches the store
```

Both lines go to stdout as NDJSON with the same `request_id`. The audit row
is also stored in `./fasten-audit.db`. `FASTEN_AUDIT_DSN` is optional:
without it (and without `audit_store=`), audit rows go to stdout only.

The stores (`SQLiteStore`, `PostgresStore`, `StreamStore`,
`PostgresStreamStore`) are fasten-core's, which bundles its own SQLite. Don't
open a store's SQLite file with the `sqlite3` module in the same process
while the store is open: two SQLite libraries in one process don't see each
other's locks, and closing the `sqlite3` connection drops the store's, which
then fails with "disk I/O error" and can corrupt the file. Read it from
another process, or through the store.

`PostgresStore` and `PostgresStreamStore` connect through fasten-core, not
libpq, so the DSN holds everything. Put the user, host, port and database in
it rather than in `PGUSER`, `PGHOST` or the other `PG*` variables; the
password, URL-encoded, rather than in `PGPASSWORD` or `~/.pgpass`; and the
parameters of a `service=` entry, written out. `sslrootcert` is refused:
add a private CA to the system's trusted roots. `sslmode=require` checks the
server certificate and host name: for a self-signed server, trust its
certificate the same way. `sslmode=prefer` skips the check but connects
unencrypted when the server offers no TLS, so anyone on the path can strip
it; only `require` or `verify-full`, with the server's certificate
trusted, guarantees encryption.

To send the lines somewhere else, such as a file or a log shipper, pass a
function that takes each line: one JSON object, without a newline. It runs
on the thread that wrote the row, which can be the store's background
thread, so it must be safe to call from several threads at once. If it
fails, only that line is lost; the row is still stored. SDK self-reports
stay on stderr. Keep it fast: a slow one holds up the background writer, and
once the queue is full, every emit. An emit from it on the background writer
while the queue is full is stored inline rather than queued.

```python
fasten.init(service_id="api", node_id="node-1", output=shipper.send)
```

## Worked example: FastAPI service

A minimal HTTP service with `X-Request-ID` propagation, one audit row per
request, and the mountable `/logs/*` reader: see
[`examples/fastapi_app.py`](https://github.com/nerdapplabs/fasten/blob/main/python/examples/fastapi_app.py).

```bash
pip install "./python[fastapi]" uvicorn
cd python
export DEMO_READER_TOKEN="$(openssl rand -hex 16)"   # the reader's Bearer token
FASTEN_SERVICE_ID=demo FASTEN_NODE_ID=host-01 \
  FASTEN_AUDIT_DSN=sqlite:///./demo-audit.db \
  uvicorn examples.fastapi_app:app --port 8000

curl -X POST http://localhost:8000/users -H 'content-type: application/json' \
     -d '{"email":"alice@example.com"}'
# The reader needs the Bearer token; without DEMO_READER_TOKEN it answers 401.
curl -H "authorization: Bearer $DEMO_READER_TOKEN" http://localhost:8000/logs/audit
```

A reader built without `tenant_scope` serves the tenant `/audit?tenant_id=`
names, and writes a `reader_tenant_unscoped` warning the first time it does.

## Bundled CLI and TUI

Console scripts installed by `pip install`:

| Tool        | Invoke                             | What it does                                  |
|-------------|------------------------------------|-----------------------------------------------|
| CLI         | `fasten dump --catalog codes.yaml` | Print a catalog's codes (CI consistency gate) |
| CLI         | `fasten doctor`                    | Verify init config + correlation wiring       |
| CLI         | `fasten verify --dsn <dsn>`        | Check an audit table's hash chain, read-only  |
| CLI         | `fasten tail --stream sys`         | Stream rows from a mounted reader             |
| TUI         | `fasten-tui --request-id <id>`     | Live multi-pane audit + sys + API feed (Rich) |

`fasten tail` and `fasten-tui` send `FASTEN_READER_TOKEN` (or `--token`) as
a Bearer token, and default to `http://localhost:9000/api/v1/logs`. For the
example above:

```bash
fasten tail --url http://localhost:8000/logs --token "$DEMO_READER_TOKEN" --stream audit
```

## Reading logs back: whole record or recent window?

Every reader response carries a per-stream `completeness` flag that answers
this:

- **`store`**: the stream is backed by a durable store. The response is a
  query over the whole recorded history (paged by `limit`), not a window.
- **`ring`**: the stream lives in a bounded in-memory ring (default 2000
  rows, cleared on restart). The response only reaches as far back as the
  ring. Older rows have been evicted, and nothing tells you *whether*
  eviction dropped matching rows. Treat it as a recent window, never as the
  record.
- **`store-degraded`**: store-backed, but at least one row failed to persist
  (full disk, closed handle, and so on). Reads still come from the store, but
  the durable history has known gaps. The flag is sticky: it describes the
  history, not the current state of the sink.

The flag is the stream's durability *class*. It never says whether one
specific response lost rows. `/correlate` caps each stream at `limit`, so
compare `counts` (rows returned) with `totals` (matching rows in the backing
source): if `counts` is less than `totals`, the response is truncated. Raise
`limit` or page through the per-stream endpoints.

`audit` reports `store` when an audit store is attached (the usual production
`fasten.init(...)`) and `ring` when the SDK runs stdout-only. Stdout alone is
not a durable record, and `completeness` says so. `api` and `sys` are
ring-only unless you attach a `StreamStore` via
`fasten.init(api_store=..., syslog_store=...)`. Persistence is write-through:
one synchronous INSERT and commit per pushed row. With WAL and
`synchronous=NORMAL` there is no fsync per commit, but it is still a disk
write per row.

A table created before `tenant_id` gains the column, empty, when a store
opens it for writing. Until the table is upgraded, a tenant-scoped query
or count of it raises `fasten.store.TenantUpgradePendingError` rather
than miss older rows. Once every writer of the table runs a fasten that writes
`tenant_id`, run
`fasten upgrade-tenant-column --stream api` (and `--stream sys`), which
reads `FASTEN_API_DSN` or `FASTEN_SYSLOG_DSN` unless `--dsn` names one and
takes the table from its `?table=` (else `api_log` or `syslog`), or call
`fasten.upgrade_tenant_column(dsn, table, stream)`. On a connection of its
own it fills the column from each row's payload and builds its index, and
stores already open serve tenant reads once it is done. Running it again
is safe. On PostgreSQL a run that adds the column or builds or
rebuilds the index needs the table's owner; once both exist, SELECT
and UPDATE suffice. It needs a direct connection, not a pooler in
transaction mode.

## Audit-store failure handling

`fasten.emit()` defaults to **queue mode**: rows go onto a bounded in-memory
queue, drained by a background thread with exponential backoff (100 ms to
60 s, plus or minus 20 % jitter) and dead-lettered after
`queue_drain_max_attempts`. A failed insert doesn't fail the request, but
when the queue is full `emit()` blocks until a slot frees, so in a long
outage it waits on the drainer's retries; size `queue_capacity` and the
retry settings for that. A row the store rejects outright is dead-lettered
at once rather than retried: the bundled stores raise `fasten.store.RowRejectedError`
(a `ValueError`) for a row they can never store, such as a different row
under a stored id or a value too long for an index; a store of your own
does so by raising a DB-API `DataError` or `IntegrityError`, or a Postgres
SQLSTATE class 22, 23 or 54 error. `emit()` returns the row before it is stored, so its
`monotonic_seq` and `hash` are not set yet; the store seals it. Pass
`audit_store_failure_strategy="raise"` for synchronous writes that raise
`AuditStoreError` and return the sealed row. `fasten.queue_stats()` and
`fasten.flush()` complete the public surface.

A store of your own gets rows that fasten-core seals through
`allocate_and_insert_originated(row, seal)`. In one transaction per row it
takes a lock per `source_node_id` that every writer on the node shares,
returns the stored row when `row.id` is already stored, reads the node's
highest `monotonic_seq` (counting unsealed rows) and the hash of its last
sealed row (`"genesis"` when there is none), calls
`seal(prev_hash, highest + 1)`, stores the row it returns and returns that
row. `seal` seals only the row the engine handed over. A store without the
method stores rows unsealed, and `init()` logs `audit_chain_unavailable`.
`fasten.close(timeout=5.0)` stops the drainer on shutdown (the exit hook
calls it): it flushes for half of `timeout`, then closes the queue, which
gives each row still queued one more try. It returns within about `timeout`, reports rows not stored by then
as `audit_drain_lost_at_stop`, and returns False if any row was lost.
A row reported lost may still be stored by a call left running; that is
reported as `audit_drain_recovered_at_stop` unless the process has exited
by then. A
store call still running at that point is left behind on its thread
(`fasten-queue`), not interrupted, and does not hold up or affect
interpreter exit: the exit status and other atexit hooks are unchanged.
Re-running `fasten.init()` waits at most 10 s for the drainer it replaces
in the same way, and emits `audit_drain_install_incomplete` if that
drainer's flush timed out or a row it held was not stored. Until it is
retired, `fasten.flush()` and `fasten.close()` wait for its rows too.

## Verifying the chain

`verify_chain` checks the hash chain over a set of rows and reports the
first break: an edited, inserted, deleted or reordered row
([spec §3](https://github.com/nerdapplabs/fasten/blob/main/spec/chain-replication.md#3-verification)). Sealing and
verification run in libfasten_core, so a chain verifies the same in every
SDK. A node with rows but no sealed row is a break, since the chain covers
none of its rows; with `partial=True`, for a page that may sit below a
node's first sealed row, it is not, and `ok` with `sealed_rows == 0` means
nothing was checked.

```python
from fasten import verify_chain

result = verify_chain(store.query(limit=10_000))
if not result.ok:
    print(result.first_break_node, result.first_break_at, result.reason)
```

### Verify a table from the command line

`fasten verify` checks a whole audit table, one chain per node, and is meant
to be run by someone other than the service's operator, such as an auditor.
It needs the `fasten-sdk` package (which bundles libfasten_core), the table's
DSN and read access to it. It never writes to the table and connects to
nothing but the database: no other host, no service of ours.

1. Install: `pip install fasten-sdk`.
2. Run it against the table, with a DSN in a form `FASTEN_AUDIT_DSN` takes:

   ```bash
   fasten verify --dsn "sqlite:///./audit.db"
   fasten verify --dsn "postgresql://auditor:PASSWORD@db.example/audit?sslmode=verify-full&table=audit_log"
   ```

   Read-only credentials are enough. A missing file or table, or a table
   that is not an audit table, is reported rather than created.

   libfasten_core makes the PostgreSQL connection, not libpq. Put the
   password in the DSN, URL-encoded: `~/.pgpass` and the `PG*` environment
   variables are not read, and libpq-only parameters such as `sslrootcert`
   or `service` are refused. `sslmode=require` checks the server
   certificate against the system's trusted roots, which libpq's
   `require` does not.
3. Read the report. Each node gets its rows, how many are sealed, and its
   first break with the reason:

   ```text
   table audit_log (sqlite)
   NODE    ROWS  SEALED  FIRST BREAK  REASON
   node-1  1200  1200    -
   node-2  310   310     188          row evt-...: hash mismatch
   result: break on 1 of 2 nodes
   ```

4. Check the exit code: `0` every node clean with sealed rows, `1` a break
   found (a node with rows but none sealed is one), `2` the table, or a node
   in it, could not be verified: no DSN, an unreachable store, a missing
   table, no rows, a node with unsealed rows below its first sealed one (the chain
   does not cover them), a node whose chain does not start at genesis
   unless `--purged-at` is given, or, with `--checkpoints`, a node no
   checkpoint covers. An empty option value, such as `--checkpoints ""` from an unset
   variable, is an error too. An unexpected error, even one writing the
   report, is `2` as well, never `1`.

Verified on its own, a chain shows edited, inserted, deleted and reordered
rows. Rows deleted from the start of a chain show only as a chain that does
not start at genesis: the report gives each node's first seq, and without
`--purged-at` such a node is unverified. To also show a cut-off tail or a chain re-sealed from scratch, pass
the checkpoints published earlier somewhere the operator cannot rewrite
(next section) with `--checkpoints FILE`. Each node is then checked
against its own checkpoints, and the report counts them. A file with no
checkpoints is an error, not a pass.

With retention, add `--purged-at TIME` (RFC 3339 with an offset or `Z`),
when the latest purge finished. A chain may then start after genesis, and a
checkpoint is left out only when it was taken before that time and its seq
is below the node's first remaining row, since a purge removes only the
oldest rows, and the checkpoint right below that row must still be what
the row links to. A checkpoint among the rows still there is always
checked, so `--purged-at` cannot hide a cut-off tail while a row at or
below the checkpoint remains. A node whose rows were all purged is listed
as purged. A purge that emptied a node lets its seqs start again at 1, so
when its chain restarted at genesis after the purge, an older checkpoint
at or above its first row that does not match leaves it unverified, since
that looks the same as a re-seal. `--purged-at` is the operator's claim:
with it, rows deleted from the start of a chain, or a whole node, look like
a purge. `--node NAME` checks one node, and `--json` prints the report as
one JSON object for an evidence pack.

Each node is read from the store a page at a time, so memory stays small
whatever the table's size. A node's pages all come from one snapshot (a
read-only transaction on PostgreSQL, a read transaction on SQLite), so a
write made while it runs does not show in a later page; nodes are read one
after another, so a later node can include newer rows. With `--purged-at` and checkpoints taken before the purge, a
node is read once to find its first row and again to check it, each read a
snapshot of its own. On a SQLite database in rollback-journal mode the
service's writes wait while a node is read, as they did for one query of
every row. A SQLite database in WAL mode may get the `-wal` and `-shm` files
SQLite needs to read it; the database itself is not changed.

## Chain checkpoints

`verify_chain` cannot tell on its own that rows were cut off the end of a
chain, or that the whole chain was re-sealed. Publish checkpoints (each
node's latest seq and hash) somewhere the store's operator cannot rewrite,
and verify against them later
([spec §9](https://github.com/nerdapplabs/fasten/blob/main/spec/chain-replication.md#9-checkpoints)):

```python
from fasten import verify_chain
from fasten.checkpoints import FileCheckpointSink, load_checkpoints, publish_checkpoints

publish_checkpoints(store, FileCheckpointSink("/mnt/worm/checkpoints.jsonl"))
# HttpCheckpointSink(url) POSTs them instead.

result = verify_chain(all_rows, checkpoints=load_checkpoints("/mnt/worm/checkpoints.jsonl"))
```

By default the rows are taken as the whole chain: every checkpointed node
must have rows, and no checkpoint may be below its oldest row or above its
newest. To check a page or one node, pass `partial=True`; checkpoints below
or above its rows, or for nodes not in them, are then skipped, so only a
whole-chain verify detects a cut-off tail. If the file's last line was cut short
by a crash, `load_checkpoints` skips it and logs a warning, and the next
publish drops it. Use one publisher per file.

With retention, checkpoints taken before a purge are below the rows it
left, or belong to a node with no rows left, and they fail a whole-chain
verify. Pass only the checkpoints taken since the latest purge finished,
and publish again after each purge:

```python
from fasten.checkpoints import checkpoints_since

cps = checkpoints_since(load_checkpoints("/mnt/worm/checkpoints.jsonl"), purged_at)
result = verify_chain(all_rows, checkpoints=cps)
```

A whole-chain verify shows rows deleted from the start of a chain when one
of the given checkpoints falls among them. Rows deleted below every given
checkpoint look the same as a purge.

## Tests

The same steps CI runs (see
[`fasten-py.yml`](https://github.com/nerdapplabs/fasten/blob/main/.github/workflows/fasten-py.yml)), from the repo root:

```bash
(cd fasten-core && cargo build --release --locked --features all)
cd python
pip install -e ".[dev,fastapi,sqlite]" pyyaml structlog
LD_LIBRARY_PATH=$PWD/../fasten-core/target/release python -m pytest tests/ -q
```

Set `FASTEN_TEST_POSTGRES_DSN` to include the Postgres tests.

## Docs and design

Full reference: [https://fasten.sh/docs/](https://fasten.sh/docs/).
Design and cross-language design: [README.md](https://github.com/nerdapplabs/fasten/blob/main/README.md).
