# Drainer conformance spec

**Version:** 1.2  
**Date:** 2026-12-09  
**Status:** Normative. All SDK drainer implementations MUST conform.

---

## Purpose

Every SDK gives adopters the same drainer: a bounded queue, exponential
backoff on insert failures, and sys events that report its state.

- The shared `fasten-core` C ABI (`libfasten_core.so` / `.dylib`) provides
  the implementation.
- Python, Go, C++ and Swift bind to it over FFI (ctypes, cgo,
  `extern "C"`, a Swift C module).
  Python opens its queues in pull mode (§11): its stores are Python
  objects, called on a Python pump thread.
- JS drains through fasten-core's pull-mode queues (§11), its store in
  JS.
- Rust links fasten-core as a crate and runs its queues (§11) over its own
  stores, called on fasten-core's drain thread.

This document is the single source of truth for the externally visible
drainer contract. Where an SDK differs from it, the spec wins.

Each SDK's test suite SHOULD include the test vectors in §7 so the SDKs
do not drift apart again unnoticed.

---

## §1 Concepts

**Queue.** A bounded in-memory FIFO of audit `Row` objects waiting to be
inserted into the store.

**Drain thread.** fasten-core's long-lived background thread that takes
rows from the queue and stores each one. Over a fasten-core store it calls
the store itself; in pull mode the host's pump thread performs each insert
and settles it (§11).

**Slot.** One unit of capacity. A slot is _occupied_ from the moment
`put()` acquires it until `store.insert` succeeds, or until the row is
dead-lettered or abandoned. A row waiting in retry backoff still holds its
slot. `capacity` is therefore the maximum number of rows in flight across
the whole audit pipeline, not just the queue depth.

**`depth`.** The number of occupied slots at a given instant
(`queued + in-flight`).

**Backoff window.** How long the drainer sleeps between two failed insert
attempts. It starts at `retry_initial` (default 100 ms), doubles after
each failure, is capped at `retry_max` (default 60 s), and optionally has
+/-20 % jitter applied.

---

## §2 Configuration parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `capacity` | int | 100 | Maximum occupied slots (queued + in-flight); 0 means the default |
| `retry_initial` | duration | 100 ms | First backoff window |
| `retry_max` | duration | 60 s | Maximum backoff window |
| `retry_jitter` | bool | true | +/-20 % uniform jitter on each window |
| `max_attempts` | int | 50 | Insert attempts before a row is dead-lettered |

---

## §3 State machine

```
emit()
  stop set    -> abandon the row (audit_drain_abandoned)
  slot full   -> block until a slot is released
  slot free   -> acquire a slot, push the row onto the queue

drain thread
  pop row from queue
  store.insert(row)
    success                           -> _on_success(): release slot
                                         (HEALTHY again if recovering)
    failure, attempt <  max_attempts  -> _on_failure(), wait_backoff(), retry
    failure, attempt >= max_attempts  -> _on_dead_letter(): release slot
```

### States

| State | Entry condition | Sys event emitted |
|---|---|---|
| **HEALTHY** | Initial state, or `retry_count` returns to 0 after a success | `audit_drain_recovered`, only when recovering from a failure burst |
| **FAILING** | First insert failure in a burst (`retry_count` goes from 0 to 1) | `audit_drain_failed` |
| **DEGRADED** | `retry_count` reaches `DEGRADED_AFTER = 5` within the same burst | `audit_drain_degraded` |
| **STOPPED** | `stop()` called | none |

The degraded flag (`_degraded_emitted`) resets to `false` on every
successful insert, so the next failure burst can emit
`audit_drain_degraded` again.

**Rejected rows.** When the store rejects the row itself (bad content,
a constraint it can never meet), retrying cannot help, and the row would
hold up every row behind it for the whole retry budget. Such a failure
SHOULD dead-letter the row on that attempt, with `attempt_count` the
number of attempts made: 1 when the first attempt is rejected, more when
earlier attempts failed with errors that are retried. These are rejected
rows:

- a Postgres error in SQLSTATE class 22 (data exception), 23 (integrity
  constraint violation) or 54 (program limit exceeded, such as a value too
  long for an index);
- a SQLite constraint or datatype-mismatch error: primary result code 19
  (`SQLITE_CONSTRAINT`, with its extended codes) or 20 (`SQLITE_MISMATCH`);
- the store's own refusal of the row: `AuditRowRejectedError` from the JS
  stores, `AuditStoreRejected` from a Rust SDK store, `InsertRejected`
  from a C++ store or sink, `RowRejectedError` from a Swift store,
  `RowRejected` in fasten-core. A store raises it for a row no retry can
  store, such as a different row under a stored id or a row it cannot seal
  as given.

Class 42 (syntax error or access rule violation) is retried: it usually
means the deploy, such as a revoked grant or a table renamed mid-migration,
which a retry can outlast. Connection and resource errors are retried too.

Over the shared C ABI, an insert callback signals a rejected row by
returning a negative code (`FASTEN_INSERT_REJECTED`); any positive code is
retried as usual. fasten-core's native stores, the Rust SDK's Postgres
store and store adapter, Python's pull queue, and fasten-core's pull queues
(§11), which the Go SDK settles, apply these rules, and so do the JS queue for a row its store refuses
(`AuditRowRejectedError` or a SQLSTATE or SQLite code above, settled with
`rejected`, `sqlstate` or `sqlite_code`, §11), the C++ drainer for a row its
store or sink refuses (`InsertRejected`, settled with `"rejected": true` on its
fasten-core queue, §11) and
the Swift queue for a row its store refuses (`RowRejectedError`, settled
with `"rejected": true`, §11). Where
they differ:

- Python also takes any DB-API `DataError` or `IntegrityError` as a
  rejected row, whatever its SQLSTATE, and settles it with `rejected`.
- fasten-core also dead-letters a row with its own `monotonic_seq` when
  another row holds that seq on its node.

---

## §4 Sys-stream events

Events are JSON objects with `shape:"sys"`, the same shape as the
structured log output. A drainer on a store handle sends them to the
`sys_log` callback passed to `fasten_drainer_start`, or to stderr without
one. A queue (§11) puts them in its outbox, and the host's pump thread
takes them and writes them.

The SDKs MUST write them to **stderr**, not stdout: a slow stdout consumer
would stall the thread writing them, the queue would fill, and every
`emit()` would block. Swift is the documented exception: it writes its own
events to stdout, and so to its `output` function.

### Capacity threshold events

Fired from `put()` right after the slot is acquired and the counter is
incremented.

| Event | Level | Condition | Reset condition |
|---|---|---|---|
| `audit_queue_high_water` | `warn` | `depth / capacity >= 0.50` | `depth / capacity < 0.50` |
| `audit_queue_near_full` | `error` | `depth / capacity >= 0.80` | (same reset as above) |

**Debouncing.** Each threshold fires AT MOST ONCE per crossing. Both flags
reset only when `depth` drops below 50 %, so the next surge emits the
early warning again. A dip into the 50 to 80 % band re-arms neither flag.

**Fields**, in addition to the standard `shape`, `level`, `event` and
`timestamp`:

```json
{ "depth": <int>, "capacity": <int> }
```

### Drain-state events

| Event | Level | When |
|---|---|---|
| `audit_drain_failed` | `warn` | First failure in a new burst (`retry_count` goes from 0 to 1) |
| `audit_drain_degraded` | `error` | `retry_count` reaches 5 within the burst |
| `audit_drain_recovered` | `info` | An insert succeeds after one or more failures |
| `audit_drain_dead_letter` | `error` | A row uses up `max_attempts`, or the store rejects it (§3) |
| `audit_drain_abandoned` | `error` | `put()` is called after the drainer has stopped |
| `audit_drain_stop_slow` | `warn` | Joining the drain thread at stop took longer than the stop timeout (§10) |
| `audit_drain_install_incomplete` | `warn` | Re-install could not flush the old drainer in time, or rows it held were not stored (§10) |
| `audit_drain_lost_at_stop` | `error` | Row not stored at shutdown (§10) |
| `audit_drain_recovered_at_stop` | `info` | Rows the drainer still held at shutdown were stored after it stopped |
| `audit_drain_stored_inline` | `info` | A row the drainer refused is stored synchronously by the SDK |
| `audit_queue_events_dropped` | `warn` | A fasten-core queue's outbox dropped its oldest items (§11) |

**Errors.** `error` and `last_error` SHOULD name the error type only, not
its message: a driver message can carry row values, SQL or the database
host.
JS drains through fasten-core too, and its events and `last_error` name the
store error's name (its class name when it has none, or when a custom
store's driver names it a bare `error`), which it settles each insert
with, and `TimeoutError` in place of `stop_timeout`, and writes the
store's message to stderr, redacted; the Rust SDK
records the variant of its error, such as
`AuditStoreInsert` or `AuditStoreRejected`. Swift settles each insert of its fasten-core queue (§11)
with the error's type name, such as `FastenError` or `RowRejectedError`,
and writes the message to stderr, redacted.
Go drains through a fasten-core queue
(§11). Over a fasten-core store its events carry fasten-core's error kind,
such as `Sqlite`, `Postgres` or `StoreClosed`; over a Go store they carry
`Store` or `RowRejected`, and `audit_sync_fallback_failed` for a row stored
inline carries the Go type of the store's error, such as
`*errors.errorString`.
C++ drains through a pull-mode queue (§11) and settles a failed insert
with no type, so its events carry `RowRejected` for a row its sink refuses
and `Store` otherwise, and writes the sink's message to stderr, redacted.
Python settles each insert of its pull-mode queue with the exception's
class name as `error_type`, so its events carry that type, and logs the
exception itself, redacted.

**`audit_drain_failed` fields:**

```json
{ "error": "<error type>" }
```

**`audit_drain_degraded` fields:**

```json
{
  "retry_count": <int>,
  "in_backoff_seconds": <float, 3 decimals>,
  "last_error": "<error type>"
}
```

**`audit_drain_recovered` fields:**

```json
{ "recovery_after_seconds": <float, 3 decimals> }
```

**`audit_drain_dead_letter` fields:**

```json
{
  "row_id": "<string|null>",
  "attempt_count": <int>,
  "last_error": "<error type>"
}
```

**`audit_drain_abandoned` fields:**

```json
{ "reason": "drainer_stopped", "row_id": "<string|null>" }
```

A fasten-core queue also sends `"reason": "queue_full_on_pump_thread"`
(§11).

**`audit_drain_stop_slow` fields:**

```json
{ "waited_seconds": <float> }
```

**`audit_drain_install_incomplete` fields:**

```json
{ "flushed": <bool>, "unstored": <int> }
```

`unstored` counts rows dead-lettered or lost at stop.

**`audit_drain_lost_at_stop` fields** (one event per row):

```json
{ "error_type": "<ExceptionType>", "row_id": "<string|null>" }
```

**`audit_drain_recovered_at_stop` fields** (one event per stop):

```json
{ "row_ids": ["<string>", ...] }
```

**`audit_drain_stored_inline` fields** (follows the row's
`audit_drain_abandoned`):

```json
{ "row_id": "<string>" }
```

### Stdout events

| Event | Level | When |
|---|---|---|
| `audit_stdout_failed` | `error` | An audit line could not be written to stdout. It is not an error of the emit: the row is still queued, stored or returned |

**`audit_stdout_failed` fields:**

```json
{ "error_type": "<error type>", "row_id": "<string>", "sealed": <bool> }
```

`sealed` says which line failed: the unsealed line `emit()` writes, or the
sealed line written once the store has sealed the row (spec §8). JS and
Rust emit this event. JS adds `error_code` (the Node error code, or null),
and logs a failed api line with `request_id` and `shape: "api"` in place of
`row_id` and `sealed`, and an `error` event on stdout with no row fields.
Rust adds `service_id`. Python logs a failed unsealed or sealed line to its own
logger instead, at most once a minute, naming a row and counting the lines
lost since the last report, and Go does not report a failed stdout write.

Each SDK can send these lines to an `output` function in place of stdout.
A failed call is reported as a failed stdout write is, with two additions:
Go and C++ say a panicking or throwing function once on stderr, and Python,
JS and Rust say a failed sys or api line once on stderr. The function runs
on the thread that wrote the line, which for a sealed line is the SDK's
pump or writer thread (§11), so a slow one stalls that thread as a slow
stdout consumer would (§4). Except in Go, whose sealed line is written
after the settle, the function must not emit audit rows: once the queue is
full, a row emitted from it waits for the thread that is running it.
In JS a returned promise that rejects is a failed call.

---

## §5 `queue_stats()` shape

`queue_stats()` MUST return `null` / `None` when the failure strategy is
`raise`, since there is no drainer. Otherwise it returns a snapshot with
these fields:

| Field | Type | Description |
|---|---|---|
| `depth` | int | Occupied slots at snapshot time (queued + in-flight) |
| `capacity` | int | Configured maximum |
| `high_water` | int | Peak `depth` since the drainer started (monotonic) |
| `drained_total` | int | Total successful inserts |
| `retry_count_active` | int | Consecutive failures in the current burst (0 = healthy) |
| `in_backoff_seconds` | float | Backoff sleep remaining, 3 decimal places (0 = not in backoff) |
| `last_error` | string\|null | Error string from the most recent failure, null when healthy |
| `dead_lettered_total` | int | Total rows moved to the DLQ |
| `dead_letter_depth` | int | Rows currently in the DLQ ring |
| `capacity_semantics` | string | `"block"`: `put()` blocks when full. All SDKs except JS, which reports `"warn_only"` and never blocks. fasten-core's drainer reports `"warn_only"` when started with `"on_full": "warn_only"` and then never blocks either. |

`dead_letter_depth` is bounded by an internal ring of 10 entries. Once the
ring is full, the oldest entry is dropped.

fasten-core's drainer and queues also report `lost_total` (rows reported
with `audit_drain_lost_at_stop`) and `unstored_total` (`dead_lettered_total`
plus `lost_total`), and a queue adds `events_dropped` (§11). A row
counts in `dead_lettered_total` or `lost_total` before its
`audit_drain_dead_letter` or `audit_drain_lost_at_stop` event goes out, so
a host that reads the stats on the event sees it. `finished_total` counts
the rows stored, dead-lettered or lost at stop whose events have gone out;
fasten-core's flush waits on it in place of `drained_total`.

---

## §6 Flush semantics

`flush(timeout)` MUST use **snapshot semantics**:

1. Under the stats lock, take `target = drained_total + depth`.
2. Poll (every 10 ms or less) until `drained_total >= target` or the
   timeout elapses.
3. Return `true` if and only if the target was reached.

**Why.** If rows keep arriving at least as fast as they drain, a plain
"wait until the queue is empty" never returns. With a snapshot,
`flush()` returns once the rows that were pending at call time succeed
(or are dead-lettered).

`flush()` MUST return `true` immediately (no-op) when the failure
strategy is `raise`.

---

## §7 Test vectors

These scenarios are the normative conformance corpus. Each SDK's test
suite SHOULD cover all of them. The reference implementation is
`fasten-core/tests/queue.rs`.

### V-1 Happy path: queue mode drains within 1 second

```
Config: capacity=100, retry_initial=10ms, retry_max=50ms, jitter=off
Sink:   always succeeds
Actions:
  emit("USER_CREATED", target="u-1")
  emit("USER_CREATED", target="u-2")
  ok = flush(timeout=1s)
Assert:
  ok == true
  rows_received == 2
```

### V-2 Raise mode: throws `AuditStoreError`

```
Config: failure_strategy="raise"
Sink:   throws/panics "store down"
Actions:
  try { emit("USER_CREATED", target="u-1") }
  catch AuditStoreError as e
Assert:
  exception caught
  e.message contains "store down"
```

### V-3 Raise mode: no drainer installed

```
Config: failure_strategy="raise"
Assert:
  queue_stats() == null/None
```

### V-4 Outage then recovery

```
Config: retry_initial=10ms, retry_max=50ms, jitter=off
Sink:   fails first 2 calls, succeeds from call 3 onward
Actions:
  emit("USER_CREATED", target="u-1")
  ok = flush(timeout=2s)
Assert:
  ok == true
  success_count == 1
  attempt_count >= 3
```

### V-5 queue_stats fields after drain

```
Config: capacity=100
Sink:   always succeeds
Actions:
  emit("USER_CREATED", target="u-1")
  flush(timeout=1s)
  s = queue_stats()
Assert:
  s.depth == 0
  s.capacity == 100
  s.high_water >= 1
  s.drained_total == 1
  s.retry_count_active == 0
  s.last_error == null
```

### V-6 flush() no-op in raise mode

```
Config: failure_strategy="raise"
Sink:   always succeeds
Actions:
  emit("USER_CREATED", target="u-1")
  ok = flush(timeout=100ms)
Assert:
  ok == true   -- no-op, returns immediately
```

### V-7 high_water is monotonically non-decreasing

```
Config: capacity=10
Sink:   always succeeds
Actions:
  emit x5; flush(1s); hw1 = queue_stats().high_water
  emit x1; flush(1s); hw2 = queue_stats().high_water
Assert:
  hw2 >= hw1
```

### V-8 Capacity threshold debouncing under contention

```
Config: capacity=10, sink sleeps 20ms
Actions:
  8 concurrent emits (exceeds 80% threshold)
  flush(timeout=5s)
  read syslog
Assert:
  count(audit_queue_high_water) <= 1
  count(audit_queue_near_full)  <= 1
```

### V-9 Sync fallback emits sys event on sink failure

```
Config: failure_strategy="queue"
Sink:   always throws
Actions:
  install drainer; immediately uninstall drainer
  emit("USER_CREATED", target="u")
  syslog = query_syslog(100)
Assert:
  syslog contains entry with event=="audit_sync_fallback_failed"
```

### V-10 Dead-letter after max_attempts

```
Config: max_attempts=3, retry_initial=1ms, retry_max=5ms, jitter=off
Sink:   always throws
Actions:
  emit("USER_CREATED", target="u-1")
  flush(timeout=2s)
  s = queue_stats()
Assert:
  s.dead_lettered_total == 1
  s.depth == 0           -- slot released after DLQ
  syslog contains event=="audit_drain_dead_letter"
```

### V-11 Drain-state sys events fire in order

```
Config: retry_initial=10ms, retry_max=20ms, jitter=off, max_attempts=50
Sink:   fails 5 times, then succeeds
Actions:
  emit("USER_CREATED", target="u-1")
  flush(timeout=5s)
  syslog = query_syslog(100)
Assert:
  events appear in order: audit_drain_failed, audit_drain_degraded, audit_drain_recovered
  each event appears exactly once
```

### V-12 Abandoned emit after drainer stopped

```
Config: failure_strategy="queue"
Sink:   always succeeds
Actions:
  uninstall drainer
  emit("USER_CREATED", target="u")  -- no drainer active
  syslog = query_syslog(100)
Assert:
  syslog contains event=="audit_drain_abandoned"  OR
  event=="audit_sync_fallback_failed"
  (implementation may take either path; both are conformant)
```

---

## §8 Backoff formula

```
delay(n) = min(retry_initial_ms × 2^(n-1), retry_max_ms)
  n = retry_count at time of sleep (1-indexed: first failure = n=1)

if jitter:
  delay(n) = max(0, delay(n) + uniform(-0.2 × delay(n), +0.2 × delay(n)))
```

With `jitter=false`, `retry_initial=100ms` and `retry_max=60000ms`, the
first five delays are 100 ms, 200 ms, 400 ms, 800 ms and 1600 ms.

---

## §9 Thread-safety requirements

- `put()` and `stats()` MUST be safe to call from multiple threads at
  once.
- `flush()` MUST be safe to call concurrently with `put()`.
- Slot accounting MUST NOT race. `used_slots_count` MUST be decremented
  _before_ the semaphore/permit is released, so a concurrent `put()` that
  wakes on the freed permit reads the correct count.
- `high_water` and the threshold flags MUST be updated under the same
  lock, so concurrent puts cannot emit duplicate sys events (see V-8).

---

## §10 Shutdown protocol

`stop()` / `shutdown()`:

1. Set the stop signal.
2. Interrupt any backoff sleep in progress immediately.
3. Drain the remaining queue entries with at most one attempt each. There
   is no retry on the shutdown path.
4. Join the drain thread. Where the thread may be inside a host store
   callback (the shared C ABI), the join has no timeout, since the host
   may release that callback once stop returns; if it takes longer than
   the stop timeout, emit `audit_drain_stop_slow`. Other implementations
   MAY join with a short timeout.
   fasten-core's `fasten_drainer_close_within` is the bounded form: at
   its deadline it reports the rows still queued and the one in the
   store call lost, and leaves the thread to finish that call without
   calling the host again.

A row that fails its shutdown attempt, or is still unstored when the
shutdown timeout passes, is reported with `audit_drain_lost_at_stop`, not
`audit_drain_dead_letter`, and the SDK's `close()` / `Close()` returns
false. An SDK that stores rows its drainer still held after stopping it
reports them with `audit_drain_recovered_at_stop`.

A lost report can be a false alarm, but a loss is never missed. A store
call left behind at the deadline may still store its row, and if the
process exits before the SDK can report that, no
`audit_drain_recovered_at_stop` follows. A row not reported lost was
stored.

`install_drainer()` / `init()` on a running engine MUST:

1. Build the new drainer first.
2. Swap it into the slot atomically, under a mutex. The old drainer must stay
   visible to `flush()` throughout, so a flush during the swap waits for
   its rows too.
3. Flush the old drainer, outside the mutex and for up to 5 s, then stop it. If
   the flush timed out or rows were not stored, emit
   `audit_drain_install_incomplete`.

This order means no in-flight rows are dropped during re-init.
Closing the drainer also waits for an old drainer that a concurrent
re-install is still stopping.

---

## §11 Queues by id

fasten-core exposes its drainer to SDKs as queues addressed by a `u64` id
(`fasten_queue_*` in `fasten_core.h`), over a fasten-core store or, in pull
mode, over a store in the host language. Retry, backoff, dead-letter, the
§4 events, flush (§6) and the shutdown protocol (§10) are the drainer's,
whichever the store.

**No calls into the host.** Sys events, stored rows (`notify_stored`) and,
in pull mode, inserts wait in the queue's outbox until the host's pump
thread takes them with `fasten_queue_next`. One pump per queue: a second
concurrent `next` is refused. An insert goes out ahead of other items.

**Ids.** An id is never reused. It names its queue until the pump is
handed `closed`, which comes once the close has finished, every item is
taken, every token is settled, no refused submit is still storing its row
inline, a queue this one replaced has finished retiring, and the drain
thread has exited. Every call on an id that names no queue fails with
`FASTEN_ERR_DRAINER_STOPPED`.

**Wakes.** `fasten_queue_next` returns `timeout` before its timeout when
something a pump may wait on changes without an item: a row is stored,
dead-lettered or lost (after its events), a flush returns drained, a
close finishes, a replaced queue finishes retiring, or the host calls
`fasten_queue_wake`. A wake while no call is waiting makes the next call
that finds no item return `timeout` at once. A pump therefore waits long
in `fasten_queue_next` and keeps no timer of its own: it checks its own
state before each call, and an SDK that changes that state from another
thread, such as a flush that waits for the pump to find the outbox empty,
calls `fasten_queue_wake`.

**Pump.** While the queue is open, a pump keeps taking after a failed
`fasten_queue_next`: it takes again after 100 ms and reports the failure
on stderr at most once every 10 s, redacted, with the number of failures
since the last report where the SDK counts them. Only
`FASTEN_ERR_DRAINER_STOPPED` or a `closed` item ends the pump.

**Fork.** A queue belongs to the process that opened it. A child of
`fork()` inherits the parent's queues without their drain threads, so in
the child every `fasten_queue_*` call on an inherited id fails with
`FASTEN_ERR_DRAINER_STOPPED` and leaves the queue untouched, and an
inherited `replaces_id` is ignored. The parent's queues are unaffected. A
child that audits opens a queue of its own.

**Outbox bound.** The outbox holds at most 10000 sys and stored items. A
stored row, and a sys line that is an error, names rows (`row_id`,
`row_ids`) or is `audit_drain_install_incomplete`, is kept over other
lines. Past the bound the oldest other line is dropped; with none left a
new other line is dropped; with only kept items the oldest is dropped and
its row ids are named. The pump's next item is then
`audit_queue_events_dropped`, so a loss is never missed:

```json
{ "dropped": <int>,
  "row_ids": ["<id>", ...], "row_ids_omitted": <int>,
  "stored_row_ids": ["<id>", ...], "stored_row_ids_omitted": <int> }
```

`stored_row_ids` are the rows of dropped items that say the row is
stored (a stored row, `audit_drain_stored_inline`,
`audit_drain_recovered_at_stop`); `row_ids` are the rows of the other
dropped items. Each list carries at most 100 ids, and its `_omitted`
field counts the ids left out. A field is present only when it is not
empty or zero. `events_dropped` in the queue's stats counts every item
dropped.

**Pull mode.** Each insert reaches the pump with a token. The host writes
the row and settles the token with `{"ok":true}` or `{"ok":false, ...}`,
and the drainer waits for that settle before its next insert. A failure is
a rejection (§3), dead-lettered without retry, when `rejected` is true, its
`sqlstate` class is 22, 23 or 54, or `sqlite_code & 0xff` is 19
(`SQLITE_CONSTRAINT`) or 20 (`SQLITE_MISMATCH`). Its `error_type` is
recorded, `RowRejected` or `Store` when it names none; its `message` is
never recorded. Keys the settle does not know are ignored. A settle that
cannot be read fails its token as a store error, `SettleUnreadable`, so
the drainer retries the row, or as a rejection when it is a JSON object
whose `rejected` is true, and the call still fails with
`FASTEN_ERR_BAD_JSON`. A token settled twice, or never issued, is refused.
The host settles before it writes the row's sealed line: until the settle
the row holds its queue slot, and an output that emits from that line
would wait for it.

**Refused submits.** A queue refuses a row while it is closing and, in pull
mode, when it is full in `block` mode and the caller is the pump thread,
which the drainer is waiting on: the last thread to call
`fasten_queue_next` on the queue, or any thread while none has called it
yet, since the caller may be the pump before its first call. The row gets `audit_drain_abandoned` with
reason `drainer_stopped` or `queue_full_on_pump_thread`. Over a core store
fasten-core then stores it inline: `audit_drain_stored_inline`, or
`audit_sync_fallback_failed` when that fails. In pull mode the submit
returns an insert token instead; the caller stores the row and settles the
token, and the settle sends the same event. A submit with no result
pointer is refused with `FASTEN_ERR_NULL_ARG` before anything happens, as
the token would be lost with the result. Once the close has finished,
submit fails with `FASTEN_ERR_DRAINER_STOPPED` and emits nothing, and the
SDK stores the row itself.

**Close** is bounded, as `fasten_drainer_close_within` is (§10). In pull
mode, at the deadline, an insert the pump never took is withdrawn and
reported lost; one the pump holds is reported lost and may still be
settled, a success sending `audit_drain_recovered_at_stop` and a failure
nothing. Over a core store, a store call left behind that stores its row
sends `audit_drain_recovered_at_stop` too. A row the drain thread gives up
on as the deadline passes is reported lost or dead-lettered, with its
event, before the close can report it, so it is in one or the other. A
second close brings the first close's deadline forward to its own when
that is earlier, and both return the first close's report. An SDK's close
(or shutdown) returns false when a row queued before it returns is not
stored: lost at stop, or dead-lettered while the close runs, its flush
included.

**Replace.** A queue opened with `replaces_id` retires the old queue on a
thread of its own as §10 re-installs do: flush for up to 5 s, then close
within 2 s, and `audit_drain_install_incomplete` from the new queue when
the flush timed out or rows were not stored. Until then flush and close on
the new queue cover the old one within the same deadline, and the close
report names the rows the old queue loses; a close of the new queue also
ends the old one's flush. The old queue's pump keeps pumping it until it
gets `closed`.

The §7 vectors run against queues in `fasten-core/tests/queue.rs`. V-2,
V-3 and V-6 are about the raise strategy, which has no queue; a stale id
and a flush of an empty queue stand in for them.

