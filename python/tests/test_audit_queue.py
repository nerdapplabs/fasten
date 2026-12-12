"""Queue mode: rows go through a fasten-core queue in pull mode, the pump
thread stores them, and the store seals them.

Vectors from spec/drainer-conformance.md §7.
"""
import faulthandler
import json
import logging
import os
import signal
import sqlite3
import sys
import threading
import time
import warnings

import pytest

import fasten
from fasten.emitter import _default
from fasten.store.sqlite import SQLiteStore
from fasten.store.stream import StreamStore


class FlakyStore:
    """SQLiteStore that fails its first ``fail`` allocating inserts."""

    def __init__(self, path, fail=0, delay=0.0):
        self.inner = SQLiteStore(path)
        self.fail = fail
        self.delay = delay
        self.attempts = 0
        self.lock = threading.Lock()

    def allocate_and_insert_originated(self, row, seal=None):
        with self.lock:
            self.attempts += 1
            failing = self.attempts <= self.fail
        if self.delay:
            time.sleep(self.delay)
        if failing:
            raise OSError("store down")
        return self.inner.allocate_and_insert_originated(row, seal)

    def __getattr__(self, name):
        return getattr(self.inner, name)


def _init(store, **kw):
    kw = {"queue_retry_jitter": False, "queue_retry_initial_ms": 10,
          "queue_retry_max_ms": 50, **kw}
    fasten.init(service_id="svc", node_id="node", audit_store=store,
                audit_store_failure_strategy="queue", **kw)


def _rows(store):
    return store.inner.query(limit=100)


def _hold_first_insert(store):
    """Block the store's first insert until the returned event is set, so
    the queue fills to a known depth. Its ``entered`` event is set once that
    insert is waiting."""
    gate, insert = threading.Event(), store.allocate_and_insert_originated
    gate.entered = threading.Event()
    first = [True]

    def held(row, seal=None):
        if first[0]:
            first[0] = False
            gate.entered.set()
            assert gate.wait(30)
        return insert(row, seal)
    store.allocate_and_insert_originated = held
    return gate


def _wait_for_attempts(store, n):
    deadline = time.monotonic() + 5
    while store.attempts < n and time.monotonic() < deadline:
        time.sleep(0.005)
    assert store.attempts >= n


def _wait_in_backoff():
    """Wait until a failed row is in backoff, not still inside its attempt."""
    deadline = time.monotonic() + 5
    while fasten.queue_stats()["retry_count_active"] < 1 and time.monotonic() < deadline:
        time.sleep(0.005)
    assert fasten.queue_stats()["retry_count_active"] >= 1


def test_v1_happy_path(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"))
    _init(store)
    fasten.emit(code="USER_CREATED", target="u-1")
    fasten.emit(code="USER_CREATED", target="u-2")
    assert fasten.flush(timeout=1.0)
    assert len(_rows(store)) == 2


def test_v4_outage_then_recovery(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"), fail=2)
    _init(store)
    fasten.emit(code="USER_CREATED", target="u-1")
    assert fasten.flush(timeout=2.0)
    assert len(_rows(store)) == 1
    assert store.attempts >= 3
    assert fasten.queue_stats()["dead_lettered_total"] == 0


def test_v5_queue_stats_after_drain(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"))
    _init(store, queue_capacity=100)
    fasten.emit(code="USER_CREATED", target="u-1")
    assert fasten.flush(timeout=1.0)
    s = fasten.queue_stats()
    assert s["depth"] == 0 and s["capacity"] == 100 and s["high_water"] >= 1
    assert s["drained_total"] == 1 and s["retry_count_active"] == 0
    assert s["last_error"] is None


def test_v7_high_water_never_decreases(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"))
    gate = _hold_first_insert(store)
    _init(store, queue_capacity=10)
    for i in range(5):
        fasten.emit(code="USER_CREATED", target=f"u-{i}")
    gate.set()
    assert fasten.flush(timeout=1.0)
    hw1 = fasten.queue_stats()["high_water"]
    assert hw1 == 5
    fasten.emit(code="USER_CREATED", target="u-5")
    assert fasten.flush(timeout=1.0)
    assert fasten.queue_stats()["high_water"] >= hw1


def test_full_queue_loses_nothing_under_concurrent_emits(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"), delay=0.02)
    _init(store, queue_capacity=2)
    threads = [threading.Thread(target=fasten.emit,
                                kwargs={"code": "USER_CREATED", "target": f"u-{i}"})
               for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=5)
    assert fasten.flush(timeout=5.0)
    assert len(_rows(store)) == 8
    assert fasten.queue_stats()["high_water"] <= 2


def test_v10_dead_letter_after_max_attempts(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"), fail=10**6)
    _init(store, queue_drain_max_attempts=3)
    fasten.emit(code="USER_CREATED", target="u-1")
    fasten.flush(timeout=2.0)
    s = fasten.queue_stats()
    assert s["dead_lettered_total"] == 1 and s["depth"] == 0
    assert store.attempts == 3
    assert _default.audit_write_swallowed()


def test_drained_rows_are_sealed_and_verify(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"), fail=1)
    _init(store)
    emitted = [fasten.emit(code="USER_CREATED", target=f"u-{i}") for i in range(3)]
    assert fasten.flush(timeout=2.0)
    rows = sorted(_rows(store), key=lambda r: r.monotonic_seq)
    assert [r.monotonic_seq for r in rows] == [1, 2, 3]
    assert [r.id for r in rows] == [r.id for r in emitted]  # emit order
    assert all(r.hash for r in rows)
    assert fasten.verify_chain(rows).ok
    # emit() cannot know the seal yet (spec §8).
    assert all(r.hash == "" for r in emitted)


def test_sealed_line_reaches_stdout(tmp_path, capsys):
    store = FlakyStore(str(tmp_path / "a.db"))
    _init(store)
    row = fasten.emit(code="USER_CREATED", target="u-1")
    assert fasten.flush(timeout=1.0)
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()
             if line.startswith("{")]
    audit = [e for e in lines if e.get("shape") == "audit" and e.get("id") == row.id]
    assert [bool(e["hash"]) for e in audit] == [False, True]  # phase 1, then phase 2


def test_raise_mode_is_unchanged(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"), fail=1)
    fasten.init(service_id="svc", node_id="node", audit_store=store,
                audit_store_failure_strategy="raise")
    with pytest.raises(fasten.AuditStoreError, match="store down"):          # V-2
        fasten.emit(code="USER_CREATED", target="u-1")
    assert fasten.queue_stats() is None                                        # V-3
    assert fasten.flush(timeout=0.1)                                           # V-6
    row = fasten.emit(code="USER_CREATED", target="u-2")
    assert row.hash


def _emit_concurrently(n):
    threads = [threading.Thread(target=fasten.emit,
                                kwargs={"code": "USER_CREATED", "target": f"u-{i}"})
               for i in range(n)]
    for t in threads:
        t.start()
    return threads


def test_stopping_the_drainer_stores_rows_still_waiting(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"), delay=0.2)
    _init(store, queue_capacity=1)
    threads = _emit_concurrently(4)
    _wait_for_attempts(store, 1)    # one row draining, the rest blocked
    _default._uninstall_queue()
    for t in threads:
        t.join(timeout=5)
    assert len(_rows(store)) == 4
    assert not _default.audit_write_swallowed()


def test_rows_failing_at_shutdown_mark_the_engine_degraded(tmp_path):
    # At stop, rows queued behind a retrying row get one attempt each.
    store = FlakyStore(str(tmp_path / "a.db"), fail=1)
    good = store.allocate_and_insert_originated

    def insert(row, seal=None):
        if row.target.startswith("bad"):
            raise OSError("store down")
        return good(row, seal)
    store.allocate_and_insert_originated = insert
    _init(store, queue_retry_initial_ms=10_000, queue_retry_max_ms=10_000)
    for target in ("good", "bad-1", "bad-2"):
        fasten.emit(code="USER_CREATED", target=target)
    _wait_for_attempts(store, 1)    # "good" failed once and is in backoff
    _default._uninstall_queue()
    assert [r.target for r in _rows(store)] == ["good"]
    assert _default.audit_write_swallowed()


class _StoreAborted(BaseException):
    pass


def test_base_exception_from_the_store_is_a_failed_insert(tmp_path):
    # Escaping the ctypes callback, it would make the callback return 0,
    # which fasten-core reads as stored.
    store = FlakyStore(str(tmp_path / "a.db"))
    good, calls = store.allocate_and_insert_originated, []

    def insert(row, seal=None):
        calls.append(row.id)
        if len(calls) == 1:
            raise _StoreAborted()
        return good(row, seal)
    store.allocate_and_insert_originated = insert
    _init(store)
    row = fasten.emit(code="USER_CREATED", target="u-1")
    assert fasten.flush(timeout=2.0)
    assert calls == [row.id, row.id]
    assert [r.id for r in _rows(store)] == [row.id]


def test_stdout_failure_after_store_is_not_a_failed_insert(tmp_path, monkeypatch):
    store = FlakyStore(str(tmp_path / "a.db"))
    _init(store)
    fasten.emit(code="USER_CREATED", target="u-1")   # phase 1 before the patch
    def broken(row):
        raise OSError("stdout closed")
    monkeypatch.setattr(_default._stdout, "write_audit", broken)
    assert fasten.flush(timeout=2.0)
    assert len(_rows(store)) == 1
    assert fasten.queue_stats()["dead_lettered_total"] == 0
    assert not _default.audit_write_swallowed()


class _BrokenPipe:
    def write(self, _s):
        raise BrokenPipeError(32, "Broken pipe")

    def flush(self):
        raise BrokenPipeError(32, "Broken pipe")


@pytest.mark.parametrize("stdout", [_BrokenPipe(), None], ids=["epipe", "no-stdout"])
def test_broken_stdout_still_stores_the_row(tmp_path, monkeypatch, stdout, caplog):
    """The unsealed stdout line is written before the store. A closed pipe,
    or no stdout under pythonw, costs that line only (spec 4): emit() does
    not raise, the row is stored, and the lost line is logged with its row."""
    store = FlakyStore(str(tmp_path / "a.db"))
    _init(store)
    monkeypatch.setattr(sys, "stdout", stdout)
    row = fasten.emit(code="USER_CREATED", target="u-1")
    assert fasten.flush(timeout=2.0)
    assert [r.id for r in _rows(store)] == [row.id]
    lost = [r.getMessage() for r in caplog.records if r.name == "fasten"]
    assert len(lost) == 1 and lost[0].startswith(f"unsealed stdout line failed for {row.id}:")


def test_lost_stdout_lines_are_reported_once_per_interval(tmp_path, monkeypatch, caplog):
    """With stdout gone every emit loses two lines. One error per interval
    names a row and counts the lines lost since the last report."""
    store = FlakyStore(str(tmp_path / "a.db"))
    _init(store)
    monkeypatch.setattr(sys, "stdout", _BrokenPipe())
    fasten.emit(code="USER_CREATED", target="u-1")
    fasten.emit(code="USER_CREATED", target="u-2")
    assert fasten.flush(timeout=2.0)
    assert len([r for r in caplog.records if r.name == "fasten"]) == 1

    _default._lost_line_reported_at -= 61
    row = fasten.emit(code="USER_CREATED", target="u-3")
    lost = [r.getMessage() for r in caplog.records if r.name == "fasten"]
    assert len(lost) == 2
    assert lost[1].startswith(
        f"unsealed stdout line failed for {row.id} (3 more audit lines lost since the last report):")


def test_v12_emit_after_the_queue_closed_is_stored_inline(tmp_path):
    # Once a queue has closed core reports nothing for a row (section 11):
    # the row is stored inline, as after close().
    store = FlakyStore(str(tmp_path / "a.db"))
    _init(store)
    _default._uninstall_queue()
    row = fasten.emit(code="USER_CREATED", target="u-1")
    assert row.hash                 # stored synchronously
    assert len(_rows(store)) == 1
    assert "audit_drain_abandoned" not in _sys_events()


def test_a_stale_queue_id_is_refused(tmp_path):
    from fasten import core_ffi
    store = FlakyStore(str(tmp_path / "a.db"))
    _init(store)
    q = _default._queue
    _default._uninstall_queue()
    assert q.finished.wait(5)
    for call in (lambda: core_ffi.queue_submit(q.id, "{}"), lambda: core_ffi.queue_flush(q.id, 10),
                 lambda: core_ffi.queue_stats(q.id), lambda: core_ffi.queue_close(q.id, 10),
                 lambda: core_ffi.queue_next(q.id, 0),
                 lambda: core_ffi.queue_settle(q.id, 1, {"ok": True})):
        with pytest.raises(RuntimeError) as e:
            call()
        assert e.value.rc == core_ffi.ERR_DRAINER_STOPPED
    # A row an emit still holding the old queue submits is stored inline.
    row = _default._build_row("USER_CREATED", target="u-1", actor="system", actor_kind="service",
                              method="sdk", severity=None, detail={})
    assert _default._submit(q, row).hash
    assert [r.id for r in _rows(store)] == [row.id]


def test_max_attempts_zero_uses_the_default(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"), fail=2)
    _init(store, queue_drain_max_attempts=0)
    fasten.emit(code="USER_CREATED", target="u-1")
    assert fasten.flush(timeout=2.0)
    assert len(_rows(store)) == 1
    assert not _default.audit_write_swallowed()


def test_emits_racing_uninstall_are_all_stored(tmp_path):
    for n in range(20):
        store = FlakyStore(str(tmp_path / f"{n}.db"), delay=0.001)
        _init(store, queue_capacity=2)
        threads = _emit_concurrently(16)
        _default._uninstall_queue()
        for t in threads:
            t.join(timeout=5)
        assert len(_rows(store)) == 16, f"round {n}"
        assert not _default.audit_write_swallowed()


def test_old_store_losing_rows_does_not_degrade_the_new_one(tmp_path):
    old = FlakyStore(str(tmp_path / "old.db"), fail=10**6)
    _init(old, queue_retry_initial_ms=10_000, queue_retry_max_ms=10_000)
    fasten.emit(code="USER_CREATED", target="u-1")
    _wait_for_attempts(old, 1)      # first attempt failed, now in backoff
    new = FlakyStore(str(tmp_path / "new.db"))
    _init(new)
    assert not _default.audit_write_swallowed()
    assert _rows(new) == [] and old.attempts >= 2   # the row stayed with the old store



@pytest.mark.parametrize("name, bad", [
    ("queue_capacity", -1), ("queue_capacity", 2**64),
    ("queue_retry_initial_ms", -1), ("queue_retry_max_ms", -1),
    ("queue_drain_max_attempts", -1), ("queue_drain_max_attempts", 2**32),
])
def test_out_of_range_queue_settings_are_rejected(name, bad):
    with pytest.raises(RuntimeError, match=name):
        fasten.init_config(service_id="svc", node_id="node", **{name: bad})


def test_row_emitted_during_reinit_goes_to_the_new_store(tmp_path, monkeypatch):
    # An emit while init() is still running must not reach the old drainer
    # once the engine has switched to the new store and cleared its flag;
    # with no drainer installed yet it is stored inline.
    import fasten.engine as engine_mod
    old = FlakyStore(str(tmp_path / "old.db"))
    _init(old)
    new = FlakyStore(str(tmp_path / "new.db"), fail=10**6)
    transport = engine_mod.StdoutTransport

    def emit_during_init(*args, **kwargs):
        fasten.emit(code="USER_CREATED", target="during-reinit")
        return transport(*args, **kwargs)

    monkeypatch.setattr(engine_mod, "StdoutTransport", emit_during_init)
    _init(new, queue_drain_max_attempts=2)
    monkeypatch.setattr(engine_mod, "StdoutTransport", transport)
    fasten.flush(timeout=2.0)
    assert _rows(old) == []
    assert new.attempts >= 1
    assert _default.audit_write_swallowed()


def test_a_row_stored_by_its_try_at_stop_is_not_reported_lost(tmp_path, capsys):
    store = FlakyStore(str(tmp_path / "a.db"), fail=1)
    _init(store, queue_retry_initial_ms=10_000, queue_retry_max_ms=10_000)
    row = fasten.emit(code="USER_CREATED", target="u-1")
    _wait_in_backoff()              # first attempt failed
    _default._uninstall_queue()     # the try at stop stores it
    assert [r.id for r in _rows(store)] == [row.id]
    err = [json.loads(line) for line in capsys.readouterr().err.splitlines()
           if line.startswith("{")]
    assert not [e for e in err if e.get("event") in ("audit_drain_dead_letter",
                                                     "audit_drain_lost_at_stop")]
    assert not _default.audit_write_swallowed()


def test_a_row_submitted_to_a_queue_reinit_closed_stays_with_the_old_store(tmp_path, monkeypatch):
    from fasten import core_ffi
    old = FlakyStore(str(tmp_path / "old.db"))
    _init(old)
    q = _default._queue
    entered, release = threading.Event(), threading.Event()
    submit = core_ffi.queue_submit

    def slow_submit(qid, row_json):
        entered.set()
        release.wait(5)
        return submit(qid, row_json)

    monkeypatch.setattr(core_ffi, "queue_submit", slow_submit)
    emitter = threading.Thread(target=fasten.emit,
                               kwargs={"code": "USER_CREATED", "target": "u-1"})
    emitter.start()
    assert entered.wait(5)
    new = FlakyStore(str(tmp_path / "new.db"))
    reinit = threading.Thread(target=_init, args=(new,))
    reinit.start()
    assert q.finished.wait(5)       # old queue closed; the emit is still in submit
    release.set()
    emitter.join(timeout=5)
    reinit.join(timeout=5)
    assert len(_rows(old)) == 1 and _rows(new) == []


def test_a_refused_submit_is_stored_in_the_queues_store(tmp_path, monkeypatch):
    from fasten import core_ffi
    a = FlakyStore(str(tmp_path / "a.db"))
    _init(a)
    b = FlakyStore(str(tmp_path / "b.db"))
    monkeypatch.setattr(_default, "_audit_store", b)

    def refused(qid, row_json):
        raise RuntimeError("fasten_queue_submit: drainer stopped")

    monkeypatch.setattr(core_ffi, "queue_submit", refused)
    fasten.emit(code="USER_CREATED", target="u-1")
    assert len(_rows(a)) == 1 and _rows(b) == []


def test_row_failing_at_stop_is_reported(tmp_path, capsys):
    store = FlakyStore(str(tmp_path / "a.db"), fail=10**6)
    _init(store, queue_retry_initial_ms=10_000, queue_retry_max_ms=10_000)
    row = fasten.emit(code="USER_CREATED", target="u-1")
    _wait_for_attempts(store, 1)
    _default._uninstall_queue()
    err = [json.loads(line) for line in capsys.readouterr().err.splitlines()
           if line.startswith("{")]
    assert [e["row_id"] for e in err if e.get("event") == "audit_drain_lost_at_stop"] == [row.id]
    assert not [e for e in err if e.get("event") in ("audit_drain_dead_letter",
                                                     "audit_drain_recovered_at_stop")]
    assert _default.audit_write_swallowed()


def test_queue_mode_without_a_store_opens_no_queue(tmp_path):
    _init(FlakyStore(str(tmp_path / "a.db")))
    fasten.init(service_id="svc", node_id="node", audit_store_failure_strategy="queue")
    assert _default._queue is None


def test_reinit_keeps_the_flag_for_the_same_store(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"), fail=10**6)
    _init(store, queue_drain_max_attempts=2)
    fasten.emit(code="USER_CREATED", target="u-1")
    fasten.flush(timeout=2.0)
    _init(store)
    assert _default.audit_write_swallowed()
    _init(FlakyStore(str(tmp_path / "b.db")))
    assert not _default.audit_write_swallowed()


def test_reinit_onto_the_same_database_keeps_the_flag(tmp_path, monkeypatch):
    # FASTEN_AUDIT_DSN builds a new store object on every init.
    monkeypatch.setattr(_default, "_reinit_timeout", 1.0, raising=False)
    path = str(tmp_path / "a.db")
    _init(FlakyStore(path, fail=10**6), queue_retry_initial_ms=10_000, queue_retry_max_ms=10_000)
    fasten.emit(code="USER_CREATED", target="u-1")
    _wait_in_backoff()
    _init(SQLiteStore(path))        # the old drainer loses its row at stop
    assert _default.audit_write_swallowed()


def _sys_events():
    return [r.get("event") for r in reversed(fasten.transport().query_syslog(limit=1000))]  # oldest first


class LeakyStoreError(Exception):
    pass


def test_drain_event_errors_name_the_type_never_the_message(tmp_path):
    secret = "insert failed: bearer eyJhbGciOiJIUzI1NiJ9.c2VjcmV0"
    store = FlakyStore(str(tmp_path / "a.db"))

    def fail(row, seal=None):
        with store.lock:
            store.attempts += 1
        raise LeakyStoreError(secret)
    store.allocate_and_insert_originated = fail
    _init(store, queue_drain_max_attempts=6)
    fasten.emit(code="USER_CREATED", target="u-1")
    assert fasten.flush(timeout=5.0)
    lines = list(reversed(fasten.transport().query_syslog(limit=1000)))
    errors = {(e["event"], k): e[k] for e in lines for k in ("error", "last_error") if k in e}
    assert errors == {
        ("audit_drain_failed", "error"): "LeakyStoreError",
        ("audit_drain_degraded", "last_error"): "LeakyStoreError",
        ("audit_drain_dead_letter", "last_error"): "LeakyStoreError",
    }
    assert fasten.queue_stats()["last_error"] == "LeakyStoreError"
    assert not any("bearer" in json.dumps(e) for e in lines)


def test_v8_threshold_events_are_debounced(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"))
    gate = _hold_first_insert(store)
    _init(store, queue_capacity=10)
    for t in _emit_concurrently(8):
        t.join(timeout=5)
    gate.set()                      # depth rose 1..8 with no dip below 50 %
    assert fasten.flush(timeout=5.0)
    events = _sys_events()
    assert events.count("audit_queue_high_water") == 1
    assert events.count("audit_queue_near_full") == 1


def test_v10_dead_letter_reaches_the_sys_stream(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"), fail=10**6)
    _init(store, queue_drain_max_attempts=3, queue_retry_initial_ms=1, queue_retry_max_ms=5)
    fasten.emit(code="USER_CREATED", target="u-1")
    fasten.flush(timeout=2.0)
    assert "audit_drain_dead_letter" in _sys_events()


def test_dead_letter_marks_the_engine_degraded(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"), fail=10**6)
    _init(store, queue_drain_max_attempts=1)
    fasten.emit(code="USER_CREATED", target="u-1")
    assert fasten.flush(timeout=2.0)
    assert "audit_drain_dead_letter" in _sys_events()
    assert _default.audit_write_swallowed()


def test_v11_drain_state_events_fire_in_order(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"), fail=5)
    _init(store, queue_retry_initial_ms=10, queue_retry_max_ms=20)
    fasten.emit(code="USER_CREATED", target="u-1")
    assert fasten.flush(timeout=5.0)
    drain = [e for e in _sys_events() if e in
             ("audit_drain_failed", "audit_drain_degraded", "audit_drain_recovered")]
    assert drain == ["audit_drain_failed", "audit_drain_degraded", "audit_drain_recovered"]


def _block_a_submit(monkeypatch, gate, target):
    """With the store's first insert held by ``gate`` and the queue's one
    slot taken by it, start an emit of ``target`` and return its thread
    once that emit has read the installed queue and is submitting to it.
    Flushes give up at once, so a closer that starts next closes the queue
    while the gate is still held, refusing the waiting submit."""
    from fasten import core_ffi
    submit, submitting = core_ffi.queue_submit, threading.Event()

    def watched(qid, row_json):
        if json.loads(row_json)["target"] == target:
            submitting.set()
        return submit(qid, row_json)
    monkeypatch.setattr(core_ffi, "queue_submit", watched)
    monkeypatch.setattr(core_ffi, "queue_flush", lambda qid, timeout_ms: False)
    fasten.emit(code="USER_CREATED", target="held")          # takes the only slot
    assert gate.entered.wait(30)
    blocked = threading.Thread(target=fasten.emit,
                               kwargs={"code": "USER_CREATED", "target": target})
    blocked.start()
    assert submitting.wait(30)
    return blocked


def _wait_for_event(event):
    deadline = time.monotonic() + 10
    while event not in _sys_events() and time.monotonic() < deadline:
        time.sleep(0.005)
    assert event in _sys_events()


def test_doctor_queue_block_reports_the_dead_letter(tmp_path):
    pytest.importorskip("fastapi")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from fasten.reader.router import router as build_router
    app = FastAPI()
    app.include_router(build_router(dependencies=[]), prefix="/api/v1/logs")
    store = FlakyStore(str(tmp_path / "a.db"), fail=10**6)
    _init(store, queue_drain_max_attempts=2, queue_retry_initial_ms=1, queue_retry_max_ms=5)
    fasten.emit(code="USER_CREATED", target="u-1")
    fasten.flush(timeout=2.0)
    queue = TestClient(app).get("/api/v1/logs/audit/doctor").json()["queue"]
    assert queue["dead_lettered_total"] == 1 and queue["drained_total"] == 0



def test_old_drainer_events_keep_the_old_config(tmp_path, capsys):
    old = FlakyStore(str(tmp_path / "old.db"), fail=10**6)
    _init(old, queue_retry_initial_ms=10_000, queue_retry_max_ms=10_000)
    fasten.emit(code="USER_CREATED", target="u-1")
    _wait_for_attempts(old, 1)
    fasten.init(service_id="svc-b", node_id="node", audit_store=FlakyStore(str(tmp_path / "b.db")),
                audit_store_failure_strategy="queue")
    err = [json.loads(line) for line in capsys.readouterr().err.splitlines()
           if line.startswith("{")]
    lost = [e for e in err if e.get("event") == "audit_drain_lost_at_stop"]
    assert lost and all(e["service_id"] == "svc" for e in lost)
    assert "audit_drain_lost_at_stop" not in _sys_events()   # not in the new stream


def test_emits_while_the_old_queue_retires_are_queued(tmp_path):
    # init swaps in the new queue before the old one is retired, so a row
    # emitted while the old one drains is retried, not written once inline.
    old = FlakyStore(str(tmp_path / "old.db"))
    gate = _hold_first_insert(old)
    _init(old)
    fasten.emit(code="USER_CREATED", target="u-0")
    new = FlakyStore(str(tmp_path / "new.db"), fail=2)
    reinit = _reinit_in_background(new)
    emitted = [fasten.emit(code="USER_CREATED", target="during-retire")]
    gate.set()
    reinit.join(timeout=10)
    assert fasten.flush(timeout=2.0)
    assert [r.id for r in _rows(new)] == [r.id for r in emitted]
    assert not _default.audit_write_swallowed()


def _reinit_in_background(store):
    """Start re-init onto ``store``; return its thread once the old drainer
    is swapped out and retiring."""
    old = _default._queue
    t = threading.Thread(target=_init, args=(store,))
    t.start()
    deadline = time.monotonic() + 5
    while _default._queue is old and time.monotonic() < deadline:
        time.sleep(0.005)
    assert _default._queue is not old
    return t


def test_flush_during_reinit_waits_for_the_old_queue(tmp_path):
    old = FlakyStore(str(tmp_path / "old.db"))
    gate = _hold_first_insert(old)
    _init(old)
    row = fasten.emit(code="USER_CREATED", target="u-1")
    reinit = _reinit_in_background(FlakyStore(str(tmp_path / "new.db")))
    try:
        assert not fasten.flush(timeout=0.3)
    finally:
        gate.set()
    assert fasten.flush(timeout=5.0)
    assert [r.id for r in _rows(old)] == [row.id]
    reinit.join(timeout=5)


def _install_incomplete(capsys):
    return [{k: e[k] for k in ("flushed", "unstored")}
            for e in (json.loads(line) for line in capsys.readouterr().err.splitlines()
                      if line.startswith("{"))
            if e.get("event") == "audit_drain_install_incomplete"]


def test_reinit_reports_rows_the_old_drainer_did_not_store(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(_default, "_reinit_timeout", 1.0, raising=False)
    old = FlakyStore(str(tmp_path / "old.db"), fail=10**6)
    _init(old, queue_retry_initial_ms=10_000, queue_retry_max_ms=10_000)
    _init(old)                      # nothing pending: complete
    assert _install_incomplete(capsys) == []
    fasten.emit(code="USER_CREATED", target="u-1")
    _wait_in_backoff()
    _init(FlakyStore(str(tmp_path / "new.db")))
    # The new queue reports it once core has retired the old one.
    deadline, seen = time.monotonic() + 5, []
    while not seen and time.monotonic() < deadline:
        seen = _install_incomplete(capsys)
        time.sleep(0.01)
    assert [e["unstored"] for e in seen] == [1]


def test_close_waits_for_a_drainer_reinit_is_retiring(tmp_path):
    old = FlakyStore(str(tmp_path / "old.db"))
    gate = _hold_first_insert(old)
    _init(old)
    row = fasten.emit(code="USER_CREATED", target="u-1")
    reinit = _reinit_in_background(FlakyStore(str(tmp_path / "new.db")))
    threading.Timer(0.3, gate.set).start()
    assert fasten.close(timeout=5.0)
    assert [r.id for r in _rows(old)] == [row.id]
    reinit.join(timeout=5)


def test_close_waits_for_its_drainer_when_reinit_swaps_it_out(tmp_path, monkeypatch):
    old = FlakyStore(str(tmp_path / "old.db"))
    gate = _hold_first_insert(old)
    _init(old)
    row = fasten.emit(code="USER_CREATED", target="u-1")
    flush, reinits = _default.flush, []

    def reinit_then_flush(timeout):
        reinits.append(_reinit_in_background(FlakyStore(str(tmp_path / "new.db"))))
        # A short flush that gives up leaves close nearly its whole window to
        # wait for the old drainer, so a slow runner cannot use it up.
        drained = flush(0.2)
        assert not drained
        gate.set()
        return drained

    monkeypatch.setattr(_default, "flush", reinit_then_flush)
    assert fasten.close(timeout=6.0)
    assert [r.id for r in _rows(old)] == [row.id]
    reinits[0].join(timeout=5)


def test_close_reports_rows_a_retiring_drainer_still_holds(tmp_path, capsys):
    old = HangingStore(str(tmp_path / "old.db"))
    _init(old)
    try:
        row = fasten.emit(code="USER_CREATED", target="u-1")
        _wait_for_attempts(old, 1)
        reinit = _reinit_in_background(FlakyStore(str(tmp_path / "new.db")))
        start = time.monotonic()
        assert not fasten.close(timeout=0.4)
        assert time.monotonic() - start < 1.5
        reinit.join(timeout=5)
        assert not reinit.is_alive()
        err = [json.loads(line) for line in capsys.readouterr().err.splitlines()
               if line.startswith("{")]
    finally:
        _release_hung_store(old)
    lost = [e["row_id"] for e in err if e.get("event") == "audit_drain_lost_at_stop"]
    assert lost == [row.id]


def test_concurrent_inits_retire_every_queue(tmp_path, monkeypatch):
    from fasten import core_ffi
    opened = []
    open_ = core_ffi.queue_open_pull
    monkeypatch.setattr(core_ffi, "queue_open_pull",
                        lambda cfg, replaces=0: opened.append(1) or open_(cfg, replaces))
    store = FlakyStore(str(tmp_path / "a.db"))
    threads = [threading.Thread(target=_init, args=(store,)) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    _default._uninstall_queue()
    deadline = time.monotonic() + 10
    while _default._queues and time.monotonic() < deadline:
        time.sleep(0.01)
    assert len(opened) == 4 and _default._queues == []


def test_v12_row_refused_at_stop_is_stored_inline_and_reported_once(tmp_path, monkeypatch):
    # Core refuses a row while the queue is closing: one
    # audit_drain_abandoned, and the settle of the emit's inline store
    # sends audit_drain_stored_inline.
    monkeypatch.setattr(_default, "_reset_timeout", 30.0, raising=False)
    store = FlakyStore(str(tmp_path / "a.db"))
    gate = _hold_first_insert(store)
    _init(store, queue_capacity=1)
    blocked = _block_a_submit(monkeypatch, gate, "blocked")
    closer = threading.Thread(target=_default._uninstall_queue)
    closer.start()
    blocked.join(timeout=10)        # refused once the close begins, and stored inline
    assert not blocked.is_alive()
    gate.set()
    closer.join(timeout=10)
    abandoned = [e for e in reversed(fasten.transport().query_syslog(limit=1000))
                 if e.get("event") == "audit_drain_abandoned"]
    assert [e["reason"] for e in abandoned] == ["drainer_stopped"]
    _wait_for_event("audit_drain_stored_inline")
    assert len(_rows(store)) == 2


class RejectingStore(FlakyStore):
    """Raises the DB-API IntegrityError, as a real store does for a row it
    will never accept, for rows targeting "bad"."""

    rejects = 0

    def allocate_and_insert_originated(self, row, seal=None):
        if row.target == "bad":
            self.rejects += 1
            raise sqlite3.IntegrityError("constraint failed")
        return super().allocate_and_insert_originated(row, seal)


def test_a_settle_core_cannot_read_keeps_rejected(tmp_path, monkeypatch, caplog):
    # Core settles a token whose result it cannot read, keeping "rejected",
    # so the row is dead-lettered at once rather than retried.
    from fasten import engine
    real = engine._settle_failure
    monkeypatch.setattr(engine, "_settle_failure", lambda e: {**real(e), "sqlite_code": "x"})
    store = RejectingStore(str(tmp_path / "a.db"))
    _init(store, queue_retry_initial_ms=10_000, queue_retry_max_ms=10_000)
    fasten.emit(code="USER_CREATED", target="bad")
    assert fasten.flush(timeout=2.0)
    assert store.rejects == 1
    assert fasten.queue_stats()["dead_lettered_total"] == 1
    assert any("audit queue settle failed" in r.getMessage() for r in caplog.records)


def test_rejected_row_is_dead_lettered_without_holding_up_the_queue(tmp_path):
    store = RejectingStore(str(tmp_path / "a.db"))
    _init(store, queue_retry_initial_ms=10_000, queue_retry_max_ms=10_000)
    fasten.emit(code="USER_CREATED", target="bad")
    fasten.emit(code="USER_CREATED", target="good")
    assert fasten.flush(timeout=2.0)
    assert [r.target for r in _rows(store)] == ["good"]
    assert store.rejects == 1
    assert fasten.queue_stats()["dead_lettered_total"] == 1
    assert "audit_drain_dead_letter" in _sys_events()
    assert _default.audit_write_swallowed()


def test_flush_with_no_time_left_does_not_wait(tmp_path):
    # fasten-core reads 0 ms as no timeout.
    store = FlakyStore(str(tmp_path / "a.db"), fail=10**6)
    _init(store, queue_retry_initial_ms=10_000, queue_retry_max_ms=10_000)
    fasten.emit(code="USER_CREATED", target="u-1")
    start = time.monotonic()
    assert not fasten.flush(timeout=0)
    assert not fasten.flush(timeout=0.0004)
    assert time.monotonic() - start < 1


def test_large_queue_capacity_is_accepted(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"))
    _init(store, queue_capacity=10**12)
    fasten.emit(code="USER_CREATED", target="u-1")
    assert fasten.flush(timeout=1.0)
    assert len(_rows(store)) == 1


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
def test_forked_child_gets_its_own_queue(tmp_path):
    # gunicorn --preload / Celery prefork: the child inherits the drainer but
    # not its thread. Before the child reinstalled, it hung once the queue
    # filled and stored nothing.
    store = FlakyStore(str(tmp_path / "a.db"))
    _init(store, queue_capacity=3)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # fork with threads
        pid = os.fork()
    if pid == 0:
        code = 1
        try:
            for i in range(6):
                fasten.emit(code="USER_CREATED", target=f"child-{i}")
            code = 0 if fasten.flush(timeout=5.0) else 2
        finally:
            os._exit(code)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            break
        time.sleep(0.05)
    else:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
        pytest.fail("forked child hung emitting")
    assert os.waitstatus_to_exitcode(status) == 0
    assert sorted(r.target for r in _rows(store)) == [f"child-{i}" for i in range(6)]


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
def test_a_forked_child_opens_only_the_stores_it_uses(tmp_path, monkeypatch):
    # Every store alive at the fork, used or not, was opened again in the
    # child's fork hook; one that was slow to open held the child up.
    from fasten import core_ffi
    opened: list[int] = []
    real = core_ffi.open_handle

    def counting(*args, **kwargs):
        opened.append(os.getpid())
        return real(*args, **kwargs)

    monkeypatch.setattr(core_ffi, "open_handle", counting)
    used = SQLiteStore(str(tmp_path / "used.db"))
    idle = SQLiteStore(str(tmp_path / "idle.db"))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # fork with threads
        pid = os.fork()
    if pid == 0:
        code = 99
        try:
            used.count()
            code = opened.count(os.getpid())
        finally:
            os._exit(code)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 1
    assert idle.count() == 0


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
def test_a_forked_child_never_closes_the_parents_handle(tmp_path, monkeypatch):
    # A child dropping a store it never used must not close the copy of the
    # parent's handle it inherited: on Postgres that ends the parent's
    # sessions.
    import gc

    from fasten import core_ffi
    closed: list[int] = []
    real = core_ffi.close_handle

    def counting(*args, **kwargs):
        closed.append(os.getpid())
        return real(*args, **kwargs)

    monkeypatch.setattr(core_ffi, "close_handle", counting)
    store = SQLiteStore(str(tmp_path / "a.db"))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # fork with threads
        pid = os.fork()
    if pid == 0:
        code = 99
        try:
            del store
            gc.collect()
            code = closed.count(os.getpid())
        finally:
            os._exit(code)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0
    assert store.count() == 0


# The child leaves through a normal exit, so atexit hooks and finalizers run
# as in a gunicorn or Celery worker; pytest's own exit cannot run in a child.
_FORK_EXIT_SCRIPT = """
import gc, os, sys, time, warnings
from fasten import core_ffi
from fasten.store.postgres import PostgresStore
from fasten.store.sqlite import SQLiteStore

backend, target, action, log = sys.argv[1:5]
real = core_ffi.close_handle

def logged(*args):
    with open(log, "a") as f:
        f.write(f"{os.getpid()}\\n")
    return real(*args)

core_ffi.close_handle = logged
store = SQLiteStore(target) if backend == "sqlite" else PostgresStore.from_dsn(target)
store.count()
store._enter()  # a call another thread has inside core at the fork
with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    pid = os.fork()
if pid == 0:
    if action == "close":
        store.close()
    else:
        del store
        gc.collect()
    sys.exit(0)
store._leave()
deadline = time.monotonic() + 15
while True:
    done, status = os.waitpid(pid, os.WNOHANG)
    if done:
        break
    if time.monotonic() > deadline:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
        print("child hung")
        sys.exit(1)
    time.sleep(0.05)
closed_in_child = open(log).read().split() if os.path.exists(log) else []
print(os.waitstatus_to_exitcode(status), store.count(), len(closed_in_child))
"""


def _fork_targets(tmp_path):
    targets = [("sqlite", str(tmp_path / "a.db"))]
    if os.environ.get("FASTEN_TEST_POSTGRES_DSN"):
        targets.append(("postgres", os.environ["FASTEN_TEST_POSTGRES_DSN"]
                        + f"?table=fork_exit_{os.getpid()}"))
    return targets


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
@pytest.mark.parametrize("action", ["drop", "close"])
def test_a_forked_child_that_exits_leaves_the_parents_store_alone(tmp_path, action):
    # A child that drops or closes a store it never used, with a parent call
    # in flight at the fork, exits at once, closes nothing, and the parent's
    # store keeps working. close() in the child waited for that call forever.
    import subprocess
    for backend, target in _fork_targets(tmp_path):
        log = tmp_path / f"{backend}-{action}.log"
        out = subprocess.run(
            [sys.executable, "-c", _FORK_EXIT_SCRIPT, backend, target, action, str(log)],
            capture_output=True, text=True, timeout=60)
        assert out.returncode == 0, (backend, out.stdout, out.stderr)
        assert out.stdout.split() == ["0", "0", "0"], (backend, out.stdout, out.stderr)


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
def test_a_forked_child_whose_reopen_fails_tries_again(tmp_path, monkeypatch):
    # A failed reopen fails the call and leaves the child unable to use the
    # parent's handle: the next call opens one of its own.
    from fasten import core_ffi
    store = SQLiteStore(str(tmp_path / "a.db"))
    real = core_ffi.open_handle
    failures = [1]

    def failing_once(*args, **kwargs):
        if failures:
            failures.pop()
            raise RuntimeError("fasten: cannot open")
        return real(*args, **kwargs)

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # fork with threads
        pid = os.fork()
    if pid == 0:
        code = 99
        try:
            monkeypatch.setattr(core_ffi, "open_handle", failing_once)
            try:
                store.count()
                code = 1
            except RuntimeError:
                code = 0 if store.count() == 0 else 2
        finally:
            os._exit(code)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
def test_fork_never_lands_mid_insert(tmp_path):
    # Forked while the parent's drain thread was inside SQLite, a child
    # inherited its global mutex or file lock state and never stored a row.
    store = SQLiteStore(str(tmp_path / "a.db"))
    _init(store)
    # A child still running at the deadline gets SIGABRT, and faulthandler
    # writes its stack to that child's file, set before the fork so a hang
    # in the fork hooks is caught too.
    pids, stacks = [], []
    try:
        for rnd in range(3):
            for i in range(300):
                fasten.emit(code="USER_CREATED", target=f"parent-{rnd}-{i}")
            for k in range(8):
                stack = open(tmp_path / f"stack-{rnd}-{k}.txt", "w+")
                stacks.append(stack)
                faulthandler.enable(file=stack)
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", DeprecationWarning)  # fork with threads
                    pid = os.fork()
                if pid == 0:
                    code = 1
                    try:
                        fasten.emit(code="USER_CREATED", target=f"child-{rnd}-{k}")
                        code = 0 if fasten.flush(timeout=5.0) else 2
                    finally:
                        os._exit(code)
                pids.append(pid)
    finally:
        faulthandler.enable(file=sys.__stderr__)
    deadline = time.monotonic() + 20
    failed = []
    for pid, stack in zip(pids, stacks):
        while True:
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                if os.waitstatus_to_exitcode(status) != 0:
                    failed.append(f"exit {os.waitstatus_to_exitcode(status)}")
                break
            if time.monotonic() > deadline:
                os.kill(pid, signal.SIGABRT)
                os.waitpid(pid, 0)
                stack.seek(0)
                failed.append(f"hung:\n{stack.read()}")
                break
            time.sleep(0.02)
    for stack in stacks:
        stack.close()
    assert not failed, f"{len(failed)} of {len(pids)} forked children did not store: {failed}"
    assert fasten.flush(timeout=10.0)
    targets = sorted(r.target for r in store.query(limit=10000))
    assert targets == sorted([f"parent-{r}-{i}" for r in range(3) for i in range(300)]
                             + [f"child-{r}-{k}" for r in range(3) for k in range(8)])



class HangingStore(FlakyStore):
    """Every insert polls in short steps, as psycopg does on its socket,
    until ``release`` is set, then fails (or stores the row if ``recovers``)."""

    def __init__(self, path, recovers=False):
        super().__init__(path)
        self.release = threading.Event()
        self.recovers = recovers

    def allocate_and_insert_originated(self, row, seal=None):
        with self.lock:
            self.attempts += 1
        deadline = time.monotonic() + 10
        while not self.release.is_set() and time.monotonic() < deadline:
            time.sleep(0.01)
        if self.recovers:
            return self.inner.allocate_and_insert_originated(row, seal)
        raise OSError("store hung")


def _release_hung_store(store):
    store.release.set()
    installed = _default._queue
    for t in threading.enumerate():
        if t.name == "fasten-queue" and (installed is None or t is not installed.pump):
            t.join(timeout=5)


def test_close_closes_a_queue_a_re_init_installs_during_its_flush(tmp_path, monkeypatch):
    _init(SQLiteStore(str(tmp_path / "a.db")))
    second = HangingStore(str(tmp_path / "b.db"))
    flush = _default.flush

    def flush_then_reinit(timeout=5.0):
        monkeypatch.setattr(_default, "flush", flush)
        drained = flush(timeout)
        _init(second)
        fasten.emit(code="USER_CREATED", target="u-late")
        return drained

    monkeypatch.setattr(_default, "flush", flush_then_reinit)
    try:
        # The re-init's row is still in its hung insert at the deadline.
        assert fasten.close(timeout=1.0) is False
    finally:
        _release_hung_store(second)
    assert not [t for t in threading.enumerate() if t.name == "fasten-queue" and t.is_alive()]


def test_close_returns_by_its_timeout_when_the_store_hangs(tmp_path):
    store = HangingStore(str(tmp_path / "a.db"))
    _init(store)
    try:
        rows = [fasten.emit(code="USER_CREATED", target=f"u-{i}") for i in range(3)]
        _wait_for_attempts(store, 1)
        start = time.monotonic()
        assert not fasten.close(timeout=0.3)
        assert time.monotonic() - start < 1.5
        lost = [e for e in fasten.transport().query_syslog(limit=1000)
                if e.get("event") == "audit_drain_lost_at_stop"]
        assert sorted(e["row_id"] for e in lost) == sorted(r.id for r in rows)
        assert _default.audit_write_swallowed()
    finally:
        _release_hung_store(store)
    # No store call starts after the deadline, and nothing is reported twice.
    assert store.attempts == 1
    events = _sys_events()
    assert events.count("audit_drain_lost_at_stop") == 3
    assert "audit_drain_dead_letter" not in events


def test_row_stored_after_close_gave_up_is_reported_recovered(tmp_path):
    store = HangingStore(str(tmp_path / "a.db"), recovers=True)
    _init(store)
    try:
        row = fasten.emit(code="USER_CREATED", target="u-1")
        _wait_for_attempts(store, 1)
        assert not fasten.close(timeout=0.3)
    finally:
        _release_hung_store(store)
    assert [r.id for r in _rows(store)] == [row.id]
    recovered = [e for e in fasten.transport().query_syslog(limit=1000)
                 if e.get("event") == "audit_drain_recovered_at_stop"]
    assert [e["row_ids"] for e in recovered] == [[row.id]]


class BlockingSyslogStore(StreamStore):
    """Syslog store whose inserts hang once ``armed`` is set."""

    def __init__(self):
        super().__init__(":memory:", table="syslog", stream="sys")
        self.armed = threading.Event()
        self.release = threading.Event()
        self.events: list = []

    def insert(self, row):
        if self.armed.is_set():
            self.release.wait(10)
        super().insert(row)
        self.events.append(row.get("event"))

    def wait_for(self, event, n):
        deadline = time.monotonic() + 5
        while self.events.count(event) < n and time.monotonic() < deadline:
            time.sleep(0.005)
        assert self.events.count(event) >= n, self.events


def test_close_does_not_wait_on_a_hung_syslog_store(tmp_path, capsys):
    # FASTEN_SYSLOG_DSN on the same stuck Postgres as the audit store.
    store = HangingStore(str(tmp_path / "a.db"))
    syslog = BlockingSyslogStore()
    _init(store, syslog_store=syslog)
    try:
        rows = [fasten.emit(code="USER_CREATED", target=f"u-{i}") for i in range(3)]
        _wait_for_attempts(store, 1)
        syslog.armed.set()
        start = time.monotonic()
        assert not fasten.close(timeout=0.3)
        assert time.monotonic() - start < 1.5
        # On stderr while the syslog store still hangs.
        err = [json.loads(line) for line in capsys.readouterr().err.splitlines()
               if line.startswith("{")]
    finally:
        syslog.release.set()
        _release_hung_store(store)
    lost = [e["row_id"] for e in err if e.get("event") == "audit_drain_lost_at_stop"]
    assert sorted(lost) == sorted(r.id for r in rows)


def test_close_does_not_wait_on_a_hung_syslog_store_after_a_fast_failure(tmp_path, capsys):
    # The retire thread's own try fails at once, before the deadline, and
    # its lost_at_stop event hangs in the syslog store.
    store = FlakyStore(str(tmp_path / "a.db"), fail=10**6)
    syslog = BlockingSyslogStore()
    _init(store, syslog_store=syslog, queue_retry_initial_ms=10_000, queue_retry_max_ms=10_000)
    try:
        rows = [fasten.emit(code="USER_CREATED", target=f"u-{i}") for i in range(2)]
        _wait_in_backoff()
        # The first failure written, so only close's own reports can hang.
        syslog.wait_for("audit_drain_failed", 1)
        syslog.armed.set()
        start = time.monotonic()
        assert not fasten.close(timeout=0.5)
        assert time.monotonic() - start < 1.0
        # On stderr while the syslog store still hangs.
        err = [json.loads(line) for line in capsys.readouterr().err.splitlines()
               if line.startswith("{")]
    finally:
        syslog.release.set()
        for t in threading.enumerate():
            if t.name == "fasten-queue":
                t.join(timeout=5)
    lost = [e["row_id"] for e in err if e.get("event") == "audit_drain_lost_at_stop"]
    assert sorted(lost) == sorted(r.id for r in rows)


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
def test_fork_does_not_wait_on_a_hung_insert(tmp_path):
    store = HangingStore(str(tmp_path / "a.db"))
    _init(store)
    lock = _default._queue.insert_lock
    try:
        fasten.emit(code="USER_CREATED", target="u-1")
        _wait_for_attempts(store, 1)
        start = time.monotonic()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)  # fork with threads
            pid = os.fork()
        if pid == 0:
            os._exit(0)
        assert time.monotonic() - start < 3
        assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0
    finally:
        _release_hung_store(store)
    # The parent did not release the lock the stuck insert held.
    assert lock.acquire(timeout=5)
    lock.release()
    assert "audit_drain_fork_during_insert" in _sys_events()



@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
def test_fork_does_not_wait_on_a_hung_syslog_store(tmp_path):
    # The audit and sys streams share a database that stops answering: fork
    # gives up on the insert lock, and reporting that must not wait on the
    # syslog store, nor leave a hole in it.
    store = HangingStore(str(tmp_path / "a.db"))
    syslog = BlockingSyslogStore()
    _init(store, syslog_store=syslog)
    try:
        fasten.emit(code="USER_CREATED", target="u-1")
        _wait_for_attempts(store, 1)
        syslog.armed.set()
        start = time.monotonic()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)  # fork with threads
            pid = os.fork()
        if pid == 0:
            os._exit(0)
        assert time.monotonic() - start < 3
        assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0
    finally:
        syslog.release.set()
        _release_hung_store(store)
    deadline = time.monotonic() + 5
    while "audit_drain_fork_during_insert" not in _sys_events() and time.monotonic() < deadline:
        time.sleep(0.01)
    assert "audit_drain_fork_during_insert" in _sys_events()
    assert not fasten.transport().stream_degraded("sys")

def test_forks_from_two_threads_do_not_leak_the_insert_lock(tmp_path):
    # One thread holds the lock across its fork while another gives up
    # waiting for it.
    _init(FlakyStore(str(tmp_path / "a.db")))
    _default._insert_lock_before_fork()
    other = threading.Thread(target=lambda: (_default._insert_lock_before_fork(),
                                             _default._insert_lock_after_fork()))
    other.start()
    other.join(timeout=5)
    _default._insert_lock_after_fork()
    assert _default._queue.insert_lock.acquire(timeout=1)
    _default._queue.insert_lock.release()


class SlowStopStore(FlakyStore):
    """Fails the first try, then holds the try at stop until ``release`` is
    set and stores the row."""

    def __init__(self, path):
        super().__init__(path, fail=1)
        self.release = threading.Event()

    def allocate_and_insert_originated(self, row, seal=None):
        if self.attempts >= 1:
            assert self.release.wait(10)
        return super().allocate_and_insert_originated(row, seal)


def test_row_its_try_at_stop_stores_after_close_gave_up_is_reported_recovered(tmp_path):
    store = SlowStopStore(str(tmp_path / "a.db"))
    _init(store, queue_retry_initial_ms=10_000, queue_retry_max_ms=10_000)
    row = fasten.emit(code="USER_CREATED", target="u-1")
    _wait_in_backoff()
    try:
        assert not fasten.close(timeout=0.4)    # the try at stop is still running
    finally:
        _release_hung_store(store)
    assert [r.id for r in _rows(store)] == [row.id]
    recovered = [e for e in fasten.transport().query_syslog(limit=1000)
                 if e.get("event") == "audit_drain_recovered_at_stop"]
    assert [e["row_ids"] for e in recovered] == [[row.id]]


def test_an_event_past_the_deadline_skips_the_syslog_store(tmp_path):
    store = HangingStore(str(tmp_path / "a.db"))
    syslog = BlockingSyslogStore()
    _init(store, syslog_store=syslog)
    q = _default._queue
    try:
        fasten.emit(code="USER_CREATED", target="u-1")
        _wait_for_attempts(store, 1)
        assert not fasten.close(timeout=0.3)
        syslog.armed.set()
        event = {"event": "audit_drain_failed", "level": "warn", "error": "OSError"}
        t = threading.Thread(target=_default._pump_sys, args=(q, event, False))
        t.start()
        t.join(timeout=2)
        assert not t.is_alive()
        assert fasten.transport().stream_degraded("sys")
    finally:
        syslog.release.set()
        _release_hung_store(store)


def test_close_waits_for_a_lost_report_still_being_written(tmp_path, monkeypatch, capsys):
    # The retire thread counts a row lost and is still writing its report
    # when close's deadline passes. close must not return before the report
    # is out: an exit right after it would drop the report.
    store = FlakyStore(str(tmp_path / "a.db"), fail=10**6)
    _init(store, queue_retry_initial_ms=1000, queue_retry_max_ms=1000)
    rows = [fasten.emit(code="USER_CREATED", target=f"u-{i}") for i in range(3)]
    _wait_for_attempts(store, 3)
    log = _default._drainer_sys_log

    def slow_on_retire(level, event, fields, **kw):
        if event == "audit_drain_lost_at_stop" and threading.current_thread().name == "fasten-queue":
            time.sleep(0.5)
        return log(level, event, fields, **kw)

    monkeypatch.setattr(_default, "_drainer_sys_log", slow_on_retire)
    capsys.readouterr()
    assert not fasten.close(timeout=0.3)
    err = [json.loads(line) for line in capsys.readouterr().err.splitlines()
           if line.startswith("{")]
    lost = [e["row_id"] for e in err if e.get("event") == "audit_drain_lost_at_stop"]
    assert sorted(lost) == sorted(r.id for r in rows)

def test_close_returns_false_when_a_racing_emit_fails_inline(tmp_path, monkeypatch):
    # The queue refuses the row because close is stopping it, and the
    # inline store fails too.
    store = FlakyStore(str(tmp_path / "a.db"))
    gate = _hold_first_insert(store)
    held = store.allocate_and_insert_originated

    def insert(row, seal=None):
        if row.target == "racing":
            raise OSError("store down")
        return held(row, seal)
    store.allocate_and_insert_originated = insert
    _init(store, queue_capacity=1)
    blocked = _block_a_submit(monkeypatch, gate, "racing")
    result = []
    closer = threading.Thread(target=lambda: result.append(fasten.close(timeout=30.0)))
    closer.start()
    blocked.join(timeout=10)        # refused once the close begins; its inline store fails
    assert not blocked.is_alive()
    gate.set()
    closer.join(timeout=10)
    assert result == [False]
    assert [r.target for r in _rows(store)] == ["held"]
    _wait_for_event("audit_sync_fallback_failed")
    assert _default.audit_write_swallowed()


def test_lost_at_stop_left_out_of_the_syslog_store_degrades_it(tmp_path):
    store = HangingStore(str(tmp_path / "a.db"))
    _init(store, syslog_store=StreamStore(":memory:", table="syslog", stream="sys"))
    try:
        fasten.emit(code="USER_CREATED", target="u-1")
        _wait_for_attempts(store, 1)
        assert not fasten.transport().stream_degraded("sys")
        assert not fasten.close(timeout=0.3)
        assert fasten.transport().stream_degraded("sys")
    finally:
        _release_hung_store(store)


def _fail_first_lost_event(monkeypatch):
    """Make the first lost_at_stop event raise; return the ids reported."""
    log, reported = _default._drainer_sys_log, []

    def flaky(level, event, fields, **kw):
        if event == "audit_drain_lost_at_stop":
            reported.append(fields["row_id"])
            if len(reported) == 1:
                raise OSError("stderr closed")
        return log(level, event, fields, **kw)
    monkeypatch.setattr(_default, "_drainer_sys_log", flaky)
    return reported


def test_a_failed_lost_event_does_not_stop_the_others_at_close(tmp_path, monkeypatch):
    store = HangingStore(str(tmp_path / "a.db"))
    _init(store)
    try:
        rows = [fasten.emit(code="USER_CREATED", target=f"u-{i}") for i in range(3)]
        _wait_for_attempts(store, 1)
        reported = _fail_first_lost_event(monkeypatch)
        assert not fasten.close(timeout=0.3)
    finally:
        _release_hung_store(store)
    assert sorted(reported) == sorted(r.id for r in rows)


def test_a_failed_lost_event_does_not_stop_retire(tmp_path, monkeypatch):
    store = FlakyStore(str(tmp_path / "a.db"), fail=10**6)
    _init(store, queue_retry_initial_ms=10_000, queue_retry_max_ms=10_000)
    rows = [fasten.emit(code="USER_CREATED", target=f"u-{i}") for i in range(3)]
    _wait_in_backoff()
    reported = _fail_first_lost_event(monkeypatch)
    _default._uninstall_queue()
    assert sorted(reported) == sorted(r.id for r in rows)


def test_flush_failure_is_logged_not_a_timeout(tmp_path, monkeypatch, caplog):
    from fasten import core_ffi
    _init(FlakyStore(str(tmp_path / "a.db")))

    def broken(qid, timeout_ms):
        raise RuntimeError("fasten_queue_flush: null argument")

    monkeypatch.setattr(core_ffi, "queue_flush", broken)
    assert not fasten.flush(timeout=1.0)
    assert "audit queue flush failed: RuntimeError: fasten_queue_flush: null argument" in caplog.text


def test_flush_of_a_closed_queue_is_drained(tmp_path):
    _init(FlakyStore(str(tmp_path / "a.db")))
    q = _default._queue
    _default._uninstall_queue()
    assert _default._flush_queue(q, 0.1)


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork")
def test_failed_reinstall_after_fork_is_reported(tmp_path, monkeypatch):
    _init(FlakyStore(str(tmp_path / "a.db")))

    def broken(**kwargs):
        raise OSError("no threads")

    monkeypatch.setattr(_default, "_open_queue", broken)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)  # fork with threads
        pid = os.fork()
    if pid == 0:
        code = 1
        try:
            failed = [e for e in fasten.transport().query_syslog(limit=1000)
                      if e.get("event") == "audit_drain_reinstall_failed"]
            code = 0 if [e["error_type"] for e in failed] == ["OSError"] else 2
        finally:
            os._exit(code)
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0


def test_reinit_does_not_wait_forever_on_a_hanging_store(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(_default, "_reinit_timeout", 0.6, raising=False)
    store = HangingStore(str(tmp_path / "a.db"))
    _init(store)
    try:
        row = fasten.emit(code="USER_CREATED", target="u-1")
        _wait_for_attempts(store, 1)
        start = time.monotonic()
        _init(FlakyStore(str(tmp_path / "b.db")))
        assert time.monotonic() - start < 2
        err = capsys.readouterr().err
    finally:
        _release_hung_store(store)
    assert f'"row_id": "{row.id}"' in err and "audit_drain_lost_at_stop" in err
    assert fasten.emit(code="USER_CREATED", target="u-2") and fasten.flush(timeout=2.0)


def test_rows_emitted_while_a_hung_store_retires_reach_the_new_store(tmp_path, monkeypatch):
    # The old store's stuck call must not hold up the new queue's inserts.
    monkeypatch.setattr(_default, "_reinit_timeout", 0.6, raising=False)
    old = HangingStore(str(tmp_path / "old.db"))
    _init(old)
    q = _default._queue
    try:
        fasten.emit(code="USER_CREATED", target="u-1")
        _wait_for_attempts(old, 1)
        new = FlakyStore(str(tmp_path / "new.db"))
        _init(new)
        assert q.pump.is_alive()    # still in the old store's call
        emitted = [fasten.emit(code="USER_CREATED", target="after-reinit")]
        assert fasten.flush(timeout=2.0)
        assert [r.id for r in _rows(new)] == [r.id for r in emitted]
    finally:
        _release_hung_store(old)


def test_reset_does_not_wait_forever_on_a_hanging_store(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(_default, "_reset_timeout", 0.3, raising=False)
    store = HangingStore(str(tmp_path / "a.db"))
    _init(store)
    try:
        row = fasten.emit(code="USER_CREATED", target="u-1")
        _wait_for_attempts(store, 1)
        start = time.monotonic()
        _default.reset_for_tests()
        assert time.monotonic() - start < 2
        err = capsys.readouterr().err
    finally:
        _release_hung_store(store)
    assert f'"row_id": "{row.id}"' in err and "audit_drain_lost_at_stop" in err


def test_close_returns_true_when_retire_stores_the_row(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"), fail=1)
    _init(store, queue_retry_initial_ms=10_000, queue_retry_max_ms=10_000)
    row = fasten.emit(code="USER_CREATED", target="u-1")
    _wait_in_backoff()
    # The flush times out while the row is in backoff; its try at stop stores it.
    assert fasten.close(timeout=1.0)
    assert [r.id for r in _rows(store)] == [row.id]


def test_close_returns_false_when_a_row_is_lost(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"), fail=10**6)
    _init(store, queue_retry_initial_ms=10_000, queue_retry_max_ms=10_000)
    fasten.emit(code="USER_CREATED", target="u-1")
    _wait_in_backoff()
    assert not fasten.close(timeout=1.0)
    assert "audit_drain_lost_at_stop" in _sys_events()


def test_emit_after_close_is_stored_without_an_abandoned_event(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"))
    _init(store)
    assert fasten.close(timeout=1.0)
    row = fasten.emit(code="USER_CREATED", target="u-1")
    assert row.hash                 # stored synchronously
    events = _sys_events()
    assert "audit_drain_abandoned" not in events
    assert "audit_drain_stored_inline" not in events
    _init(store)                    # init installs a drainer again
    assert not fasten.emit(code="USER_CREATED", target="u-2").hash




_EXIT_SCRIPT = """
import atexit, sys, time, fasten
from fasten.codes import Meta, RetentionClass, Severity, register
from fasten.store.sqlite import SQLiteStore

atexit.register(print, "earlier hook ran")

class Store(SQLiteStore):
    def allocate_and_insert_originated(self, row, seal=None):
        until = time.monotonic() + {hang}
        while time.monotonic() < until:
            time.sleep(0.01)
        return super().allocate_and_insert_originated(row, seal)

register("t", {{"USER_CREATED": Meta(domain="t", category="auth", action="create",
    severity=Severity.INFO, description="x", emitter="t",
    retention_class=RetentionClass.LONG)}})
from fasten.store.stream import StreamStore

class Syslog(StreamStore):
    hang = False

    def insert(self, row):
        while self.hang:
            time.sleep(0.01)
        return super().insert(row)

syslog = Syslog({db!r} + ".sys", table="syslog", stream="sys")
fasten.init(service_id="svc", node_id="node", audit_store=Store({db!r}), syslog_store=syslog)
for i in range(3):
    fasten.emit(code="USER_CREATED", target=f"u-{{i}}")
time.sleep(0.2)
print("buffered output")
syslog.hang = {syslog_hangs}
{ending}
"""


def _run_exit_script(tmp_path, hang, ending, syslog_hangs=False):
    import subprocess
    script = _EXIT_SCRIPT.format(hang=hang, db=str(tmp_path / "a.db"), ending=ending,
                                 syslog_hangs=syslog_hangs)
    return subprocess.run([sys.executable, "-c", script], capture_output=True,
                          text=True, timeout=30, env={**os.environ, "PYTHONPATH": os.getcwd()})


def _printed(proc):
    """stdout without the audit rows."""
    return [line for line in proc.stdout.splitlines() if not line.startswith("{")]


def _assert_each_row_once(tmp_path, proc):
    """Every emitted row is stored or reported lost. A lost report can be a
    false alarm: a call left behind may store the row as the interpreter
    exits, too late to report it recovered. Returns the rows reported lost."""
    emitted = {e["id"] for e in (json.loads(line) for line in proc.stdout.splitlines()
                                 if line.startswith("{"))
               if e.get("shape") == "audit"}
    events = [json.loads(line) for line in proc.stderr.splitlines() if line.startswith("{")]
    lost = [e["row_id"] for e in events if e.get("event") == "audit_drain_lost_at_stop"]
    recovered = [i for e in events if e.get("event") == "audit_drain_recovered_at_stop"
                 for i in e["row_ids"]]
    stored = [r.id for r in SQLiteStore(str(tmp_path / "a.db")).query(limit=100)]
    assert len(emitted) == 3
    assert len(set(lost)) == len(lost) and len(set(stored)) == len(stored)
    assert set(recovered) <= set(stored)
    assert set(stored) | set(lost) == emitted
    return lost


@pytest.mark.parametrize("ending,status", [
    ("assert not fasten.close(timeout=0.3)", 0),
    ("fasten.close(timeout=0.3); sys.exit(3)", 3),
    ("fasten.close(timeout=0.3); raise SystemExit(4)", 4),
    ("fasten.close(timeout=0.3); raise RuntimeError('boom')", 1),
    pytest.param("fasten.close(timeout=0.3); raise KeyboardInterrupt", -2,
                 marks=pytest.mark.skipif(os.name != "posix", reason="POSIX signal status")),
    ("pass", 0),    # the exit hook's own close gives up
])
def test_exit_is_not_held_by_a_hanging_store(tmp_path, ending, status):
    # On CPython before 3.14 on Linux, a drain thread still inside the
    # insert callback at finalization aborted the process.
    start = time.monotonic()
    proc = _run_exit_script(tmp_path, 3600, ending)
    assert proc.returncode == status, proc.stderr
    assert time.monotonic() - start < 15
    lost = [line for line in proc.stderr.splitlines() if "audit_drain_lost_at_stop" in line]
    assert len(lost) == 3
    assert len(_assert_each_row_once(tmp_path, proc)) == 3
    assert _printed(proc) == ["buffered output", "earlier hook ran"]


def test_exit_is_not_held_by_a_hanging_syslog_store(tmp_path):
    # Nothing on the exit path waits on a store without a bound.
    start = time.monotonic()
    proc = _run_exit_script(tmp_path, 3600, "sys.exit(3)", syslog_hangs=True)
    assert proc.returncode == 3, proc.stderr
    assert time.monotonic() - start < 15
    lost = [line for line in proc.stderr.splitlines() if "audit_drain_lost_at_stop" in line]
    assert len(lost) == 3
    assert len(_assert_each_row_once(tmp_path, proc)) == 3
    assert _printed(proc) == ["buffered output", "earlier hook ran"]


@pytest.mark.parametrize("hang", [0.25, 0.3, 0.35])
def test_exit_as_a_left_behind_store_call_returns(tmp_path, hang):
    # The store call close gave up on returns around the time the
    # interpreter finalizes.
    proc = _run_exit_script(tmp_path, hang, "fasten.close(timeout=0.3)")
    assert proc.returncode == 0, proc.stderr
    _assert_each_row_once(tmp_path, proc)
    assert _printed(proc) == ["buffered output", "earlier hook ran"]


@pytest.mark.parametrize("ending,status", [("pass", 0), ("sys.exit(3)", 3),
                                           ("raise SystemExit(4)", 4),
                                           ("raise RuntimeError('boom')", 1)])
def test_exit_with_a_working_store_finalizes_as_usual(tmp_path, ending, status):
    proc = _run_exit_script(tmp_path, 0, ending)
    assert proc.returncode == status, proc.stderr
    assert _printed(proc) == ["buffered output", "earlier hook ran"]
    assert _assert_each_row_once(tmp_path, proc) == []


def test_flush_and_close_return_once_drained(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"))
    _init(store)
    for i in range(5):
        fasten.emit(code="USER_CREATED", target=f"u-{i}")
        started = time.monotonic()
        assert fasten.flush(timeout=5.0)
        assert time.monotonic() - started < 1.0
    started = time.monotonic()
    assert fasten.flush(timeout=5.0)        # idle
    assert time.monotonic() - started < 1.0
    started = time.monotonic()
    assert fasten.close(timeout=5.0)
    assert time.monotonic() - started < 1.0
    assert len(_rows(store)) == 5


def test_flush_returns_after_the_events_of_its_rows(tmp_path, monkeypatch):
    store = FlakyStore(str(tmp_path / "a.db"), fail=1)
    _init(store)
    log = _default._drainer_sys_log

    def slow_recovered(level, event, fields, **kw):
        if event == "audit_drain_recovered":
            time.sleep(0.3)
        return log(level, event, fields, **kw)

    monkeypatch.setattr(_default, "_drainer_sys_log", slow_recovered)
    fasten.emit(code="USER_CREATED", target="u-1")
    assert fasten.flush(timeout=5.0)
    assert "audit_drain_recovered" in _sys_events()


def test_emit_from_a_sealed_line_with_the_queue_full_is_stored(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"))
    nested = threading.Event()

    def output(line):
        obj = json.loads(line)
        if obj.get("target") == "r0" and obj.get("hash") and not nested.is_set():
            # r0 holds the one slot until it is settled.
            fasten.emit(code="USER_CREATED", target="nested")
            nested.set()

    _init(store, queue_capacity=1, output=output)
    fasten.emit(code="USER_CREATED", target="r0")
    assert nested.wait(5)
    assert fasten.flush(timeout=5.0)
    assert sorted(r.target for r in _rows(store)) == ["nested", "r0"]


def test_emit_from_a_sealed_line_after_another_thread_took_an_item_is_stored(tmp_path):
    # Core refuses a full queue's row only on the thread it counts as the
    # pump, the last one in fasten_queue_next, as a flush or close taking
    # items beside the pump becomes.
    store = FlakyStore(str(tmp_path / "a.db"))
    nested = threading.Event()

    def take():
        item = _default._take(_default._queue, 0)
        if item is not None and item["kind"] == "sys":
            _default._handle(_default._queue, item, background=False)

    def output(line):
        obj = json.loads(line)
        if obj.get("target") != "r0" or not obj.get("hash") or nested.is_set():
            return
        taker = threading.Thread(target=take)
        taker.start()
        taker.join()
        fasten.emit(code="USER_CREATED", target="nested")
        nested.set()

    _init(store, queue_capacity=1, output=output)
    fasten.emit(code="USER_CREATED", target="r0")
    assert nested.wait(5)
    assert fasten.flush(timeout=5.0)
    assert sorted(r.target for r in _rows(store)) == ["nested", "r0"]


def _record_settles_and_lines(monkeypatch):
    """Record, in order, each settle and each sealed line, as ("settle", ok)
    and ("line", target)."""
    seen = []
    settle = _default._settle

    def recorded(q, token, result):
        seen.append(("settle", result.get("ok")))
        settle(q, token, result)
    monkeypatch.setattr(_default, "_settle", recorded)

    def output(line):
        obj = json.loads(line)
        if obj.get("shape") == "audit" and obj.get("hash"):
            seen.append(("line", obj["target"]))
    return seen, output


def test_a_pumped_row_is_settled_before_its_sealed_line(tmp_path, monkeypatch):
    seen, output = _record_settles_and_lines(monkeypatch)
    _init(FlakyStore(str(tmp_path / "a.db")), output=output)
    fasten.emit(code="USER_CREATED", target="r0")
    assert fasten.flush(timeout=5.0)
    assert seen == [("settle", True), ("line", "r0")]


def test_a_row_refused_at_stop_is_settled_before_its_sealed_line(tmp_path, monkeypatch):
    seen, output = _record_settles_and_lines(monkeypatch)
    store = FlakyStore(str(tmp_path / "a.db"))
    gate = _hold_first_insert(store)
    _init(store, queue_capacity=1, output=output)
    blocked = _block_a_submit(monkeypatch, gate, "refused")
    closer = threading.Thread(target=_default._uninstall_queue)
    closer.start()
    blocked.join(timeout=10)
    assert not blocked.is_alive()
    gate.set()
    closer.join(timeout=10)
    # The held row is not settled until the gate opens, after this one.
    refused = seen.index(("line", "refused"))
    assert seen[:refused + 1] == [("settle", True), ("line", "refused")], seen


def test_flush_is_false_while_an_output_blocks_on_the_sealed_line(tmp_path):
    entered, release = threading.Event(), threading.Event()

    def output(line):
        obj = json.loads(line)
        if obj.get("shape") == "audit" and obj.get("hash"):
            entered.set()
            release.wait(10)
    _init(FlakyStore(str(tmp_path / "a.db")), output=output)
    fasten.emit(code="USER_CREATED", target="r0")
    assert entered.wait(5)
    assert not fasten.flush(timeout=0.1)
    release.set()
    assert fasten.flush(timeout=5.0)


class _BadSqlstate(Exception):
    sqlstate = "\ud800"


def test_a_failure_core_cannot_read_is_still_settled(tmp_path):
    store = FlakyStore(str(tmp_path / "a.db"))
    insert, failed = store.allocate_and_insert_originated, [False]

    def once(row, seal=None):
        if not failed[0]:
            failed[0] = True
            raise _BadSqlstate("bad")
        return insert(row, seal)
    store.allocate_and_insert_originated = once
    _init(store)
    fasten.emit(code="USER_CREATED", target="u-1")
    fasten.emit(code="USER_CREATED", target="u-2")
    assert fasten.flush(timeout=5.0)
    assert sorted(r.target for r in _rows(store)) == ["u-1", "u-2"]
    failed = [r for r in fasten.transport().query_syslog(limit=1000)
              if r.get("event") == "audit_drain_failed"]
    assert [r["error"] for r in failed] == ["_BadSqlstate"]


def test_flush_writes_its_rows_events_while_the_pump_is_in_a_later_store_call(
        tmp_path, monkeypatch):
    store = FlakyStore(str(tmp_path / "a.db"), fail=1)
    gate, insert = threading.Event(), store.allocate_and_insert_originated

    def held(row, seal=None):
        if row.target == "r1":
            assert gate.wait(10)
        return insert(row, seal)
    store.allocate_and_insert_originated = held
    _init(store, queue_retry_initial_ms=300, queue_retry_max_ms=300)
    settle = _default._settle

    def slow_settle(q, token, result):
        settle(q, token, result)
        # The drainer queues r0's recovery and r1's insert meanwhile, and
        # the insert goes out first.
        if result.get("ok") and threading.current_thread().name == "fasten-queue":
            time.sleep(0.2)

    monkeypatch.setattr(_default, "_settle", slow_settle)
    fasten.emit(code="USER_CREATED", target="r0")
    _wait_for_attempts(store, 1)
    result = {}
    flusher = threading.Thread(target=lambda: result.update(ok=fasten.flush(timeout=3.0)))
    flusher.start()
    time.sleep(0.05)                # the flush counts r0 only
    fasten.emit(code="USER_CREATED", target="r1")
    try:
        flusher.join(5)
        assert result["ok"]
        assert "audit_drain_recovered" in _sys_events()
    finally:
        gate.set()


def test_the_pump_keeps_taking_after_a_failed_take(tmp_path, monkeypatch, caplog):
    from fasten import core_ffi
    secret = "bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1In0.c2lnbmF0dXJl"
    orig = core_ffi.queue_next
    calls, times = [0], {}

    def failing_next(qid, timeout_ms):
        calls[0] += 1
        n = calls[0]
        if n == 1:
            times["first_failure"] = time.monotonic()
        if n <= 4:
            raise RuntimeError(f"next failed: {secret}")
        if n == 5:
            times["first_take"] = time.monotonic()
        return orig(qid, timeout_ms)

    monkeypatch.setattr(core_ffi, "queue_next", failing_next)
    store = FlakyStore(str(tmp_path / "a.db"))
    with caplog.at_level(logging.ERROR, logger="fasten"):
        _init(store)
        fasten.emit(code="USER_CREATED", target="u-1")
        assert fasten.flush(timeout=5.0)
    assert len(_rows(store)) == 1
    reports = [r.getMessage() for r in caplog.records
               if r.name == "fasten" and "audit queue pump failed" in r.getMessage()]
    assert len(reports) == 1, reports
    assert secret not in reports[0]
    # Four failed takes, each followed by a 100 ms wait.
    assert times["first_take"] - times["first_failure"] >= 0.4
