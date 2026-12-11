"""Age-based purger for stream stores (spec §1).

The driver tests use an injected clock. The engine tests check that init()
starts and stops a purger for a configured stream store.
"""
from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

import fasten
from fasten.retention import (
    RetentionConfigError,
    parse_duration,
    start_purger,
)
from fasten.store.sqlite import SQLiteStore
from fasten.store.stream import StreamStore


# Duration parser

@pytest.mark.parametrize("s, want", [
    ("1s", timedelta(seconds=1)),
    ("30s", timedelta(seconds=30)),
    ("15m", timedelta(minutes=15)),
    ("24h", timedelta(hours=24)),
    ("7d", timedelta(days=7)),
    ("90d", timedelta(days=90)),
    (" 7d ", timedelta(days=7)),  # whitespace tolerated
])
def test_parse_duration_ok(s, want):
    assert parse_duration(s) == want


@pytest.mark.parametrize("s", [
    "", "7", "d", "0d", "-1d", "7x", "1d12h", "week", None,
    "3.5d",  # fractions are not supported
])
def test_parse_duration_rejects(s):
    with pytest.raises((RetentionConfigError, TypeError)):
        parse_duration(s)


# Purger loop

class _FakeStore:
    """Records purge() calls. Real stores take `before` as a datetime."""
    def __init__(self, raise_on_calls: list[int] | None = None):
        self.calls: list[datetime] = []
        self._raise_on = set(raise_on_calls or [])

    def purge(self, *, before: "datetime | str") -> int:
        idx = len(self.calls)
        self.calls.append(before)
        if idx in self._raise_on:
            raise RuntimeError("simulated purge failure")
        return 0


def test_purger_runs_immediately_and_uses_now_minus_retention():
    """The first tick runs on init rather than after the interval, and the
    cutoff is exactly now - retention."""
    store = _FakeStore()
    fixed_now = datetime(2026, 8, 21, 10, 0, 0, tzinfo=timezone.utc)
    stop = threading.Event()

    t = start_purger(
        store=store, stream="api",
        retention=timedelta(days=7),
        check_interval=timedelta(seconds=60),
        stop_event=stop,
        now_fn=lambda: fixed_now,
    )
    # Poll briefly; the first tick runs on the purger thread.
    for _ in range(50):
        if store.calls:
            break
        time.sleep(0.01)
    stop.set()
    t.join(timeout=1.0)

    assert store.calls, "purger must fire the first purge before waiting"
    assert store.calls[0] == datetime(2026, 8, 14, 10, 0, 0, tzinfo=timezone.utc)


def test_purger_errors_do_not_stop_the_loop():
    """A failing tick is reported through on_error and the next tick still
    runs. Engine passes an on_error that writes to _drainer_sys_log."""
    store = _FakeStore(raise_on_calls=[0])  # first call raises
    stop = threading.Event()
    errors: list[tuple[str, str]] = []

    def _err(stream, e):
        errors.append((stream, f"{type(e).__name__}: {e}"))

    t = start_purger(
        store=store, stream="sys",
        retention=timedelta(hours=1),
        check_interval=timedelta(milliseconds=50),
        stop_event=stop, on_error=_err,
    )
    # Wait for a second call.
    for _ in range(100):
        if len(store.calls) >= 2:
            break
        time.sleep(0.02)
    stop.set()
    t.join(timeout=1.0)

    assert len(store.calls) >= 2, "loop must survive a purge failure"
    # The label says which job failed: "sys/age-purge" or "sys/pii-redaction".
    assert errors and errors[0][0].startswith("sys")
    assert errors[0][0] == "sys/age-purge"


def test_purger_shuts_down_within_interval_on_stop():
    """stop_event.set() wakes the wait, so a long interval doesn't delay shutdown."""
    store = _FakeStore()
    stop = threading.Event()
    t = start_purger(
        store=store, stream="api",
        retention=timedelta(hours=1),
        check_interval=timedelta(seconds=60),
        stop_event=stop,
    )
    time.sleep(0.05)  # let it run the first purge
    stop.set()
    t.join(timeout=1.0)
    assert not t.is_alive(), "stop must terminate the purger promptly"


# Engine wiring

def test_engine_init_spawns_purger_thread_for_configured_stream():
    fasten.init(
        service_id="svc", node_id="n",
        audit_store=SQLiteStore(":memory:"),
        syslog_store=StreamStore(":memory:", table="syslog", stream="sys"),
        audit_store_failure_strategy="raise",
        retention_syslog="7d",
    )
    from fasten.emitter import _default as eng
    assert any(
        t.name == "fasten-retention-sys" and t.is_alive()
        for t in eng._retention_threads
    ), "retention_syslog=7d should spawn a sys purger thread"


def test_engine_init_no_retention_spawns_no_thread():
    fasten.init(
        service_id="svc", node_id="n",
        audit_store=SQLiteStore(":memory:"),
        syslog_store=StreamStore(":memory:", table="syslog", stream="sys"),
        audit_store_failure_strategy="raise",
    )
    from fasten.emitter import _default as eng
    assert eng._retention_threads == [], (
        "with no retention configured, no purger threads must be spawned"
    )


def test_engine_reinit_stops_previous_purgers(monkeypatch):
    """Re-init joins the old threads before starting new ones, so no thread
    keeps purging a closed store."""
    fasten.init(
        service_id="svc", node_id="n",
        audit_store=SQLiteStore(":memory:"),
        syslog_store=StreamStore(":memory:", table="s1", stream="sys"),
        audit_store_failure_strategy="raise",
        retention_syslog="1h",
    )
    from fasten.emitter import _default as eng
    old_threads = list(eng._retention_threads)
    assert old_threads and old_threads[0].is_alive()

    fasten.init(
        service_id="svc", node_id="n",
        audit_store=SQLiteStore(":memory:"),
        syslog_store=StreamStore(":memory:", table="s2", stream="sys"),
        audit_store_failure_strategy="raise",
        retention_syslog="1h",
    )
    for t in old_threads:
        t.join(timeout=1.0)
        assert not t.is_alive(), "old retention thread must stop on re-init"

    assert any(
        t.name == "fasten-retention-sys" and t.is_alive()
        for t in eng._retention_threads
    )


def test_engine_reads_retention_from_env(monkeypatch):
    monkeypatch.setenv("FASTEN_RETENTION_SYSLOG", "3d")
    fasten.init(
        service_id="svc", node_id="n",
        audit_store=SQLiteStore(":memory:"),
        syslog_store=StreamStore(":memory:", table="env_syslog", stream="sys"),
        audit_store_failure_strategy="raise",
    )
    from fasten.emitter import _default as eng
    assert any(
        t.name == "fasten-retention-sys" and t.is_alive()
        for t in eng._retention_threads
    ), "FASTEN_RETENTION_SYSLOG=3d env var must wire the sys purger"
