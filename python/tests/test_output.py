"""init(output=...): each NDJSON line goes to the function instead of stdout.
Audit rows and sys and api lines written through fasten arrive as one JSON
object per call, without a newline; SDK self-reports stay on stderr."""
from __future__ import annotations

import json
import logging
import threading

import pytest

import fasten


def _init(mem_store, output, strategy="raise"):
    fasten.init(service_id="svc", node_id="n", audit_store=mem_store,
                audit_store_failure_strategy=strategy, output=output)


def _parsed(lines: list[str]) -> list[dict]:
    assert all(not line.endswith("\n") for line in lines)
    return [json.loads(line) for line in lines]


def test_audit_and_sys_lines_go_to_the_output(mem_store, capsys):
    lines: list[str] = []
    _init(mem_store, lines.append)
    row = fasten.emit(code="USER_CREATED", target="u-1")
    fasten.log.info("worker.tick", n=1)

    objs = _parsed(lines)
    assert [o["shape"] for o in objs] == ["audit", "audit", "sys"]
    assert [o["id"] for o in objs[:2]] == [row.id, row.id]
    assert [bool(o["hash"]) for o in objs[:2]] == [False, True]  # then sealed
    assert objs[2]["event"] == "worker.tick"
    assert capsys.readouterr().out == ""


def test_the_drainer_thread_writes_the_sealed_line_to_the_output(mem_store, capsys):
    lines: list[str] = []
    _init(mem_store, lines.append, strategy="queue")
    row = fasten.emit(code="USER_CREATED", target="u-1")
    assert fasten.flush(5.0)

    audit = [o for o in _parsed(lines) if o["shape"] == "audit"]
    assert [(o["id"], bool(o["hash"])) for o in audit] == [(row.id, False), (row.id, True)]
    assert capsys.readouterr().out == ""


def test_api_lines_go_to_the_output(mem_store):
    lines: list[str] = []
    _init(mem_store, lines.append)
    fasten.transport().write_api({"method": "GET", "path": "/x", "status": 200})
    assert [o["shape"] for o in _parsed(lines)] == ["api"]


def test_without_output_lines_go_to_stdout(mem_store, capsys):
    _init(mem_store, None)
    fasten.emit(code="USER_CREATED", target="u-1")
    out = capsys.readouterr().out
    assert out.endswith("\n") and json.loads(out.splitlines()[0])["shape"] == "audit"


def test_init_again_without_output_goes_back_to_stdout(mem_store, capsys):
    lines: list[str] = []
    _init(mem_store, lines.append)
    fasten.log.info("first")
    seen = len(lines)
    _init(mem_store, None)
    fasten.log.info("second")
    assert len(lines) == seen
    events = [json.loads(line).get("event") for line in capsys.readouterr().out.splitlines()]
    assert "second" in events


def test_an_output_that_raises_costs_only_the_line(mem_store, capsys, caplog):
    def broken(_line: str) -> None:
        raise OSError("sink is down")

    _init(mem_store, broken)
    with caplog.at_level(logging.ERROR, logger="fasten"):
        row = fasten.emit(code="USER_CREATED", target="u-1")
        fasten.log.info("a")
        fasten.log.info("b")
    assert mem_store.query(request_id=row.request_id)
    assert any(f"stdout line failed for {row.id}" in r.getMessage() for r in caplog.records)
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.count("fasten: output write failed (OSError)") == 1


class Unsealing:
    """An audit store without allocate_and_insert_originated."""

    def __init__(self) -> None:
        self.rows: list = []

    def insert(self, row) -> None:
        self.rows.append(row)

    def ping(self) -> None:
        pass


class GatedUnsealing(Unsealing):
    """Unsealing, with the first insert waiting for ``gate``."""

    def __init__(self) -> None:
        super().__init__()
        self.waiting = threading.Event()
        self.gate = threading.Event()

    def insert(self, row) -> None:
        if not self.waiting.is_set():
            self.waiting.set()
            assert self.gate.wait(5)
        super().insert(row)


def _chain_unavailable_stores(err: str) -> list[str]:
    out = []
    for line in err.splitlines():
        try:
            o = json.loads(line)
        except ValueError:
            continue
        if isinstance(o, dict) and o.get("event") == "audit_chain_unavailable":
            out.append(o["store"])
    return out


def test_chain_unavailable_is_logged_once_per_init(capsys):
    for _ in range(2):
        fasten.init(service_id="svc", node_id="n", audit_store=Unsealing(),
                    audit_store_failure_strategy="raise")
        fasten.emit(code="USER_CREATED", target="u-1")
        fasten.emit(code="USER_CREATED", target="u-2")
        assert _chain_unavailable_stores(capsys.readouterr().err) == ["Unsealing"]


def test_the_old_queue_does_not_take_the_new_inits_chain_unavailable(capsys, monkeypatch):
    from fasten.emitter import _default as engine

    old = GatedUnsealing()
    fasten.init(service_id="svc", node_id="n", audit_store=old,
                audit_store_failure_strategy="queue")
    fasten.emit(code="USER_CREATED", target="u-1")  # holds the store
    fasten.emit(code="USER_CREATED", target="u-2")  # waits in the queue
    assert old.waiting.wait(5)
    # The old queue stores its rows while the second init waits for it.
    retire = engine._retire

    def open_gate_then_retire(*args, **kwargs):
        old.gate.set()
        retire(*args, **kwargs)

    monkeypatch.setattr(engine, "_retire", open_gate_then_retire)
    fasten.init(service_id="svc", node_id="n", audit_store=Unsealing(),
                audit_store_failure_strategy="queue")
    assert len(old.rows) == 2
    assert fasten.flush(5)
    fasten.emit(code="USER_CREATED", target="u-3")
    fasten.emit(code="USER_CREATED", target="u-4")
    assert fasten.flush(5)
    assert _chain_unavailable_stores(capsys.readouterr().err) == [
        "GatedUnsealing", "Unsealing"]


class OldUnsealing(Unsealing):
    """Unsealing, under another name."""


def test_a_store_replaced_before_its_first_insert_still_logs_once(capsys, monkeypatch):
    from fasten.emitter import _default as engine

    old = OldUnsealing()
    fasten.init(service_id="svc", node_id="n", audit_store=old,
                audit_store_failure_strategy="queue")
    q = engine._queue
    q.insert_lock.acquire()  # the pump takes the row but cannot insert it
    fasten.emit(code="USER_CREATED", target="u-1")
    retire = engine._retire

    def release_then_retire(retired, *args, **kwargs):
        if retired is q:
            q.insert_lock.release()
        retire(retired, *args, **kwargs)

    monkeypatch.setattr(engine, "_retire", release_then_retire)
    fasten.init(service_id="svc", node_id="n", audit_store=Unsealing(),
                audit_store_failure_strategy="queue")
    assert len(old.rows) == 1
    fasten.emit(code="USER_CREATED", target="u-2")
    assert fasten.flush(5)
    assert _chain_unavailable_stores(capsys.readouterr().err) == [
        "OldUnsealing", "Unsealing"]


def test_self_reports_do_not_reach_the_output(capsys):
    lines: list[str] = []
    store = Unsealing()
    fasten.init(service_id="svc", node_id="n", audit_store=store,
                audit_store_failure_strategy="raise", output=lines.append)
    fasten.emit(code="USER_CREATED", target="u-1")
    assert store.rows
    assert "audit_chain_unavailable" in capsys.readouterr().err
    assert not any("audit_chain_unavailable" in line for line in lines)


def test_threads_emitting_at_once_each_get_their_lines(mem_store):
    lines: list[str] = []
    lock = threading.Lock()

    def sink(line: str) -> None:
        with lock:
            lines.append(line)

    _init(mem_store, sink)
    n_threads, per_thread = 8, 25

    def work() -> None:
        for _ in range(per_thread):
            fasten.emit(code="USER_CREATED", target="u")

    threads = [threading.Thread(target=work) for _ in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    audit = [o for o in _parsed(lines) if o["shape"] == "audit"]
    assert len(audit) == 2 * n_threads * per_thread


def test_output_must_be_callable(mem_store):
    with pytest.raises(TypeError, match="output must be a function"):
        _init(mem_store, "stdout")
