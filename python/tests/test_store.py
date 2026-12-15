"""SQLiteStore: insert, query, list_unshipped, mark_shipped, purge."""
import threading
from datetime import datetime, timedelta, timezone

import pytest

from fasten.attrs import AuditRow
from fasten.context import mint_id
from fasten.store import RowRejectedError
from fasten.store.ring import RingBuffer
from fasten.store.sqlite import SQLiteStore
from fasten.store.stream import StreamStore

from ._sqlite_tool import sqlite_exec


def make_row(**overrides):
    defaults = dict(
        id=f"evt-{'a' * 20}",
        origin_id=f"evt-{'a' * 20}",
        monotonic_seq=0,
        timestamp=datetime.now(timezone.utc),
        code="USER_CREATED",
        action="create",
        severity="info",
        service_id="svc",
        source_node_id="node-1",
        actor="system",
        actor_kind="service",
        target="u-1",
        category="account",
        domain="user",
        method="sdk",
        request_id=mint_id(),
        detail={"email": "a@b.com"},
    )
    defaults.update(overrides)
    return AuditRow(**defaults)


@pytest.fixture
def store():
    return SQLiteStore(":memory:")


def test_insert_and_query_by_request_id(store):
    row = make_row(id="evt-" + "b" * 20, origin_id="evt-" + "b" * 20, request_id="abc123def456")
    store.insert(row)
    results = store.query(request_id="abc123def456")
    assert len(results) == 1
    assert results[0].id == row.id
    assert results[0].code == "USER_CREATED"


def test_insert_idempotent(store):
    row = make_row()
    store.insert(row)
    store.insert(row)  # duplicate, INSERT OR IGNORE
    assert len(store.query()) == 1


def test_list_unshipped(store):
    row = make_row()
    store.insert(row)
    unshipped = store.list_unshipped(limit=10)
    assert len(unshipped) == 1
    assert unshipped[0].id == row.id


def test_mark_shipped(store):
    row = make_row()
    store.insert(row)
    store.mark_shipped([row.id])
    assert store.list_unshipped(limit=10) == []


def test_purge_respects_unshipped(store):
    row = make_row(timestamp=datetime.now(timezone.utc) - timedelta(days=31))
    store.insert(row)
    deleted = store.purge(before=datetime.now(timezone.utc), respect_unshipped=True)
    assert deleted == 0
    assert len(store.query()) == 1


def test_purge_shipped(store):
    row = make_row(timestamp=datetime.now(timezone.utc) - timedelta(days=31))
    store.insert(row)
    store.mark_shipped([row.id])
    deleted = store.purge(before=datetime.now(timezone.utc), respect_unshipped=True)
    assert deleted == 1


def test_query_by_code(store):
    store.insert(make_row(id="evt-" + "c" * 20, origin_id="evt-" + "c" * 20, code="USER_CREATED"))
    store.insert(make_row(id="evt-" + "d" * 20, origin_id="evt-" + "d" * 20, code="USER_DELETED"))
    results = store.query(code="USER_CREATED")
    assert all(r.code == "USER_CREATED" for r in results)


def test_query_naive_datetime_normalised_to_utc(tmp_path):
    """A naive since/until is treated as UTC when compared with stored timestamps."""
    s = SQLiteStore(str(tmp_path / "naive.db"))
    aware_now = datetime.now(timezone.utc)
    s.insert(make_row(timestamp=aware_now))
    # Same instant, but naive.
    naive_now = aware_now.replace(tzinfo=None)
    earlier_naive = naive_now - timedelta(seconds=10)
    later_naive = naive_now + timedelta(seconds=10)
    assert len(s.query(since=earlier_naive, until=later_naive)) == 1
    assert len(s.query(
        since=aware_now - timedelta(seconds=10),
        until=aware_now + timedelta(seconds=10),
    )) == 1


def test_memory_store_serialises_compound_ops(tmp_path):
    """`:memory:` uses one connection behind an RLock, so concurrent writers
    don't hit sqlite cursor errors."""
    s = SQLiteStore(":memory:")
    errors: list[Exception] = []

    def writer(start: int):
        try:
            for i in range(20):
                idx = start + i
                rid = f"evt-{idx:020x}"
                s.insert(make_row(id=rid, origin_id=rid))
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=writer, args=(i * 100,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert len(s.query(limit=200)) == 80


def test_allocate_retry_returns_the_stored_row(store):
    """A retry after a commit whose result was lost inserts an id that is
    already stored. INSERT OR IGNORE drops it, so the store returns the
    stored row, not a freshly sealed one at the next seq that was never
    written (stdout printed that one, and a capture failed to verify)."""
    from fasten.chain import verify_chain
    row = make_row(monotonic_seq=0)
    first = store.allocate_and_insert_originated(row)
    retry = store.allocate_and_insert_originated(row)
    assert (retry.monotonic_seq, retry.hash) == (first.monotonic_seq, first.hash)
    assert verify_chain([retry]).ok
    assert len(store.chain_tail("node-1", 10)) == 1


def test_allocate_ignored_insert_with_no_stored_row_raises(tmp_path):
    """An insert ignored for a reason other than its id being stored leaves
    nothing to read back. That is a failed insert, not a stored row."""
    path = str(tmp_path / "a.db")
    s = SQLiteStore(path)
    sqlite_exec(path, "CREATE TRIGGER drop_all BEFORE INSERT ON audit_log "
                      "BEGIN SELECT RAISE(IGNORE); END")
    row = make_row(monotonic_seq=0)
    with pytest.raises(RowRejectedError, match=f"{row.id}: not inserted and not stored"):
        s.allocate_and_insert_originated(row)
    assert s.query(limit=10) == []


def test_a_call_after_close_raises_and_close_is_idempotent(tmp_path):
    s = SQLiteStore(str(tmp_path / "a.db"))
    s.insert(make_row(monotonic_seq=0))
    s.close()
    s.close()
    for call in (s.count, lambda: s.query(limit=1), lambda: s.insert(make_row(monotonic_seq=0))):
        with pytest.raises(RuntimeError, match="the store is closed"):
            call()


def test_close_waits_for_a_running_call(tmp_path):
    s = SQLiteStore(str(tmp_path / "a.db"))
    s._calls += 1               # a call inside core
    closed = threading.Event()
    t = threading.Thread(target=lambda: (s.close(), closed.set()))
    t.start()
    assert not closed.wait(0.2), "close returned with a call running"
    s._leave()
    assert closed.wait(5)
    t.join()


@pytest.mark.parametrize("open_store", [
    lambda: SQLiteStore(":memory:", table="x;drop"),
    lambda: StreamStore(":memory:", "a.b", stream="sys"),
])
def test_a_table_name_the_store_refuses_is_a_value_error(open_store):
    with pytest.raises(ValueError):
        open_store()



@pytest.mark.parametrize("limit", [0, -1, 1.5, True])
def test_a_read_with_a_limit_below_1_is_refused(store, limit):
    # Spec persistent-streams §4: a limit of zero or less is refused. Left
    # to fasten-core, 0 reads as no limit and -1 as about 4 billion.
    store.insert(make_row())
    since = "1970-01-01T00:00:00.000000Z"
    streams = StreamStore(":memory:", "api_log", stream="api")
    streams.insert({"timestamp": "2026-01-01T00:00:00.000000Z", "event": "e"})
    ring = RingBuffer(maxlen=10)
    ring.push({"event": "e"})
    for read in (lambda: store.query(limit=limit),
                 lambda: store.search(q="a@b", since=since, limit=limit),
                 lambda: streams.query(limit=limit),
                 lambda: streams.search(q="e", since=since, limit=limit),
                 lambda: ring.query(limit=limit)):
        with pytest.raises(ValueError, match="limit must be a whole number of 1 or more"):
            read()
    assert len(store.query(limit=1)) == 1
    assert len(streams.query(limit=1)) == 1
    assert len(ring.query(limit=1)) == 1


def test_internal_reads_with_a_limit_below_1_return_no_rows(store):
    # The shipper's and the doctor's own reads, not reads the spec caps.
    store.insert(make_row())
    for limit in (0, -1):
        assert store.list_unshipped(limit=limit) == []
        assert store.list_unshipped(limit=limit, service_id="svc", source_node_id="node-1") == []
        assert store.chain_tail("node-1", limit) == []


def test_chain_tips_are_what_take_checkpoints_reads(store):
    from fasten.checkpoints import take_checkpoints
    from fasten.store import ChainTip
    stored = store.allocate_and_insert_originated(make_row())
    tips = store.chain_tips()
    assert tips == [ChainTip("node-1", stored.monotonic_seq, stored.hash)]
    [cp] = take_checkpoints(store)
    assert (cp.source_node_id, cp.monotonic_seq, cp.hash) == tuple(tips[0])
