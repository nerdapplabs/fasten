"""spec/store-conformance.json on Python's stores: what every audit store
does. fasten-core's stores pass every case; KNOWN_DIFFERENCES lists where
Python's own stores differ today. Each entry goes when Python's stores are
fasten-core's, and the list must then be empty.

The Postgres run needs FASTEN_TEST_POSTGRES_DSN.
"""
from __future__ import annotations

import json
import os
import pathlib
import uuid
from datetime import datetime
from typing import Any, Callable

import pytest

from fasten.attrs import AuditRow
from fasten.chain import verify_chain
from fasten.engine import _rejects_row

SPEC_FILE = pathlib.Path(__file__).parents[2] / "spec" / "store-conformance.json"
SPEC = json.loads(SPEC_FILE.read_text())

# (backend, case name, step index): what Python's store does there instead.
# Python's stores are not fasten-core's yet; each entry is a difference that
# moving them goes away with.
_DUP_ID = "the same row again is stored once; a different row under its id is refused"
_OWN_SEQ = "a row with a seq of its own is stored as given; one at a taken seq is refused"
_UNICODE = "search ignores case beyond ASCII"
_REDACT = "redaction empties detail and keeps the chain"
_NO_SKIPPED = "list_redaction_candidates does not report the skipped count"
_DIFFERS: dict[tuple[str, int], str] = {
    (_DUP_ID, 2): "a different row under a stored id is taken without an error, and lost",
    (_OWN_SEQ, 1): "a second row is stored at a taken seq: the table does not hold one row "
                   "per node and seq",
    (_OWN_SEQ, 2): "follows from the row stored at a taken seq",
    (_UNICODE, 2): "detail is written with json.dumps' ASCII escapes, so non-ASCII text "
                   "never matches",
    (_REDACT, 3): _NO_SKIPPED,
    (_REDACT, 7): _NO_SKIPPED,
}
# The same on both backends.
KNOWN_DIFFERENCES: dict[tuple[str, str, int], str] = {
    (backend, case, step): why
    for backend in ("sqlite", "postgres")
    for (case, step), why in _DIFFERS.items()
}


def _ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def _row(over: dict[str, Any]) -> AuditRow:
    d = {**SPEC["row_defaults"], **over}
    d.setdefault("origin_id", d["id"])
    d.pop("pii_in_detail", None)  # AuditRow does not carry it
    d["timestamp"] = _ts(d["timestamp"])
    return AuditRow(**d)


def _ids(rows: list[Any]) -> list[str]:
    return [r.id if hasattr(r, "id") else r[0] for r in rows]


def _query_args(f: dict[str, Any]) -> dict[str, Any]:
    args = dict(f)
    for k in ("since", "until"):
        if k in args:
            args[k] = _ts(args[k])
    # 0 is no limit, as in fasten-core.
    args["limit"] = args.get("limit") or 1_000_000
    return args


def _step(store: Any, step: dict[str, Any], hashes: dict[str, str]) -> None:
    op, expect = step["op"], step.get("expect")
    if op == "insert":
        r = _row(step["row"])
        try:
            if r.monotonic_seq == 0:
                stored = store.allocate_and_insert_originated(r)
            else:
                store.insert_originated(r)
                stored = next(x for x in store.query(limit=1_000_000) if x.id == r.id)
        except Exception as e:  # noqa: BLE001 - which error is the assertion
            assert expect == "rejected", f"refused: {e!r}"
            assert _rejects_row(e), f"refused, but not as a row that cannot be stored: {e!r}"
            return
        assert expect != "rejected", "stored, expected a refusal"
        expect = expect or {}
        if "monotonic_seq" in expect:
            assert stored.monotonic_seq == expect["monotonic_seq"]
        if "prev_hash" in expect:
            assert stored.prev_hash == expect["prev_hash"]
        if "prev_is" in expect:
            assert stored.prev_hash == hashes[expect["prev_is"]]
        if "sealed" in expect:
            assert bool(stored.hash) == expect["sealed"]
        hashes[r.id] = stored.hash
    elif op == "query":
        assert _ids(store.query(**_query_args(step["filter"]))) == expect["ids"]
    elif op == "count":
        paging = ("limit", "offset", "after_seq")
        f = {k: v for k, v in _query_args(step["filter"]).items() if k not in paging}
        assert store.count(**f) == expect["count"]
    elif op == "search":
        got = store.search(q=step["q"], since=step["since"], until=step.get("until"),
                           limit=step.get("limit") or 1_000_000, tenant_id=step.get("tenant_id"))
        assert _ids(got) == expect["ids"]
    elif op == "sources":
        keys = ("source_node_id", "service_id", "tenant_id", "rows", "first_seen", "last_seen")
        got = [{k: s[k] for k in keys} for s in store.sources()]
        assert got == expect["sources"]
    elif op == "chain_tail":
        assert _ids(store.chain_tail(step["node"], step["limit"])) == expect["ids"]
    elif op == "list_unshipped":
        assert _ids(store.list_unshipped(limit=step["limit"])) == expect["ids"]
    elif op == "mark_shipped":
        store.mark_shipped(step["ids"])
    elif op == "purge":
        n = store.purge(before=_ts(step["before"]), respect_unshipped=step["respect_unshipped"])
        assert n == expect["deleted"]
    elif op == "redaction_candidates":
        found = store.list_redaction_candidates(before=_ts(step["before"]), codes=step["codes"])
        assert _ids(found) == expect["ids"]
        if "skipped" in expect:
            raise _NoSkippedCount(_NO_SKIPPED)
    elif op == "redact":
        store.redact_rows(ids=step["ids"])
    elif op == "detail":
        r = next(x for x in store.query(limit=1_000_000) if x.id == step["id"])
        assert r.detail == expect["detail"]
    elif op == "verify":
        rows = sorted(store.query(source_node_id=step["node"], limit=1_000_000),
                      key=lambda x: x.monotonic_seq)
        v = verify_chain(rows)
        want = (expect["ok"], expect["total"], expect["sealed"])
        assert (v.ok, v.total_rows, v.sealed_rows) == want, v.reason
    else:
        raise AssertionError(f"unknown op {op}")


class _NoSkippedCount(AssertionError):
    """The step's ids matched; only the skipped count is missing to compare."""


def _run(backend: str, open_store: Callable[[str], Any]) -> None:
    failures, unexpected_passes = [], []
    for case in SPEC["cases"]:
        store = open_store("conform_" + uuid.uuid4().hex[:10])
        hashes: dict[str, str] = {}
        for i, step in enumerate(case["steps"]):
            key = (backend, case["name"], i)
            try:
                _step(store, step, hashes)
            except AssertionError as e:
                # A missing skipped count is known only after the ids matched.
                known = key in KNOWN_DIFFERENCES and (
                    KNOWN_DIFFERENCES[key] != _NO_SKIPPED or isinstance(e, _NoSkippedCount))
                if not known:
                    failures.append(f"{case['name']}: step {i} ({step['op']}): {e}")
                continue
            if key in KNOWN_DIFFERENCES:
                unexpected_passes.append(f"{case['name']}: step {i}: {KNOWN_DIFFERENCES[key]}")
    assert not failures, "\n".join(failures)
    assert not unexpected_passes, (
        "known differences that no longer differ:\n" + "\n".join(unexpected_passes))


def test_sqlite_store_conforms(tmp_path: pathlib.Path) -> None:
    from fasten.store.sqlite import SQLiteStore
    _run("sqlite", lambda t: SQLiteStore(str(tmp_path / f"{t}.db"), t))


@pytest.mark.skipif(not os.environ.get("FASTEN_TEST_POSTGRES_DSN"),
                    reason="set FASTEN_TEST_POSTGRES_DSN")
def test_postgres_store_conforms() -> None:
    from fasten.store.postgres import PostgresStore
    dsn = os.environ["FASTEN_TEST_POSTGRES_DSN"]
    _run("postgres", lambda t: PostgresStore(dsn, t))
