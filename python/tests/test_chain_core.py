"""seal() and verify_chain() run in libfasten_core. These check what Python
hands core and reads back: the hash is the one earlier Python releases
computed, the result carries core's fields, and bad input is a ValueError."""
import dataclasses
import json
import math
import uuid
from datetime import datetime, timezone
from decimal import Decimal

import pytest

from fasten import chain, core_ffi
from fasten.attrs import AuditRow
from fasten.chain import ChainInputError, _seal as seal, verify_chain
from fasten.checkpoints import Checkpoint
from fasten.codes import AuditCatalogError
from fasten.engine import _rejects_row

from ._chain_oracle import _row_hash_form_2, detail_commitment

SALT = "ab" * 32

# Values whose JSON text matters to the hash: a whole-number float, an
# integer past 64 bits, negative zero, an unpaired surrogate, NaN and a
# nested list. Python renders each as it always has, and core hashes that
# text as written.
AWKWARD = {
    "f": 75.0, "big": 2 ** 70, "neg": -0.0, "s": "\udcff", "nan": math.nan,
    "nested": [1.5, {"x": None, "é": "ü"}],
}


def _row(seq: int, *, node: str = "node-1", detail=None) -> AuditRow:
    return AuditRow(
        id=f"evt-{node}-{seq}", origin_id=f"evt-{node}-{seq}", monotonic_seq=seq,
        timestamp=datetime(2026, 6, 15, 10, 30, 45, 123456, tzinfo=timezone.utc),
        code="USER_CREATED", action="create", severity="info",
        service_id="svc", source_node_id=node, tenant_id=None,
        actor="a", actor_kind="user", target="u/1",
        category="account", domain="user", method="sdk",
        request_id=f"req-{seq}", detail={"k": "v"} if detail is None else detail,
    )


def _chain(seqs, *, node: str = "node-1") -> list[AuditRow]:
    out, prev = [], "genesis"
    for seq in seqs:
        row = seal(prev, _row(seq, node=node))
        prev = row.hash
        out.append(row)
    return out


def test_core_seals_to_the_hash_python_computed():
    row = dataclasses.replace(_row(1, detail=AWKWARD), detail_salt=SALT)
    sealed = seal("genesis", row)
    assert sealed.canonical_form_id == "2"
    assert sealed.prev_hash == "genesis"
    assert sealed.detail_salt == SALT
    assert sealed.detail_commitment == detail_commitment(SALT, AWKWARD)
    assert sealed.hash == _row_hash_form_2(sealed.to_dict())
    # Only the chain fields change; detail is the object passed in.
    assert sealed.detail is AWKWARD
    assert verify_chain([sealed]).ok


def test_seal_draws_a_salt():
    sealed = seal("genesis", _row(1))
    assert len(sealed.detail_salt) == 64
    assert seal("genesis", _row(1)).detail_salt != sealed.detail_salt


@pytest.mark.parametrize("salt", ["00ff", "AB" * 32, "g" * 64, "ab" * 33])
def test_seal_refuses_a_salt_not_in_the_drawn_form(salt):
    row = dataclasses.replace(_row(1), detail_salt=salt)
    with pytest.raises(ValueError, match="detail_salt"):
        seal("genesis", row)


def test_result_says_how_many_rows_were_checked():
    rows = _chain([1, 2, 3])
    r = verify_chain(rows)
    assert (r.ok, r.total_rows, r.sealed_rows, r.first_break_node) == (True, 3, 3, None)
    unsealed = [dataclasses.replace(row, hash="") for row in rows]
    r = verify_chain(unsealed, partial=True)
    assert (r.ok, r.total_rows, r.sealed_rows) == (True, 3, 0)


def test_result_names_the_node_that_breaks_first():
    a = _chain([1, 2, 3, 4], node="a")
    b = _chain([1, 2, 3], node="b")
    a[2] = dataclasses.replace(a[2], actor="m")
    b[1] = dataclasses.replace(b[1], actor="m")
    r = verify_chain([a[3], b[2], a[0], b[1], a[2], b[0], a[1]])
    assert (r.ok, r.first_break_at, r.first_break_node) == (False, 2, "b")
    assert r.reason == f"row {b[1].id}: hash mismatch"


def test_checkpoints_cross_to_core():
    rows = _chain([1, 2])
    good = Checkpoint("node-1", 2, rows[1].hash, "2026-06-16T00:00:00.000000Z")
    assert verify_chain(rows, [good]).ok
    beyond = dataclasses.replace(good, monotonic_seq=5)
    assert not verify_chain(rows, [beyond]).ok
    assert verify_chain(rows, [beyond], partial=True).ok


def test_input_core_cannot_read_is_a_value_error():
    bad = dataclasses.replace(_row(1), monotonic_seq=-1)
    with pytest.raises(ValueError, match="cannot verify"):
        verify_chain([bad])


def test_input_errors_are_chain_input_errors_and_name_the_row():
    with pytest.raises(ChainInputError, match=r"cannot seal row 'evt-node-1-1'.*prev_hash"):
        seal("", _row(1))
    # A field of the wrong type, as emit(target=12345) would pass through.
    with pytest.raises(ChainInputError, match="target"):
        seal("genesis", dataclasses.replace(_row(1), target=12345))
    cp = Checkpoint("node-1", -1, "a" * 64, "2026-06-16T00:00:00.000000Z")
    with pytest.raises(ChainInputError, match="cannot verify"):
        verify_chain(_chain([1]), [cp])


def test_other_core_failures_stay_runtime_errors(monkeypatch):
    def backend(*_args):
        raise core_ffi._rc_to_error(1, "backend")
    monkeypatch.setattr(chain.core_ffi, "chain_verify", backend)
    monkeypatch.setattr(chain.core_ffi.ChainVerifier, "feed", backend)
    with pytest.raises(RuntimeError) as e:
        verify_chain(_chain([1]))
    assert not isinstance(e.value, ValueError) and e.value.rc == 1


def test_errors_from_core_carry_their_code():
    assert core_ffi._rc_to_error(3, "x").rc == 3
    catalog = core_ffi._rc_to_error(6, "x")
    assert isinstance(catalog, AuditCatalogError) and catalog.rc == 6


def test_sealed_rows_counts_each_sealed_row_once_past_a_break():
    rows = _chain([1, 2, 3])
    assert verify_chain(rows + [rows[1]]).sealed_rows == 3
    phase1 = [dataclasses.replace(r, hash="", monotonic_seq=0) for r in rows]
    r = verify_chain(phase1 + rows)
    assert (r.total_rows, r.sealed_rows) == (6, 3)
    broken = [dataclasses.replace(rows[0], actor="m")] + rows[1:]
    r = verify_chain(broken + _chain([1, 2], node="node-2"))
    assert (r.ok, r.first_break_at, r.sealed_rows) == (False, 1, 5)


def test_a_checkpoint_break_names_its_node():
    cp = Checkpoint("node-2", 1, "a" * 64, "2026-06-16T00:00:00.000000Z")
    r = verify_chain(_chain([1, 2]), [cp])
    assert (r.ok, r.first_break_node) == (False, "node-2")


def test_detail_values_rendered_with_default_str_hash_as_python_did():
    d = {"at": datetime(2026, 6, 15, tzinfo=timezone.utc), "amt": Decimal("1.10"),
         "id": uuid.UUID(int=7)}
    sealed = seal("genesis", dataclasses.replace(_row(1, detail=d), detail_salt=SALT))
    assert sealed.detail_commitment == detail_commitment(SALT, d)
    assert sealed.hash == _row_hash_form_2(sealed.to_dict())
    assert verify_chain([sealed]).ok
    # Stored and read back, each value is the string it was hashed as.
    read_back = json.loads(json.dumps(d, default=str))
    assert verify_chain([dataclasses.replace(sealed, detail=read_back)]).ok


def test_a_row_core_refuses_is_dropped_by_the_drainer_at_once():
    assert _rejects_row(ChainInputError("x"))
    assert not _rejects_row(RuntimeError("x"))


def test_ingest_reports_an_unreadable_row_as_a_break_and_keeps_the_prefix():
    from fasten.store.sqlite import SQLiteStore
    rows = _chain([1, 2, 3, 4])
    rows[2] = dataclasses.replace(rows[2], tenant_id=5)  # not a string
    dest = SQLiteStore(":memory:")
    result = dest.ingest_replicated(rows)
    assert (result.inserted, result.rejected_from_seq) == (2, 3)
    assert result.reason.startswith(f"row {rows[2].id}: ")
    assert sorted(r.monotonic_seq for r in dest.query(limit=10)) == [1, 2]
    # A break below the unreadable row is reported instead.
    rows[0] = dataclasses.replace(rows[0], actor="m")
    assert SQLiteStore(":memory:").ingest_replicated(rows).rejected_from_seq == 1


def test_verify_matches_one_core_call_over_every_node():
    """verify_chain checks one node at a time; the result is the one core
    gives for all the rows at once."""
    import random

    rng = random.Random(7)
    rows = []
    for node in ("c", "a", "b"):
        chain_ = _chain(range(1, 8), node=node)
        rows += chain_
    rows[3] = dataclasses.replace(rows[3], actor="m")      # c breaks at 4
    rows[10] = dataclasses.replace(rows[10], target="x")   # a breaks at 4
    rows += [rows[16], dataclasses.replace(rows[5], hash="")]  # copies
    cps = [Checkpoint("b", 7, rows[20].hash, "2026-06-16T00:00:00.000000Z"),
           Checkpoint("gone", 2, "a" * 64, "2026-06-16T00:00:00.000000Z")]
    rng.shuffle(rows)
    for partial in (False, True):
        for given in (None, cps):
            got = verify_chain(rows, given, partial=partial)
            want = json.loads(core_ffi.chain_verify(
                json.dumps([r.to_dict() for r in rows], default=str),
                json.dumps([c.to_dict() for c in given]) if given else None, partial))
            assert (got.ok, got.total_rows, got.sealed_rows, got.first_break_at,
                    got.first_break_node, got.reason) == (
                want["ok"], want["total_rows"], want["sealed_rows"], want["first_break_at"],
                want["first_break_node"], want["reason"]), (partial, given)


def test_a_break_at_the_same_seq_on_two_nodes_names_the_first_node():
    a, b = _chain([1, 2, 3], node="a"), _chain([1, 2, 3], node="b")
    a[1] = dataclasses.replace(a[1], actor="m")
    b[1] = dataclasses.replace(b[1], actor="m")
    r = verify_chain(b + a)
    assert (r.first_break_at, r.first_break_node) == (2, "a")


@pytest.mark.parametrize("strategy", ["raise", "queue"])
@pytest.mark.parametrize(("field", "value"), [
    ("target", 12345), ("actor", 7), ("actor_kind", None), ("method", 3),
])
def test_emit_refuses_a_non_string_field_before_writing(strategy, field, value, capsys):
    import fasten
    from fasten.store.sqlite import SQLiteStore

    store = SQLiteStore(":memory:")
    fasten.init(service_id="svc", node_id="n", audit_store=store,
                audit_store_failure_strategy=strategy)
    capsys.readouterr()
    kwargs = {"target": "u-1", field: value}
    with pytest.raises(TypeError, match=f"emit: {field} must be a str"):
        fasten.emit(code="USER_CREATED", **kwargs)
    assert fasten.flush(5.0)
    assert store.query() == []
    assert capsys.readouterr().out == ""


def test_a_tie_between_kinds_of_break_names_what_core_names():
    """A checkpoint mismatch on a and a corrupted row on b at the same seq:
    core ranks the row break first, so b is named, as one core call says."""
    a, b = _chain([1, 2, 3], node="a"), _chain([1, 2, 3], node="b")
    b[1] = dataclasses.replace(b[1], actor="m")
    cp = Checkpoint("a", 2, "f" * 64, "2026-06-16T00:00:00.000000Z")
    rows = a + b
    got = verify_chain(rows, [cp])
    want = json.loads(core_ffi.chain_verify(
        json.dumps([r.to_dict() for r in rows], default=str), json.dumps([cp.to_dict()]), False))
    assert (got.first_break_at, got.first_break_node, got.reason) == (
        want["first_break_at"], want["first_break_node"], want["reason"])
    assert got.first_break_node == "b"


def test_emit_takes_a_uuid_target_or_actor_as_its_text():
    import fasten
    from fasten.store.sqlite import SQLiteStore

    store = SQLiteStore(":memory:")
    fasten.init(service_id="svc", node_id="n", audit_store=store, audit_store_failure_strategy="raise")
    who, what = uuid.UUID(int=1), uuid.UUID(int=2)
    row = fasten.emit(code="USER_CREATED", target=what, actor=who)
    assert (row.target, row.actor) == (str(what), str(who))
    assert verify_chain(store.query()).ok


@pytest.mark.parametrize("page_rows", [1, 2, 3])
def test_verify_in_many_pages_matches_one_core_call(monkeypatch, page_rows):
    """With pages of a few rows, a run of rows at one seq that crosses a page
    boundary, a break and checkpoints still give the one-call result."""
    monkeypatch.setattr(chain, "_PAGE_ROWS", page_rows)
    zeros = [dataclasses.replace(_row(0), id=f"zero-{i}", origin_id=f"zero-{i}", hash="")
             for i in range(5)]
    rows = zeros + _chain(range(1, 9))
    broken = list(rows)
    broken[9] = dataclasses.replace(broken[9], target="x")
    cps = [Checkpoint("node-1", 8, rows[-1].hash, "2026-06-16T00:00:00.000000Z"),
           Checkpoint("node-1", 3, "b" * 64, "2026-06-16T00:00:00.000000Z")]
    for case in (rows, broken):
        for given in (None, cps):
            for partial in (False, True):
                got = verify_chain(case, given, partial=partial)
                want = json.loads(core_ffi.chain_verify(
                    json.dumps([r.to_dict() for r in case], default=str),
                    json.dumps([c.to_dict() for c in given]) if given else None, partial))
                assert (got.ok, got.total_rows, got.sealed_rows, got.first_break_at, got.reason) == (
                    want["ok"], want["total_rows"], want["sealed_rows"], want["first_break_at"],
                    want["reason"]), (page_rows, given, partial)
