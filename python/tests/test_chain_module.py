"""Sealing through core, canonical_form_id dispatch, and replication.ingest
without an Engine."""
import dataclasses

import fasten
from fasten import verify_chain
from fasten.chain import _seal as seal
from fasten.attrs import AuditRow
from fasten.chain import CURRENT_CANONICAL_FORM_ID
from fasten.store.sqlite import SQLiteStore


def _bare_row(seq: int = 1) -> AuditRow:
    from datetime import datetime, timezone
    return AuditRow(
        id="evt-1", origin_id="evt-1", monotonic_seq=seq,
        timestamp=datetime(2026, 6, 15, 10, 30, 45, tzinfo=timezone.utc),
        code="USER_CREATED", action="create", severity="info",
        service_id="svc", source_node_id="node", tenant_id=None,
        actor="a", actor_kind="user", target="u/1",
        category="account", domain="user", method="sdk", request_id="req-1",
        detail={"k": "v"},
    )


# sealing

def test_seal_round_trip_verifies():
    """A row core sealed verifies under verify_chain."""
    row = seal("genesis", _bare_row())
    assert row.hash  # sealed
    assert row.prev_hash == "genesis"
    assert row.canonical_form_id == CURRENT_CANONICAL_FORM_ID
    result = verify_chain([row])
    assert result.ok is True


def test_seal_two_row_chain_verifies():
    r1 = seal("genesis", _bare_row(seq=1))
    r2 = seal(r1.hash, dataclasses.replace(_bare_row(seq=2), id="evt-2", origin_id="evt-2"))
    assert verify_chain([r1, r2]).ok is True


def test_sealing_is_not_public_surface():
    """A public seal call would let a caller mint a hash over content of its
    choosing; a store gets a seal bound to the row it stores instead."""
    import fasten.chain
    import fasten.engine
    for module in (fasten, fasten.chain, fasten.engine):
        assert not hasattr(module, "seal"), module.__name__
        assert "seal" not in getattr(module, "__all__", ())


# canonical_form_id

def test_emit_stamps_canonical_form_id(initialized):
    row = fasten.emit(code="USER_CREATED", target="u/9")
    # Form "2" (spec §1.4) hashes a commitment to detail, so detail can be
    # purged without moving the hash.
    assert row.canonical_form_id == "2"
    assert row.detail_commitment and row.detail_salt
    assert verify_chain([row]).ok is True


def test_unknown_canonical_form_id_is_rejected():
    """An unknown canonical_form_id is rejected, and the reason names it."""
    row = seal("genesis", _bare_row())
    # Change the form id without recomputing the hash. The reason must name
    # the unknown id, not just report a hash mismatch.
    forged = dataclasses.replace(row, canonical_form_id="99")
    result = verify_chain([forged])
    assert result.ok is False
    assert result.first_break_at == forged.monotonic_seq
    assert '"99"' in (result.reason or "")
    assert "unknown canonical_form_id" in (result.reason or "")


def test_canonical_form_id_round_trips_through_store(initialized, mem_store):
    fasten.emit(code="USER_CREATED", target="u/1")
    rows = mem_store.query(limit=10)
    assert rows
    assert all(r.canonical_form_id == "2" for r in rows)
    # The commitment columns must survive the store round trip, or the
    # hash cannot be recomputed on read.
    assert all(r.detail_commitment and r.detail_salt for r in rows)


# replication.ingest without an Engine

def test_replication_ingest_without_init():
    """fasten.replication.ingest works on a fresh store without fasten.init()."""
    rows = []
    prev = "genesis"
    for i in range(3):
        r = seal(prev, dataclasses.replace(
            _bare_row(seq=i + 1), id=f"evt-{i}", origin_id=f"evt-{i}"))
        rows.append(r)
        prev = r.hash

    dest = SQLiteStore(":memory:")
    result = fasten.replication.ingest(dest, rows)
    assert result.inserted == 3
    assert result.rejected_from_seq is None
    assert dest.count() == 3


def test_replication_ingest_rejects_on_break_without_init():
    rows = []
    prev = "genesis"
    for i in range(3):
        r = seal(prev, dataclasses.replace(
            _bare_row(seq=i + 1), id=f"evt-{i}", origin_id=f"evt-{i}"))
        rows.append(r)
        prev = r.hash
    tampered = dataclasses.replace(rows[1], actor="evil")  # breaks self-hash
    chain = [rows[0], tampered, rows[2]]

    dest = SQLiteStore(":memory:")
    result = fasten.replication.ingest(dest, chain)  # does not raise
    assert result.inserted == 1
    assert result.rejected_from_seq == rows[1].monotonic_seq
    assert dest.count() == 1


def test_replication_module_is_exposed():
    assert callable(fasten.replication.ingest)
