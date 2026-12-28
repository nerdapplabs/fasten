"""Canonical form "2" (committed detail) and redaction, spec §1.4 and §7.

Form "2" lets `detail` be destroyed for retention without moving the row
hash. If the hash moved, the successor's `prev_hash` would no longer match and
every following row would need re-sealing.

These are also the golden vectors the other SDKs are implemented against.
"""
import dataclasses
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from fasten.attrs import AuditRow
from fasten.canonical_ts import parse_canonical
from fasten.chain import redact, _seal as seal, verify_chain

from ._chain_oracle import (
    _canonical_json,
    _canonical_json_raw_del,
    _detail_commitment,
    _row_hash_form_1,
    _row_hash_form_2,
    detail_commitment,
)

# A fixed row so hashes are reproducible across languages.
VECTOR_SALT = "a" * 64


def _row(seq: int = 1, detail=None) -> AuditRow:
    return AuditRow(
        id=f"evt-{seq}", origin_id=f"evt-{seq}", monotonic_seq=seq,
        timestamp=datetime(2026, 6, 15, 10, 30, 45, tzinfo=timezone.utc),
        code="USER_CREATED", action="create", severity="info",
        service_id="svc", source_node_id="node", tenant_id=None,
        actor="a", actor_kind="user", target="u/1",
        category="account", domain="user", method="sdk", request_id="req-1",
        detail={"qty": 3, "sku": "WIDGET"} if detail is None else detail,
    )


def _seal2(prev: str, row: AuditRow, salt: str | None = None) -> AuditRow:
    """Seal under form "2" with the oracle's hash, independent of seal()."""
    import secrets

    from ._chain_oracle import _row_hash_form_2
    salt = salt or secrets.token_hex(32)
    r = dataclasses.replace(row, canonical_form_id="2", prev_hash=prev,
                            detail_salt=salt)
    r = dataclasses.replace(r, detail_commitment=detail_commitment(salt, r.detail))
    return dataclasses.replace(r, hash=_row_hash_form_2(r.to_dict()))


# Backward compatibility: form "1" hashes must not move

def test_form_1_hash_unchanged_by_new_fields():
    """Cross-language vector for form "1".

    detail_salt / detail_commitment on AuditRow must not move a form-"1" hash.
    This is the row pinned in go/verify_test.go:pyVectorRow(); if it drifts,
    Go can no longer verify a Python-sealed chain.
    """
    row = AuditRow(
        id="evt-abc123", origin_id="evt-abc123", monotonic_seq=1,
        timestamp=datetime(2026, 6, 15, 10, 30, 45, 123456, tzinfo=timezone.utc),
        code="ORDER_PLACED", action="create", severity="info",
        service_id="gateway", source_node_id="node-1", tenant_id="tenant-x",
        actor="alice", actor_kind="user", target="order/42",
        category="order", domain="sales", method="http", request_id="req-xyz",
        detail={"qty": 3, "sku": "WIDGET"}, prev_hash="genesis",
    )
    assert _row_hash_form_1(row.to_dict()) == (
        "cbf5a1ee4bb7baeb0b433bedfa60434bdea42627b9671183895970bbff02f9ac"
    )


def test_a_row_without_canonical_form_id_is_form_1():
    """The Go vector row has no canonical_form_id; both SDKs read it as form "1"."""
    row = AuditRow(
        id="evt-abc123", origin_id="evt-abc123", monotonic_seq=1,
        timestamp=datetime(2026, 6, 15, 10, 30, 45, 123456, tzinfo=timezone.utc),
        code="ORDER_PLACED", action="create", severity="info",
        service_id="gateway", source_node_id="node-1", tenant_id="tenant-x",
        actor="alice", actor_kind="user", target="order/42",
        category="order", domain="sales", method="http", request_id="req-xyz",
        detail={"qty": 3, "sku": "WIDGET"}, prev_hash="genesis", canonical_form_id="",
        hash="cbf5a1ee4bb7baeb0b433bedfa60434bdea42627b9671183895970bbff02f9ac",
    )
    assert verify_chain([row]).ok


def test_form_1_hash_ignores_commitment_fields():
    """Populating the new fields must not perturb a form-"1" hash either."""
    bare = dataclasses.replace(_row(), canonical_form_id="1")
    populated = dataclasses.replace(
        bare, detail_salt=VECTOR_SALT,
        detail_commitment=detail_commitment(VECTOR_SALT, bare.detail))
    assert _row_hash_form_1(bare.to_dict()) == _row_hash_form_1(populated.to_dict())


def test_form_1_rows_still_verify():
    from ._chain_oracle import _row_hash
    r = dataclasses.replace(_row(), canonical_form_id="1", prev_hash="genesis")
    r = dataclasses.replace(r, hash=_row_hash(r.to_dict()))
    assert verify_chain([r]).ok


# Form "2" behaviour

def test_seal_stamps_form_2_and_commits():
    sealed = seal("genesis", _row())
    assert sealed.canonical_form_id == "2"
    assert sealed.detail_salt and len(sealed.detail_salt) == 64
    assert sealed.detail_commitment == detail_commitment(
        sealed.detail_salt, sealed.detail)
    assert verify_chain([sealed]).ok


def test_salt_is_unique_per_row():
    a, b = _seal2("genesis", _row(1)), _seal2("genesis", _row(2))
    assert a.detail_salt != b.detail_salt


def test_identical_detail_different_commitment():
    """Unique salts mean two rows with the same detail do not share a digest,
    so the commitment cannot be used as a cross-row equality oracle."""
    a, b = _seal2("genesis", _row(1)), _seal2("genesis", _row(2))
    assert a.detail == b.detail
    assert a.detail_commitment != b.detail_commitment


def test_commitment_is_covered_by_the_hash():
    """Tampering with detail_commitment must break verification."""
    sealed = _seal2("genesis", _row())
    tampered = dataclasses.replace(sealed, detail_commitment="0" * 64)
    assert not verify_chain([tampered]).ok


# Redaction

def test_redaction_does_not_move_the_hash():
    sealed = _seal2("genesis", _row())
    gone = redact(sealed)
    assert gone.detail is None
    assert gone.detail_salt is None
    assert gone.hash == sealed.hash
    assert gone.prev_hash == sealed.prev_hash
    assert gone.monotonic_seq == sealed.monotonic_seq


def test_chain_verifies_after_redacting_a_middle_row():
    """Redact row 2 of 3. Nothing else is touched and the chain still walks."""
    rows, prev = [], "genesis"
    for i in (1, 2, 3):
        r = _seal2(prev, _row(i))
        prev = r.hash
        rows.append(r)
    assert verify_chain(rows).ok

    rows[1] = redact(rows[1])
    result = verify_chain(rows)
    assert result.ok, result.reason
    assert rows[1].detail is None
    assert rows[2].prev_hash == rows[1].hash   # successor untouched


def test_commitment_still_proves_the_original():
    """The commitment survives redaction, so whoever holds the original detail
    and salt can still show the row was not altered."""
    sealed = _seal2("genesis", _row())
    original_detail, salt = sealed.detail, sealed.detail_salt
    gone = redact(sealed)
    assert gone.detail_commitment == detail_commitment(salt, original_detail)
    assert gone.detail_commitment != detail_commitment(salt, {"qty": 999})


def test_redacting_form_1_row_is_refused():
    """Form-"1" detail is hashed directly; redacting it would cascade."""
    r = dataclasses.replace(_row(), canonical_form_id="1", prev_hash="genesis")
    r = dataclasses.replace(r, hash=_row_hash_form_1(r.to_dict()))
    with pytest.raises(ValueError, match="form"):
        redact(r)


def test_redacting_unsealed_row_is_allowed():
    """No hash covers an unsealed row's detail, matching the stores."""
    r = dataclasses.replace(_row(), canonical_form_id="1")
    assert r.hash == ""
    gone = redact(r)
    assert gone.detail is None and gone.detail_salt is None


def test_redaction_is_idempotent():
    sealed = _seal2("genesis", _row())
    once = redact(sealed)
    assert redact(once).hash == once.hash


# Golden vectors for the other SDKs

def test_form_2_golden_vector():
    """Fixed salt and row give a fixed hash. Every SDK must reproduce it."""
    row = dataclasses.replace(
        _row(), canonical_form_id="2", prev_hash="genesis",
        detail_salt=VECTOR_SALT,
    )
    commitment = detail_commitment(VECTOR_SALT, row.detail)
    row = dataclasses.replace(row, detail_commitment=commitment)

    from ._chain_oracle import _row_hash_form_2
    computed = _row_hash_form_2(row.to_dict())

    # Redaction must not change it.
    assert _row_hash_form_2(redact(row).to_dict()) == computed

    print(f"\nGOLDEN commitment = {commitment}\nGOLDEN form-2 hash = {computed}")
    assert len(commitment) == 64 and len(computed) == 64


def test_whole_number_float_vector_under_form_2():
    """The §1.3 cross-language float hazard applies to the commitment too:
    75.0 must not render as 75."""
    c = detail_commitment(VECTOR_SALT, {"setpoint": 75.0, "retries": 7})
    assert c != detail_commitment(VECTOR_SALT, {"setpoint": 75, "retries": 7})


def test_redacted_row_survives_to_dict_and_cloud_event():
    """A redacted row has detail=None. Anything that reads detail must cope."""
    gone = redact(_seal2("genesis", _row()))
    assert gone.to_dict()["detail"] is None
    ev = gone.to_cloud_event()
    assert ev["data"]["actor"] == "a"
    assert "qty" not in ev["data"]


def test_redacted_row_round_trips_through_sqlite():
    """detail=None must persist as NULL and read back as None, and the row must
    still verify after the round trip."""
    import os
    import tempfile

    from fasten.store.sqlite import SQLiteStore

    store = SQLiteStore(path=os.path.join(tempfile.mkdtemp(), "audit.db"),
                        table="fasten_audit")
    store.insert_replicated(redact(_seal2("genesis", _row())))
    (back,) = store.query(limit=10)
    assert back.detail is None


# One timestamp renderer (spec §1.4)

def test_form_2_hashes_the_wire_timestamp_verbatim():
    """Form "2" hashes the timestamp exactly as serialised.

    Form "1" hashes "+00:00" while the row carries "Z", so each SDK needs a
    second timestamp renderer in its hash path (#91). This fails if a
    conversion is added to form "2".
    """
    import hashlib

    from ._chain_oracle import _FORM_2_EXCLUDED, _canonical_json, _row_hash_form_2

    row = _seal2("genesis", _row(), salt=VECTOR_SALT)
    d = row.to_dict()
    assert d["timestamp"].endswith("Z"), "wire form should be Z (§4.3)"

    expected = hashlib.sha256(_canonical_json(
        {k: v for k, v in d.items() if k not in _FORM_2_EXCLUDED})).hexdigest()
    assert _row_hash_form_2(d) == expected, (
        "form 2 re-rendered the timestamp instead of hashing it verbatim"
    )


def test_form_2_whole_second_and_zero_micros():
    """micros==0 is the case variable-width rendering gets wrong.

    Form "2" uses a fixed width, so a whole second and a 1-microsecond instant
    must both round-trip and differ from each other.
    """
    whole = dataclasses.replace(
        _row(), timestamp=datetime(2026, 6, 15, 10, 30, 45, 0, tzinfo=timezone.utc))
    one = dataclasses.replace(
        _row(), timestamp=datetime(2026, 6, 15, 10, 30, 45, 1, tzinfo=timezone.utc))

    a = _seal2("genesis", whole, salt=VECTOR_SALT)
    b = _seal2("genesis", one, salt=VECTOR_SALT)
    assert a.to_dict()["timestamp"] == "2026-06-15T10:30:45.000000Z"
    assert b.to_dict()["timestamp"] == "2026-06-15T10:30:45.000001Z"
    assert a.hash != b.hash
    assert verify_chain([a]).ok and verify_chain([b]).ok


def test_pre_upgrade_form_1_rows_still_verify():
    """REGRESSION: the #91 fix must not orphan rows Python already sealed.

    Python once hashed form "1" over the wire "Z" spelling. Making it
    spec-conformant (+00:00) changed every hash it had written, so a
    pre-upgrade corpus failed with "hash mismatch" — reported as tampering.
    verify_chain falls back to the legacy spelling for form "1" only.
    """
    import hashlib

    from ._chain_oracle import _FORM_1_EXCLUDED, _canonical_json

    row = dataclasses.replace(_row(), canonical_form_id="1", prev_hash="genesis")
    legacy = hashlib.sha256(_canonical_json(
        {k: v for k, v in row.to_dict().items() if k not in _FORM_1_EXCLUDED}
    )).hexdigest()
    stored = dataclasses.replace(row, hash=legacy)

    result = verify_chain([stored])
    assert result.ok, f"pre-upgrade row rejected: {result.reason}"


def test_legacy_fallback_does_not_weaken_tamper_detection():
    """The fallback must accept only the legacy SPELLING, not arbitrary edits."""
    import hashlib

    from ._chain_oracle import _FORM_1_EXCLUDED, _canonical_json

    row = dataclasses.replace(_row(), canonical_form_id="1", prev_hash="genesis")
    legacy = hashlib.sha256(_canonical_json(
        {k: v for k, v in row.to_dict().items() if k not in _FORM_1_EXCLUDED}
    )).hexdigest()
    tampered = dataclasses.replace(row, hash=legacy, target="u/999")
    assert not verify_chain([tampered]).ok


def test_legacy_fallback_is_scoped_to_form_1():
    """A form-"2" row must NOT get a second chance at matching."""
    sealed = _seal2("genesis", _row())
    broken = dataclasses.replace(sealed, target="u/999")
    assert not verify_chain([broken]).ok


def test_tampering_with_detail_is_detected_under_form_2():
    """SECURITY: form "2" hashes detail_commitment, not detail.

    Without re-checking the commitment on read, an attacker could rewrite
    detail and leave the commitment intact — the row hash would still match
    and verify_chain would pass over altered audit content.
    """
    sealed = _seal2("genesis", _row())
    tampered = dataclasses.replace(sealed, detail={"qty": 999, "sku": "STOLEN"})
    result = verify_chain([tampered])
    assert not result.ok
    assert "commitment" in (result.reason or "")


def test_redacted_row_skips_the_commitment_check():
    """Once detail and salt are gone there is nothing to recompute."""
    gone = redact(_seal2("genesis", _row()))
    assert gone.detail is None and gone.detail_salt is None
    assert verify_chain([gone]).ok


def test_clearing_the_salt_does_not_skip_verification():
    """SECURITY: the salt is not a switch for disabling the commitment check."""
    sealed = _seal2("genesis", _row())
    attack = dataclasses.replace(
        sealed, detail={"qty": 999, "sku": "STOLEN"}, detail_salt=None)
    result = verify_chain([attack])
    assert not result.ok
    assert "detail_salt" in (result.reason or "")


# Cross-SDK: Go seals, Python verifies.
#
# go/xlang_form2.json covers the other direction (Python seals, Go verifies).
# spec/go-sealed-form2.json is produced by Go's Seal() and read here.

GO_VECTOR = Path(__file__).resolve().parents[2] / "spec" / "go-sealed-form2.json"


def _rows_from_dicts(raw: list[dict]) -> list[AuditRow]:
    out = []
    for d in raw:
        for field in ("timestamp", "shipped_at"):
            if isinstance(d.get(field), str):
                d[field] = parse_canonical(d[field])
        out.append(AuditRow(**{
            k: d[k] for k in AuditRow.__dataclass_fields__ if k in d
        }))
    return out


def _rows_from_go_vector() -> list[AuditRow]:
    return _rows_from_dicts(json.loads(GO_VECTOR.read_text()))


def test_python_verifies_a_go_sealed_form_2_chain():
    rows = _rows_from_go_vector()
    assert len(rows) == 2
    assert all(r.canonical_form_id == "2" for r in rows)
    assert all(r.detail_salt and r.detail_commitment for r in rows)
    result = verify_chain(rows)
    assert result.ok, f"Python rejects a Go-sealed form-2 chain: {result.reason}"


GO_NUMBERS_VECTOR = GO_VECTOR.with_name("go-sealed-numbers.json")


def test_python_verifies_go_sealed_numbers():
    """A Go-sealed detail with small, large and negative-zero floats, big
    ints, non-ASCII text and nesting verifies in Python (spec §1.3)."""
    rows = _rows_from_dicts(json.loads(GO_NUMBERS_VECTOR.read_text()))
    assert len(rows) == 1
    row = rows[0]
    assert row.detail_salt is not None
    assert detail_commitment(row.detail_salt, row.detail) == row.detail_commitment
    result = verify_chain(rows)
    assert result.ok, f"Python rejects a Go-sealed row with numbers: {result.reason}"


def test_go_sealed_commitment_recomputes_under_python():
    """Both SDKs must agree on sha256(salt || canonical_json(detail))."""
    for row in _rows_from_go_vector():
        assert row.detail_salt is not None
        assert detail_commitment(row.detail_salt, row.detail) == \
            row.detail_commitment, \
            f"commitment disagrees across SDKs for {row.id}"


def test_go_sealed_row_detail_tampering_is_caught_by_python():
    rows = _rows_from_go_vector()
    attacked = [dataclasses.replace(rows[0], detail={"qty": 999})] + rows[1:]
    assert not verify_chain(attacked).ok, \
        "Python accepted tampered detail on a Go-sealed row"


def test_redacting_a_go_sealed_row_keeps_the_chain_valid():
    """The whole purpose: destroy the payload, keep the evidence."""
    rows = _rows_from_go_vector()
    rows[0] = dataclasses.replace(rows[0], detail=None, detail_salt=None)
    result = verify_chain(rows)
    assert result.ok, \
        f"a redacted Go-sealed row broke the chain: {result.reason}"


# Cross-SDK: JS seals, Python verifies.
#
# spec/js-sealed-form2.json and spec/js-sealed-stdout.jsonl are written by
# scripts/gen_js_vectors.mjs from the JS engine and Postgres store: the rows
# as stored (one redacted after sealing), and every audit line the engine
# wrote. The details hold numbers whose JS text differs from Python's repr,
# non-ASCII, DEL and astral keys, nested lists and big integers; node-js-u16
# has a row with unpaired surrogates in its detail.

JS_VECTOR = GO_VECTOR.with_name("js-sealed-form2.json")
JS_STDOUT = GO_VECTOR.with_name("js-sealed-stdout.jsonl")


def _rows_from_js_vector() -> list[AuditRow]:
    return _rows_from_dicts(json.loads(JS_VECTOR.read_text()))


def test_python_verifies_a_js_sealed_form_2_chain():
    rows = _rows_from_js_vector()
    assert len(rows) == 6
    assert all(r.canonical_form_id == "2" and len(r.hash) == 64 for r in rows)
    assert [(r.source_node_id, r.monotonic_seq) for r in rows] == [
        ("node-js", 1), ("node-js", 2), ("node-js", 3), ("node-js", 4),
        ("node-js", 5), ("node-js-u16", 1)]
    redacted = [r for r in rows if r.detail is None]
    assert len(redacted) == 1
    assert not redacted[0].detail_salt and redacted[0].detail_commitment
    result = verify_chain(rows)
    assert result.ok, f"Python rejects a JS-sealed form-2 chain: {result.reason}"
    assert rows[5].detail["name"] == "\udcff.txt"
    assert rows[1].actor == "op\u00e9\x7f\U0001f600"
    assert rows[1].target == "sensor/op\u00e9\x7f\U0001f600"
    assert rows[0].tenant_id == "t\u00e9nant-\x7f-\U0001f600"


def test_js_sealed_commitment_recomputes_under_python():
    for row in _rows_from_js_vector():
        if row.detail is None:
            continue
        assert row.detail_salt is not None
        assert detail_commitment(row.detail_salt, row.detail) == \
            row.detail_commitment, \
            f"commitment disagrees across SDKs for {row.id}"


def test_js_sealed_row_detail_tampering_is_caught_by_python():
    rows = _rows_from_js_vector()
    assert rows[0].detail["half"] == 75.5
    assert rows[0].detail["big"] == 2 ** 70
    attacked = [dataclasses.replace(
        rows[0], detail={**rows[0].detail, "half": 76.5})] + rows[1:]
    result = verify_chain(attacked)
    assert not result.ok and result.first_break_at == 1, \
        "Python accepted tampered detail on a JS-sealed row"


def test_python_ingests_js_sealed_rows():
    """Replication from a JS node: ingest stores the JS-sealed rows as they
    were sealed, and they verify as stored."""
    from fasten.replication import ingest
    from fasten.store.sqlite import SQLiteStore
    store = SQLiteStore(":memory:")
    rows = _rows_from_js_vector()
    result = ingest(store, rows)
    assert result.rejected_from_seq is None and result.inserted == len(rows), result.reason
    stored = store.query(limit=100)
    assert sorted(r.hash for r in stored) == sorted(r.hash for r in rows)
    assert verify_chain(stored).ok
    assert ingest(store, rows).rejected_from_seq is None


def test_python_verifies_the_js_stdout_lines_as_an_ingester_reads_them():
    lines = [json.loads(line) for line in JS_STDOUT.read_text().splitlines()]
    assert all(d.pop("shape") == "audit" for d in lines)
    # Two lines per row, in the order written: unsealed at emit, then sealed.
    by_id: dict[str, list[dict]] = {}
    for d in lines:
        by_id.setdefault(d["id"], []).append(d)
    assert len(by_id) == 6
    for pair in by_id.values():
        assert [p["hash"] == "" for p in pair] == [True, False]
        assert pair[0]["detail"] == pair[1]["detail"]
    sealed = [pair[1]["id"] for pair in by_id.values()]
    assert sealed == [r.id for r in _rows_from_js_vector()]
    result = verify_chain(_rows_from_dicts(lines))
    assert result.ok, f"Python rejects the JS stdout lines: {result.reason}"


# js/test/fixtures/cpython-numbers.json pairs each number token with what
# CPython writes for json.loads of it; scripts/gen_cpython_numbers.py
# rewrites the second column. The JS tests read it.
CPYTHON_NUMBERS = GO_VECTOR.parents[1] / "js" / "test" / "fixtures" / "cpython-numbers.json"


def test_the_js_number_fixture_is_what_cpython_writes():
    fixture = json.loads(CPYTHON_NUMBERS.read_text())
    assert len(fixture["tokens"]) == 207 and len(fixture["js_numbers"]) == 222
    for tok, want in fixture["tokens"] + fixture["js_numbers"]:
        assert json.dumps(json.loads(tok)) == want, tok


# Cross-SDK: Rust seals, Python verifies.
#
# spec/rust-sealed-form2.json is four rows the Rust SDK sealed through its
# SQLite store: float, large-integer, non-ASCII, DEL and nested detail, and
# one row redacted after sealing.

RUST_VECTOR = GO_VECTOR.with_name("rust-sealed-form2.json")


def _rows_from_rust_vector() -> list[AuditRow]:
    return _rows_from_dicts(json.loads(RUST_VECTOR.read_text()))


def test_python_verifies_a_rust_sealed_form_2_chain():
    rows = _rows_from_rust_vector()
    assert len(rows) == 4
    assert all(r.canonical_form_id == "2" and r.hash for r in rows)
    assert [r.monotonic_seq for r in rows] == [1, 2, 3, 4]
    redacted = [r for r in rows if r.detail is None]
    assert len(redacted) == 1
    assert not redacted[0].detail_salt and redacted[0].detail_commitment
    result = verify_chain(rows)
    assert result.ok, f"Python rejects a Rust-sealed form-2 chain: {result.reason}"


def test_rust_sealed_commitment_recomputes_under_python():
    for row in _rows_from_rust_vector():
        if row.detail is None:
            continue
        assert row.detail_salt is not None
        assert detail_commitment(row.detail_salt, row.detail) == \
            row.detail_commitment, \
            f"commitment disagrees across SDKs for {row.id}"


def test_rust_sealed_row_detail_tampering_is_caught_by_python():
    rows = _rows_from_rust_vector()
    assert rows[0].detail["setpoint"] == 75.0
    attacked = [dataclasses.replace(
        rows[0], detail={**rows[0].detail, "setpoint": 76.0})] + rows[1:]
    result = verify_chain(attacked)
    assert not result.ok and result.first_break_at == 1, \
        "Python accepted tampered detail on a Rust-sealed row"


# Cross-SDK: Swift seals, Python verifies.
#
# spec/swift-sealed-form2.json is four rows the Swift SDK sealed through its
# SQLite store: float, large-integer, non-ASCII, DEL and nested detail, and
# one row redacted after sealing.

SWIFT_VECTOR = GO_VECTOR.with_name("swift-sealed-form2.json")


def _rows_from_swift_vector() -> list[AuditRow]:
    return _rows_from_dicts(json.loads(SWIFT_VECTOR.read_text()))


def test_python_verifies_a_swift_sealed_form_2_chain():
    rows = _rows_from_swift_vector()
    assert len(rows) == 4
    assert all(r.canonical_form_id == "2" and r.hash for r in rows)
    assert [r.monotonic_seq for r in rows] == [1, 2, 3, 4]
    redacted = [r for r in rows if r.detail is None]
    assert len(redacted) == 1
    assert not redacted[0].detail_salt and redacted[0].detail_commitment
    result = verify_chain(rows)
    assert result.ok, f"Python rejects a Swift-sealed form-2 chain: {result.reason}"


def test_swift_sealed_commitment_recomputes_under_python():
    for row in _rows_from_swift_vector():
        if row.detail is None:
            continue
        assert row.detail_salt is not None
        assert detail_commitment(row.detail_salt, row.detail) == \
            row.detail_commitment, \
            f"commitment disagrees across SDKs for {row.id}"


def test_swift_sealed_row_detail_tampering_is_caught_by_python():
    rows = _rows_from_swift_vector()
    assert rows[0].detail["setpoint"] == 75.0
    attacked = [dataclasses.replace(
        rows[0], detail={**rows[0].detail, "setpoint": 76.0})] + rows[1:]
    result = verify_chain(attacked)
    assert not result.ok and result.first_break_at == 1, \
        "Python accepted tampered detail on a Swift-sealed row"


def test_committed_cross_sdk_vector_matches_current_sealing():
    """spec/python-sealed-forms.json, which Go verifies, must match what
    Python seals today.

    Regenerate with: python3 scripts/gen_cross_sdk_vectors.py
    """
    import subprocess
    import sys
    repo = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [sys.executable, str(repo / "scripts" / "gen_cross_sdk_vectors.py"),
         "--check"],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_cross_sdk_vector_covers_both_forms_and_three_timestamp_shapes():
    """Whole-second instants diverge under both halves of the #91 defect at
    once, so a vector without them passes a suffix-only fix."""
    labels = {c["label"] for c in
              json.loads((Path(__file__).resolve().parents[2] /
                          "spec" / "python-sealed-forms.json").read_text())["cases"]}
    for required in ("form1_micros", "form1_whole_second", "form1_one_micro",
                     "form1_with_commitment_fields",
                     "form1_legacy_Z_micros", "form1_legacy_Z_whole",
                     "form2_micros", "form2_whole_second", "form2_one_micro",
                     "form1_shipped", "form1_legacy_Z_shipped",
                     "form2_shipped"):
        assert required in labels, f"vector lost coverage: {required}"


def test_legacy_fallback_reproduces_a_real_pre_fix_release_hash():
    """The one non-circular check on the legacy fallback.

    Every other legacy-Z case in the vector is built by
    _row_hash_form_1_legacy_z, so together they only prove both SDKs agree with
    today's reconstruction. If that reconstruction drifted from what the old
    release actually wrote, nothing would notice and rows in real deployments
    would stop verifying.

    The row and hash here are literals captured from commit 99bd8f4 — the
    parent of the commit that introduced the spec 1.2 hashed form. Nothing
    recomputes them.

    If this fails, the fallback has stopped accepting real legacy rows. Fix the
    fallback; do not update the constant.
    """
    import sys

    from ._chain_oracle import _row_hash_form_1_legacy_z
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
    from gen_cross_sdk_vectors import FROZEN_PREFIX_ROW

    d = dict(FROZEN_PREFIX_ROW)
    expected = d.pop("hash")
    assert _row_hash_form_1_legacy_z(d) == expected, (
        "the legacy fallback no longer reproduces what a real pre-fix release "
        "wrote — rows sealed by that release will now read as tampering"
    )


def test_mark_shipped_keeps_the_chain_verifying(tmp_path):
    """#123: shipped_at is set after sealing, so marking rows shipped must not
    change their hashes."""
    from fasten.chain import verify_chain
    from fasten.store.sqlite import SQLiteStore
    store = SQLiteStore(str(tmp_path / "audit.db"))
    for i in range(3):
        store.allocate_and_insert_originated(
            dataclasses.replace(_row(), id=f"evt-ship-{i}", origin_id=f"evt-ship-{i}"))
    assert verify_chain(store.query(limit=10)).ok
    store.mark_shipped([r.id for r in store.list_unshipped(limit=10)])
    rows = store.query(limit=10)
    assert all(r.shipped_at is not None for r in rows)
    assert verify_chain(rows).ok


def test_python_verifies_every_python_sealed_vector_case():
    """Go checks these cases in CI; this makes Python check them too, including
    the shipped rows under each form."""
    cases = json.loads((Path(__file__).resolve().parents[2] / "spec" /
                        "python-sealed-forms.json").read_text())["cases"]
    for case in cases:
        [row] = _rows_from_dicts([dict(case["row"])])
        result = verify_chain([row])
        assert result.ok, f"{case['label']}: {result.reason}"


def test_real_pre_fix_release_row_verifies_once_shipped():
    """Rows the old release wrote verify only through the legacy fallback, so
    marking them shipped must not move that hash either (#123)."""
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
    from gen_cross_sdk_vectors import FROZEN_PREFIX_ROW

    d = dict(FROZEN_PREFIX_ROW, shipped_at="2026-06-16T08:00:00.250000Z")
    [row] = _rows_from_dicts([d])
    result = verify_chain([row])
    assert result.ok, f"shipped pre-fix row rejected: {result.reason}"


# Rows sealed with shipped_at ALREADY set, hashed by the release before §1.1
# nulled it (python/fasten/chain.py at bf9c179). Literals: do not regenerate.
# Go checks the same rows in verify_shipped_test.go.
_SEALED_SHIPPED_BASE = {
    "action": "create", "actor": "alice", "actor_kind": "user",
    "category": "order", "code": "ORDER_PLACED",
    "detail": {"qty": 3, "sku": "WIDGET"}, "domain": "sales", "method": "http",
    "monotonic_seq": 1, "prev_hash": "genesis", "request_id": "req-xyz",
    "service_id": "gateway", "severity": "info",
    "shipped_at": "2026-06-16T08:00:00.250000Z", "source_node_id": "node-1",
    "target": "order/42", "tenant_id": None,
    "timestamp": "2026-06-15T10:30:45.123456Z", "wire_version": "1",
}
SEALED_SHIPPED_ROWS = [
    dict(_SEALED_SHIPPED_BASE, id=i, origin_id=i, **extra) for i, extra in (
        ("evt-form1-sealed-shipped", {
            "canonical_form_id": "1",
            "hash": "5c3cf746ca5745e07baff24c66cb84b596cf6d2db94d985ff26bfbf2b97f6af2"}),
        ("evt-form1_legacy_Z-sealed-shipped", {
            "canonical_form_id": "1",
            "hash": "11f6ce9b648ed4b54ade9720076951405320bed68170db4b6fda5602cd7cb15e"}),
        ("evt-form2-sealed-shipped", {
            "canonical_form_id": "2", "detail_salt": "b" * 64,
            "detail_commitment": "f539a999e9d125e1097ffaf48dc5034d46eda02f8ee2620ee0b896ebf9cd3dfd",
            "hash": "67acd6ab0fcd7c6c14a314a6cb4bad414aa08f1fd1edc4e2946488682491f920"}),
    )
]


@pytest.mark.parametrize("raw", SEALED_SHIPPED_ROWS, ids=lambda d: d["id"])
def test_row_sealed_with_shipped_at_set_still_verifies(raw):
    [row] = _rows_from_dicts([dict(raw)])
    result = verify_chain([row])
    assert result.ok, result.reason


@pytest.mark.parametrize("raw", SEALED_SHIPPED_ROWS, ids=lambda d: d["id"])
def test_row_sealed_with_shipped_at_set_binds_that_value(raw):
    """The fallback accepts only the stored value it was sealed over."""
    [row] = _rows_from_dicts([dict(raw)])
    moved = dataclasses.replace(
        row, shipped_at=datetime(2026, 6, 17, tzinfo=timezone.utc))
    assert not verify_chain([moved]).ok
    assert not verify_chain([dataclasses.replace(row, shipped_at=None)]).ok
    assert not verify_chain([dataclasses.replace(row, actor="bob")]).ok


# Rows the Go SDK sealed before it escaped DEL (0x7f) as \u007f. The hashes
# come from the Go SDK at origin/main, which wrote DEL raw; go/row_map_form2_test.go
# pins the same row.

RAW_DEL_COMMITMENT = "9f56c9d55c78a68e3438acd78c9184602d48f7f5c7c8102c008c57dcc2aed54f"
RAW_DEL_FORM_2_HASH = "a81613148862cd4447110c6da9e8ad7c12465a159dd9ee83261d550c92f42e95"
RAW_DEL_FORM_1_HASH = "0223c0d666cea08f2b0ebdac0ceda0ed41ac88aaec2e8ef2f0148df39d2f14c9"


def _del_row(**kw) -> AuditRow:
    fields = dict(
        id="evt-del", origin_id="evt-del", monotonic_seq=1,
        timestamp=datetime(2026, 6, 15, 10, 30, 45, 123456, tzinfo=timezone.utc),
        code="ORDER_PLACED", action="create", severity="info",
        service_id="gateway", source_node_id="node-1",
        actor="alice", actor_kind="user", target="order/\x7f42",
        category="order", domain="sales", method="http", request_id="req-xyz",
        detail={"note": "a\x7fb"}, prev_hash="genesis",
    )
    fields.update(kw)
    return AuditRow(**fields)


def _raw_del_form_2(**kw) -> AuditRow:
    return _del_row(canonical_form_id="2", detail_salt="b" * 64,
                    detail_commitment=RAW_DEL_COMMITMENT, hash=RAW_DEL_FORM_2_HASH, **kw)


def _raw_del_form_1(**kw) -> AuditRow:
    return _del_row(canonical_form_id="1", hash=RAW_DEL_FORM_1_HASH, **kw)


def test_rows_go_sealed_with_raw_del_verify():
    for row in (_raw_del_form_1(), _raw_del_form_2()):
        res = verify_chain([row])
        assert res.ok, (row.canonical_form_id, res.reason)


def test_row_sealed_with_del_escaped_verifies():
    sealed = _seal2("genesis", _del_row(), salt="b" * 64)
    # Same hashes go/row_map_form2_test.go pins for Python.
    assert sealed.detail_commitment == "9a837ae6d78f634f2731b76037f50cf3dbc1ac5f13bde1f0f26a1745f4853251"
    assert sealed.hash == "55404a784f6fe52f181b7e880e4bb25667e7800fc17890bf6c13b67073a00f13"
    assert verify_chain([sealed]).ok


@pytest.mark.parametrize("make, edit, reason", [
    (_raw_del_form_2, {"target": "order/\x7f43"}, "hash mismatch"),
    (_raw_del_form_2, {"target": "order/\\u007f42"}, "hash mismatch"),
    (_raw_del_form_2, {"target": "order/42"}, "hash mismatch"),
    (_raw_del_form_2, {"detail": {"note": "a\x7fc"}}, "detail does not match its commitment"),
    (_raw_del_form_1, {"target": "order/\x7f43"}, "hash mismatch"),
    (_raw_del_form_1, {"detail": {"note": "a\x7fc"}}, "hash mismatch"),
])
def test_raw_del_fallback_still_catches_tampering(make, edit, reason):
    res = verify_chain([make(**edit)])
    assert not res.ok
    assert reason in res.reason


def _seal_with(row: AuditRow, form_id: str, commit_canon, hash_canon) -> AuditRow:
    """Seal row with the commitment and the hash each encoded by its own canon."""
    if form_id == "2":
        salt = "b" * 64
        row = dataclasses.replace(
            row, canonical_form_id="2", detail_salt=salt,
            detail_commitment=_detail_commitment(salt, row.detail, commit_canon))
        return dataclasses.replace(row, hash=_row_hash_form_2(row.to_dict(), hash_canon))
    row = dataclasses.replace(row, canonical_form_id="1")
    return dataclasses.replace(row, hash=_row_hash_form_1(row.to_dict(), hash_canon))


@pytest.mark.parametrize("form_id, commit_canon, hash_canon", [
    ("2", _canonical_json_raw_del, _canonical_json),
    ("1", None, _canonical_json_raw_del),
])
def test_raw_del_in_detail_only(form_id, commit_canon, hash_canon):
    row = _seal_with(_del_row(target="order/42"), form_id, commit_canon, hash_canon)
    assert verify_chain([row]).ok, verify_chain([row]).reason
    assert not verify_chain([dataclasses.replace(row, detail={"note": "a\x7fc"})]).ok


@pytest.mark.parametrize("commit_canon, hash_canon", [
    (_canonical_json_raw_del, _canonical_json),
    (_canonical_json, _canonical_json_raw_del),
])
def test_raw_del_commitment_and_hash_checked_apart(commit_canon, hash_canon):
    row = _seal_with(_del_row(), "2", commit_canon, hash_canon)
    res = verify_chain([row])
    assert res.ok, res.reason
    res = verify_chain([dataclasses.replace(row, target="order/\x7f43")])
    assert not res.ok and "hash mismatch" in res.reason
    res = verify_chain([dataclasses.replace(row, detail={"note": "a\x7fc"})])
    assert not res.ok and "commitment" in res.reason
