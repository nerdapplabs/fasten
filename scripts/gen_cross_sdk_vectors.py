#!/usr/bin/env python3
"""Generate spec/python-sealed-forms.json, rows sealed by Python for Go to verify.

The rows are not written by hand. Form "2" rows come from the Python SDK's
internal _seal(), which seals in libfasten_core. Form "1" rows, which nothing seals any
more, are hashed by the form-1 functions earlier Python releases used, kept
in python/tests/_chain_oracle.py. Go reads the file in
TestCrossLanguage_GoAcceptsEveryPythonSealedForm; Python checks the committed
copy is current in test_canonical_form_2.py.

Timestamps and salts are fixed so the output is the same on every run. _seal()
reuses row.detail_salt when set and mints a random one otherwise.

Usage:  python3 scripts/gen_cross_sdk_vectors.py [--check]
        --check exits 1 if the committed file differs from a fresh build.
"""
from __future__ import annotations

import dataclasses
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "python"))

from fasten.attrs import AuditRow                                    # noqa: E402
from fasten.chain import CURRENT_CANONICAL_FORM_ID, _seal as seal     # noqa: E402
from tests._chain_oracle import _row_hash_form_1, _row_hash_form_1_legacy_z  # noqa: E402

OUT = REPO / "spec" / "python-sealed-forms.json"

# One timestamp with microseconds and one on a whole second. The whole second
# covers both parts of #91 (the "+00:00" offset and the dropped fraction); the
# microsecond case alone passes with only the offset fixed. One microsecond
# checks the fraction keeps its leading zeros.
MICROS = datetime(2026, 6, 15, 10, 30, 45, 123456, tzinfo=timezone.utc)
WHOLE = datetime(2026, 6, 15, 10, 30, 45, 0, tzinfo=timezone.utc)
ONE_MICRO = datetime(2026, 6, 15, 10, 30, 45, 1, tzinfo=timezone.utc)

# A row sealed by a release from before the spec 1.2 hashed form, stored as
# literals. The other legacy-Z cases are built with today's
# _row_hash_form_1_legacy_z, so only this row checks that function against
# what an old release really wrote.
#
# Sealed on commit 99bd8f4 (parent of 5a8f684, which introduced the spec 1.2
# hashed form) by calling chain._row_hash on this row without "hash".
#
# Don't update it to match new code: if today's function no longer reproduces
# this hash, the legacy fallback is broken.
FROZEN_PREFIX_ROW = {
    "action": "create",
    "actor": "alice",
    "actor_kind": "user",
    "canonical_form_id": "1",
    "category": "order",
    "code": "ORDER_PLACED",
    "detail": {"qty": 3, "sku": "WIDGET"},
    "domain": "sales",
    "hash": "10336c91db970616bacee23bf25b06c85b7e85c03bf0c8e10a3f69d6284f02ea",
    "id": "evt-real-prefix",
    "method": "http",
    "monotonic_seq": 1,
    "origin_id": "evt-real-prefix",
    "prev_hash": "genesis",
    "request_id": "req-xyz",
    "service_id": "gateway",
    "severity": "info",
    "shipped_at": None,
    "source_node_id": "node-1",
    "target": "order/42",
    "tenant_id": None,
    "timestamp": "2026-06-15T10:30:45.123456Z",
    "wire_version": "1",
}

PINNED_SALT = "b" * 64


# Numbers Go and CPython render differently, a big int, non-ASCII text and
# nesting (spec §1.3). Go reads the tokens back and must hash them as written.
NUMBERS_DETAIL = {
    "tiny": 5e-05, "tinier": 1e-07, "neg_zero": -0.0, "big": 1e16,
    "huge": 1e21, "frac": 12.5, "whole": 75.0, "count": 7,
    "bigint": 12345678901234567890, "text": "café ✓", "empty": "",
    "nested": {"list": [1, 2.5, {"x": 0.0001}]},
}

# Floats a reader that is not exact can take for a neighbouring double, the
# first two among them, and the range limits.
FLOATS_DETAIL = {
    "a": 4111111111111111.5, "b": 4111111111111038.0, "c": 9007199254740992.0,
    "d": 2.225073858507201e-308, "e": 0.1, "f": 1e21,
    "g": 1.7976931348623157e308, "h": 5e-324, "i": 1.2345678901234568e17,
    "j": 2.5e-07, "k": -0.0, "l": 0.30000000000000004,
}


def _row(row_id: str, ts: datetime, detail: dict | None = None) -> AuditRow:
    return AuditRow(
        id=row_id, origin_id=row_id, monotonic_seq=1, timestamp=ts,
        code="ORDER_PLACED", action="create", severity="info",
        service_id="gateway", source_node_id="node-1", tenant_id=None,
        actor="alice", actor_kind="user", target="order/42",
        category="order", domain="sales", method="http",
        request_id="req-xyz", detail=detail or {"qty": 3, "sku": "WIDGET"},
        prev_hash="genesis",
    )


def build() -> dict:
    cases = []

    def add(label: str, row: AuditRow) -> None:
        cases.append({
            "label": label,
            "row": json.loads(json.dumps(row.to_dict(), default=str)),
        })

    # Form "1" as Python seals it now: spec §1.2 hashed form ("+00:00",
    # microseconds only when nonzero).
    for label, ts in (("form1_micros", MICROS), ("form1_whole_second", WHOLE),
                      ("form1_one_micro", ONE_MICRO)):
        r = dataclasses.replace(_row(f"evt-{label}", ts), canonical_form_id="1")
        d = r.to_dict()
        d.pop("hash", None)
        add(label, dataclasses.replace(r, prev_hash="genesis",
                                       hash=_row_hash_form_1(d)))

    # Form "1" with a tenant and with detail_salt and detail_commitment set,
    # as some form-1 rows were stored. Form "1" leaves both out of the hash.
    label = "form1_with_commitment_fields"
    committed = seal("genesis", dataclasses.replace(
        _row(f"evt-{label}", MICROS), tenant_id="tenant-x", detail_salt=PINNED_SALT))
    r = dataclasses.replace(committed, canonical_form_id="1", hash="")
    d = r.to_dict()
    d.pop("hash", None)
    add(label, dataclasses.replace(r, hash=_row_hash_form_1(d)))

    # Form "1" as older Python releases sealed it: the "Z" wire timestamp
    # hashed as is. Deployed stores hold such rows, so both SDKs must accept them.
    for label, ts in (("form1_legacy_Z_micros", MICROS),
                      ("form1_legacy_Z_whole", WHOLE)):
        r = dataclasses.replace(_row(f"evt-{label}", ts), canonical_form_id="1")
        d = r.to_dict()
        d.pop("hash", None)
        add(label, dataclasses.replace(r, prev_hash="genesis",
                                       hash=_row_hash_form_1_legacy_z(d)))

    # Form "2" through the real public sealing path, salt pinned.
    for label, ts in (("form2_micros", MICROS), ("form2_whole_second", WHOLE),
                      ("form2_one_micro", ONE_MICRO)):
        r = dataclasses.replace(_row(f"evt-{label}", ts),
                                detail_salt=PINNED_SALT)
        add(label, seal("genesis", r))

    add("form2_numbers", seal("genesis", dataclasses.replace(
        _row("evt-form2_numbers", MICROS, NUMBERS_DETAIL), detail_salt=PINNED_SALT)))

    add("form2_floats", seal("genesis", dataclasses.replace(
        _row("evt-form2_floats", MICROS, FLOATS_DETAIL), detail_salt=PINNED_SALT)))

    # Shipped rows: sealed with shipped_at null, then marked shipped. Every
    # form hashes shipped_at as null (spec §1.1), so marking moves no hash.
    shipped_at = datetime(2026, 6, 16, 8, 0, 0, 250000, tzinfo=timezone.utc)
    form1 = dataclasses.replace(_row("evt-form1_shipped", MICROS), canonical_form_id="1")
    d = form1.to_dict()
    d.pop("hash", None)
    form1 = dataclasses.replace(form1, prev_hash="genesis", hash=_row_hash_form_1(d))
    add("form1_shipped", dataclasses.replace(form1, shipped_at=shipped_at))
    legacy = dataclasses.replace(_row("evt-form1_legacy_Z_shipped", MICROS),
                                 canonical_form_id="1")
    d = legacy.to_dict()
    d.pop("hash", None)
    legacy = dataclasses.replace(legacy, prev_hash="genesis",
                                 hash=_row_hash_form_1_legacy_z(d))
    add("form1_legacy_Z_shipped", dataclasses.replace(legacy, shipped_at=shipped_at))
    form2 = seal("genesis", dataclasses.replace(_row("evt-form2_shipped", MICROS),
                                                detail_salt=PINNED_SALT))
    add("form2_shipped", dataclasses.replace(form2, shipped_at=shipped_at))

    # The row from the old release, unchanged.
    cases.append({"label": "form1_real_prefix_release",
                  "row": dict(FROZEN_PREFIX_ROW)})

    return {"current_form": CURRENT_CANONICAL_FORM_ID, "cases": cases}


def main() -> int:
    fresh = json.dumps(build(), indent=1, sort_keys=True) + "\n"
    if "--check" in sys.argv:
        if not OUT.exists():
            print(f"{OUT} is missing — run without --check to generate it")
            return 1
        if OUT.read_text() != fresh:
            print(f"{OUT} is stale. Python's sealing changed; regenerate with:\n"
                  f"  python3 scripts/{Path(__file__).name}")
            return 1
        print(f"{OUT} matches current sealing")
        return 0
    OUT.write_text(fresh)
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
