"""AuditRow.from_wire reads back every field to_dict writes. The fields are
generated from spec/row-schema.json and from_wire is written by hand, so a
new field from_wire misses fails here."""
import dataclasses
from datetime import datetime, timezone

from fasten.attrs import AuditRow


def _full_row() -> AuditRow:
    return AuditRow(
        id="evt-1", origin_id="evt-0", monotonic_seq=7,
        timestamp=datetime(2026, 6, 15, 10, 30, 1, 250000, tzinfo=timezone.utc),
        code="USER_CREATED", action="create", severity="warning",
        service_id="svc", source_node_id="node-1", tenant_id="t-1",
        actor="alice", actor_kind="agent", target="u/1",
        category="account", domain="user", method="http",
        request_id="req-1", detail={"plan": "pro", "seats": 3},
        wire_version="2",
        shipped_at=datetime(2026, 6, 15, 10, 30, 2, tzinfo=timezone.utc),
        canonical_form_id="2", prev_hash="a" * 64, hash="b" * 64,
        detail_salt="c" * 32, detail_commitment="d" * 64,
        pii_in_detail=True,
    )


def test_every_field_is_set_away_from_its_default():
    row = _full_row()
    for f in dataclasses.fields(AuditRow):
        if f.default is not dataclasses.MISSING:
            assert getattr(row, f.name) != f.default, f.name
        elif f.default_factory is not dataclasses.MISSING:
            assert getattr(row, f.name) != f.default_factory(), f.name


def test_from_wire_reads_back_what_to_dict_writes():
    row = _full_row()
    assert AuditRow.from_wire(row.to_dict()) == row
