"""emit builds its row in fasten-core (fasten_row_build), the catalog is
checked by fasten_catalog_validate and redaction caps through
fasten_redact_opts, so Python writes what every SDK writes."""
import dataclasses
import importlib.util
import json
import re
import textwrap
from pathlib import Path

import pytest

import fasten
from fasten.codes import AuditCatalogError, Meta, RetentionClass, Severity, register
from fasten.context import mint_sentinel
from fasten.redact import Redactor

_REPO = Path(__file__).resolve().parents[2]


def _schema_errors(row: dict) -> list:
    spec = importlib.util.spec_from_file_location(
        "itest_verify", _REPO / "tests" / "integration" / "verify.py")
    assert spec is not None and spec.loader is not None
    verify = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verify)
    schema = json.loads((_REPO / "spec" / "row-schema.json").read_text())
    errors: list = verify.schema_errors(row, schema)
    return errors


def _pii_code(name: str) -> str:
    register("pii", {name: Meta(
        domain="pii", category="profile", action="view", severity=Severity.INFO,
        description="x", emitter="test", pii_in_detail=True,
        retention_class=RetentionClass.SHORT, detail_passthrough_keys=("plan",),
    )})
    return name


def _stdout_rows(capsys) -> list:
    return [json.loads(line) for line in capsys.readouterr().out.splitlines()
            if line.startswith('{"shape": "audit"')]


def test_an_emitted_row_matches_the_row_schema(capsys):
    fasten.init(service_id="svc", node_id="n", tenant_id="t1")
    capsys.readouterr()
    row = fasten.emit(code="USER_CREATED", target="u-1", actor="alice",
                      detail={"n": 12345678901234567890, "f": 75.0, "s": "é"})
    printed = _stdout_rows(capsys)[-1]
    printed.pop("shape")
    for wire in (row.to_dict(), printed):
        assert _schema_errors(json.loads(json.dumps(wire, default=str))) == []
    assert re.fullmatch(r"evt-[0-9a-f]{20}", row.id) and row.origin_id == row.id
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z", printed["timestamp"])
    assert (row.tenant_id, row.wire_version, row.monotonic_seq) == ("t1", "1", 0)
    assert row.detail == {"n": 12345678901234567890, "f": 75.0, "s": "é"}


def test_an_unsealed_row_has_empty_chain_fields(capsys):
    fasten.init(service_id="svc", node_id="n")
    capsys.readouterr()
    row = fasten.emit(code="USER_CREATED", target="u-1")
    assert (row.prev_hash, row.hash, row.canonical_form_id) == ("", "", "")
    printed = _stdout_rows(capsys)[-1]
    assert (printed["prev_hash"], printed["hash"]) == ("", "")
    assert "canonical_form_id" not in printed


def test_a_sealed_row_keeps_its_chain_fields(initialized, capsys):
    row = fasten.emit(code="USER_CREATED", target="u-1")
    assert row.canonical_form_id == "2" and row.prev_hash == "genesis" and row.hash


def test_rows_of_a_pii_code_carry_pii_in_detail(initialized, mem_store, capsys):
    code = _pii_code("CORE_PII_FLAG")
    row = fasten.emit(code=code, target="u-1", detail={"plan": "pro", "email": "a@b.c"})
    assert row.pii_in_detail is True
    assert row.detail == {"plan": "pro", "_redacted": "***", "_pii_in_detail": True}
    printed = _stdout_rows(capsys)
    assert [r["pii_in_detail"] for r in printed] == [True, True]
    assert mem_store.query(request_id=row.request_id)[0].pii_in_detail is True
    plain = fasten.emit(code="USER_CREATED", target="u-2")
    assert plain.pii_in_detail is False


def test_the_cap_counts_compact_json_as_utf8(monkeypatch):
    detail = {"a": "é" * 10, "b": [1, 2]}
    # {"a":"éééééééééé","b":[1,2]}: 18 ASCII bytes and 10 two-byte letters.
    size = 38
    monkeypatch.setenv("FASTEN_MAX_DETAIL_BYTES", str(size - 1))
    marker = {"_truncated": True, "_truncated_bytes": size, "_max_detail_bytes": size - 1,
              "_summary": f"<truncated {size} bytes; cap {size - 1}>"}
    assert Redactor().redact(detail) == marker
    fasten.init(service_id="svc", node_id="n")
    assert fasten.emit(code="USER_CREATED", target="u-1", detail=detail).detail == marker
    monkeypatch.setenv("FASTEN_MAX_DETAIL_BYTES", str(size))
    assert Redactor().redact(detail) == detail
    assert fasten.emit(code="USER_CREATED", target="u-1", detail=detail).detail == detail


def test_a_capped_pii_detail_keeps_the_pii_markers(monkeypatch):
    code = _pii_code("CORE_PII_CAP")
    monkeypatch.setenv("FASTEN_MAX_DETAIL_BYTES", "5")
    fasten.init(service_id="svc", node_id="n")
    row = fasten.emit(code=code, target="u-1", detail={"plan": "abcdefghij", "email": "x"})
    assert row.detail == {
        "_truncated": True, "_truncated_bytes": 21, "_max_detail_bytes": 5,
        "_summary": "<truncated 21 bytes; cap 5>", "_redacted": "***", "_pii_in_detail": True,
    }


def test_a_severity_outside_the_spec_is_refused():
    fasten.init(service_id="svc", node_id="n")
    with pytest.raises(ValueError, match='severity="warning"'):
        fasten.emit(code="USER_CREATED", target="u-1", severity="warning")


def test_a_detail_that_is_not_a_dict_is_refused():
    fasten.init(service_id="svc", node_id="n")
    with pytest.raises(ValueError, match="detail must be a JSON object"):
        fasten.emit(code="USER_CREATED", target="u-1", detail=["a"])


def test_a_detail_core_cannot_redact_is_the_marker_without_a_log(caplog):
    fasten.init(service_id="svc", node_id="n")
    row = fasten.emit(code="USER_CREATED", target="u-1", detail={"x": float("nan")})
    assert row.detail == {"_redact_failed": True, "_summary": "<unredactable>"}
    assert not [r for r in caplog.records if r.name == "fasten"]


@pytest.mark.parametrize("strategy", [None, "queue"])
def test_the_returned_detail_is_the_stored_one(mem_store, strategy):
    import datetime as dt
    when = dt.datetime(2026, 1, 2, tzinfo=dt.timezone.utc)
    store = {} if strategy is None else {"audit_store": mem_store,
                                         "audit_store_failure_strategy": strategy}
    fasten.init(service_id="svc", node_id="n", **store)
    row = fasten.emit(code="USER_CREATED", target="u-1", detail={1: "a", "at": when})
    assert row.detail == {"1": "a", "at": str(when)}
    if strategy is not None:
        assert fasten.flush(timeout=5.0)
        assert mem_store.query(request_id=row.request_id)[0].detail == row.detail


@pytest.mark.parametrize("field,value", [("severity", "warning"),
                                         ("retention_class", "forever")])
def test_register_refuses_a_value_outside_the_spec(field, value):
    meta = Meta(domain="core", category="c", action="a", severity=Severity.INFO,
                description="d", emitter="e")
    bad = dataclasses.replace(meta, **{field: value})
    with pytest.raises(AuditCatalogError, match=f'{field}="{value}" is not one of'):
        register("core", {"CORE_OK_IN_BATCH": meta, "CORE_BAD_VALUE": bad})
    # The batch is refused whole.
    assert fasten.codes.meta_of("CORE_OK_IN_BATCH") is None


def test_a_catalog_file_is_checked_by_core(tmp_path):
    pytest.importorskip("yaml")
    p = tmp_path / "core.codes.yaml"
    p.write_text(textwrap.dedent("""\
        domain: corefile
        codes:
          CORE_FILE_OK:
            severity: info
          CORE_FILE_BAD:
            retention_class: forever
    """))
    with pytest.raises(AuditCatalogError, match=r'retention_class="forever" is not one of'):
        fasten.codes.load(str(p))
    assert fasten.codes.meta_of("CORE_FILE_OK") is None


def test_sentinel_ids_come_from_core():
    assert re.fullmatch(r"sched-api-[0-9a-f]{12}", mint_sentinel("sched", "api"))
    assert re.fullmatch(r"orphan-svc-[0-9a-f]{12}", mint_sentinel("orphan"))
    with pytest.raises(ValueError, match="unknown sentinel kind"):
        mint_sentinel("event")
