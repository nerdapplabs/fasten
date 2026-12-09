"""emit builds its row in fasten-core (fasten_row_build), the catalog is
checked by fasten_catalog_validate and redaction caps through
fasten_redact_opts, so Python writes what every SDK writes."""
import dataclasses
import importlib.util
import json
import re
import textwrap
from datetime import datetime
from pathlib import Path

import pytest

import fasten
from fasten import core_ffi
from fasten.codes import AuditCatalogError, Meta, RetentionClass, Severity, register
from fasten.context import mint_sentinel, with_request_id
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


_MARKER = {"_redact_failed": True, "_summary": "<unredactable>"}


def _pii_code(drop_codes, name: str) -> str:
    drop_codes(name)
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


def test_rows_of_a_pii_code_carry_pii_in_detail(initialized, mem_store, capsys, drop_codes):
    code = _pii_code(drop_codes, "CORE_PII_FLAG")
    row = fasten.emit(code=code, target="u-1", detail={"plan": "pro", "email": "a@b.c"})
    assert row.pii_in_detail is True
    assert row.detail == {"plan": "pro", "_redacted": "***", "_pii_in_detail": True}
    printed = [r for r in _stdout_rows(capsys) if r["code"] == code]
    assert len(printed) >= 1 and all(r["pii_in_detail"] is True for r in printed)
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


def test_a_capped_pii_detail_keeps_the_pii_markers(monkeypatch, drop_codes):
    code = _pii_code(drop_codes, "CORE_PII_CAP")
    monkeypatch.setenv("FASTEN_MAX_DETAIL_BYTES", "5")
    fasten.init(service_id="svc", node_id="n")
    row = fasten.emit(code=code, target="u-1", detail={"plan": "abcdefghij", "email": "x"})
    assert row.detail == {
        "_truncated": True, "_truncated_bytes": 21, "_max_detail_bytes": 5,
        "_summary": "<truncated 21 bytes; cap 5>", "_redacted": "***", "_pii_in_detail": True,
    }


@pytest.mark.parametrize("big", [2**63, 2**64, 10**30])
def test_a_cap_past_the_int64_range_does_not_fail_redaction(monkeypatch, caplog, capsys, big):
    monkeypatch.setenv("FASTEN_MAX_DETAIL_BYTES", str(big))
    assert Redactor().redact({"a": 1}) == {"a": 1}
    fasten.init(service_id="svc", node_id="n")
    assert fasten.emit(code="USER_CREATED", target="u-1", detail={"a": 1}).detail == {"a": 1}
    fasten.log.info("capped", a=1)
    assert any(json.loads(line).get("event") == "capped"
               for line in capsys.readouterr().out.splitlines())
    assert not [r for r in caplog.records if r.name == "fasten"]


def test_the_largest_int64_cap_is_kept(monkeypatch):
    monkeypatch.setenv("FASTEN_MAX_DETAIL_BYTES", str(2**63 - 1))
    assert Redactor().redact({"a": 1}) == {"a": 1}


def test_a_severity_outside_the_spec_is_refused():
    fasten.init(service_id="svc", node_id="n")
    with pytest.raises(ValueError, match=r'^emit: severity="warning" is not one of'):
        fasten.emit(code="USER_CREATED", target="u-1", severity="warning")


@pytest.mark.parametrize("detail", [["a"], [], "", 0, "x"])
def test_a_detail_that_is_not_a_dict_is_refused(detail):
    fasten.init(service_id="svc", node_id="n")
    with pytest.raises(ValueError, match="detail must be a JSON object"):
        fasten.emit(code="USER_CREATED", target="u-1", detail=detail)


def test_an_empty_method_is_stored_as_sdk(initialized, mem_store):
    row = fasten.emit(code="USER_CREATED", target="u-1", method="")
    assert row.method == "sdk"
    stored = [r for r in mem_store.query(request_id=row.request_id) if r.id == row.id]
    assert [r.method for r in stored] == ["sdk"]


@pytest.mark.parametrize("detail", [{1: "a", "1": "b"}, {"n": {True: 1, "true": 2}},
                                    {"l": [{None: 1, "null": 2}]}])
def test_a_detail_with_keys_equal_as_text_is_refused(detail):
    fasten.init(service_id="svc", node_id="n")
    with pytest.raises(ValueError, match=r"^emit: detail has two keys that are both"):
        fasten.emit(code="USER_CREATED", target="u-1", detail=detail)


@pytest.mark.parametrize("detail", [
    {1: "a", "1": "b", "at": datetime(2026, 1, 1)},
    {"n": {1: "a", "1": "b", "at": datetime(2026, 1, 1)}},
    {"l": [{None: 1, "None": 2, "at": object()}]},
])
def test_keys_equal_as_text_are_refused_when_a_value_needs_str(detail):
    fasten.init(service_id="svc", node_id="n")
    with pytest.raises(ValueError, match=r"^emit: detail has two keys that are both"):
        fasten.emit(code="USER_CREATED", target="u-1", detail=detail)


_TEXT_FIELDS = ("target", "actor", "actor_kind", "method")


@pytest.mark.parametrize("mode", ["stdout", "queue", "raise"])
@pytest.mark.parametrize("field", [*_TEXT_FIELDS, "request_id",
                                   "source_node_id", "tenant_id"])
def test_a_lone_surrogate_in_a_text_field_is_kept_as_replacement(
        field, mode, mem_store, capsys):
    bad, good = "a\ud800b", "a\ufffdb"
    init: dict = {"service_id": "svc", "node_id": "n", "tenant_id": "t"}
    init_name = {"source_node_id": "node_id"}.get(field, field)
    if init_name in init:
        init[init_name] = bad
    if mode != "stdout":
        init.update(audit_store=mem_store, audit_store_failure_strategy=mode)
    fasten.init(**init)
    capsys.readouterr()
    args = {f: bad for f in _TEXT_FIELDS if f == field}
    with with_request_id(bad if field == "request_id" else None):
        row = fasten.emit(code="USER_CREATED", **{"target": "u-1", **args})
    assert fasten.flush()
    assert getattr(row, field) == good
    assert _stdout_rows(capsys)[-1][field] == good
    if mode != "stdout":
        assert [getattr(r, field) for r in mem_store.query() if r.id == row.id] == [good]


def _self_containing():
    d: dict = {"a": 1}
    d["self"] = d
    return d


def _deep(n: int):
    d: dict = {}
    for _ in range(n):
        d = {"d": d}
    return d


@pytest.mark.parametrize("make", [_self_containing, lambda: _deep(5000)])
def test_a_detail_that_cannot_be_encoded_is_stored_as_the_marker(initialized, mem_store, make):
    row = fasten.emit(code="USER_CREATED", target="u-1", detail=make())
    assert row.detail == _MARKER
    stored = [r for r in mem_store.query(request_id=row.request_id) if r.id == row.id]
    assert [r.detail for r in stored] == [_MARKER]


@pytest.mark.parametrize("value", [float("inf"), float("-inf"), float("nan")])
def test_a_non_json_float_is_the_marker_without_a_log(caplog, capsys, value):
    assert Redactor().redact({"x": value}) == _MARKER
    fasten.init(service_id="svc", node_id="n")
    capsys.readouterr()
    fasten.log.info("e", x=value)
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(lines) == 1
    # The line keeps its envelope beside the marker.
    assert {k: v for k, v in lines[0].items() if k in _MARKER} == _MARKER
    assert (lines[0]["event"], lines[0]["level"], lines[0]["service_id"]) == ("e", "info", "svc")
    assert "x" not in lines[0]
    assert not [r for r in caplog.records if r.name == "fasten"]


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


def _core_meta(**kw) -> Meta:
    base = Meta(domain="core", category="c", action="a", severity=Severity.INFO,
                description="d", emitter="e")
    return dataclasses.replace(base, **kw)


@pytest.mark.parametrize("field,value", [("severity", "warning"),
                                         ("retention_class", "forever")])
def test_register_refuses_a_value_outside_the_spec(field, value, drop_codes):
    meta = _core_meta()
    bad = _core_meta(**{field: value})
    with pytest.raises(AuditCatalogError, match=f'{field}="{value}" is not one of'):
        register("core", {"CORE_OK_IN_BATCH": meta, "CORE_BAD_VALUE": bad})
    # The batch is refused whole, in core too: the good code registers after.
    assert fasten.codes.meta_of("CORE_OK_IN_BATCH") is None
    drop_codes("CORE_OK_IN_BATCH")
    register("core", {"CORE_OK_IN_BATCH": meta})
    assert fasten.codes.meta_of("CORE_OK_IN_BATCH") is not None


@pytest.mark.parametrize("field,value,message", [
    ("category", 1, "category must be a string"),
    ("emitter", None, "emitter must be a string"),
    ("high_volume", "yes", "high_volume must be a bool"),
    ("pii_in_detail", 1, "pii_in_detail must be a bool"),
    ("detail_passthrough_keys", "tenant", "detail_passthrough_keys must be a list of strings"),
    ("detail_passthrough_keys", ("tenant", 1), "detail_passthrough_keys must be a list of strings"),
])
def test_register_names_the_code_and_field_of_a_wrong_type(field, value, message):
    with pytest.raises(AuditCatalogError, match=f'^register: code "CORE_BAD_TYPE": {message}$'):
        register("core", {"CORE_BAD_TYPE": _core_meta(**{field: value})})
    assert fasten.codes.meta_of("CORE_BAD_TYPE") is None


def test_register_refuses_a_domain_mismatch():
    with pytest.raises(AuditCatalogError, match="CORE_OTHER_DOMAIN.*domain"):
        register("core", {"CORE_OTHER_DOMAIN": _core_meta(domain="other")})


@pytest.mark.parametrize("entry,message", [
    ("high_volume: 'no'", "high_volume must be a bool"),
    ("category: 5", "category must be a string"),
    ("severity: [info]", "severity must be a string"),
])
def test_a_catalog_file_names_the_file_code_and_field_of_a_wrong_type(tmp_path, entry, message):
    pytest.importorskip("yaml")
    p = tmp_path / "types.codes.yaml"
    p.write_text(f"domain: corefile\ncodes:\n  CORE_FILE_TYPE:\n    {entry}\n")
    with pytest.raises(AuditCatalogError, match=f"types\\.codes\\.yaml:CORE_FILE_TYPE: {message}$"):
        fasten.codes.load(str(p))


def test_a_catalog_file_refuses_a_domain_mismatch(tmp_path):
    pytest.importorskip("yaml")
    p = tmp_path / "dom.codes.yaml"
    p.write_text("domain: corefile\ncodes:\n  CORE_FILE_DOM:\n    domain: other\n")
    with pytest.raises(AuditCatalogError, match=r"dom\.codes\.yaml: .*CORE_FILE_DOM.*domain"):
        fasten.codes.load(str(p))


def test_a_catalog_file_refuses_an_int_key(tmp_path):
    pytest.importorskip("yaml")
    p = tmp_path / "int.codes.yaml"
    p.write_text("domain: corefile\ncodes:\n  1:\n    severity: info\n")
    with pytest.raises(AuditCatalogError, match=r'int\.codes\.yaml: .*"1" must be UPPER_SNAKE'):
        fasten.codes.load(str(p))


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


def _no_core():
    raise OSError("could not load libfasten_core")


def test_sentinel_ids_come_from_core(monkeypatch):
    assert re.fullmatch(r"sched-api-[0-9a-f]{12}", mint_sentinel("sched", "api"))
    assert re.fullmatch(r"orphan-svc-[0-9a-f]{12}", mint_sentinel("orphan"))
    assert re.fullmatch(r"bg-svc-[0-9a-f]{12}", mint_sentinel("bg", None))
    with pytest.raises(ValueError, match="unknown sentinel kind"):
        mint_sentinel("event")
    monkeypatch.setattr(core_ffi, "get_lib", _no_core)
    with pytest.raises(OSError, match="libfasten_core"):
        mint_sentinel("bg", "api")


def test_go_and_background_raise_in_the_caller_without_core(monkeypatch):
    monkeypatch.setattr(core_ffi, "get_lib", _no_core)
    ran = []
    with pytest.raises(OSError, match="libfasten_core"):
        fasten.go(ran.append, 1)
    with pytest.raises(OSError, match="libfasten_core"):
        with fasten.background():
            ran.append(2)
    assert ran == []
    # With a request id to carry, no sentinel is minted and core is not needed.
    with fasten.with_request_id("req-1"):
        t = fasten.go(lambda: ran.append(fasten.current_request_id()))
    t.join(5)
    assert ran == ["req-1"]


@pytest.mark.parametrize("form", [{"canonical_form_id": ""}, {}])
def test_a_stored_row_without_a_form_reads_as_form_1(form):
    from fasten.store.core import _row
    wire = {
        "id": "evt-abc123", "origin_id": "evt-abc123", "monotonic_seq": 1,
        "timestamp": "2026-06-15T10:30:45.123456Z", "code": "ORDER_PLACED",
        "action": "create", "severity": "info", "service_id": "gateway",
        "source_node_id": "node-1", "tenant_id": "tenant-x", "actor": "alice",
        "actor_kind": "user", "target": "order/42", "category": "order",
        "domain": "sales", "method": "http", "request_id": "req-xyz",
        "detail": {"qty": 3, "sku": "WIDGET"}, "wire_version": "1",
        "shipped_at": None, "prev_hash": "genesis",
        "hash": "cbf5a1ee4bb7baeb0b433bedfa60434bdea42627b9671183895970bbff02f9ac",
        "detail_salt": "", "detail_commitment": "", **form,
    }
    row = _row(wire)
    assert row.canonical_form_id == "1"
    assert fasten.verify_chain([row]).ok
