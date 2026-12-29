#!/usr/bin/env python3
"""
Generate the enum constants in each SDK, and the redact patterns in the
Go and Rust SDKs, from spec/row-schema.json, between the FASTEN GENERATED
markers.

Usage:
    python spec/codegen.py --write   update adapter files in place
    python spec/codegen.py --check   exit 1 if any adapter is out of date

Covers the Python, Go, JS, Rust, C++, Swift and Java SDKs.

The fields of every SDK's row and Meta types (Python, Go, JS's TypeScript
declarations, Rust, C++, Swift and Java), and Go's coreMeta and Swift's
AuditRow.CodingKeys, are generated from the row properties and $defs.Meta in
spec/row-schema.json, each in a named FASTEN GENERATED block. The types and
the field order per language are in the *_ROW and *_META tables; a field in
the spec with no type there fails. Swift's enums are generated from the spec too.

fasten-core's audit and stream tables are generated from
spec/store-schema.json into fasten-core/src/store/schema.rs.

Python's C ABI error codes are generated from FastenErrorCode in
fasten-core/src/error.rs, which is their source. --check compares the copies
written by hand (the C header, and the codes the JS catalog and C++ copies
name) with that enum.

The output matches what the formatters leave (gofmt for Go, Biome for JS), so
a formatted file passes --check.

--check also compares the redaction key lists that are written by hand with
the spec: fasten-core's reference list (used by Python, Go, JS, C++ and Swift
over the C ABI, and by Rust as a crate). It keeps comments of its own, so it
is read and compared, not generated. --write checks it too and
exits 1 when it differs, since it can't change it.
"""
from __future__ import annotations

import argparse
import ast
import difflib
import io
import json
import pathlib
import re
import sys
import textwrap
import tokenize
from typing import Callable

ROOT   = pathlib.Path(__file__).parent.parent
SCHEMA = ROOT / "spec" / "row-schema.json"
STORE_SCHEMA = ROOT / "spec" / "store-schema.json"
ERROR_RS = ROOT / "fasten-core" / "src" / "error.rs"

MARK_B = "── FASTEN GENERATED"
MARK_E = "── END FASTEN GENERATED"

def load_spec() -> dict:
    return json.loads(SCHEMA.read_text())

def enum_def(spec: dict, key: str) -> dict:
    """Return the schema definition for a named enum (properties or $defs)."""
    if key in spec.get("properties", {}):
        return spec["properties"][key]
    pascal = "".join(w.capitalize() for w in key.split("_"))
    defs = spec.get("$defs", {})
    if pascal in defs:
        return defs[pascal]
    if key in defs:
        return defs[key]
    raise KeyError(f"enum definition not found for {key!r}")

def comment_text(text: str, where: str) -> str:
    """text, checked to be safe in a generated comment. A newline would end
    a line comment, a trailing backslash would splice the next line into a
    C++ comment, `*/` would close a JSDoc or Java doc comment, and `\\u`
    starts a unicode escape Java reads even inside a comment."""
    if "\n" in text or "\r" in text:
        raise ValueError(f"{where}: a description written into a comment "
                         f"cannot contain a newline: {text!r}")
    if text.rstrip().endswith("\\"):
        raise ValueError(f"{where}: a description written into a comment "
                         f"cannot end in a backslash: {text!r}")
    if "*/" in text:
        raise ValueError(f"{where}: a description written into a comment "
                         f"cannot contain */: {text!r}")
    if "\\u" in text:
        raise ValueError(f"{where}: a description written into a comment "
                         f"cannot contain \\u: {text!r}")
    return text

def vals(defn: dict) -> list[tuple[str, str]]:
    """Return [(wire_value, doc), ...] preserving spec order."""
    xv = defn.get("x-values", {})
    return [(v, comment_text(xv.get(v, ""), f"x-values.{v}")) for v in defn["enum"]]

def redact(spec: dict) -> dict:
    return spec["x-fasten-redact"]

def upper(s: str) -> str:
    return s.upper()

def pascal(s: str) -> str:
    return "".join(w.capitalize() for w in s.split("_"))

# Go style writes acronyms in all caps (MethodHTTP, not MethodHttp).
_GO_ACRONYMS = {"http", "mqtt", "cli", "ui", "sdk"}

def go_pascal(s: str) -> str:
    return "".join(w.upper() if w in _GO_ACRONYMS else w.capitalize()
                   for w in s.split("_"))

def dquote(s: str) -> str:
    """Return s as a double-quoted string literal (valid in Go, Rust, C++, Java)."""
    return json.dumps(s)

# Each generator returns the lines between the markers, without the markers.

def gen_python(spec: dict) -> str:
    L: list[str] = []

    enums = [
        ("severity",        "Severity",       "Ascending severity. Wire value: lowercase string."),
        ("retention_class", "RetentionClass", "Row retention bucket. Wire value: lowercase string."),
        ("actor_kind",      "ActorKind",      "WHO anchor — who initiated the action. Wire value: lowercase string."),
        ("method",          "Method",         "HOW anchor — how the event was triggered. Wire value: lowercase string."),
    ]
    for field, cls, doc in enums:
        d = enum_def(spec, field)
        vs = vals(d)
        pad = max(len(upper(v)) for v, _ in vs)
        L.append(f'class {cls}(str, Enum):')
        L.append(f'    """{doc}"""')
        for v, dv in vs:
            suffix = f"  # {dv}" if dv else ""
            L.append(f'    {upper(v).ljust(pad)} = {json.dumps(v)}{suffix}')
        L.append("")
        L.append("    def __str__(self) -> str: return self.value")
        L.append("")

    L.append(f'_REDACT_REPLACEMENT = {redact(spec)["replacement"]!r}')
    return "\n".join(L)


def gen_go(spec: dict) -> str:
    L: list[str] = []

    typed_enums = [
        ("severity",        "Severity",       "Sev"),
        ("retention_class", "RetentionClass", "Ret"),
        ("actor_kind",      "ActorKind",      "Actor"),
    ]
    for field, type_name, prefix in typed_enums:
        d = enum_def(spec, field)
        vs = vals(d)
        dflt = d.get("default", "")
        L.append(f"type {type_name} string")
        L.append("")
        L.append("const (")
        pad = max(len(prefix + go_pascal(v)) for v, _ in vs)
        vpad = max(len(dquote(v)) for v, _ in vs)
        for v, dv in vs:
            const = (prefix + go_pascal(v)).ljust(pad)
            doc = f"{dv} (default)" if (dv and v == dflt) else dv if dv else ("(default)" if v == dflt else "")
            value = f"{dquote(v).ljust(vpad)} // {doc}" if doc else dquote(v)
            L.append(f'\t{const} {type_name} = {value}')
        L.append(")")
        L.append("")

    d = enum_def(spec, "method")
    vs = vals(d)
    dflt = d.get("default", "")
    L.append("const (")
    pad = max(len("Method" + go_pascal(v)) for v, _ in vs)
    vpad = max(len(dquote(v)) for v, _ in vs)
    for v, dv in vs:
        const = ("Method" + go_pascal(v)).ljust(pad)
        doc = f"{dv} (default)" if (dv and v == dflt) else dv if dv else ("(default)" if v == dflt else "")
        value = f"{dquote(v).ljust(vpad)} // {doc}" if doc else dquote(v)
        L.append(f'\t{const} = {value}')
    L.append(")")
    L.append("")

    r = redact(spec)
    L.append(f'const RedactReplacement = {dquote(r["replacement"])}')
    L.append("")
    L.append("// RedactPatterns are the default PII field key patterns (case-insensitive regex on keys).")
    L.append("var RedactPatterns = []string{")
    for p in r["patterns"]:
        L.append(f'\t{dquote(p)},')
    L.append("}")
    L.append("")
    return "\n".join(L)


def gen_js(spec: dict) -> str:
    L: list[str] = []

    for field, name in [
        ("severity",        "Severity"),
        ("retention_class", "RetentionClass"),
        ("actor_kind",      "ActorKind"),
        ("method",          "Method"),
    ]:
        d = enum_def(spec, field)
        L.append(f"export const {name} = Object.freeze({{")
        for v, _ in vals(d):
            L.append(f"\t{upper(v)}: {dquote(v)},")
        L.append("});")
    return "\n".join(L)


def gen_rust(spec: dict) -> str:
    L: list[str] = []

    for field, type_name in [("severity", "Severity"), ("retention_class", "RetentionClass")]:
        d = enum_def(spec, field)
        vs = vals(d)
        L.append("#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]")
        L.append(f"pub enum {type_name} {{")
        for v, dv in vs:
            suffix = f"  // {dv}" if dv else ""
            L.append(f"    {pascal(v)},{suffix}")
        L.append("}")
        L.append("")
        L.append(f"impl fmt::Display for {type_name} {{")
        L.append("    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {")
        L.append("        match self {")
        for v, _ in vs:
            L.append(f'            {type_name}::{pascal(v)} => f.write_str("{v}"),')
        L.append("        }")
        L.append("    }")
        L.append("}")
        L.append("")

    for field, prefix, doc in [
        ("actor_kind", "ACTOR", "WHO anchor wire values."),
        ("method",     "METHOD", "HOW anchor wire values."),
    ]:
        d = enum_def(spec, field)
        L.append(f"// {doc}")
        for v, dv in vals(d):
            suffix = f"  // {dv}" if dv else ""
            L.append(f'pub const {prefix}_{upper(v)}: &str = "{v}";{suffix}')
        L.append("")

    r = redact(spec)
    L.append("pub use fasten_core::redact::DEFAULT_REPLACEMENT as REDACT_REPLACEMENT;")
    L.append("pub const REDACT_PATTERNS: &[&str] = &[")
    for p in r["patterns"]:
        L.append(f'    {dquote(p)},')
    L.append("];")
    return "\n".join(L)


# A store column kind as each backend declares it: (SQLite, Postgres).
_STORE_TYPES = {
    "text": ("TEXT", "TEXT"),
    "bigint": ("INTEGER", "BIGINT"),
    "smallint": ("INTEGER", "SMALLINT"),
    "integer": ("INTEGER", "INTEGER"),
    "serial": ("INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY"),
}


def _store_column(c: dict) -> str:
    """One column as a `Column` literal: its declaration on each backend."""
    sqlite, postgres = _STORE_TYPES[c["type"]]
    tail = ""
    if c["type"] != "serial":
        if not c["null"]:
            tail += " NOT NULL"
        if "default" in c:
            tail += f" DEFAULT {c['default']}"
    return (f"Column {{ name: {dquote(c['name'])}, sqlite: {dquote(sqlite + tail)}, "
            f"postgres: {dquote(postgres + tail)}, added: {'true' if c.get('added') else 'false'} }},")


def _store_index(i: dict) -> str:
    where = f"Some({dquote(i['where'])})" if "where" in i else "None"
    return (f"Index {{ suffix: {dquote(i['suffix'])}, columns: {dquote(', '.join(i['columns']))}, "
            f"filter: {where} }},")


def gen_store_schema(_spec: dict) -> str:
    """fasten-core's audit, api and syslog tables, from spec/store-schema.json."""
    store = json.loads(STORE_SCHEMA.read_text())
    audit = store["audit"]
    L: list[str] = []
    L.append("/// The audit table's columns, in table order.")
    L.append(f"pub(crate) const AUDIT_COLUMNS: [Column; {len(audit['columns'])}] = [")
    L += [f"    {_store_column(c)}" for c in audit["columns"]]
    L.append("];")
    L.append("")
    L.append("/// Every audit column, as the stores read them back.")
    L.append(f"pub(crate) const SELECT_COLUMNS: &str = {dquote(','.join(c['name'] for c in audit['columns']))};")
    L.append("")
    L.append(f"pub(crate) const AUDIT_PRIMARY_KEY: &str = {dquote(', '.join(audit['primary_key']))};")
    L.append("")
    L.append("/// The constraint that keeps one row per node and seq: the suffix of its")
    L.append("/// name, then its columns.")
    L.append(f"pub(crate) const AUDIT_UNIQUE: (&str, &str) = ({dquote(audit['unique']['suffix'])}, "
             f"{dquote(', '.join(audit['unique']['columns']))});")
    L.append("")
    L.append(f"pub(crate) const AUDIT_INDEXES: [Index; {len(audit['indexes'])}] = [")
    L += [f"    {_store_index(i)}" for i in audit["indexes"]]
    L.append("];")
    for name, key in (("API", "api"), ("SYSLOG", "syslog")):
        stream = store[key]
        L.append("")
        L.append(f"/// The {key} table's columns, in table order.")
        L.append(f"pub(crate) const {name}_COLUMNS: [Column; {len(stream['columns'])}] = [")
        L += [f"    {_store_column(c)}" for c in stream["columns"]]
        L.append("];")
        L.append("")
        L.append(f"pub(crate) const {name}_INDEXES: [Index; {len(stream['indexes'])}] = [")
        L += [f"    {_store_index(i)}" for i in stream["indexes"]]
        L.append("];")
    return "\n".join(L)


def gen_java(spec: dict) -> str:
    L: list[str] = []
    ind = "    "  # inside class body

    for field, type_name in [("severity", "Severity"), ("retention_class", "RetentionClass")]:
        d = enum_def(spec, field)
        vs = vals(d)
        members = ", ".join(upper(v) for v, _ in vs)
        L.append(f"{ind}public enum {type_name} {{")
        L.append(f"{ind}    {members};")
        L.append("")
        L.append(f"{ind}    @Override public String toString() {{")
        L.append(f"{ind}        switch (this) {{")
        for v, _ in vs:
            L.append(f'{ind}            case {upper(v)}: return "{v}";')
        L.append(f"{ind}            default: throw new IllegalStateException();")
        L.append(f"{ind}        }}")
        L.append(f"{ind}    }}")
        L.append(f"{ind}}}")
        L.append("")

    for field, prefix, doc in [
        ("actor_kind", "ACTOR",  "WHO anchor wire values."),
        ("method",     "METHOD", "HOW anchor wire values."),
    ]:
        d = enum_def(spec, field)
        L.append(f"{ind}// {doc}")
        for v, dv in vals(d):
            suffix = f"  // {dv}" if dv else ""
            L.append(f'{ind}public static final String {prefix}_{upper(v)} = "{v}";{suffix}')
        L.append("")

    r = redact(spec)
    L.append(f'{ind}public static final String REDACT_REPLACEMENT = "{r["replacement"]}";')
    L.append(f"{ind}public static final String[] REDACT_PATTERNS = {{")
    for p in r["patterns"]:
        L.append(f'{ind}    "{p}",')
    L.append(f"{ind}}};")
    return "\n".join(L)


def gen_cpp(spec: dict) -> str:
    L: list[str] = []

    sev_vals = vals(enum_def(spec, "severity"))
    ret_vals = vals(enum_def(spec, "retention_class"))

    L.append("enum class Sev       { " + ", ".join(pascal(v) for v, _ in sev_vals) + " };")
    L.append("enum class Retention { " + ", ".join(pascal(v) for v, _ in ret_vals) + " };")
    L.append("")

    L.append("inline std::string to_string(Sev s) {")
    L.append("    switch (s) {")
    for v, _ in sev_vals:
        L.append(f'        case Sev::{pascal(v)}: return "{v}";')
    L.append("    }")
    L.append(f'    return "{enum_def(spec, "severity").get("default", "info")}";')
    L.append("}")
    L.append("inline std::string to_string(Retention r) {")
    L.append("    switch (r) {")
    for v, _ in ret_vals:
        L.append(f'        case Retention::{pascal(v)}: return "{v}";')
    L.append("    }")
    L.append(f'    return "{enum_def(spec, "retention_class").get("default", "medium")}";')
    L.append("}")
    L.append("")

    for field, sname, doc in [
        ("actor_kind", "ActorKind", "WHO anchor wire values."),
        ("method",     "Method",    "HOW anchor — set by transport shims. Use Method::sdk for direct calls."),
    ]:
        d = enum_def(spec, field)
        L.append(f"// {doc}")
        L.append(f"struct {sname} {{")
        for v, dv in vals(d):
            suffix = f"  // {dv}" if dv else ""
            L.append(f'    static constexpr const char* {v} = "{v}";{suffix}')
        L.append("};")
        L.append("")

    r = redact(spec)
    L.append(f'constexpr const char* kRedactReplacement = {json.dumps(r["replacement"])};')
    return "\n".join(L)


# ── C ABI error codes ─────────────────────────────────────────────────────
# FastenErrorCode in fasten-core/src/error.rs is the source. Each variant is
# named here as a registry error (raised from fasten_register_codes) or not,
# so a new variant fails --check until someone says which it is, rather than
# reaching Python as a bare RuntimeError.
CATALOG_ERRORS = ("ErrInvalidKey", "ErrIdMismatch", "ErrDomainMismatch", "ErrDuplicateCode")
OTHER_ERRORS = ("Ok", "ErrBackend", "ErrBadTable", "ErrBadJson", "ErrNullArg",
                "ErrBadBackend", "ErrDrainerStopped", "ErrRowRejected", "ErrTenantUpgradePending",
                "ErrUnknown")


def snake_upper(name: str) -> str:
    """ErrInvalidKey -> ERR_INVALID_KEY."""
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).upper()


def read_error_codes() -> dict[str, int]:
    """FastenErrorCode's variants and values, in source order."""
    lines = without_comments(ERROR_RS.read_text().splitlines())
    starts = [i for i, line in enumerate(lines) if line.strip() == "pub enum FastenErrorCode {"]
    if len(starts) != 1:
        raise ValueError(f"expected one FastenErrorCode enum in {ERROR_RS.name}, found {len(starts)}")
    codes: dict[str, int] = {}
    for line in lines[starts[0] + 1:]:
        text = line.strip()
        if text == "}":
            break
        m = re.fullmatch(r"(\w+)\s*=\s*(\d+),?", text)
        if m:
            codes[m.group(1)] = int(m.group(2))
        elif text:
            raise ValueError(f"unexpected line in FastenErrorCode: {text!r}")
    else:
        raise ValueError("no closing } for FastenErrorCode")
    unclassified = set(codes) - set(CATALOG_ERRORS) - set(OTHER_ERRORS)
    gone = (set(CATALOG_ERRORS) | set(OTHER_ERRORS)) - set(codes)
    if unclassified or gone:
        raise ValueError(
            f"FastenErrorCode changed: add {sorted(unclassified)} to CATALOG_ERRORS or "
            f"OTHER_ERRORS in spec/codegen.py, and drop {sorted(gone)}")
    return codes


def gen_python_errors(spec: dict) -> str:
    codes = read_error_codes()
    pad = max(len(snake_upper(n)) for n in codes)
    L = ["# FastenErrorCode in fasten-core/src/error.rs."]
    for name, value in codes.items():
        L.append(f"{snake_upper(name).ljust(pad)} = {value}")
    L.append("# Raised by fasten_register_codes; they map to AuditCatalogError.")
    L.append("_CATALOG_CODES = frozenset({")
    for name in CATALOG_ERRORS:
        L.append(f"    {snake_upper(name)},")
    L.append("})")
    return "\n".join(L)


# ── Row and Meta field declarations ──────────────────────────────────────
#
# The fields of each SDK's row and Meta types: the row properties of
# row-schema.json, without the wire-only ones, and $defs.Meta's. The types
# and attributes per language are in the tables below, and each table's
# order is the order the fields are written in, which is the order the SDK
# had before the fields were generated. C++ callers brace-initialise Meta by
# position, so a change of order can move a value into another field of a
# compatible type; Rust and Go serialise a row in field order. A field the
# spec has and a table does not, or the other way round, is an error, so a
# new field cannot reach one SDK and not another. The methods and serde
# helpers around the fields stay hand-written.

def row_fields(spec: dict) -> list[tuple[str, dict]]:
    return [(k, v) for k, v in spec["properties"].items()
            if not v.get("x-fasten-wire-only")]


def meta_fields(spec: dict) -> list[tuple[str, dict]]:
    return list(spec["$defs"]["Meta"]["properties"].items())


def _resolve(spec: dict, prop: dict) -> dict:
    """prop with its $ref filled in; prop's own keys win."""
    ref = prop.get("$ref")
    if not ref:
        return prop
    node: dict = spec
    for part in ref.removeprefix("#/").split("/"):
        node = node[part]
    return {**node, **{k: v for k, v in prop.items() if k != "$ref"}}


def _table(spec_fields: list[tuple[str, dict]], table: dict,
           what: str) -> list[tuple[str, dict]]:
    """spec_fields in the table's order, once both have the same names."""
    props = dict(spec_fields)
    missing = [n for n in props if n not in table]
    extra = [n for n in table if n not in props]
    if missing or extra:
        raise ValueError(f"{what}: the spec and the table differ; "
                         f"no type for {missing}, not in the spec: {extra}")
    return [(n, props[n]) for n in table]


def _doc(text: str, prefix: str, where: str, width: int = 80) -> list[str]:
    return [prefix + line for line in
            textwrap.wrap(comment_text(text, where), width - len(prefix),
                          break_on_hyphens=False)]


def go_field(name: str) -> str:
    return "".join("ID" if w == "id" else go_pascal(w) for w in name.split("_"))


# Go: (type, extra json tag options). Meta has no tags: coreMeta carries
# its JSON form.
GO_ROW = {
    "wire_version": ("string", ""), "id": ("string", ""), "origin_id": ("string", ""),
    "monotonic_seq": ("int64", ""), "timestamp": ("time.Time", ""),
    "code": ("Code", ""), "action": ("string", ""), "severity": ("Severity", ""),
    "service_id": ("string", ""), "source_node_id": ("string", ""),
    "tenant_id": ("*string", ""), "actor": ("string", ""), "actor_kind": ("string", ""),
    "target": ("string", ""), "category": ("string", ""), "domain": ("Domain", ""),
    "method": ("string", ""), "request_id": ("string", ""),
    "detail": ("map[string]any", ""), "pii_in_detail": ("bool", ""),
    "shipped_at": ("*time.Time", ",omitempty"), "canonical_form_id": ("string", ",omitempty"),
    "prev_hash": ("string", ",omitempty"), "hash": ("string", ",omitempty"),
    "detail_salt": ("string", ",omitempty"), "detail_commitment": ("string", ",omitempty"),
}
GO_META = {
    "id": "Code", "domain": "Domain", "category": "string", "action": "string",
    "severity": "Severity", "description": "string", "emitter": "string",
    "retention_class": "RetentionClass", "high_volume": "bool",
    "pii_in_detail": "bool", "detail_passthrough_keys": "[]string",
    "declared_unused": "bool",
}
# coreMeta, Meta in the JSON form fasten-core's catalog reads: the json tag
# options per field. Go converts one type to the other, which needs the
# same fields in the same order, so both come from the spec.
GO_CORE_META = {
    "id": ",omitempty", "domain": "", "category": "", "action": "", "severity": "",
    "description": "", "emitter": "", "retention_class": ",omitempty",
    "high_volume": "", "pii_in_detail": "", "detail_passthrough_keys": ",omitempty",
    "declared_unused": "",
}

# Rust: (type, serde attribute or "").
RUST_ROW = {
    "wire_version": ("String", ""), "id": ("String", ""), "origin_id": ("String", ""),
    "monotonic_seq": ("u64", ""),
    "timestamp": ("DateTime<Utc>", 'with = "canonical_ts_serde"'),
    "code": ("String", ""), "action": ("String", ""),
    "severity": ("Severity", 'with = "severity_wire"'),
    "service_id": ("String", ""), "source_node_id": ("String", ""),
    "tenant_id": ("Option<String>", ""), "actor": ("String", ""),
    "actor_kind": ("String", ""), "target": ("String", ""), "category": ("String", ""),
    "domain": ("Domain", ""), "method": ("String", ""), "request_id": ("String", ""),
    "detail": ("HashMap<String, serde_json::Value>", ""),
    "pii_in_detail": ("bool", "default"),
    "prev_hash": ("String", "default"), "hash": ("String", "default"),
    "canonical_form_id": ("String", 'default, skip_serializing_if = "String::is_empty"'),
    "detail_salt": ("Option<String>", 'default, skip_serializing_if = "Option::is_none"'),
    "detail_commitment": ("Option<String>", 'default, skip_serializing_if = "Option::is_none"'),
    "shipped_at": ("Option<DateTime<Utc>>",
                   'default, skip_serializing_if = "Option::is_none", with = "canonical_ts_serde::option"'),
}
RUST_META = {
    "id": "String", "domain": "Domain", "category": "String", "action": "String",
    "severity": "Severity", "description": "String", "emitter": "String",
    "retention_class": "RetentionClass", "high_volume": "bool",
    "pii_in_detail": "bool", "detail_passthrough_keys": "Vec<String>",
    "declared_unused": "bool",
}

# C++: (type, initializer). None takes the spec's const or default for a
# string, false for a bool and 0 for an integer.
CPP_ROW = {
    "wire_version": ("std::string", None), "id": ("std::string", None),
    "origin_id": ("std::string", None), "monotonic_seq": ("int64_t", None),
    "timestamp": ("std::string", None), "code": ("std::string", None),
    "action": ("std::string", None), "severity": ("std::string", None),
    "service_id": ("std::string", None), "source_node_id": ("std::string", None),
    "tenant_id": ("std::string", None), "actor": ("std::string", None),
    "actor_kind": ("std::string", None), "target": ("std::string", None),
    "category": ("std::string", None), "domain": ("std::string", None),
    "method": ("std::string", None), "request_id": ("std::string", None),
    "detail": ("Fields", None), "pii_in_detail": ("bool", None),
    "shipped_at": ("std::string", None), "canonical_form_id": ("std::string", None),
    "prev_hash": ("std::string", None), "hash": ("std::string", None),
    "detail_salt": ("std::string", None), "detail_commitment": ("std::string", None),
}
CPP_META = {
    "id": ("std::string", None), "domain": ("Domain", None),
    "category": ("std::string", None), "action": ("std::string", None),
    "severity": ("Sev", "Sev::Info"), "description": ("std::string", None),
    "emitter": ("std::string", None), "retention_class": ("Retention", "Retention::Medium"),
    "high_volume": ("bool", None), "pii_in_detail": ("bool", None),
    "detail_passthrough_keys": ("std::vector<std::string>", None),
    "declared_unused": ("bool", None),
}


def _go_fields(spec: dict, fields: list[tuple[str, dict]], table: dict,
               tags: bool) -> str:
    L: list[str] = []
    for name, prop in fields:
        prop = _resolve(spec, prop)
        if prop.get("description"):
            L += _doc(prop["description"], "\t// ", name)
        if tags:
            typ, opts = table[name]
            L.append(f'\t{go_field(name)} {typ} `json:"{name}{opts}"`')
        else:
            L.append(f"\t{go_field(name)} {table[name]}")
    return "\n".join(L)


def gen_go_row(spec: dict) -> str:
    fields = _table(row_fields(spec), GO_ROW, "go Row")
    return _go_fields(spec, fields, GO_ROW, tags=True)


def gen_go_meta(spec: dict) -> str:
    fields = _table(meta_fields(spec), GO_META, "go Meta")
    return _go_fields(spec, fields, GO_META, tags=False)


def gen_go_core_meta(spec: dict) -> str:
    fields = _table(meta_fields(spec), GO_CORE_META, "go coreMeta")
    names = [go_field(n) for n, _ in fields]
    wn = max(map(len, names))
    wt = max(len(GO_META[n]) for n, _ in fields)
    return "\n".join(
        f'\t{go_field(n).ljust(wn)} {GO_META[n].ljust(wt)} `json:"{n}{GO_CORE_META[n]}"`'
        for n, _ in fields)


def _rust_fields(spec: dict, fields: list[tuple[str, dict]], table: dict) -> str:
    L: list[str] = []
    for name, prop in fields:
        prop = _resolve(spec, prop)
        if prop.get("description"):
            L += _doc(prop["description"], "    /// ", name)
        typ, attr = table[name] if isinstance(table[name], tuple) else (table[name], "")
        if attr:
            L.append(f"    #[serde({attr})]")
        L.append(f"    pub {name}: {typ},")
    return "\n".join(L)


def gen_rust_row(spec: dict) -> str:
    fields = _table(row_fields(spec), RUST_ROW, "rust Row")
    return _rust_fields(spec, fields, RUST_ROW)


def gen_rust_meta(spec: dict) -> str:
    fields = _table(meta_fields(spec), RUST_META, "rust Meta")
    return _rust_fields(spec, fields, RUST_META)


def _cpp_init(typ: str, init: str | None, prop: dict) -> str:
    if init is not None:
        return f" = {init}"
    value = prop.get("const", prop.get("default"))
    if typ == "std::string" and isinstance(value, str):
        return f" = {dquote(value)}"
    if typ == "bool":
        return " = false"
    if typ == "int64_t":
        return " = 0"
    return ""


def _cpp_fields(spec: dict, fields: list[tuple[str, dict]], table: dict) -> str:
    L: list[str] = []
    for name, prop in fields:
        prop = _resolve(spec, prop)
        if prop.get("description"):
            L += _doc(prop["description"], "    // ", name)
        typ, init = table[name]
        L.append(f"    {typ} {name}{_cpp_init(typ, init, prop)};")
    return "\n".join(L)


def gen_cpp_row(spec: dict) -> str:
    fields = _table(row_fields(spec), CPP_ROW, "cpp Row")
    return _cpp_fields(spec, fields, CPP_ROW)


def gen_cpp_meta(spec: dict) -> str:
    fields = _table(meta_fields(spec), CPP_META, "cpp Meta")
    return _cpp_fields(spec, fields, CPP_META)


# ── Python, JS (TypeScript declarations), Swift and Java ──────────────────

def camel(name: str, id_word: str = "Id") -> str:
    """snake_case to camelCase; an id after the first word is id_word."""
    first, *rest = name.split("_")
    return first + "".join(id_word if w == "id" else w.capitalize() for w in rest)


# Python: (annotation, default). None is a field without a default; a
# dataclass lists those first, so they lead, each group in the table's order.
PY_ROW = {
    "id": ("str", None), "origin_id": ("str", None),
    "monotonic_seq": ("int", None), "timestamp": ("datetime", None),
    "code": ("str", None), "action": ("str", None), "severity": ("str", None),
    "service_id": ("str", None), "source_node_id": ("str", None),
    "tenant_id": ("Optional[str]", "None"), "actor": ("str", '"system"'),
    "actor_kind": ("str", '"service"'), "target": ("str", '""'),
    "category": ("str", '""'), "domain": ("str", '""'), "method": ("str", '"sdk"'),
    "request_id": ("str", '""'),
    "detail": ("Optional[dict[str, Any]]", "field(default_factory=dict)"),
    "wire_version": ("str", '"1"'), "shipped_at": ("Optional[datetime]", "None"),
    "canonical_form_id": ("str", '""'), "prev_hash": ("str", '""'), "hash": ("str", '""'),
    "detail_salt": ("Optional[str]", "None"), "detail_commitment": ("Optional[str]", "None"),
    "pii_in_detail": ("bool", "False"),
}
PY_META = {
    "id": ("str", '""'), "domain": ("str", None), "category": ("str", None),
    "action": ("str", None), "severity": ("Severity", None),
    "description": ("str", None), "emitter": ("str", None),
    "retention_class": ("RetentionClass", "RetentionClass.MEDIUM"),
    "high_volume": ("bool", "False"), "pii_in_detail": ("bool", "False"),
    "declared_unused": ("bool", "False"),
    "detail_passthrough_keys": ("tuple[str, ...]", "()"),
}


def _py_fields(spec: dict, fields: list[tuple[str, dict]], table: dict) -> str:
    ordered = ([f for f in fields if table[f[0]][1] is None]
               + [f for f in fields if table[f[0]][1] is not None])
    L: list[str] = []
    for name, prop in ordered:
        prop = _resolve(spec, prop)
        if prop.get("description"):
            L += _doc(prop["description"], "    # ", name)
        typ, default = table[name]
        L.append(f"    {name}: {typ}" + (f" = {default}" if default is not None else ""))
    return "\n".join(L)


def gen_python_row(spec: dict) -> str:
    return _py_fields(spec, _table(row_fields(spec), PY_ROW, "python AuditRow"), PY_ROW)


def gen_python_meta(spec: dict) -> str:
    return _py_fields(spec, _table(meta_fields(spec), PY_META, "python Meta"), PY_META)


# TypeScript: (type, optional). Row keys are the wire names; Meta's are
# camelCase, as register() takes them.
TS_ROW = {
    "wire_version": ("string", False), "id": ("string", False),
    "origin_id": ("string", False), "monotonic_seq": ("number", False),
    "timestamp": ("string", False), "code": ("string", False),
    "action": ("string", False), "severity": ("Severity", False),
    "service_id": ("string", False), "source_node_id": ("string", False),
    "tenant_id": ("string | null", False), "actor": ("string", False),
    "actor_kind": ("ActorKind", False), "target": ("string", False),
    "category": ("string", False), "domain": ("Domain", False),
    "method": ("Method", False), "request_id": ("string", False),
    "detail": ("Record<string, unknown> | null", False),
    "pii_in_detail": ("boolean", True), "shipped_at": ("string | null", True),
    "canonical_form_id": ("string", True), "prev_hash": ("string", True),
    "hash": ("string", True), "detail_salt": ("string | null", True),
    "detail_commitment": ("string | null", True),
}
TS_META = {
    "id": ("string", False), "domain": ("Domain", False), "category": ("string", False),
    "action": ("string", False), "severity": ("Severity", False),
    "description": ("string", False), "emitter": ("string", False),
    "retention_class": ("RetentionClass", True), "high_volume": ("boolean", True),
    "pii_in_detail": ("boolean", True), "detail_passthrough_keys": ("string[]", True),
    "declared_unused": ("boolean", True),
}


def _ts_doc(text: str, where: str) -> list[str]:
    one = f"\t/** {comment_text(text, where)} */"
    if len(one.expandtabs(2)) <= 80:
        return [one]
    return ["\t/**"] + _doc(text, "\t * ", where, width=78) + ["\t */"]


def _ts_fields(spec: dict, fields: list[tuple[str, dict]], table: dict,
               key: Callable[[str], str]) -> str:
    L: list[str] = []
    for name, prop in fields:
        prop = _resolve(spec, prop)
        if prop.get("description"):
            L += _ts_doc(prop["description"], name)
        typ, optional = table[name]
        L.append(f"\t{key(name)}{'?' if optional else ''}: {typ};")
    return "\n".join(L)


def gen_ts_row(spec: dict) -> str:
    return _ts_fields(spec, _table(row_fields(spec), TS_ROW, "js Row"), TS_ROW, lambda n: n)


def gen_ts_meta(spec: dict) -> str:
    return _ts_fields(spec, _table(meta_fields(spec), TS_META, "js Meta"), TS_META, camel)


# Swift: (declaration, type, default or None).
_LET, _SET = "public let", "public internal(set) var"
SWIFT_ROW = {
    "wire_version": (_LET, "String", None), "id": (_LET, "String", None),
    "origin_id": (_LET, "String", None), "monotonic_seq": (_LET, "Int", None),
    "timestamp": (_LET, "String", None), "code": (_LET, "String", None),
    "action": (_LET, "String", None), "severity": (_LET, "String", None),
    "service_id": (_LET, "String", None), "source_node_id": (_LET, "String", None),
    "tenant_id": (_LET, "String?", None), "actor": (_LET, "String", None),
    "actor_kind": (_LET, "String", None), "target": (_LET, "String", None),
    "category": (_LET, "String", None), "domain": (_LET, "String", None),
    "method": (_LET, "String", None), "request_id": (_LET, "String", None),
    "detail": (_LET, "[String: AnyCodable]", None), "shipped_at": (_LET, "String?", None),
    "prev_hash": (_LET, "String", None), "hash": (_LET, "String", None),
    "canonical_form_id": (_SET, "String?", "nil"),
    "detail_salt": (_SET, "String?", "nil"), "detail_commitment": (_SET, "String?", "nil"),
    "pii_in_detail": (_SET, "Bool?", "nil"),
}
SWIFT_META = {
    "id": (_LET, "Code", None), "domain": (_LET, "String", None),
    "category": (_LET, "String", None), "action": (_LET, "String", None),
    "severity": (_LET, "Severity", None), "description": (_LET, "String", None),
    "emitter": (_LET, "String", None), "retention_class": (_LET, "RetentionClass", None),
    "high_volume": (_LET, "Bool", None), "pii_in_detail": (_LET, "Bool", None),
    "declared_unused": (_LET, "Bool", None),
    "detail_passthrough_keys": (_LET, "[String]", None),
}
# Swift enum case names where the wire value is not one.
SWIFT_CASES = {("retention_class", "short"): "short_", ("retention_class", "long"): "long_"}


def swift_name(name: str) -> str:
    return camel(name, "ID")


def _swift_fields(spec: dict, fields: list[tuple[str, dict]], table: dict) -> str:
    L: list[str] = []
    for name, prop in fields:
        prop = _resolve(spec, prop)
        if prop.get("description"):
            L += _doc(prop["description"], "    /// ", name)
        decl, typ, default = table[name]
        L.append(f"    {decl} {swift_name(name)}: {typ}"
                 + (f" = {default}" if default is not None else ""))
    return "\n".join(L)


def gen_swift_row(spec: dict) -> str:
    return _swift_fields(spec, _table(row_fields(spec), SWIFT_ROW, "swift AuditRow"), SWIFT_ROW)


def gen_swift_coding_keys(spec: dict) -> str:
    L: list[str] = []
    for name, _ in _table(row_fields(spec), SWIFT_ROW, "swift AuditRow.CodingKeys"):
        sw = swift_name(name)
        L.append(f"        case {sw}" + (f" = {dquote(name)}" if sw != name else ""))
    return "\n".join(L)


def gen_swift_meta(spec: dict) -> str:
    return _swift_fields(spec, _table(meta_fields(spec), SWIFT_META, "swift Meta"), SWIFT_META)


def gen_swift_enums(spec: dict) -> str:
    L: list[str] = []
    for field, type_name in [("severity", "Severity"), ("retention_class", "RetentionClass"),
                             ("actor_kind", "ActorKind"), ("method", "Method")]:
        L.append(f"public enum {type_name}: String, Codable, Sendable {{")
        for v, doc in vals(enum_def(spec, field)):
            name = SWIFT_CASES.get((field, v), camel(v))
            L.append(f"    case {name}" + (f" = {dquote(v)}" if name != v else "")
                     + (f"  // {doc}" if doc else ""))
        L.append("}")
        L.append("")
    return "\n".join(L).rstrip("\n")


# Java record components: type per field. Names are camelCase. A record is
# built by position, so the components Java had keep their places and the
# ones it lacked follow them.
JAVA_ROW = {
    "id": "String", "origin_id": "String",
    "monotonic_seq": "long", "timestamp": "Instant", "code": "String",
    "action": "String", "severity": "Severity", "service_id": "String",
    "source_node_id": "String", "tenant_id": "Optional<String>", "actor": "String",
    "actor_kind": "String", "target": "String", "category": "String",
    "domain": "String", "method": "String", "request_id": "String",
    "detail": "Map<String, Object>", "pii_in_detail": "boolean",
    "shipped_at": "Optional<Instant>", "wire_version": "String",
    "prev_hash": "String", "hash": "String",
    "canonical_form_id": "Optional<String>", "detail_salt": "Optional<String>",
    "detail_commitment": "Optional<String>",
}
JAVA_META = {
    "id": "String", "domain": "String", "category": "String", "action": "String",
    "severity": "Severity", "description": "String", "emitter": "String",
    "retention_class": "RetentionClass", "high_volume": "boolean",
    "pii_in_detail": "boolean", "declared_unused": "boolean",
    "detail_passthrough_keys": "List<String>",
}


def _java_components(spec: dict, fields: list[tuple[str, dict]], table: dict) -> str:
    L: list[str] = []
    for i, (name, prop) in enumerate(fields):
        prop = _resolve(spec, prop)
        if prop.get("description"):
            L += _doc(prop["description"], "            // ", name)
        comma = "," if i < len(fields) - 1 else ""
        L.append(f"            {table[name]} {camel(name)}{comma}")
    return "\n".join(L)


def gen_java_row(spec: dict) -> str:
    return _java_components(spec, _table(row_fields(spec), JAVA_ROW, "java Row"), JAVA_ROW)


def gen_java_meta(spec: dict) -> str:
    return _java_components(spec, _table(meta_fields(spec), JAVA_META, "java Meta"), JAVA_META)


class Adapter:
    def __init__(self, lang: str, path: pathlib.Path,
                 comment: str, generator: Callable[[dict], str],
                 source: str = "spec/row-schema.json",
                 block: str = "", indent: str = "") -> None:
        self.lang      = lang
        self.path      = path
        self.comment   = comment
        self.generator = generator
        self.source    = source
        # A file holds one block of each name; "" is the enum block.
        self.block     = block
        self.indent    = indent

    def _name(self) -> str:
        return f": {self.block}" if self.block else ""

    def find_begin(self) -> str:
        return f"{MARK_B}{self._name()} ─"

    def find_end(self) -> str:
        return f"{MARK_E}{self._name()} ─"

    def marker_begin(self) -> str:
        return (f"{self.indent}{self.comment} ── FASTEN GENERATED{self._name()}"
                f" ─ source: {self.source}"
                f" ─ run: python spec/codegen.py ──")

    def marker_end(self) -> str:
        return f"{self.indent}{self.comment} ── END FASTEN GENERATED{self._name()} {'─' * 50}"


_SWIFT = ROOT / "swift" / "Sources" / "Fasten"
_JAVA = ROOT / "java" / "src" / "main" / "java" / "sh" / "fasten" / "Fasten.java"

ADAPTERS = [
    Adapter("python", ROOT / "python" / "fasten" / "codes.py",
            "#",  gen_python),
    Adapter("go",     ROOT / "go" / "fasten.go",
            "//", gen_go),
    Adapter("js",     ROOT / "js" / "src" / "index.js",
            "//", gen_js),
    Adapter("rust",   ROOT / "rust" / "src" / "lib.rs",
            "//", gen_rust),
    Adapter("cpp",    ROOT / "cpp" / "include" / "fasten.hpp",
            "//", gen_cpp),
    Adapter("java",   ROOT / "java" / "src" / "main" / "java" / "sh" / "fasten" / "Fasten.java",
            "//", gen_java),
    Adapter("python errors", ROOT / "python" / "fasten" / "core_ffi.py",
            "#", gen_python_errors, source="fasten-core/src/error.rs"),
    Adapter("fasten-core store schema", ROOT / "fasten-core" / "src" / "store" / "schema.rs",
            "//", gen_store_schema, source="spec/store-schema.json"),
    Adapter("go Row",    ROOT / "go" / "fasten.go", "//", gen_go_row, block="Row", indent="\t"),
    Adapter("go Meta",   ROOT / "go" / "fasten.go", "//", gen_go_meta, block="Meta", indent="\t"),
    Adapter("go coreMeta", ROOT / "go" / "fasten.go", "//", gen_go_core_meta,
            block="coreMeta", indent="\t"),
    Adapter("rust Row",  ROOT / "rust" / "src" / "lib.rs", "//", gen_rust_row, block="Row", indent="    "),
    Adapter("rust Meta", ROOT / "rust" / "src" / "lib.rs", "//", gen_rust_meta, block="Meta", indent="    "),
    Adapter("cpp Row",   ROOT / "cpp" / "include" / "fasten.hpp", "//", gen_cpp_row, block="Row", indent="    "),
    Adapter("cpp Meta",  ROOT / "cpp" / "include" / "fasten.hpp", "//", gen_cpp_meta, block="Meta", indent="    "),
    Adapter("python AuditRow", ROOT / "python" / "fasten" / "attrs.py", "#", gen_python_row,
            block="AuditRow", indent="    "),
    Adapter("python Meta", ROOT / "python" / "fasten" / "codes.py", "#", gen_python_meta,
            block="Meta", indent="    "),
    Adapter("js Row", ROOT / "js" / "src" / "index.d.ts", "//", gen_ts_row, block="Row", indent="\t"),
    Adapter("js Meta", ROOT / "js" / "src" / "index.d.ts", "//", gen_ts_meta, block="Meta", indent="\t"),
    Adapter("swift enums", _SWIFT / "Codes.swift", "//", gen_swift_enums),
    Adapter("swift AuditRow", _SWIFT / "AuditRow.swift", "//", gen_swift_row,
            block="AuditRow", indent="    "),
    Adapter("swift CodingKeys", _SWIFT / "AuditRow.swift", "//", gen_swift_coding_keys,
            block="CodingKeys", indent="        "),
    Adapter("swift Meta", _SWIFT / "Codes.swift", "//", gen_swift_meta, block="Meta", indent="    "),
    Adapter("java Row", _JAVA, "//", gen_java_row, block="Row", indent="            "),
    Adapter("java Meta", _JAVA, "//", gen_java_meta, block="Meta", indent="            "),
]


def _find_marker(text: str, marker: str) -> tuple[int, int]:
    """Return (line_start, line_end_exclusive) for the line containing marker."""
    count = text.count(marker)
    if count == 0:
        return -1, -1
    if count > 1:
        raise ValueError(f"marker {marker!r} appears {count} times (expected exactly 1)")
    idx   = text.find(marker)
    start = text.rfind("\n", 0, idx) + 1
    end   = text.find("\n", idx)
    end   = end + 1 if end != -1 else len(text)
    return start, end


def process(adapter: Adapter, spec: dict, check: bool) -> bool:
    """Generate and inject. Returns True if the file was (or would be) changed."""
    if not adapter.path.exists():
        print(f"  ? {adapter.lang}: file not found — {adapter.path.relative_to(ROOT)}")
        return True

    text = adapter.path.read_text()
    b_start, b_end = _find_marker(text, adapter.find_begin())
    e_start, e_end = _find_marker(text, adapter.find_end())

    if b_start == -1 or e_start == -1:
        print(f"  ? {adapter.lang}: markers not found — add {adapter.find_begin()!r} / "
              f"{adapter.find_end()!r} to {adapter.path.name}")
        return True

    generated = adapter.generator(spec)
    new_block  = adapter.marker_begin() + "\n" + generated + "\n" + adapter.marker_end() + "\n"
    current_block = text[b_start:e_end]

    if new_block == current_block:
        print(f"  ✓ {adapter.lang}")
        return False

    if check:
        print(f"  ✗ {adapter.lang}: out of date — run: python spec/codegen.py --write")
        diff = difflib.unified_diff(
            current_block.splitlines(keepends=True),
            new_block.splitlines(keepends=True),
            fromfile=f"{adapter.lang} (current)",
            tofile=f"{adapter.lang} (generated)",
        )
        sys.stdout.writelines(diff)
        return True

    new_text = text[:b_start] + new_block + text[e_end:]
    adapter.path.write_text(new_text)
    print(f"  ✓ {adapter.lang}: updated")
    return False


# Hand-written redaction key lists, checked against the spec. Each entry:
# name, file, the line that opens the list, the line that closes it, the
# regex that finds one pattern (comments are removed first), and how to turn
# a match into the spec's form. A form the language must not use raises
# ValueError.
_RUST_STR  = re.compile(r'r"((?:[^"\\]|\\.)*)"')


def _plain(m: re.Match[str]) -> str:
    return m.group(1)




PATTERN_LISTS = [
    ("fasten-core", ROOT / "fasten-core" / "src" / "redact.rs",
     "static REDACT_PATTERNS: &[&str] = &[", "];", _RUST_STR, _plain),
]

# The hand-written replacement tokens: fasten-core's, which the Rust SDK
# re-exports and Python, Go, JS and C++ redact with, JS's exported
# REDACT_REPLACEMENT, and the defaults the Swift SDK passes to fasten-core. Each pattern must match exactly once in its file.
_SWIFT_SRC = ROOT / "swift" / "Sources" / "Fasten"
REPLACEMENTS: list[tuple[str, pathlib.Path, re.Pattern[str]]] = [
    ("fasten-core", ROOT / "fasten-core" / "src" / "redact.rs",
     re.compile(r'pub const DEFAULT_REPLACEMENT: &str = "([^"]*)";')),
    ("js", ROOT / "js" / "src" / "index.js",
     re.compile(r'export const REDACT_REPLACEMENT = "([^"]*)";')),
    ("swift Redactor", _SWIFT_SRC / "Redactor.swift",
     re.compile(r'\breplacement:\s+String\s+= "([^"]*)"')),
    ("swift Engine", _SWIFT_SRC / "Engine.swift",
     re.compile(r'\bredactReplacement:\s+String\s+= "([^"]*)"')),
]


def without_comments(lines: list[str]) -> list[str]:
    """The lines with // and /* */ comments removed, so a pattern that is
    only in a comment doesn't count. None of the key patterns contain // or
    /*."""
    out: list[str] = []
    in_block = False
    for line in lines:
        kept = ""
        rest = line
        while rest:
            if in_block:
                end = rest.find("*/")
                if end < 0:
                    rest = ""
                    break
                rest = rest[end + 2:]
                in_block = False
                continue
            starts = [i for i in (rest.find("//"), rest.find("/*")) if i >= 0]
            if not starts:
                kept += rest
                break
            cut = min(starts)
            kept += rest[:cut]
            if rest.startswith("//", cut):
                break
            rest = rest[cut + 2:]
            in_block = True
        out.append(kept)
    return out


def read_pattern_list(path: pathlib.Path, opens: str, closes: str,
                      token: re.Pattern[str],
                      convert: Callable[[re.Match[str]], str]) -> list[str]:
    lines = without_comments(path.read_text().splitlines())
    starts = [i for i, line in enumerate(lines) if line.strip() == opens.strip()]
    if len(starts) != 1:
        raise ValueError(f"expected one line {opens!r}, found {len(starts)}")
    out: list[str] = []
    for line in lines[starts[0] + 1:]:
        text = line.strip()
        if text == closes:
            return out
        out.extend(convert(m) for m in token.finditer(text))
    raise ValueError(f"no closing {closes!r} after {opens!r}")


def check_pattern_lists(spec: dict) -> int:
    """Compare the hand-written key lists and replacement tokens with the
    spec. Returns how many differ or can't be read."""
    want = redact(spec)["patterns"]
    drift = 0
    for name, path, opens, closes, token, convert in PATTERN_LISTS:
        rel = path.relative_to(ROOT)
        try:
            got = read_pattern_list(path, opens, closes, token, convert)
        except (OSError, ValueError) as exc:
            print(f"  ✗ {name} key list ({rel}): {exc}")
            drift += 1
            continue
        if got == want:
            print(f"  ✓ {name} key list")
            continue
        print(f"  ✗ {name} key list ({rel}) differs from x-fasten-redact.patterns; edit it by hand:")
        sys.stdout.writelines(difflib.unified_diff(
            [p + "\n" for p in got], [p + "\n" for p in want],
            fromfile=f"{name} (current)", tofile="spec"))
        drift += 1

    for name, path, pattern in REPLACEMENTS:
        rel = path.relative_to(ROOT)
        try:
            text = "\n".join(without_comments(path.read_text().splitlines()))
        except OSError as exc:
            print(f"  ✗ {name} replacement ({rel}): {exc}")
            drift += 1
            continue
        found = pattern.findall(text)
        if found == [redact(spec)["replacement"]]:
            print(f"  ✓ {name} replacement")
        else:
            print(f"  ✗ {name} replacement ({rel}) is {found}, "
                  f"x-fasten-redact.replacement is {redact(spec)['replacement']!r}; edit it by hand")
            drift += 1
    return drift


# Hand-written copies of the error codes, checked against FastenErrorCode.
# Each entry: name, file, the line that opens the block (None for the whole
# file), the line that closes it, the regex for one code, how to turn its name
# into the C name, and whether every code must be there (the C header) or
# only the ones the copy names.
# Anchored at the end, so "= 5 + 1" or "= 0x42" is not read as its leading
# digits: such a line falls to the loose pattern and fails as unreadable.
_C_ENUM   = re.compile(r"^\s*(FASTEN_(?:OK|ERR_\w+))\s*=\s*(\d+)\s*,?\s*$")
_C_DEFINE = re.compile(r"^\s*#define\s+(FASTEN_ERR_\w+)\s+(\d+)\s*$")
_JS_KEY   = re.compile(r"^\s*([A-Z_]+):\s*(\d+),")
_CPP_KERR = re.compile(r"^\s*(?:static\s+)?constexpr\s+int32_t\s+kErr(\w+)\s*=\s*(\d+)\s*;\s*$")
_CPP_KERR_BRACE = re.compile(
    r"^\s*(?:static\s+)?constexpr\s+int32_t\s+kErr(\w+)\s*\{\s*(\d+)\s*\}\s*;\s*$")
# Anything that looks like a definition of a code. A line these match and the
# strict patterns above don't is an error, not something to skip.
_C_LOOSE   = re.compile(r"^\s*(?:#define\s+)?FASTEN_(?:OK|ERR_\w+)\b\s*(?:=|\S)")
# "=" or "{" after the name defines it; "==" compares it.
_CPP_LOOSE = re.compile(r"\bkErr\w+\s*(?:=(?!=)|\{)")


def _c_name(n: str) -> str:
    return n


def _js_name(n: str) -> str:
    return "FASTEN_ERR_" + n


def _cpp_name(n: str) -> str:
    return "FASTEN_ERR_" + snake_upper(n)


_HEADER = ROOT / "fasten-core" / "include" / "fasten_core.h"
# The loose pattern for a whole-file copy; in a delimited block every
# non-blank line must be an entry.
ERROR_CODE_COPIES = [
    ("C header", _HEADER, None, None, (_C_ENUM, _C_DEFINE), _C_LOOSE, _c_name, True),
    ("js index", ROOT / "js" / "src" / "index.js",
     "export const CATALOG_ERR = Object.freeze({", "});", (_JS_KEY,), None, _js_name, False),
    ("cpp", ROOT / "cpp" / "include" / "fasten.hpp", None, None, (_CPP_KERR, _CPP_KERR_BRACE),
     _CPP_LOOSE,
     _cpp_name, False),
]


def read_error_copy(path: pathlib.Path, opens: str | None, closes: str | None,
                    tokens: tuple[re.Pattern[str], ...], loose: re.Pattern[str] | None,
                    to_c: Callable[[str], str]) -> dict[str, int]:
    """The codes a copy defines, comments removed. A line that looks like a
    definition but can't be read, or a name defined twice, is an error: a
    copy must not pass because part of it was skipped."""
    lines = without_comments(path.read_text().splitlines())
    if opens is not None:
        starts = [i for i, line in enumerate(lines) if line.strip() == opens]
        if len(starts) != 1:
            raise ValueError(f"expected one line {opens!r}, found {len(starts)}")
        body: list[str] = []
        for line in lines[starts[0] + 1:]:
            if line.strip() == closes:
                break
            body.append(line)
        else:
            raise ValueError(f"no closing {closes!r} after {opens!r}")
        lines = body
    found: dict[str, int] = {}
    for line in lines:
        match = next((m for m in (t.search(line) for t in tokens) if m), None)
        if match is None:
            if (loose is None and line.strip()) or (loose is not None and loose.search(line)):
                raise ValueError(f"can't read {line.strip()!r}")
            continue
        name = to_c(match.group(1))
        if name in found:
            raise ValueError(f"{name} is defined more than once")
        found[name] = int(match.group(2))
    return found


_PY_ERROR_NAME = re.compile(r"^(?:OK|ERR_[A-Z_]+|_CATALOG_CODES)$")


def python_hand_copies() -> list[str]:
    """Lines in core_ffi.py outside the generated block that bind an error
    constant, which would replace the generated value: any assignment
    (plain, annotated, augmented or :=) or import of the name. Raises
    SyntaxError when the file does not parse."""
    path = ROOT / "python" / "fasten" / "core_ffi.py"
    text = path.read_text()
    b_start, _ = _find_marker(text, MARK_B)
    e_start, _ = _find_marker(text, MARK_E)
    if b_start >= 0 and e_start >= 0:
        # Line numbers of the two marker lines, as ast counts them.
        first, last = text.count("\n", 0, b_start) + 1, text.count("\n", 0, e_start) + 1
    else:
        first, last = 0, -1
    lines = text.splitlines()
    found: list[str] = []
    for node in ast.walk(ast.parse(text, str(path))):
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            targets = [node.target]
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.asname or a.name.split(".")[0] for a in node.names]
            if any(_PY_ERROR_NAME.match(n) for n in names) and not first <= node.lineno <= last:
                found.append(lines[node.lineno - 1].strip())
            continue
        else:
            continue
        bound = [n.id for t in targets for n in ast.walk(t) if isinstance(n, ast.Name)]
        if any(_PY_ERROR_NAME.match(n) for n in bound) and not first <= node.lineno <= last:
            found.append(lines[node.lineno - 1].strip())
    return list(dict.fromkeys(found))


def check_error_codes() -> int:
    """Compare the hand-written error code copies with FastenErrorCode.
    Returns how many differ or can't be read."""
    try:
        want = {"FASTEN_" + snake_upper(n): v for n, v in read_error_codes().items()}
    except (OSError, ValueError) as exc:
        print(f"  ✗ error codes ({ERROR_RS.relative_to(ROOT)}): {exc}")
        return 1
    drift = 0
    try:
        hand = python_hand_copies()
    except SyntaxError as exc:
        print(f"  ✗ python error codes: core_ffi.py does not parse: {exc}")
        hand, drift = [], 1
    for line in hand:
        print(f"  ✗ python error codes: {line!r} is assigned outside the generated block")
        drift += 1
    for name, path, opens, closes, tokens, loose, to_c, complete in ERROR_CODE_COPIES:
        rel = path.relative_to(ROOT)
        try:
            got = read_error_copy(path, opens, closes, tokens, loose, to_c)
        except (OSError, ValueError) as exc:
            print(f"  ✗ {name} error codes ({rel}): {exc}")
            drift += 1
            continue
        wrong = {k: v for k, v in got.items() if want.get(k) != v}
        missing = sorted(set(want) - set(got)) if complete else []
        if not got or wrong or missing:
            print(f"  ✗ {name} error codes ({rel}) differ from FastenErrorCode; edit them by hand:"
                  f" wrong {wrong or 'none'}, missing {missing or 'none'}"
                  + ("" if got else ", none found"))
            drift += 1
        else:
            print(f"  ✓ {name} error codes")
    return drift


# fasten-core implements redaction, the catalog rules and the audit queue
# for every SDK. logic_findings() lists the places in an SDK's own
# source that still carry that logic: test_codegen.py fails on any not in
# its allowlist, or past the count an entry lists. Comments, docstrings, generated blocks and tests are left
# out, so a doc comment or a test fixture never counts.
SDK_SOURCES: list[tuple[str, str, Callable[[pathlib.Path], bool]]] = [
    ("python/fasten", "py", lambda p: True),
    # fastenctx is the cgo-free request-id package; it holds no core logic.
    ("go", "go", lambda p: not p.name.endswith("_test.go")
     and p.parts[0] not in ("examples", "fastenctx")),
    ("js/src", "js", lambda p: p.suffix == ".js"),
    ("js/native/src", "rs", lambda p: True),
    ("swift/Sources", "swift", lambda p: True),
    ("cpp/include", "hpp", lambda p: True),
    ("rust/src", "rs", lambda p: not re.search(r"(_tests|test_support)\.rs$", p.name)),
]

_FASTEN_ENV = r"FASTEN_(?:MAX_DETAIL_BYTES|RING_MAX_BYTES|REDACT_\w+)"
_ENV_READ = (r"(?:os\.environ(?:\.get)?|os\.getenv|os\.Getenv|os\.LookupEnv|"
             r"process\.env|ProcessInfo\.processInfo\.environment|std::getenv|getenv|"
             r"env::var(?:_os)?|env_or)")
# A copied regex's own `\b` leaves a letter right before the shape it guards.
_RE_WB = r"(?<=\\b)"
_CLASS = r"""[\w.:"'(]*?\b(?i:short|medium|long)\b"""
_FIELD = r"(?:retention_class|retentionClass)"

# (rule, regex). The named group `lit`, or the whole match, is what a finding
# and an allowlist entry name.
LOGIC_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("redaction marker", re.compile(r"(?<!\w)(?P<lit>_redact_failed|_truncated\w*)(?!\w)|(?P<u><unredactable>)")),
    # Value shapes from fasten-core's VALUE_SPECS, key patterns and card and
    # header checks (redact.rs), as a copy of them would be written.
    ("redaction replacement", re.compile(
        r"(?P<lit>\*\*\*(?:JWT|PRIVATE_KEY|AWS_KEY|GH_TOKEN|STRIPE_KEY|OPENAI_KEY|SLACK_TOKEN"
        r"|URL_CREDENTIALS)\*\*\*)")),
    ("redaction value shape", re.compile(
        r"(?P<lit>eyJ|-----BEGIN|PRIVATE KEY-----|(?:(?<![A-Za-z])|" + _RE_WB + r")(?:AKIA|ASIA)(?![a-z])"
        r"|(?:(?<!\w)|" + _RE_WB + r")gh[pousr]_|\(\?:ghp\||github_pat_|sk_live_"
        r"|(?:(?<![\w-])|" + _RE_WB + r")sk-(?:proj-|\(|\[)"
        r"|xox(?:\[|[abposr]-)|://\[\^)")),
    ("redaction key pattern", re.compile(r"(?P<lit>\w*\[_-\]\??\w*)")),
    ("redaction card check", re.compile(r"(?i)(?P<lit>\w*luhn\w*|card_?prefix\w*)")),
    ("redaction auth header", re.compile(r"(?P<lit>(?:Bearer|Basic)(?:\[ \\t\]|\\s|\[\\s))")),
    ("redaction env read", re.compile(_ENV_READ + r"""\W{0,6}(?P<lit>""" + _FASTEN_ENV + ")")),
    ("envelope key list", re.compile(r"""(?:(["'`])\w+\1\s*,\s*){3,}(["'`])\w+\2""")),
    ("catalog retention force", re.compile(r"(?P<lit>forced to)")),
    ("catalog code regex", re.compile(r"(?P<lit>\[A-Z\]\[A-Z0-9_\]|\[A-Z0-9_\][*+])")),
    ("catalog duplicate code", re.compile(r"(?P<lit>duplicate code)")),
    # A default the SDK fills in: a typed parameter or field default, an
    # assignment, or a fallback when the class is missing. Not a code that
    # names its own class (`retention_class=...`, `retention_class: X,`).
    ("catalog retention default", re.compile(
        r"(?P<lit>" + _FIELD + r"(?:\s*:\s*\w[\w.:<>]*\s*=|\s+=\s+|\s*\{|"
        r"""["'\]]?\s*(?:,|\?\?|\bor\b|\|\||\.unwrap_or\w*\())\s*""" + _CLASS + ")")),
    ("queue event", re.compile(r"(?P<lit>audit_(?:drain|queue|sync)_\w+)")),
    ("queue sqlstate class", re.compile(r"""(?P<lit>(["'])(?:22|23|54)\2)""")),
    ("queue attempt count", re.compile(
        r"(?P<lit>\battempts?\w*\s*(?:\+=|\+\+|=\s*\w*attempts?\w*\s*\+\s*1)|\+\+\s*\w*attempts?\b)")),
    ("queue backoff", re.compile(
        r"(?i)(?P<lit>(?:retry_?initial\w*|backoff\w*)\s*(?:\*=?|<<)|(?:\*|<<)\s*(?:retry_?initial|backoff)\w*"
        r"|2(?:\.0)?\s*\*\*\s*\w*attempt|pow\(\s*2)")),
]

# fasten-core's SYS_ENVELOPE and API_ENVELOPE (redact.rs). A key list is an
# envelope copy when it holds "timestamp", a key only an envelope has, and
# four or more keys of one envelope.
_SYS_ENVELOPE = {"timestamp", "level", "event", "service_id", "node_id", "request_id", "logger"}
_API_ENVELOPE = {"timestamp", "method", "path", "status", "duration_ms", "request_id"}


def _envelope_copy(text: str) -> bool:
    keys = set(re.findall(r"""["'`](\w+)["'`]""", text))
    return "timestamp" in keys and bool(keys & {"logger", "node_id", "duration_ms"}) and (
        len(keys & _SYS_ENVELOPE) >= 4 or len(keys & _API_ENVELOPE) >= 4)


# Comment and string syntax per language. Strings are kept, comments become
# spaces so line numbers hold.
_LEX = {
    "go":    {"quotes": "\"'`", "raw": "`", "nest": False},
    "js":    {"quotes": "\"'`", "raw": "", "nest": False},
    "rs":    {"quotes": "\"", "raw": "", "nest": True},
    "swift": {"quotes": "\"", "raw": "", "nest": True},
    "hpp":   {"quotes": "\"'", "raw": "", "nest": False},
}
_RS_CHAR = re.compile(r"'(?:\\(?:u\{[0-9a-fA-F]+\}|x[0-9a-fA-F]{2}|.)|[^\\'\n])'")
_RS_RAW = re.compile(r'b?r(#*)"')
_CPP_RAW = re.compile(r'R"([^(\s]{0,16})\(')


def _blank(s: str) -> str:
    return re.sub(r"[^\n]", " ", s)


def strip_c_like(text: str, lang: str) -> tuple[str, str]:
    """(text without comments, the same with string contents blanked too)."""
    cfg = _LEX[lang]
    code: list[str] = []
    masked: list[str] = []
    i, n = 0, len(text)

    def emit(s: str, mask: bool) -> None:
        code.append(s)
        masked.append(_blank(s) if mask else s)

    while i < n:
        c = text[i]
        two = text[i:i + 2]
        if two == "//":
            j = text.find("\n", i)
            j = n if j < 0 else j
            emit(_blank(text[i:j]), False)
            i = j
            continue
        if two == "/*":
            depth, j = 1, i + 2
            while j < n and depth:
                if cfg["nest"] and text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            emit(_blank(text[i:j]), False)
            i = j
            continue
        start_word = i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")
        m = _RS_RAW.match(text, i) if lang == "rs" and start_word else None
        if m:
            end = text.find('"' + m.group(1), m.end())
            j = n if end < 0 else end + 1 + len(m.group(1))
            emit(text[i:m.end()], False)
            emit(text[m.end():j], True)
            i = j
            continue
        m = _CPP_RAW.match(text, i) if lang == "hpp" and start_word else None
        if m:
            end = text.find(")" + m.group(1) + '"', m.end())
            j = n if end < 0 else end + 2 + len(m.group(1))
            emit(text[i:m.end()], False)
            emit(text[m.end():j], True)
            i = j
            continue
        if lang == "swift" and text.startswith('"""', i):
            end = text.find('"""', i + 3)
            j = n if end < 0 else end + 3
            emit(text[i:i + 3], False)
            emit(text[i + 3:j], True)
            i = j
            continue
        if lang == "rs" and c == "'":
            m = _RS_CHAR.match(text, i)
            j = m.end() if m else i + 1
            emit(text[i:j], False)
            i = j
            continue
        if c in cfg["quotes"]:
            j = i + 1
            while j < n and text[j] != c:
                if text[j] == "\\" and c not in cfg["raw"]:
                    j += 1
                elif text[j] == "\n" and c not in "`":
                    break
                j += 1
            j = min(j + 1, n)
            emit(c, False)
            emit(text[i + 1:j - 1], True)
            emit(text[j - 1:j] if j - 1 > i else "", False)
            i = j
            continue
        emit(c, False)
        i += 1
    return "".join(code), "".join(masked)


def _strip_rust_tests(code: str, masked: str) -> str:
    """Blank each #[cfg(test)] item (a test module, fn or use)."""
    out = code
    for m in re.finditer(r"#\[cfg\(test\)\]", masked):
        j = m.end()
        while j < len(masked) and masked[j] not in "{;":
            j += 1
        if j < len(masked) and masked[j] == "{":
            depth = 0
            while j < len(masked):
                if masked[j] == "{":
                    depth += 1
                elif masked[j] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
        out = out[:m.start()] + _blank(out[m.start():j + 1]) + out[j + 1:]
    return out


def strip_python(text: str) -> str:
    """The source without comments and docstrings."""
    spans: list[tuple[tuple[int, int], tuple[int, int]]] = []
    toks = [t for t in tokenize.generate_tokens(io.StringIO(text).readline)
            if t.type not in (tokenize.NL,)]
    prev = None
    for k, t in enumerate(toks):
        if t.type == tokenize.COMMENT:
            spans.append((t.start, t.end))
            continue
        if t.type == tokenize.STRING:
            nxt = next((u for u in toks[k + 1:] if u.type != tokenize.COMMENT), None)
            if (prev is None or prev.type in (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT)) \
                    and (nxt is None or nxt.type in (tokenize.NEWLINE, tokenize.ENDMARKER)):
                spans.append((t.start, t.end))
        prev = t
    lines = text.splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))
    out = text
    for (sr, sc), (er, ec) in spans:
        a, b = offsets[sr - 1] + sc, offsets[er - 1] + ec
        out = out[:a] + _blank(out[a:b]) + out[b:]
    return out


def _strip_generated(text: str) -> str:
    out: list[str] = []
    inside = False
    for line in text.splitlines(keepends=True):
        if MARK_B in line:
            inside = True
        out.append(_blank(line) if inside else line)
        if MARK_E in line:
            inside = False
    return "".join(out)


def strip_source(text: str, lang: str) -> str:
    """The code of an SDK source file, as the logic rules see it."""
    text = _strip_generated(text)
    if lang == "py":
        return strip_python(text)
    code, masked = strip_c_like(text, lang)
    return _strip_rust_tests(code, masked) if lang == "rs" else code


def logic_findings(root: pathlib.Path | None = None) -> list[tuple[str, int, str, str]]:
    """(file, line, rule, literal) for each match of LOGIC_RULES in the SDK
    sources under root."""
    root = root or ROOT
    found: list[tuple[str, int, str, str]] = []
    for base, lang, keep in SDK_SOURCES:
        top = root / base
        for path in sorted(top.rglob(f"*.{lang}")) if top.is_dir() else []:
            if not keep(path.relative_to(top)):
                continue
            code = strip_source(path.read_text(), lang)
            rel = path.relative_to(root).as_posix()
            for rule, rx in LOGIC_RULES:
                for m in rx.finditer(code):
                    if rule == "envelope key list" and not _envelope_copy(m.group(0)):
                        continue
                    lit = " ".join((m.groupdict().get("lit") or m.groupdict().get("u")
                                    or m.group(0)).split())
                    found.append((rel, code.count("\n", 0, m.start()) + 1, rule, lit))
    return found


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true",
                       help="update all adapter files in place")
    group.add_argument("--check", action="store_true",
                       help="exit 1 if any adapter is out of date (CI gate)")
    args = parser.parse_args()

    spec  = load_spec()
    drift = 0
    for adapter in ADAPTERS:
        try:
            if process(adapter, spec, check=args.check):
                drift += 1
        except Exception as exc:
            print(f"  ✗ {adapter.lang}: {exc}")
            drift += 1

    lists = check_pattern_lists(spec)
    codes = check_error_codes()

    print()
    if lists:
        print(f"{lists} hand-written key list(s) differ from the spec; edit them by hand.")
    if codes:
        print(f"{codes} hand-written error code copy(ies) differ from FastenErrorCode; "
              "edit them by hand.")
    if lists or codes:
        sys.exit(1)
    if drift == 0:
        print("All adapters up to date.")
    elif args.check:
        print(f"{drift} adapter(s) out of date.")
        sys.exit(1)
    else:
        print(f"{drift} adapter(s) updated.")


if __name__ == "__main__":
    main()
