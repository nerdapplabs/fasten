"""The row hash forms as the Python SDK computed them before sealing and
verification moved into libfasten_core.

Tests use these as an independent oracle: a row hashed here is one an
earlier Python release wrote. Core must verify it, and must seal a form "2"
row to the same hash. Not part of the SDK, and it imports nothing from it.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Callable

def _canonical_json(d: Any) -> bytes:
    """Canonical JSON for hash chain: sorted keys, no whitespace, None->null."""
    return json.dumps(d, sort_keys=True, separators=(',', ':'), default=str).encode()


# Matched left to right, so an escaped backslash (\\) is taken whole and the
# text \u007f, which JSON writes as \\u007f, is left as it is.
_BACKSLASH_OR_DEL_ESCAPE = re.compile(r"\\\\|\\u007f")


def _canonical_json_raw_del(d: Any) -> bytes:
    """``_canonical_json`` with DEL (0x7f) left raw, as the Go SDK wrote it
    before it escaped DEL as ``\\u007f``. Core accepts this encoding when it
    verifies; tests seal with it to build such rows."""
    s = json.dumps(d, sort_keys=True, separators=(',', ':'), default=str)
    return _BACKSLASH_OR_DEL_ESCAPE.sub(
        lambda m: "\x7f" if m.group() == "\\u007f" else m.group(), s).encode()


_Canon = Callable[[Any], bytes]


def _has_del(row_dict: dict[str, Any]) -> bool:
    """Whether any string the row hashes holds DEL."""
    return "\x7f" in json.dumps(row_dict, default=str, ensure_ascii=False)


# detail_salt and detail_commitment belong to form "2" and are not hashed
# by form "1". No form hashes pii_in_detail.
_FORM_1_EXCLUDED = frozenset({"hash", "detail_salt", "detail_commitment", "pii_in_detail"})

# Form "2" commits to detail instead of hashing it, so `detail` and its salt
# leave the hashed set and `detail_commitment` enters it.
_FORM_2_EXCLUDED = frozenset({"hash", "detail", "detail_salt", "pii_in_detail"})


def _form_1(row_dict: dict[str, Any]) -> dict[str, Any]:
    """A row without canonical_form_id is form "1", and hashes it as "1"."""
    return {"canonical_form_id": "1", **row_dict}


def detail_commitment(salt: str, detail: Any) -> str:
    """sha256(salt + canonical JSON of detail) (spec 1.4).

    Without the salt a short value such as an email address could be
    recovered by guessing, so redaction clears the salt along with detail.
    """
    return _detail_commitment(salt, detail, _canonical_json)


def _detail_commitment(salt: str, detail: Any, canon: _Canon) -> str:
    return hashlib.sha256(salt.encode() + canon(detail)).hexdigest()


_TS_HASHED_FIELDS = ("timestamp",)


def _hashed_fields(row_dict: dict[str, Any], excluded: frozenset[str]) -> dict[str, Any]:
    """Row fields hashed by one form. ``shipped_at`` is hashed as null:
    ``mark_shipped`` sets it after sealing (spec §1.1)."""
    d = {k: v for k, v in row_dict.items() if k not in excluded}
    if "shipped_at" in d:
        d["shipped_at"] = None
    return d


def _hashed_ts(value: Any) -> Any:
    """Convert a wire timestamp (``Z``, always six-digit microseconds, spec
    4.3) to the form "1" hashed form (``datetime.isoformat()``, spec 1.2):
    ``+00:00``, with microseconds only when nonzero. Go's pyISOFormat does
    the same."""
    if not isinstance(value, str) or not value.endswith("Z"):
        return value
    body = value[:-1]
    if body.endswith(".000000"):
        body = body[: -len(".000000")]
    return body + "+00:00"


def _to_hashed_form(d: dict[str, Any]) -> dict[str, Any]:
    out = dict(d)
    for k in _TS_HASHED_FIELDS:
        if k in out:
            out[k] = _hashed_ts(out[k])
    return out


def _row_hash_form_1(row_dict: dict[str, Any], canon: _Canon = _canonical_json) -> str:
    """Form "1": hash of the row with timestamps in isoformat form."""
    d = _hashed_fields(_form_1(row_dict), _FORM_1_EXCLUDED)
    return hashlib.sha256(canon(_to_hashed_form(d))).hexdigest()


def _row_hash_form_1_legacy_z(row_dict: dict[str, Any], canon: _Canon = _canonical_json) -> str:
    """Form "1" as Python first sealed it, before the §1.2 conformance fix:
    the wire timestamp verbatim (always ``Z``) where the spec and Go use
    ``+00:00``. Core accepts it for form "1" rows only, so a row an
    early release wrote is not reported as tampered."""
    d = _hashed_fields(_form_1(row_dict), _FORM_1_EXCLUDED)
    return hashlib.sha256(canon(d)).hexdigest()


def _row_hash_form_2(row_dict: dict[str, Any], canon: _Canon = _canonical_json) -> str:
    """Form "2" (spec 1.4): ``detail_commitment`` is hashed instead of
    ``detail``, so detail can be cleared without changing the hash."""
    # Timestamps are hashed as written on the wire; no _to_hashed_form.
    d = _hashed_fields(row_dict, _FORM_2_EXCLUDED)
    return hashlib.sha256(canon(d)).hexdigest()


def _row_hashes_over_shipped_at(
    form_id: str, row_dict: dict[str, Any], canon: _Canon = _canonical_json,
) -> list[str]:
    """Hashes of a row sealed with ``shipped_at`` already set, as every form
    hashed it before §1.1 nulled it: the stored value, rendered like the
    timestamp next to it. Emit never sealed such rows; a caller passing
    ``shipped_at`` to ``seal()`` or ``allocate_and_insert_originated`` did.
    Core accepts these only when the row has a ``shipped_at``.
    """
    if form_id == "1":
        d = {k: v for k, v in _form_1(row_dict).items() if k not in _FORM_1_EXCLUDED}
        hashed = _to_hashed_form(d)
        hashed["shipped_at"] = _hashed_ts(d["shipped_at"])
        # The second is the legacy-"Z" spelling, both fields verbatim.
        return [hashlib.sha256(canon(x)).hexdigest() for x in (hashed, d)]
    if form_id == "2":
        d = {k: v for k, v in row_dict.items() if k not in _FORM_2_EXCLUDED}
        return [hashlib.sha256(canon(d)).hexdigest()]
    return []


_HASH_FN_BY_FORM: dict[str, Callable[[dict[str, Any], _Canon], str]] = {
    "1": _row_hash_form_1,
    "2": _row_hash_form_2,
}


def _row_hash(row_dict: dict[str, Any]) -> str:
    """Hash a row dict with its canonical_form_id's function, form "1" if it
    has none. Raises KeyError on an unknown id."""
    form_id = str(row_dict.get("canonical_form_id") or "1")
    return _HASH_FN_BY_FORM[form_id](row_dict, _canonical_json)

