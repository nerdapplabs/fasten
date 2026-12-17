"""Row sealing and chain verification, done by libfasten_core.

Sealing is not public: the engine hands a store's
``allocate_and_insert_originated`` a ``seal`` callable bound to the row it
stores, so no caller can mint a hash over content of its choosing.

The hash forms, the older encodings verification accepts and the chain rules
are in spec/chain-replication.md and ``fasten_core.h``. This module hands
rows to core and reads back what it returns, so every SDK seals and verifies
with the same code.

Rows cross as ``json.dumps(row.to_dict(), default=str)``, which renders each
value as Python always rendered it for hashing; core hashes each number token
and string as written. Core never hashes ``pii_in_detail``.
"""
from __future__ import annotations

import dataclasses
import json
from typing import TYPE_CHECKING, Any, Callable, Optional, Sequence, TypeVar

from . import core_ffi

if TYPE_CHECKING:
    from .attrs import AuditRow
    from .checkpoints import Checkpoint

# Form core stamps on a sealed row. Form "2" commits to detail rather than
# hashing it, so detail can be destroyed for retention without changing the
# row hash (spec 1.4). Form "1" rows still verify.
CURRENT_CANONICAL_FORM_ID = "2"

_CHAIN_FIELDS = ("canonical_form_id", "prev_hash", "hash", "detail_salt", "detail_commitment")


def _seal(prev_hash: str, row: "AuditRow") -> "AuditRow":
    """Return a copy of ``row`` with the current canonical_form_id,
    ``prev_hash``, a detail salt and commitment, and its ``hash`` set.

    ``prev_hash`` is the node's last sealed hash, or "genesis" for its first
    row. A ``detail_salt`` the row already has is kept, so a row seals again
    to the same hash; without one, core draws a new salt. Raises
    ChainInputError, a ValueError, for a row core cannot seal as it is: an
    empty ``prev_hash``, a salt that is not 64 lowercase hex digits, a field
    of the wrong type, or ``detail`` nested past the limit.
    """
    text = json.dumps(row.to_dict(), default=str)
    sealed = json.loads(_call(core_ffi.chain_seal, f"cannot seal row {row.id!r}", prev_hash, text))
    return dataclasses.replace(row, **{k: sealed.get(k) for k in _CHAIN_FIELDS})


class ChainInputError(ValueError):
    """Core refused a row or checkpoint as it is: a field of the wrong type,
    a negative seq, a malformed salt, an empty prev_hash or nesting past the
    limit. Sending it again cannot succeed."""


_T = TypeVar("_T")


def _call(fn: Callable[..., _T], what: str, *args: Any) -> _T:
    """``fn(*args)``, with input core refuses raised as ChainInputError."""
    try:
        return fn(*args)
    except RuntimeError as e:
        if getattr(e, "rc", None) == core_ffi.ERR_BAD_JSON:
            raise ChainInputError(f"{what}: {e}") from None
        raise


def redact(row: "AuditRow") -> "AuditRow":
    """Return a copy with ``detail`` and ``detail_salt`` cleared (spec 7.1).
    The hash is unchanged, so the chain still verifies.

    Unsealed rows (empty ``hash``) are redacted too, since no hash covers
    their detail. Raises ValueError for a sealed form "1" row, whose hash
    covers ``detail``.
    """
    if str(row.canonical_form_id) != "2" and row.hash:
        raise ValueError(
            f"row {row.id!r} is canonical form {row.canonical_form_id!r}; only "
            'form "2" and unsealed rows can be redacted without re-sealing the '
            "chain suffix (spec §7.1). This row predates committed detail."
        )
    return dataclasses.replace(row, detail=None, detail_salt=None)


@dataclasses.dataclass
class ChainVerifyResult:
    """Result of verify_chain().

    A node with rows but no sealed row is a break at its lowest seq, unless
    the verify is partial: ok with ``sealed_rows == 0`` then means nothing
    was checked.
    """
    ok: bool
    total_rows: int
    first_break_at: Optional[int]   # monotonic_seq of first tampered row
    reason: Optional[str]
    # Rows with a hash, counted once per node and id, including any after
    # the first break.
    sealed_rows: int = 0
    # source_node_id of the chain that breaks at first_break_at.
    first_break_node: Optional[str] = None


# Rows per page when a node is fed to core a page at a time.
_PAGE_ROWS = 1000


def _verify_node(name: Any, rows: "list[AuditRow]", cps_text: Optional[str],
                 partial: bool) -> dict[str, Any]:
    """One node's verify result. Fed to core a page at a time, so neither side
    holds the node as one JSON text; a node with two rows under one id goes
    in one call instead, since a page holds one copy per id."""
    ids = [r.id for r in rows]
    if not isinstance(name, str) or len(set(ids)) != len(ids):
        text = "[" + ",".join(json.dumps(r.to_dict(), default=str) for r in rows) + "]"
        result: dict[str, Any] = json.loads(
            _call(core_ffi.chain_verify, "cannot verify", text, cps_text, partial))
        return result
    # By seq only: core sorts each page by (seq, id), and a page never splits a seq.
    ordered = sorted(rows, key=lambda r: r.monotonic_seq if isinstance(r.monotonic_seq, int) else 0)
    with _call(core_ffi.ChainVerifier, "cannot verify", name, cps_text, partial) as v:
        page: list[AuditRow] = []
        for i, row in enumerate(ordered):
            page.append(row)
            nxt = ordered[i + 1] if i + 1 < len(ordered) else None
            # A page never ends inside a seq.
            if len(page) >= _PAGE_ROWS and (nxt is None or nxt.monotonic_seq != row.monotonic_seq):
                _call(_feed, "cannot verify", v, page)
                page = []
        if page:
            _call(_feed, "cannot verify", v, page)
        result = json.loads(_call(v.finish, "cannot verify"))
    return result


def _feed(v: "core_ffi.ChainVerifier", page: "list[AuditRow]") -> str:
    v.feed("[" + ",".join(json.dumps(r.to_dict(), default=str) for r in page) + "]")
    return ""


def verify_chain(
    rows: "Sequence[AuditRow]", checkpoints: "Sequence[Checkpoint] | None" = None,
    *, partial: bool = False,
) -> ChainVerifyResult:
    """Verify ``rows`` as one hash chain per ``source_node_id``.

    Detects field tampering, row insertion, deletion and reorder, a detail
    that no longer matches its commitment, two sealed copies of a row that
    differ, and an unknown ``canonical_form_id``. With several nodes,
    ``first_break_at`` is the lowest seq at which any of them breaks.

    Tail truncation and a full re-seal from genesis are detected only against
    ``checkpoints`` published earlier outside the store (spec §9). Each
    checkpoint within a node's rows must match the row at its seq. By default
    ``rows`` are the whole chain: every checkpointed node must have rows, and
    no checkpoint may fall outside them. For a page, one node or a sample,
    pass ``partial=True``: a checkpoint outside the rows is then skipped, so
    only a whole-chain verify detects a cut-off tail. Under retention, pass
    only the checkpoints taken since the latest purge (``checkpoints_since``).

    A row with no ``hash`` below its node's first sealed seq is not covered by
    the chain; one at or above it is a break. A node with rows but no sealed
    row is a break at its lowest seq, unless ``partial`` is set, since a page
    may sit below the node's first sealed row. A row or checkpoint core
    cannot read, such as a negative seq, raises ChainInputError.
    """
    # One node at a time, each row rendered as it is reached, so memory holds
    # one node's text rather than the whole list as dicts and JSON. Chains are
    # per node, so this is the same verify. When several nodes break at the
    # lowest seq, core is asked again over just those nodes, rows in their
    # input order, so the node and reason are the ones it ranks first.
    by_node: dict[str, list[AuditRow]] = {}
    for row in rows:
        by_node.setdefault(row.source_node_id, []).append(row)
    cps_by_node: dict[str, list[Checkpoint]] = {}
    for cp in checkpoints or ():
        cps_by_node.setdefault(cp.source_node_id, []).append(cp)
    ok, total, sealed = True, 0, 0
    first: Optional[tuple[int, Optional[str], Optional[str]]] = None
    tied: list[str] = []
    for name in sorted(by_node.keys() | cps_by_node.keys(), key=str):
        node_rows = by_node.get(name, [])
        cps = cps_by_node.get(name)
        cps_text = json.dumps([cp.to_dict() for cp in cps]) if cps else None
        r = _verify_node(name, node_rows, cps_text, partial)
        ok = ok and r["ok"]
        total += r["total_rows"]
        sealed += r["sealed_rows"]
        at = r["first_break_at"]
        if at is not None and (first is None or at < first[0]):
            first = (at, r["first_break_node"], r["reason"])
            tied = [name]
        elif at is not None and first is not None and at == first[0]:
            tied.append(name)
    if len(tied) > 1:
        names = set(tied)
        rows_text = "[" + ",".join(json.dumps(r.to_dict(), default=str)
                                   for r in rows if r.source_node_id in names) + "]"
        cps = [cp for cp in checkpoints or () if cp.source_node_id in names]
        cps_text = json.dumps([cp.to_dict() for cp in cps]) if cps else None
        r = json.loads(_call(core_ffi.chain_verify, "cannot verify", rows_text, cps_text, partial))
        first = (r["first_break_at"], r["first_break_node"], r["reason"])
    return ChainVerifyResult(
        ok=ok, total_rows=total, first_break_at=first[0] if first else None,
        reason=first[2] if first else None, sealed_rows=sealed,
        first_break_node=first[1] if first else None,
    )
