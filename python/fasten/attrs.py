"""The audit row type and its anchors (who, what, when, where, whom, how,
and the correlating request_id)."""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional


class Anchor(str, Enum):
    """Audit anchors and the row fields that carry them."""

    WHO         = "who"          # actor, actor_kind
    WHAT        = "what"         # code, action
    WHEN        = "when"         # timestamp, monotonic_seq
    WHERE       = "where"        # source_node_id, service_id, tenant_id
    WHOM        = "whom"         # target, category, domain
    HOW         = "how"          # method
    CORRELATION = "correlation"  # request_id

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True)
class AuditRow:
    """An audit row, as written by emit() and returned by every
    AuditRepository. Construction fails without code, request_id,
    service_id and source_node_id."""

    # ordering / identity
    id: str            # "evt-" and 20 hex digits
    origin_id: str     # origin service row id; dedup key when rows replicate upstream
    monotonic_seq: int # per-node counter; resolves same-ms ties

    # WHEN
    timestamp: datetime  # UTC, microsecond precision

    # WHAT
    code: str      # SCREAMING_SNAKE
    action: str    # denormalised from code.Meta
    severity: str  # debug | info | warn | error | critical

    # WHERE
    service_id: str
    source_node_id: str
    tenant_id: Optional[str] = None

    # WHO
    actor: str = "system"
    actor_kind: str = "service"  # user | service | schedule | agent

    # WHOM / OBJECT
    target: str = ""
    category: str = ""  # denormalised
    domain: str = ""    # denormalised

    # HOW
    method: str = "sdk"   # http | mqtt | cli | scheduler | ui | agent_tool | sdk

    # CORRELATION
    request_id: str = ""

    # None after redaction (spec 7.1).
    detail: Optional[dict[str, Any]] = field(default_factory=dict)

    # Readers should accept higher versions on a best-effort basis.
    wire_version: str = "1"

    # replication marker (edge only)
    shipped_at: Optional[datetime] = None

    # Hash form this row was sealed with. seal() stamps the current form
    # ("2"); empty on an unsealed row, and then left out of to_dict(), since
    # the wire reads an absent form as "1". See fasten.chain.
    canonical_form_id: str = ""

    # prev_hash: hash of the previous row from the same source_node_id, or
    # "genesis" for the first. hash: sha256 of this row in its canonical form.
    # Both empty on an unsealed row.
    prev_hash: str = ""
    hash: str = ""

    # Form "2" hashes detail_commitment instead of detail (spec 1.4).
    # detail_salt is cleared on redaction; both are None on form "1" rows.
    detail_salt: Optional[str] = None
    detail_commitment: Optional[str] = None

    # The code's pii_in_detail, so retention finds the row. Never hashed.
    pii_in_detail: bool = False

    def __post_init__(self) -> None:
        if not self.code:
            raise ValueError("audit row requires WHAT: code")
        if not self.request_id:
            raise ValueError("audit row requires CORRELATION: request_id")
        if not self.service_id or not self.source_node_id:
            raise ValueError("audit row requires WHERE: service_id + source_node_id")

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable dict, with timestamps from canonical_ts()."""
        from .canonical_ts import canonical_ts
        d = dataclasses.asdict(self)
        d["timestamp"] = canonical_ts(self.timestamp)
        if self.shipped_at is not None:
            d["shipped_at"] = canonical_ts(self.shipped_at)
        if not self.canonical_form_id:
            del d["canonical_form_id"]
        return d

    @classmethod
    def from_wire(cls, d: dict[str, Any]) -> "AuditRow":
        """A row from its wire JSON, as fasten-core writes it."""
        from .canonical_ts import parse_canonical
        return cls(
            id=d["id"], origin_id=d["origin_id"], monotonic_seq=d["monotonic_seq"],
            timestamp=parse_canonical(d["timestamp"]),
            code=d["code"], action=d["action"], severity=d["severity"],
            service_id=d["service_id"], source_node_id=d["source_node_id"],
            tenant_id=d.get("tenant_id"),
            actor=d["actor"], actor_kind=d["actor_kind"], target=d["target"],
            category=d["category"], domain=d["domain"], method=d["method"],
            request_id=d["request_id"], detail=d["detail"],
            wire_version=d.get("wire_version") or "1",
            shipped_at=parse_canonical(d["shipped_at"]) if d.get("shipped_at") else None,
            canonical_form_id=d.get("canonical_form_id") or "",
            prev_hash=d.get("prev_hash") or "",
            hash=d.get("hash") or "",
            # '' (what the stores write, and what redaction leaves) is none.
            detail_salt=d.get("detail_salt") or None,
            detail_commitment=d.get("detail_commitment") or None,
            pii_in_detail=bool(d.get("pii_in_detail")),
        )

    def to_cloud_event(self) -> dict[str, Any]:
        """The row as a CloudEvents 1.0 dict."""
        from .canonical_ts import canonical_ts
        return {
            "specversion": "1.0",
            "id": self.id,
            "source": self.source_node_id,
            "type": self.code,
            "time": canonical_ts(self.timestamp),
            "data": {
                # detail is None on a redacted row.
                **(self.detail or {}),
                "actor": self.actor,
                "actor_kind": self.actor_kind,
                "target": self.target,
                "method": self.method,
                "request_id": self.request_id,
            },
        }
