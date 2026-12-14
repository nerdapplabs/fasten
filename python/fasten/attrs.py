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
    service_id and source_node_id.

    The fields are generated from spec/row-schema.json. to_dict() leaves
    out an empty canonical_form_id, since the wire reads an absent form as
    "1"; see fasten.chain."""

    # ── FASTEN GENERATED: AuditRow ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
    # evt-<20 hex chars>
    id: str
    # Dedup key for replication; equals id on first emission.
    origin_id: str
    # Per-node counter, allocated by the audit store; orders rows whose
    # timestamps tie. 0 on a row no store has allocated.
    monotonic_seq: int
    # UTC ISO-8601 with a Z suffix and microsecond precision, e.g.
    # 2026-06-15T10:30:45.123456Z.
    timestamp: datetime
    # SCREAMING_SNAKE registered code.
    code: str
    # Denormalised from code.Meta.
    action: str
    # Ascending severity level.
    severity: str
    # The service that emitted the row.
    service_id: str
    # The node that emitted the row; each node keeps a chain of its own.
    source_node_id: str
    # Schema version; readers MUST tolerate higher values on best-effort.
    wire_version: str = "1"
    # The tenant the row belongs to. Always present on the wire; null when
    # unset.
    tenant_id: Optional[str] = None
    # Who acted: a user, service or agent id.
    actor: str = "system"
    # WHO anchor — who initiated the action.
    actor_kind: str = "service"
    # WHOM anchor: what the action was done to.
    target: str = ""
    # Denormalised from code.Meta.
    category: str = ""
    # Adopter-defined domain, e.g. node, user, billing.
    domain: str = ""
    # HOW anchor — how the event was triggered.
    method: str = "sdk"
    # Correlation id, never empty. Most SDKs mint 12 hex characters. An HTTP
    # shim keeps a caller's X-Request-ID when it is 1 to 128 characters of
    # letters, digits, '.', '_' and '-'. Background work gets
    # <kind>-<service_id>-<12 hex>, and a caller can set any id in code, so the
    # schema sets no pattern.
    request_id: str = ""
    # Arbitrary key-value pairs; secret keys are redacted. null once retention
    # has redacted the row (spec §7.1).
    detail: Optional[dict[str, Any]] = field(default_factory=dict)
    # True when the row's code is registered with pii_in_detail, so retention
    # redacts its detail.
    pii_in_detail: bool = False
    # Set once the row has been relayed upstream; null or absent until then.
    shipped_at: Optional[datetime] = None
    # On a sealed row, the hash of the node's last sealed row before it in the
    # source_node_id chain (spec §2.1), or the sentinel 'genesis' when there is
    # none.
    prev_hash: str = ""
    # Hex SHA-256 of canonical JSON of this row with the 'hash' key excluded.
    # Empty string on unsealed rows (written before hash-chain support, or
    # allocated without sealing, spec §8.2).
    hash: str = ""
    # Which canonical form the hash was computed over (spec §1.4). Absent means
    # "1".
    canonical_form_id: str = ""
    # Form "2": the salt of detail_commitment. Stored, not hashed; empty once
    # the row is redacted. null or absent on a row that is not sealed yet.
    detail_salt: Optional[str] = None
    # Form "2": hex SHA-256 over detail_salt and the canonical JSON of detail.
    # The row hash covers this in place of detail, so detail can be redacted
    # without breaking the chain.
    detail_commitment: Optional[str] = None
    # ── END FASTEN GENERATED: AuditRow ──────────────────────────────────────────────────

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
