"""Audit code catalog: enums and per-code metadata.

fasten-core validates and holds the codes, for register() and for catalog
files alike; this module keeps a Python copy of what core returns, for
lookups.
"""
from __future__ import annotations

import json
import logging
import os
import threading
from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping, Optional

from . import core_ffi

_logger = logging.getLogger("fasten")

Domain = str


# ── FASTEN GENERATED ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
class Severity(str, Enum):
    """Ascending severity. Wire value: lowercase string."""
    DEBUG    = "debug"  # Low-level diagnostic, filtered in production
    INFO     = "info"  # Normal operational event
    WARN     = "warn"  # Potentially problematic, not yet an error
    ERROR    = "error"  # Operation failed, requires attention
    CRITICAL = "critical"  # Severe failure, may impact availability

    def __str__(self) -> str: return self.value

class RetentionClass(str, Enum):
    """Row retention bucket. Wire value: lowercase string."""
    SHORT  = "short"  # Redacted past the PII retention, never deleted; forced for pii_in_detail
    MEDIUM = "medium"  # Kept until a caller purges them; no deletion age
    LONG   = "long"  # Kept until a caller purges them; no deletion age

    def __str__(self) -> str: return self.value

class ActorKind(str, Enum):
    """WHO anchor — who initiated the action. Wire value: lowercase string."""
    USER     = "user"  # Human user (browser, mobile, CLI on behalf of a user)
    SERVICE  = "service"  # Internal service or daemon
    SCHEDULE = "schedule"  # Cron job or task scheduler
    AGENT    = "agent"  # AI agent

    def __str__(self) -> str: return self.value

class Method(str, Enum):
    """HOW anchor — how the event was triggered. Wire value: lowercase string."""
    HTTP       = "http"  # HTTP/HTTPS request (REST, GraphQL, gRPC-web, webhook)
    MQTT       = "mqtt"  # MQTT message (IoT telemetry, device command)
    CLI        = "cli"  # CLI command typed by a human
    SCHEDULER  = "scheduler"  # Automated cron or task scheduler
    UI         = "ui"  # Web or desktop UI action, human-initiated
    AGENT_TOOL = "agent_tool"  # AI agent tool call
    SDK        = "sdk"  # Direct SDK call, no transport shim active. Default.

    def __str__(self) -> str: return self.value

_REDACT_REPLACEMENT = '***'
# ── END FASTEN GENERATED ──────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Meta:
    """Per-code metadata declared alongside every audit code."""

    # ── FASTEN GENERATED: Meta ─ source: spec/row-schema.json ─ run: python spec/codegen.py ──
    # Adopter-defined domain the code belongs to.
    domain: str
    # Groups codes within the domain.
    category: str
    # What the code records being done.
    action: str
    # Ascending severity level.
    severity: Severity
    # What the event means, for people reading the catalog.
    description: str
    # The component that emits the code.
    emitter: str
    # The code's key. Registering fills it from the catalog key and refuses a
    # value that differs from it.
    id: str = ""
    # How long rows of this code are kept. Registering makes it short for a code
    # whose detail holds personal data.
    retention_class: RetentionClass = RetentionClass.MEDIUM
    # Declared in the catalog; fasten keeps it with the code and does not act on
    # it.
    high_volume: bool = False
    # The detail holds personal data: emit keeps only the passthrough keys,
    # registering makes the retention short, and the row is marked so retention
    # redacts its detail.
    pii_in_detail: bool = False
    # Declared in the catalog; fasten keeps it with the code and does not act on
    # it.
    declared_unused: bool = False
    # For a code whose detail holds personal data, the detail keys emit keeps.
    # Their values still pass through the redactor.
    detail_passthrough_keys: tuple[str, ...] = ()
    # ── END FASTEN GENERATED: Meta ──────────────────────────────────────────────────


class AuditCatalogError(Exception):
    """Raised at registration time for duplicate codes or bad metadata."""


# fasten-core's codes as it returned them. Every _registry read and write
# holds _lock, so an emit never sees the catalog part way through a reload,
# and a register() during a reload is not lost. codes_yaml takes the same
# lock. Reentrant, so a signal handler that emits while its thread is inside
# meta_of() does not wait on itself.
_registry: dict[str, Meta] = {}
_lock = threading.RLock()

# A fork while another thread held _lock would leave the child a lock no
# thread there can release, and every emit in it would wait forever: hold it
# across the fork, as logging does with its own lock.
if hasattr(os, "register_at_fork"):
    os.register_at_fork(before=_lock.acquire, after_in_parent=_lock.release,
                        after_in_child=_lock.release)


def _not_json(_value: Any) -> dict[str, Any]:
    # A field holding a value JSON has no type for reaches core as an
    # object, so core refuses it naming the code and the field.
    return {}


def _meta_to_dict(name: str, meta: Meta) -> dict[str, Any]:
    """Meta as the JSON dict fasten_register_codes expects, its fields as
    they are, so core checks their types."""
    keys = meta.detail_passthrough_keys
    return {
        "domain":                 meta.domain,
        "category":               meta.category,
        "action":                 meta.action,
        "severity":               meta.severity,
        "description":            meta.description,
        "emitter":                meta.emitter,
        "id":                     meta.id or name,
        "retention_class":        meta.retention_class,
        "high_volume":            meta.high_volume,
        "pii_in_detail":          meta.pii_in_detail,
        "declared_unused":        meta.declared_unused,
        "detail_passthrough_keys": list(keys) if isinstance(keys, (list, tuple)) else keys,
    }


def _dict_to_meta(d: dict) -> Meta:
    """Meta from fasten-core's JSON dict, which has every field."""
    return Meta(
        domain=d["domain"],
        category=d["category"],
        action=d["action"],
        severity=Severity(d["severity"]),
        description=d["description"],
        emitter=d["emitter"],
        id=d["id"],
        retention_class=RetentionClass(d["retention_class"]),
        high_volume=d["high_volume"],
        pii_in_detail=d["pii_in_detail"],
        declared_unused=d["declared_unused"],
        detail_passthrough_keys=tuple(d["detail_passthrough_keys"]),
    )


def _catalog_call(fn: Any, *args: Any) -> dict[str, Any]:
    """A core catalog call, refusals raised as AuditCatalogError."""
    try:
        return dict(fn(*args))
    except RuntimeError as e:
        if getattr(e, "rc", None) == core_ffi.ERR_BAD_JSON:
            raise AuditCatalogError(str(e)) from None
        raise


def _apply(result: dict[str, Any]) -> None:
    """Mirror a core catalog result and log its warnings. Holds _lock."""
    for code in result.get("removed", ()):
        _registry.pop(code, None)
    _registry.update({name: _dict_to_meta(d) for name, d in result["codes"].items()})
    for w in result.get("warnings", ()):
        _logger.warning("%s", w["message"])


def register(domain: Domain, codes: Mapping[str, Meta]) -> None:
    """Register codes for a domain.

    Keys must be UPPER_SNAKE_CASE and not already registered or loaded from
    a catalog file. ``Meta.id`` is filled from the key if empty and must
    match it otherwise; ``Meta.domain`` must equal ``domain``; severity and
    retention_class must be in the spec's sets. pii_in_detail codes get
    retention_class SHORT. A batch with any code refused registers none.

    Raises AuditCatalogError on any violation, naming the code and, for a
    field of the wrong type, the field.
    """
    codes_json = json.dumps({name: _meta_to_dict(name, meta) for name, meta in codes.items()},
                            default=_not_json)
    with _lock:
        _apply(_catalog_call(core_ffi.register_codes, domain, codes_json))


def meta_of(code: str) -> Optional[Meta]:
    """Return the Meta for `code`, or None if not registered."""
    with _lock:
        return _registry.get(code)


def registry() -> dict[str, Meta]:
    """Return a copy of the current catalog."""
    with _lock:
        return dict(_registry)


def pii_codes() -> list[str]:
    """Codes whose rows may carry personal data in ``detail``: those with
    ``pii_in_detail`` or retention_class SHORT. Used by the PII retention
    purger."""
    return core_ffi.registry_pii_codes()


def dump() -> str:
    """Sorted ``id,domain,severity`` lines, compared across the SDKs."""
    rows = sorted(
        (m.id, m.domain, str(m.severity)) for m in registry().values()
    )
    return "\n".join(f"{i},{d},{s}" for (i, d, s) in rows)


# yaml catalogs. Imported lazily so pyyaml is only needed when used.

def load(path: str) -> None:
    """Load a catalog yaml file. See fasten.codes_yaml."""
    from .codes_yaml import load as _load
    _load(path)


def reload() -> None:
    """Re-read the loaded yaml files and swap the registry in one step."""
    from .codes_yaml import reload as _reload
    _reload()
