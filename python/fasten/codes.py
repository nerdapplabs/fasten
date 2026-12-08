"""Audit code catalog: enums and per-code metadata.

Codes are validated by fasten-core, for register() and for catalog files
alike; this module keeps a Python copy of the validated metadata for lookups.
"""
from __future__ import annotations

import dataclasses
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
    SHORT  = "short"  # Default 30 days
    MEDIUM = "medium"  # Default 180 days
    LONG   = "long"  # Default 1095 days (3 years)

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

    domain: str
    category: str
    action: str
    severity: Severity
    description: str
    emitter: str
    id: str = ""
    retention_class: RetentionClass = RetentionClass.MEDIUM
    high_volume: bool = False
    pii_in_detail: bool = False
    declared_unused: bool = False
    detail_passthrough_keys: tuple[str, ...] = ()


class AuditCatalogError(Exception):
    """Raised at registration time for duplicate codes or bad metadata."""


# Filled from fasten-core after validation. Every _registry read and write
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


def _meta_to_dict(name: str, meta: Meta) -> dict:
    """Meta as the JSON dict fasten_register_codes expects."""
    return {
        "domain":                 meta.domain,
        "category":               meta.category,
        "action":                 meta.action,
        "severity":               str(meta.severity),
        "description":            meta.description,
        "emitter":                meta.emitter,
        "id":                     meta.id or name,
        "retention_class":        str(meta.retention_class),
        "high_volume":            meta.high_volume,
        "pii_in_detail":          meta.pii_in_detail,
        "declared_unused":        meta.declared_unused,
        "detail_passthrough_keys": list(meta.detail_passthrough_keys),
    }


def _dict_to_meta(d: dict) -> Meta:
    """Meta from fasten-core's JSON dict."""
    return Meta(
        domain=d["domain"],
        category=d["category"],
        action=d["action"],
        severity=Severity(d["severity"]),
        description=d["description"],
        emitter=d["emitter"],
        id=d.get("id", ""),
        retention_class=RetentionClass(d.get("retention_class", "medium")),
        high_volume=bool(d.get("high_volume", False)),
        pii_in_detail=bool(d.get("pii_in_detail", False)),
        declared_unused=bool(d.get("declared_unused", False)),
        detail_passthrough_keys=tuple(d.get("detail_passthrough_keys", [])),
    )


_STR_FIELDS = ("domain", "category", "action", "severity", "description", "emitter", "id",
               "retention_class")
_BOOL_FIELDS = ("high_volume", "pii_in_detail", "declared_unused")


def _field_type_error(fields: Mapping[str, Any]) -> Optional[str]:
    """The first of a code's Meta fields with the wrong type, as a message,
    or None. Core's own message for one names neither the code nor the field."""
    for f in _STR_FIELDS:
        if f in fields and not isinstance(fields[f], str):
            return f"{f} must be a string"
    for f in _BOOL_FIELDS:
        if f in fields and not isinstance(fields[f], bool):
            return f"{f} must be a bool"
    keys = fields.get("detail_passthrough_keys", ())
    if not isinstance(keys, (list, tuple)) or not all(isinstance(k, str) for k in keys):
        return "detail_passthrough_keys must be a list of strings"
    return None


def _check(domain: Domain, codes: Mapping[str, dict]) -> dict[str, Meta]:
    """``codes``, Meta dicts as fasten_register_codes takes them, checked by
    fasten-core against its registry and returned as they would register,
    without registering them. Raises AuditCatalogError for any refusal."""
    try:
        checked = json.loads(core_ffi.catalog_validate(domain, json.dumps(codes, default=str)))
    except RuntimeError as e:
        if getattr(e, "rc", None) == core_ffi.ERR_BAD_JSON:
            raise AuditCatalogError(str(e)) from None
        raise
    # fasten-core forces SHORT without saying so; warn here.
    for name, d in codes.items():
        given = d.get("retention_class", "medium")
        if d.get("pii_in_detail") is True and given != "short":
            _logger.warning(
                "fasten: code %s has pii_in_detail=True; "
                "retention_class forced to SHORT (was %s).",
                name, str(given).upper(),
            )
    return {name: _dict_to_meta(d) for name, d in checked.items()}


def register(domain: Domain, codes: Mapping[str, Meta]) -> None:
    """Register codes for a domain.

    Keys must be UPPER_SNAKE_CASE and not already registered. ``Meta.id`` is
    filled from the key if empty and must match it otherwise; ``Meta.domain``
    must equal ``domain``; severity and retention_class must be in the
    spec's sets. pii_in_detail codes get retention_class SHORT. A batch with
    any code refused registers none.

    Raises AuditCatalogError on any violation, naming the code and, for a
    field of the wrong type, the field.
    """
    for name, meta in codes.items():
        err = _field_type_error({f.name: getattr(meta, f.name) for f in dataclasses.fields(meta)})
        if err is not None:
            raise AuditCatalogError(f"{name}: {err}")
    codes_dict = {name: _meta_to_dict(name, meta) for name, meta in codes.items()}
    from . import codes_yaml
    # Under the lock from the check to the mirror, so a load() of the same
    # code cannot pass its own check in between. Yaml codes are not in
    # fasten-core, so it would accept one; refuse it here, as load() refuses
    # a registered code.
    with _lock:
        taken = sorted(name for name in codes if name in codes_yaml._yaml_codes)
        if taken:
            raise AuditCatalogError(
                f"duplicate code {', '.join(taken)} (already loaded from a catalog file)"
            )
        checked = _check(domain, codes_dict)
        core_ffi.register_codes(domain, json.dumps(codes_dict))
        _registry.update(checked)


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
    return sorted(
        name for name, meta in registry().items()
        if meta.pii_in_detail or str(meta.retention_class) == "short"
    )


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
