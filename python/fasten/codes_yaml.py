"""Load audit codes from yaml files.

pyyaml is imported only when load() or reload() is called, so it is optional.

Example:

    # fleet.codes.yaml
    domain: fleet
    emitter: fleet-service
    codes:
      FLEET_NODE_REGISTERED:
        category: node.lifecycle
        action: registered
        severity: info
        description: Node claimed and registered
      FLEET_DEPLOY_FAILED:
        category: deploy
        action: failed
        severity: error
        retention_class: long
        description: Deployment failed on node

    fasten.codes.load("fleet.codes.yaml")
    fasten.codes.reload()   # re-read every loaded file

reload() parses and validates everything before replacing the catalog; on
error the old catalog stays and the error is raised. Codes removed from a file
become unknown to emit(). Stored rows with that code are still readable.
"""
from __future__ import annotations

import contextlib
import os
import threading
from pathlib import Path
from typing import Any, Iterator, Optional

from .codes import AuditCatalogError, Meta, _check, _field_type_error, _lock, _registry

# Paths passed to load(); reload() re-reads all of them.
_loaded_paths: list[Path] = []
# Codes that came from yaml, so reload() can drop removed ones and keep codes
# added with register().
_yaml_codes: set[str] = set()
# Code id to the file it came from, to catch one id in two files.
_yaml_code_origins: dict[str, Path] = {}

# One load() or reload() at a time, from reading the paths to the swap, so a
# reload cannot drop a file loaded while it parsed, nor commit an older parse
# after a newer one. Files are parsed under it but outside _lock, so an emit
# waits only for the swap. Taken before _lock, and held across a fork for the
# same reason _lock is.
_write_lock = threading.Lock()
if hasattr(os, "register_at_fork"):
    os.register_at_fork(before=_write_lock.acquire, after_in_parent=_write_lock.release,
                        after_in_child=_write_lock.release)
# The thread holding _write_lock, and whether a reload() was asked for while
# it did. A signal handler (a SIGHUP calling reload()) runs on the thread it
# interrupts: waiting for the lock there would hang, and running inside the
# outer call would let that call swap in its older parse afterwards. So the
# reload is left to the outer call, which runs it once its own swap is done.
_write_owner: Optional[int] = None
_reload_pending = False


@contextlib.contextmanager
def _writing() -> Iterator[None]:
    """Hold _write_lock, then run any reload asked for meanwhile."""
    global _write_owner, _reload_pending
    with _write_lock:
        _write_owner = threading.get_ident()
        try:
            yield
            while _reload_pending:
                _reload_pending = False
                _reload()
        finally:
            _reload_pending = False
            _write_owner = None


def _yaml_loader() -> Any:
    """Import pyyaml, or raise RuntimeError if it is not installed."""
    try:
        import yaml
    except ImportError as e:
        raise RuntimeError(
            "fasten.codes.load() requires pyyaml; install with: pip install pyyaml"
        ) from e
    return yaml


def _entry(
    file_path: str,
    file_domain: str,
    file_emitter: str,
    code: str,
    raw: Any,
) -> dict[str, Any]:
    """One yaml entry as the Meta dict fasten-core checks, with the file's
    defaults filled in. Raises AuditCatalogError naming the file, code and
    field for a field of the wrong type."""
    if not isinstance(raw, dict):
        raise AuditCatalogError(
            f"{file_path}:{code}: entry must be a mapping, got {type(raw).__name__}"
        )
    entry = {
        "domain": raw.get("domain", file_domain),
        "category": raw.get("category", ""),
        "action": raw.get("action", ""),
        "severity": raw.get("severity", "info"),
        "description": raw.get("description", ""),
        "emitter": raw.get("emitter", file_emitter),
        "id": code,
        "retention_class": raw.get("retention_class", "medium"),
        "high_volume": raw.get("high_volume", False),
        "pii_in_detail": raw.get("pii_in_detail", False),
        "declared_unused": raw.get("declared_unused", False),
        "detail_passthrough_keys": raw.get("detail_passthrough_keys", []),
    }
    err = _field_type_error(entry)
    if err is not None:
        raise AuditCatalogError(f"{file_path}:{code}: {err}")
    return entry


def _build_registry_from_paths(
    paths: list[Path],
) -> tuple[dict[str, Meta], dict[str, Path]]:
    """Read and validate every file. Returns (codes, origins), where origins
    maps each code to its file. Raises AuditCatalogError and changes nothing
    on error."""
    yaml = _yaml_loader()
    fresh: dict[str, Meta] = {}
    origins: dict[str, Path] = {}

    for path in paths:
        text = path.read_text()
        try:
            doc = yaml.safe_load(text) or {}
        except yaml.YAMLError as e:
            raise AuditCatalogError(f"{path}: yaml parse error: {e}") from e

        if not isinstance(doc, dict):
            raise AuditCatalogError(f"{path}: top-level must be a mapping")

        file_domain = doc.get("domain")
        if not file_domain or not isinstance(file_domain, str):
            raise AuditCatalogError(f"{path}: top-level 'domain' is required (string)")

        file_emitter = str(doc.get("emitter", ""))

        codes_block = doc.get("codes", {})
        if not isinstance(codes_block, dict):
            raise AuditCatalogError(f"{path}: 'codes' must be a mapping")

        entries: dict[str, dict[str, Any]] = {}
        for code, raw in codes_block.items():
            code = str(code)
            if code in fresh:
                raise AuditCatalogError(
                    f"{path}:{code}: duplicate code "
                    f"(already declared in {origins[code]})"
                )
            entries[code] = _entry(str(path), file_domain, file_emitter, code, raw)
        try:
            checked = _check(file_domain, entries)
        except AuditCatalogError as e:
            raise AuditCatalogError(f"{path}: {e}") from None
        fresh.update(checked)
        origins.update({code: path for code in checked})

    return fresh, origins


def load(path: str | Path) -> None:
    """Load a catalog yaml file and remember it for reload().

    Raises AuditCatalogError if a code is invalid, already loaded from another
    file, or already added with register(), and RuntimeError when called on
    a thread already inside load() or reload(), as from a signal handler.
    """
    if _write_owner == threading.get_ident():
        raise RuntimeError("fasten.codes.load() called during a load() or reload() on this thread")
    with _writing():
        _load(Path(path))


def _load(p: Path) -> None:
    fresh_yaml, _fresh_origins = _build_registry_from_paths([p])

    with _lock:
        # _build_registry_from_paths only sees this one file, so check
        # against earlier files and against codes added with register().
        for code in fresh_yaml:
            existing_path = _yaml_code_origins.get(code)
            if existing_path is not None and existing_path != p:
                raise AuditCatalogError(
                    f"{p}:{code}: duplicate code "
                    f"(already loaded from {existing_path})"
                )
            if code in _registry and code not in _yaml_codes:
                raise AuditCatalogError(
                    f"{p}:{code}: duplicate code (already registered programmatically)"
                )
        _registry.update(fresh_yaml)
        _yaml_codes.update(fresh_yaml.keys())
        for code in fresh_yaml:
            _yaml_code_origins[code] = p
        if p not in _loaded_paths:
            _loaded_paths.append(p)


def reload() -> None:
    """Re-read every loaded file and replace the yaml codes.

    On any error the old catalog stays and the error is raised. Codes removed
    from the files are dropped; codes added with register() are kept.

    Called on a thread already inside load() or reload(), as from a signal
    handler, it returns at once and the reload runs when that call is done.
    """
    global _reload_pending
    if _write_owner == threading.get_ident():
        _reload_pending = True
        return
    with _writing():
        _reload()


def _reload() -> None:
    if not _loaded_paths:
        return

    fresh_yaml, fresh_origins = _build_registry_from_paths(list(_loaded_paths))

    # The registry's lock, so meta_of() and register() wait for the swap.
    with _lock:
        programmatic = {
            k: v for k, v in _registry.items() if k not in _yaml_codes
        }
        new_registry = {**programmatic, **fresh_yaml}

        _registry.clear()
        _registry.update(new_registry)
        _yaml_codes.clear()
        _yaml_codes.update(fresh_yaml.keys())
        _yaml_code_origins.clear()
        _yaml_code_origins.update(fresh_origins)
