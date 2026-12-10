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

Each file is parsed here and handed to fasten-core as JSON; core applies the
file format, its defaults and the one-source-per-code rule. reload() parses
every file, then core replaces the catalog in one step; on error the old
catalog stays and the error is raised. Codes removed from a file
become unknown to emit(). Stored rows with that code are still readable.
"""
from __future__ import annotations

import contextlib
import json
import os
import threading
from pathlib import Path
from typing import Any, Iterator, Optional

from . import core_ffi
from .codes import AuditCatalogError, _apply, _catalog_call, _lock

# Paths passed to load(); reload() re-reads all of them.
_loaded_paths: list[Path] = []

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


class _Pairs(list):
    """A yaml mapping as its (key, value) pairs in file order, a key given
    twice included, so fasten-core refuses the repeat instead of a dict
    keeping only its last value. A merge key stays "<<" for core to
    expand."""


def _yaml_pairs_loader(yaml: Any) -> Any:
    class Loader(yaml.SafeLoader):
        pass

    def mapping(loader: Any, node: Any) -> Any:
        out = _Pairs()
        yield out
        for k, v in node.value:
            merge = k.tag == "tag:yaml.org,2002:merge"
            key = "<<" if merge else loader.construct_object(k, deep=True)
            out.append((key, loader.construct_object(v, deep=True)))

    Loader.add_constructor("tag:yaml.org,2002:map", mapping)
    return Loader


def _json(value: Any) -> str:
    """A parsed yaml value as JSON text: keys as text, and a value JSON has
    no type for (a date, bytes) as an object, so core refuses it naming the
    file, code and field."""
    if isinstance(value, _Pairs):
        return "{" + ",".join(f"{json.dumps(str(k))}:{_json(v)}" for k, v in value) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_json(v) for v in value) + "]"
    if value is None or isinstance(value, (str, bool, int, float)):
        return json.dumps(value, allow_nan=False)
    return "{}"


def _parse(path: Path) -> str:
    """One catalog file as the JSON document fasten-core loads. Raises
    AuditCatalogError for a file that is not yaml."""
    yaml = _yaml_loader()
    text = path.read_text()
    try:
        doc = yaml.load(text, Loader=_yaml_pairs_loader(yaml))  # noqa: S506  # a SafeLoader
    except yaml.YAMLError as e:
        raise AuditCatalogError(f"{path}: yaml parse error: {e}") from e
    try:
        return _json(doc)
    except ValueError as e:
        raise AuditCatalogError(f"{path}: {e}") from None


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
    doc = _parse(p)
    with _lock:
        _apply(_catalog_call(core_ffi.catalog_load_doc, str(p), doc))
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
    docs = ",".join(f'{{"source":{json.dumps(str(p))},"doc":{_parse(p)}}}' for p in _loaded_paths)
    # The registry's lock, so meta_of() and register() wait for the swap.
    with _lock:
        _apply(_catalog_call(core_ffi.catalog_reload, f"[{docs}]"))
