"""Yaml catalog: `fasten.codes.load()` and `reload()`."""
import textwrap
from pathlib import Path

import pytest

from fasten.codes import (
    AuditCatalogError,
    Severity,
    _registry,
    load,
    registry,
    reload,
)

from .conftest import sync_core_registry

_BAD_PASS = r"bad\.codes\.yaml:BAD_PASS: detail_passthrough_keys must be a list of strings$"

# pyyaml is required for these tests; skip the whole module if missing.
yaml = pytest.importorskip("yaml")


@pytest.fixture
def fasten_yaml(tmp_path: Path) -> Path:
    """Write a known-good catalog yaml and return its path."""
    p = tmp_path / "fleet.codes.yaml"
    p.write_text(textwrap.dedent("""\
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
    """))
    return p


def _drop_catalog_files():
    from fasten import codes_yaml, core_ffi
    from fasten.codes import _apply, _lock
    codes_yaml._loaded_paths.clear()
    with _lock:
        _apply(core_ffi.catalog_reload("[]"))


@pytest.fixture
def clean_yaml_paths():
    """Drop loaded catalog files and FLEET_/EXTRA_ codes around a test.
    conftest's fresh_state does not touch the catalog."""
    _drop_catalog_files()
    saved_registry = dict(_registry)
    for code in list(_registry):
        if code.startswith(("FLEET_", "EXTRA_")):
            del _registry[code]
    sync_core_registry()
    yield
    _drop_catalog_files()
    _registry.clear()
    _registry.update(saved_registry)
    sync_core_registry()


def test_load_round_trip(fasten_yaml, clean_yaml_paths):
    load(str(fasten_yaml))
    reg = registry()
    assert "FLEET_NODE_REGISTERED" in reg
    assert reg["FLEET_NODE_REGISTERED"].domain == "fleet"
    assert reg["FLEET_NODE_REGISTERED"].action == "registered"
    assert reg["FLEET_NODE_REGISTERED"].severity == Severity.INFO

    assert reg["FLEET_DEPLOY_FAILED"].severity == Severity.ERROR
    assert reg["FLEET_DEPLOY_FAILED"].retention_class.value == "long"


def test_load_pii_code_is_short_and_keeps_passthrough_keys(tmp_path, clean_yaml_paths):
    p = tmp_path / "pii.codes.yaml"
    p.write_text(textwrap.dedent("""\
        domain: user
        codes:
          USER_PII_SEEN:
            pii_in_detail: true
            retention_class: long
            detail_passthrough_keys: [tenant]
    """))
    load(str(p))
    meta = registry()["USER_PII_SEEN"]
    assert meta.pii_in_detail is True
    assert meta.retention_class.value == "short"
    assert meta.detail_passthrough_keys == ("tenant",)


def test_load_passthrough_keys_must_be_strings(tmp_path, clean_yaml_paths):
    p = tmp_path / "bad.codes.yaml"
    p.write_text(textwrap.dedent("""\
        domain: x
        codes:
          BAD_PASS:
            detail_passthrough_keys: tenant
    """))
    with pytest.raises(AuditCatalogError, match=_BAD_PASS):
        load(str(p))


def test_load_invalid_severity_raises(tmp_path, clean_yaml_paths):
    p = tmp_path / "bad.codes.yaml"
    p.write_text(textwrap.dedent("""\
        domain: x
        codes:
          BAD_CODE:
            severity: huge
    """))
    with pytest.raises(AuditCatalogError, match='severity="huge" is not one of'):
        load(str(p))


def test_load_lowercase_key_raises(tmp_path, clean_yaml_paths):
    p = tmp_path / "bad.codes.yaml"
    p.write_text(textwrap.dedent("""\
        domain: x
        codes:
          lowercase_bad:
            severity: info
    """))
    with pytest.raises(AuditCatalogError, match="UPPER_SNAKE_CASE"):
        load(str(p))


def test_load_collision_with_programmatic_raises(fasten_yaml, clean_yaml_paths):
    """A code already in the programmatic registry must not be silently overwritten."""
    from fasten.codes import register, Meta
    # Pre-register one of the codes in the yaml programmatically
    if "FLEET_NODE_REGISTERED" in _registry:
        del _registry["FLEET_NODE_REGISTERED"]
    register("fleet", {
        "FLEET_NODE_REGISTERED": Meta(
            domain="fleet", category="x", action="x",
            severity=Severity.INFO, description="x", emitter="t",
        ),
    })
    with pytest.raises(AuditCatalogError, match="duplicate"):
        load(str(fasten_yaml))
    # cleanup
    del _registry["FLEET_NODE_REGISTERED"]


def test_load_cross_file_collision_raises(fasten_yaml, tmp_path, clean_yaml_paths):
    """The same code id in a second file must not replace the first one."""
    load(str(fasten_yaml))
    # Second file also declares FLEET_NODE_REGISTERED with different metadata.
    p2 = tmp_path / "fleet-v2.codes.yaml"
    p2.write_text(textwrap.dedent("""\
        domain: fleet
        emitter: fleet-service-v2
        codes:
          FLEET_NODE_REGISTERED:
            category: drift.metadata
            action: registered
            severity: warn
            description: Should not silently replace the v1 entry
    """))
    with pytest.raises(AuditCatalogError, match="already loaded from"):
        load(str(p2))
    # First file's metadata still wins.
    reg = registry()
    assert reg["FLEET_NODE_REGISTERED"].emitter == "fleet-service"
    assert reg["FLEET_NODE_REGISTERED"].severity == Severity.INFO


def test_load_same_path_twice_is_idempotent(fasten_yaml, clean_yaml_paths):
    """Loading the same file twice should be a no-op, not a self-collision."""
    load(str(fasten_yaml))
    load(str(fasten_yaml))  # must not raise
    reg = registry()
    assert "FLEET_NODE_REGISTERED" in reg


def test_reload_picks_up_new_codes(fasten_yaml, clean_yaml_paths):
    load(str(fasten_yaml))

    # Add a new code to the yaml
    fasten_yaml.write_text(textwrap.dedent("""\
        domain: fleet
        codes:
          FLEET_NODE_REGISTERED:
            category: node.lifecycle
            action: registered
            severity: info
            description: x
          FLEET_NEW_CODE:
            category: x
            action: x
            severity: warn
            description: x
    """))
    reload()
    reg = registry()
    assert "FLEET_NEW_CODE" in reg
    assert reg["FLEET_NEW_CODE"].severity == Severity.WARN


def test_reload_removes_codes(fasten_yaml, clean_yaml_paths):
    """Reload replaces the file's codes, so codes removed from the yaml are gone."""
    load(str(fasten_yaml))
    assert "FLEET_DEPLOY_FAILED" in registry()

    fasten_yaml.write_text(textwrap.dedent("""\
        domain: fleet
        codes:
          FLEET_NODE_REGISTERED:
            category: node.lifecycle
            action: registered
            severity: info
            description: x
    """))
    reload()
    reg = registry()
    assert "FLEET_NODE_REGISTERED" in reg
    assert "FLEET_DEPLOY_FAILED" not in reg  # full replacement


def test_reload_fault_tolerant(fasten_yaml, clean_yaml_paths):
    """Bad yaml during reload leaves the live registry unchanged."""
    load(str(fasten_yaml))
    snapshot = dict(registry())  # known-good registry contents

    # Now corrupt the yaml (invalid severity)
    fasten_yaml.write_text(textwrap.dedent("""\
        domain: fleet
        codes:
          FLEET_NODE_REGISTERED:
            severity: completely_bogus
    """))

    with pytest.raises(AuditCatalogError):
        reload()

    after = registry()
    assert after == snapshot


def test_reload_preserves_programmatic_codes(fasten_yaml, clean_yaml_paths):
    """Codes registered programmatically (not in any yaml) survive reload()."""
    from fasten.codes import register, Meta
    load(str(fasten_yaml))

    # Add a code programmatically, in a domain not in the yaml
    if "EXTRA_PROG_CODE" in _registry:
        del _registry["EXTRA_PROG_CODE"]
    register("extra", {
        "EXTRA_PROG_CODE": Meta(
            domain="extra", category="x", action="x",
            severity=Severity.INFO, description="x", emitter="t",
        ),
    })
    assert "EXTRA_PROG_CODE" in registry()

    # Reload yaml (modify slightly to trigger a real reload path)
    fasten_yaml.write_text(textwrap.dedent("""\
        domain: fleet
        codes:
          FLEET_NODE_REGISTERED:
            severity: info
            description: x
    """))
    reload()

    reg = registry()
    assert "EXTRA_PROG_CODE" in reg  # programmatic code preserved
    assert "FLEET_NODE_REGISTERED" in reg  # yaml code reloaded
    assert "FLEET_DEPLOY_FAILED" not in reg  # yaml code removed (full-file replacement)
    # cleanup
    del _registry["EXTRA_PROG_CODE"]


def test_reload_no_op_without_load(clean_yaml_paths):
    """reload() with no prior load() is a no-op."""
    reload()  # must not raise


@pytest.mark.parametrize("value", ["[1, true]", "tenant", "[tenant, 1.5]"])
def test_load_passthrough_keys_non_string(tmp_path, clean_yaml_paths, value):
    p = tmp_path / "bad.codes.yaml"
    p.write_text(f"domain: x\ncodes:\n  BAD_PASS:\n    detail_passthrough_keys: {value}\n")
    with pytest.raises(AuditCatalogError, match=_BAD_PASS):
        load(str(p))


@pytest.mark.parametrize("value", ["null", ""])
def test_load_passthrough_keys_null_is_absent(tmp_path, clean_yaml_paths, value):
    p = tmp_path / "null.codes.yaml"
    p.write_text(f"domain: x\ncodes:\n  NULL_PASS:\n    detail_passthrough_keys: {value}\n")
    load(str(p))
    assert registry()["NULL_PASS"].detail_passthrough_keys == ()


def test_load_passthrough_keys_through_an_anchor(tmp_path, clean_yaml_paths):
    p = tmp_path / "alias.codes.yaml"
    p.write_text("domain: user\ncodes:\n  USER_A:\n    pii_in_detail: true\n    detail_passthrough_keys: &pt [tenant, region]\n  USER_B:\n    pii_in_detail: true\n    detail_passthrough_keys: *pt\n")
    load(str(p))
    assert registry()["USER_B"].detail_passthrough_keys == ("tenant", "region")



# The registry's lock: readers and register() wait for a reload's swap.

def _meta():
    from fasten.codes import Meta
    return Meta(domain="fleet", category="c", action="a", severity=Severity.INFO,
                description="d", emitter="e")


def _code(prefix: str) -> str:
    # fasten-core keeps a registered code for the whole process.
    import uuid
    return f"{prefix}_{uuid.uuid4().hex[:8].upper()}"


def _in_thread(fn):
    """Start ``fn`` in a daemon thread; the returned function joins it and
    returns its result, or raises what it raised."""
    import threading
    out: list = []

    def call():
        try:
            out.append(fn())
        except BaseException as e:  # noqa: BLE001 - handed back to the test
            out.append(e)

    t = threading.Thread(target=call, daemon=True)
    t.start()

    def result():
        t.join(5)
        assert not t.is_alive(), "the thread did not finish"
        if isinstance(out[0], BaseException):
            raise out[0]
        return out[0]
    return t, result


def _held_by_another_thread(lock) -> bool:
    import threading
    got = []
    t = threading.Thread(target=lambda: got.append(lock.acquire(blocking=False)))
    t.start()
    t.join(5)
    if got[0]:
        lock.release()
    return not got[0]


def _waits_for_the_lock(fn):
    """Whether ``fn`` waited while the registry lock was held, and what it
    returned once the lock was released."""
    from fasten.codes import _lock
    with _lock:
        t, result = _in_thread(fn)
        t.join(0.2)
        waited = t.is_alive()
    return waited, result()


def test_readers_wait_for_the_registry_lock(fasten_yaml, clean_yaml_paths):
    from fasten.codes import dump, meta_of
    load(str(fasten_yaml))
    for fn in (lambda: meta_of("FLEET_NODE_REGISTERED"), registry, dump):
        waited, result = _waits_for_the_lock(fn)
        assert waited, fn
        assert result


def test_register_waits_for_the_registry_lock(clean_yaml_paths):
    from fasten.codes import meta_of, register
    code = _code("FLEET_LOCKED")
    waited, _ = _waits_for_the_lock(lambda: register("fleet", {code: _meta()}))
    assert waited
    assert meta_of(code) is not None


def test_load_holds_the_lock_while_it_changes_the_registry(fasten_yaml, clean_yaml_paths, monkeypatch):
    import fasten.codes_yaml as cy
    from fasten.codes import _lock
    held, real = [], cy._apply

    def spy(result):
        held.append(_held_by_another_thread(_lock))
        real(result)

    monkeypatch.setattr(cy, "_apply", spy)
    load(str(fasten_yaml))
    assert held == [True]


def test_a_register_during_a_reload_is_kept(fasten_yaml, clean_yaml_paths, monkeypatch):
    """reload() swaps in the new catalog under the registry lock. A
    register() that arrives meanwhile waits for the swap, so the swap
    cannot drop it."""
    import fasten.codes_yaml as cy
    from fasten.codes import meta_of, register
    load(str(fasten_yaml))
    code = _code("FLEET_MID_RELOAD")
    started, real = [], cy._apply

    def spy(result):
        if not started:
            started.append(_in_thread(lambda: register("fleet", {code: _meta()})))
            started[0][0].join(0.1)
            assert started[0][0].is_alive(), "register() did not wait for the swap"
        real(result)

    monkeypatch.setattr(cy, "_apply", spy)
    reload()
    started[0][1]()
    assert meta_of(code) is not None


def test_a_load_during_a_reload_is_kept(fasten_yaml, tmp_path, clean_yaml_paths, monkeypatch):
    """A load() while reload() parses must not be dropped by the reload's
    swap, which rebuilds the yaml codes from the files it read."""
    import fasten.codes_yaml as cy
    from fasten.codes import meta_of
    load(str(fasten_yaml))
    extra = tmp_path / "extra.codes.yaml"
    extra.write_text(textwrap.dedent("""\
        domain: extra
        emitter: extra-service
        codes:
          EXTRA_ADDED_MID_RELOAD:
            category: c
            action: a
            severity: info
            description: Loaded while a reload parsed
    """))
    real_parse = cy._parse
    first, started = [True], []

    def parse(path):
        if first:  # the reload's parse
            first.clear()
            started.append(_in_thread(lambda: load(str(extra))))
            started[0][0].join(0.1)
        return real_parse(path)

    monkeypatch.setattr(cy, "_parse", parse)
    reload()
    started[0][1]()
    assert meta_of("EXTRA_ADDED_MID_RELOAD") is not None
    assert meta_of("FLEET_NODE_REGISTERED") is not None
    assert extra in cy._loaded_paths


def test_register_refuses_a_code_loaded_from_yaml(fasten_yaml, clean_yaml_paths):
    """Every code has one source: a register() of a code a catalog file
    gave is refused, naming the file."""
    from fasten.codes import meta_of, register
    load(str(fasten_yaml))
    with pytest.raises(AuditCatalogError, match=r'duplicate code "FLEET_NODE_REGISTERED" '
                                               r'\(already loaded from .*fleet\.codes\.yaml\)'):
        register("fleet", {"FLEET_NODE_REGISTERED": _meta()})
    assert meta_of("FLEET_NODE_REGISTERED").emitter == "fleet-service"


def test_a_reader_inside_the_lock_can_read_again(fasten_yaml, clean_yaml_paths):
    """A signal handler that emits while its thread is inside meta_of() must
    not wait on itself."""
    from fasten.codes import _lock, meta_of
    load(str(fasten_yaml))

    def nested():
        with _lock:
            return meta_of("FLEET_NODE_REGISTERED")

    _, result = _in_thread(nested)
    assert result() is not None


def test_a_reload_never_shows_a_reader_a_missing_code(fasten_yaml, clean_yaml_paths):
    import threading

    from fasten.codes import dump, meta_of
    load(str(fasten_yaml))
    stop = threading.Event()
    misses, errors = [], []

    def read():
        while not stop.is_set():
            try:
                if meta_of("FLEET_NODE_REGISTERED") is None:
                    misses.append(1)
                dump()
            except Exception as e:  # noqa: BLE001 - every failure is reported
                errors.append(e)

    readers = [threading.Thread(target=read, daemon=True) for _ in range(4)]
    for t in readers:
        t.start()
    try:
        for _ in range(300):
            reload()
    finally:
        stop.set()
        for t in readers:
            t.join(5)
    assert not any(t.is_alive() for t in readers)
    assert (misses, errors) == ([], [])


@pytest.mark.skipif(not hasattr(__import__("os"), "fork"), reason="needs fork")
def test_a_fork_while_the_lock_is_held_leaves_the_child_able_to_read(fasten_yaml, clean_yaml_paths):
    """A child forked while another thread holds the registry lock can still
    read the catalog: the fork waits for the lock instead of copying it held."""
    import os
    import threading

    from fasten.codes import _lock, meta_of
    load(str(fasten_yaml))
    holding, release = threading.Event(), threading.Event()

    def hold():
        with _lock:
            holding.set()
            release.wait(5)

    holder = threading.Thread(target=hold, daemon=True)
    holder.start()
    assert holding.wait(5)
    threading.Timer(0.1, release.set).start()
    pid = os.fork()
    if pid == 0:
        import signal
        signal.alarm(5)  # a child stuck on the lock dies instead of hanging the test
        try:
            ok = meta_of("FLEET_NODE_REGISTERED") is not None
        finally:
            os._exit(0 if ok else 1)
    _, status = os.waitpid(pid, 0)
    holder.join(5)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0


# A signal handler (SIGHUP calling reload()) runs on the thread it interrupts.

_NEWER = textwrap.dedent("""\
    domain: fleet
    codes:
      FLEET_NEWER:
        category: x
        action: x
        severity: info
        description: written while a reload parsed
""")


def _run_with_handler(fn, fasten_yaml, monkeypatch, handler):
    """Run fn() in a thread; the first parse it does changes the file, then
    calls handler() on that same thread, as a signal handler would. Fails
    rather than hangs if fn() never returns."""
    import threading
    import fasten.codes_yaml as cy
    real = cy._parse
    fired = []

    def parse(path):
        out = real(path)
        if not fired:
            fired.append(True)
            fasten_yaml.write_text(_NEWER)
            handler()
        return out

    monkeypatch.setattr(cy, "_parse", parse)
    errors = []

    def run():
        try:
            fn()
        except BaseException as e:  # noqa: BLE001
            errors.append(e)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(5)
    assert not t.is_alive(), "hung: the handler waited for the lock its own thread holds"
    return fired, errors


def test_a_reload_from_a_handler_during_reload_runs_after_it(fasten_yaml, clean_yaml_paths, monkeypatch):
    """The outer reload parsed the old file; the deferred one reads the new
    file after it, so the newest catalog wins."""
    load(str(fasten_yaml))
    fired, errors = _run_with_handler(reload, fasten_yaml, monkeypatch, reload)
    assert fired and not errors
    reg = registry()
    assert "FLEET_NEWER" in reg and "FLEET_DEPLOY_FAILED" not in reg


def test_a_reload_from_a_handler_during_load_runs_after_it(fasten_yaml, clean_yaml_paths, monkeypatch):
    fired, errors = _run_with_handler(lambda: load(str(fasten_yaml)), fasten_yaml, monkeypatch, reload)
    assert fired and not errors
    reg = registry()
    assert "FLEET_NEWER" in reg and "FLEET_DEPLOY_FAILED" not in reg


def test_a_load_from_a_handler_during_reload_is_refused(fasten_yaml, tmp_path, clean_yaml_paths, monkeypatch):
    load(str(fasten_yaml))
    other = tmp_path / "other.codes.yaml"
    other.write_text(_NEWER.replace("FLEET_NEWER", "EXTRA_OTHER"))
    seen = []

    def handler():
        with pytest.raises(RuntimeError, match="during a load"):
            load(str(other))
        seen.append(True)

    fired, errors = _run_with_handler(reload, fasten_yaml, monkeypatch, handler)
    assert fired and seen and not errors


def test_load_refuses_a_code_given_twice(tmp_path, clean_yaml_paths):
    p = tmp_path / "twice.codes.yaml"
    p.write_text(textwrap.dedent("""\
        domain: x
        codes:
          X_TWICE:
            severity: info
          X_TWICE:
            severity: error
    """))
    with pytest.raises(AuditCatalogError, match=f"{p}: codes: code 'X_TWICE' appears twice"):
        load(str(p))
    assert "X_TWICE" not in registry()


def test_a_merged_field_given_again_is_not_a_repeat(tmp_path, clean_yaml_paths):
    p = tmp_path / "merge.codes.yaml"
    p.write_text(textwrap.dedent("""\
        domain: x
        defaults: &d {severity: warn, category: billing}
        codes:
          X_MERGED:
            <<: *d
            severity: error
    """))
    load(str(p))
    m = registry()["X_MERGED"]
    assert (m.severity, m.category) == (Severity.ERROR, "billing")
