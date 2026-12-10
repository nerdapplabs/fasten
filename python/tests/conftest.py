"""Shared fixtures for fasten unit tests."""
import json
import os

import pytest
from fasten.store.sqlite import SQLiteStore
from fasten.codes import register, Meta, Severity, RetentionClass


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item, call):
    """A test skipped for want of FASTEN_TEST_POSTGRES_DSN fails instead when
    FASTEN_REQUIRE_POSTGRES=1 says the Postgres tests must run."""
    report = yield
    if (report.skipped and os.environ.get("FASTEN_REQUIRE_POSTGRES") == "1"
            and "FASTEN_TEST_POSTGRES_DSN" in str(report.longrepr)):
        report.outcome = "failed"
        report.longrepr = "FASTEN_REQUIRE_POSTGRES=1 but FASTEN_TEST_POSTGRES_DSN is not set"
    return report


@pytest.fixture(autouse=True)
def fresh_state(monkeypatch):
    """Reset the default Engine to pre-init state before and after each test."""
    from fasten.emitter import _default
    from fasten import redact
    from fasten.transport import stdout
    monkeypatch.setattr(stdout, "_warned_stdout", False)
    monkeypatch.setattr(redact, "_noted_redact_failures", set())
    _default.reset_for_tests()
    yield
    _default.reset_for_tests()


@pytest.fixture
def mem_store():
    return SQLiteStore(":memory:")


@pytest.fixture
def initialized(mem_store, monkeypatch):
    """Initialised SDK with an in-memory store.

    Uses the ``raise`` failure strategy so emit writes synchronously and a
    test can read the store straight after. Tests of the ``queue`` drainer
    set the strategy themselves."""
    monkeypatch.setenv("FASTEN_SERVICE_ID", "test-svc")
    monkeypatch.setenv("FASTEN_NODE_ID", "test-node")
    for name in ("FASTEN_REDACT_KEYS", "FASTEN_REDACT_REPLACEMENT",
                 "FASTEN_API_DSN", "FASTEN_SYSLOG_DSN"):
        monkeypatch.delenv(name, raising=False)
    import fasten
    fasten.init(
        service_id="test-svc",
        node_id="test-node",
        audit_store=mem_store,
        audit_store_failure_strategy="raise",
    )
    yield fasten


@pytest.fixture(scope="session", autouse=True)
def register_test_codes():
    """Register codes once for the whole test session."""
    register("user", {
        "USER_CREATED": Meta(
            id="USER_CREATED", domain="user", category="account",
            action="create", severity=Severity.INFO,
            description="Test code", emitter="test",
            retention_class=RetentionClass.SHORT,
        ),
        "USER_DELETED": Meta(
            id="USER_DELETED", domain="user", category="account",
            action="delete", severity=Severity.WARN,
            description="Test delete code", emitter="test",
            retention_class=RetentionClass.LONG,
        ),
    })


def sync_core_registry():
    """Make fasten-core's registry hold exactly the codes in _registry, all
    as registered codes; no catalog file may be loaded. Core refuses a code
    it already holds, so a code dropped from _registry alone would stay
    there."""
    from fasten import core_ffi
    from fasten.codes import _meta_to_dict, _registry
    by_domain: dict = {}
    for name, meta in _registry.items():
        by_domain.setdefault(meta.domain, {})[name] = _meta_to_dict(name, meta)
    core_ffi.registry_clear()
    for domain, codes in by_domain.items():
        core_ffi.register_codes(domain, json.dumps(codes))


@pytest.fixture
def drop_codes():
    """drop_codes(*names) unregisters codes from _registry and fasten-core;
    the names given are dropped again after the test."""
    from fasten.codes import _registry
    dropped: set = set()

    def drop(*names):
        dropped.update(names)
        for name in names:
            _registry.pop(name, None)
        sync_core_registry()

    yield drop
    if dropped:
        drop(*dropped)
