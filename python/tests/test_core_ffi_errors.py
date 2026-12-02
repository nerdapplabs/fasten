"""C ABI error codes map to the right Python exception. The codes are
generated from fasten-core's FastenErrorCode by spec/codegen.py."""
from __future__ import annotations

from fasten import core_ffi
from fasten.codes import AuditCatalogError


def test_registry_codes_raise_audit_catalog_error() -> None:
    assert core_ffi._CATALOG_CODES == {6, 7, 8, 9}
    for rc in core_ffi._CATALOG_CODES:
        assert isinstance(core_ffi._rc_to_error(rc, "m"), AuditCatalogError)


def test_other_codes_raise_runtime_error() -> None:
    for rc in (core_ffi.ERR_BACKEND, core_ffi.ERR_BAD_TABLE, core_ffi.ERR_BAD_JSON,
               core_ffi.ERR_NULL_ARG, core_ffi.ERR_BAD_BACKEND,
               core_ffi.ERR_DRAINER_STOPPED, core_ffi.ERR_UNKNOWN):
        assert type(core_ffi._rc_to_error(rc, "m")) is RuntimeError
