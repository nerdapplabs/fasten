"""How a failed insert is settled with fasten-core: the store's own refusal
as "rejected", a SQLSTATE or SQLite code for core to classify, and never the
message."""
import sqlite3

from fasten.engine import _rejects_row, _settle_failure


class _PgError(Exception):
    """A psycopg-style error: the server's SQLSTATE is in ``sqlstate``."""

    def __init__(self, sqlstate):
        super().__init__(f"value 'secret' failed ({sqlstate})")
        self.sqlstate = sqlstate


def test_a_sqlstate_goes_to_core_without_the_message():
    assert _settle_failure(_PgError("23505")) == {
        "ok": False, "error_type": "_PgError", "sqlstate": "23505"}
    assert _settle_failure(_PgError(None)) == {"ok": False, "error_type": "_PgError"}


def test_a_sqlite_code_goes_to_core():
    e = sqlite3.OperationalError("database is locked")
    e.sqlite_errorcode = 5
    assert _settle_failure(e) == {"ok": False, "error_type": "OperationalError", "sqlite_code": 5}


def test_dbapi_data_and_integrity_errors_reject():
    assert _rejects_row(sqlite3.IntegrityError("UNIQUE constraint failed"))
    assert _rejects_row(sqlite3.DataError("bad"))
    assert _settle_failure(sqlite3.DataError("bad"))["rejected"] is True
    assert not _rejects_row(sqlite3.OperationalError("database is locked"))
    assert not _rejects_row(RuntimeError("down"))
    assert "rejected" not in _settle_failure(RuntimeError("down"))


def test_a_row_fasten_core_refused_rejects():
    from fasten import core_ffi
    refused = core_ffi._rc_to_error(core_ffi.ERR_ROW_REJECTED, "row evt-1: differs")
    assert isinstance(refused, ValueError) and _rejects_row(refused)
    assert not _rejects_row(core_ffi._rc_to_error(core_ffi.ERR_BACKEND, "down"))
