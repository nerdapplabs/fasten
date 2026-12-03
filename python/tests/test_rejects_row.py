"""Which store errors mean the row itself was refused, and which mean the
connection was lost."""
import sqlite3

from fasten.engine import _rejects_row


class _PgError(Exception):
    """A psycopg-style error: the server's SQLSTATE is in ``sqlstate``."""

    def __init__(self, sqlstate):
        super().__init__(sqlstate)
        self.sqlstate = sqlstate


def test_rejecting_sqlstate_classes():
    for code in ("22021", "23505", "54000"):
        assert _rejects_row(_PgError(code)), code
    for code in ("08006", "40001", "42501", "42P01", "53300", "57P01", None):
        assert not _rejects_row(_PgError(code)), code


def test_dbapi_data_and_integrity_errors_reject():
    assert _rejects_row(sqlite3.IntegrityError("UNIQUE constraint failed"))
    assert _rejects_row(sqlite3.DataError("bad"))
    assert not _rejects_row(sqlite3.OperationalError("database is locked"))
    assert not _rejects_row(RuntimeError("down"))


def test_a_row_fasten_core_refused_rejects():
    from fasten import core_ffi
    refused = core_ffi._rc_to_error(core_ffi.ERR_ROW_REJECTED, "row evt-1: differs")
    assert isinstance(refused, ValueError) and _rejects_row(refused)
    assert not _rejects_row(core_ffi._rc_to_error(core_ffi.ERR_BACKEND, "down"))
