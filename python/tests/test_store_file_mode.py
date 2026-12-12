"""New SQLite store files are created 0600; existing files keep their mode."""
import contextlib
import os
import stat
import sys

import pytest

from fasten.store.sqlite import SQLiteStore
from fasten.store.stream import StreamStore

from ._sqlite_tool import sqlite_exec

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")


@pytest.fixture
def umask_022():
    old = os.umask(0o022)
    yield
    os.umask(old)


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def _open_audit(path):
    s = SQLiteStore(str(path))
    s.query(limit=1)
    return s


def _open_stream(path):
    s = StreamStore(str(path), "api_stream", stream="api")
    s.insert({"request_id": "r1", "event": "e"})
    return s


@pytest.mark.parametrize("open_store", [_open_audit, _open_stream])
def test_new_store_file_is_0600(tmp_path, umask_022, open_store):
    path = tmp_path / "store.db"
    open_store(path)
    assert _mode(path) == 0o600


@pytest.mark.parametrize("open_store", [_open_audit, _open_stream])
def test_existing_store_file_keeps_mode(tmp_path, umask_022, open_store):
    path = tmp_path / "store.db"
    path.touch()
    os.chmod(path, 0o644)
    open_store(path)
    assert _mode(path) == 0o644


@pytest.mark.parametrize("open_store", [_open_audit, _open_stream])
def test_wal_file_is_0600(tmp_path, umask_022, open_store):
    path = tmp_path / "store.db"
    store = open_store(path)
    wal = tmp_path / "store.db-wal"
    assert wal.exists()
    assert _mode(wal) == 0o600
    del store


@pytest.mark.parametrize("store_cls, args", [(SQLiteStore, ()), (StreamStore, ("sys",))])
def test_pathlib_path_is_0600(tmp_path, umask_022, store_cls, args):
    path = tmp_path / "store.db"
    store_cls(path, "t", *args)
    assert _mode(path) == 0o600


def test_file_uri_is_0600(tmp_path, umask_022):
    path = tmp_path / "my store.db"
    StreamStore("file://" + str(path).replace(" ", "%20") + "?cache=private", "t", stream="sys")
    assert _mode(path) == 0o600


def test_read_only_file_uri_creates_nothing(tmp_path, umask_022):
    path = tmp_path / "store.db"
    with pytest.raises(RuntimeError):
        StreamStore(f"file:{path}?mode=ro", "t", stream="sys")
    assert not path.exists()


@pytest.mark.parametrize("param", ["immutable=1", "vfs=memdb"])
def test_file_uri_without_a_file_to_create_creates_nothing(tmp_path, umask_022, param):
    path = tmp_path / "store.db"
    with contextlib.suppress(RuntimeError):
        StreamStore(f"file:{path}?{param}", "t", stream="sys")
    # Some SQLite versions create an empty file for immutable=1 themselves,
    # with the umask; fasten must not create one 0600 first.
    assert not path.exists() or (param == "immutable=1" and _mode(path) == 0o644)


def test_file_uri_keeps_an_invalid_escape(tmp_path, umask_022):
    StreamStore(f"file:{tmp_path}/a%zzb.db", "t", stream="sys")
    assert _mode(tmp_path / "a%zzb.db") == 0o600


def test_file_uri_path_ends_at_nul(tmp_path, umask_022):
    StreamStore(f"file:{tmp_path}/a%00x.db", "t", stream="sys")
    assert _mode(tmp_path / "a") == 0o600


@pytest.mark.parametrize("value,creates", [("TRUE", False), ("7", False), ("0", True), ("off", True)])
def test_file_uri_immutable_forms(tmp_path, umask_022, value, creates):
    path = tmp_path / "a.db"
    with contextlib.suppress(RuntimeError):
        StreamStore(f"file:{path}?immutable={value}", "t", stream="sys")
    if creates:
        assert _mode(path) == 0o600
    else:
        # SQLite may create it itself, with the umask; fasten does not first.
        assert not path.exists() or _mode(path) == 0o644


@pytest.mark.parametrize("open_store", [_open_audit, _open_stream])
def test_dangling_symlink_target_is_0600(tmp_path, umask_022, open_store):
    target = tmp_path / "target.db"
    link = tmp_path / "link.db"
    link.symlink_to(target)
    open_store(link)
    assert _mode(target) == 0o600


def test_a_relative_file_uri_opens_that_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _open_stream("file:rel.db")
    assert sorted(p.name for p in tmp_path.iterdir() if not p.name.startswith("rel.db-")) == ["rel.db"]
    assert sqlite_exec(tmp_path / "rel.db", "SELECT count(*) FROM api_stream") == [(1,)]