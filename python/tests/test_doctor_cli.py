"""fasten doctor CLI output."""

import os

import pytest

from fasten.cli import _doctor
from ._sqlite_tool import sqlite_exec


@pytest.fixture
def doctor_env(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("FASTEN_SERVICE_ID", "svc")
    monkeypatch.setenv("FASTEN_NODE_ID", "node")
    monkeypatch.delenv("FASTEN_AUDIT_DSN", raising=False)
    monkeypatch.delenv("FASTEN_API_DSN", raising=False)


def _run(capsys):
    _doctor.run(as_json=False)
    _doctor.run(as_json=True)
    return capsys.readouterr().out


@pytest.mark.parametrize("dsn", [
    "postgresql://app:s3cret@127.0.0.1:1/audit",
    "postgresql://app:s%40cret@127.0.0.1:1/audit",
    "postgresql://app:s3cret@h1:1,h2:2/audit?sslpassword=s3cret",
    "postgresql://app:s3#cret@127.0.0.1:1/audit",
    "postgresql://app:s3@cret@127.0.0.1:1/audit",
])
def test_postgres_dsn_password_is_never_printed(doctor_env, monkeypatch, capsys, tmp_path, dsn):
    monkeypatch.setenv("FASTEN_AUDIT_DSN", dsn)
    monkeypatch.setenv("FASTEN_API_DSN", dsn)
    out = _run(capsys)
    assert not any(p in out for p in ("s3cret", "s@cret", "s3#cret", "cret@"))
    assert "postgres" in out
    assert list(tmp_path.iterdir()) == []  # a postgres DSN never creates a SQLite file


@pytest.mark.parametrize("scheme", ["Postgres", "POSTGRES"])
def test_uppercase_scheme_is_described_as_init_opens_it(doctor_env, monkeypatch, capsys,
                                                        tmp_path, scheme):
    monkeypatch.setenv("FASTEN_AUDIT_DSN", f"{scheme}://app:s3cret@127.0.0.1:1/audit")
    out = _run(capsys)
    assert "audit_dsn     postgres" in out and "s3cret" not in out
    assert list(tmp_path.iterdir()) == []


def test_sqlite_path_with_credentials_is_not_printed(doctor_env, monkeypatch, capsys):
    monkeypatch.setenv("FASTEN_AUDIT_DSN", "sqlite://app:ab/cdEFGH@db")
    out = _run(capsys)
    assert "cdEFGH" not in out and "sqlite (path hidden" in out


def test_api_dsn_uppercase_scheme_is_postgres(doctor_env, monkeypatch, capsys):
    monkeypatch.setenv("FASTEN_API_DSN", "POSTGRES://app:s3cret@127.0.0.1:1/api")
    out = _run(capsys)
    assert "api_dsn       postgres" in out and "s3cret" not in out


def test_sqlite_dsn_shows_its_path(doctor_env, monkeypatch, capsys):
    from fasten.store.sqlite import SQLiteStore
    SQLiteStore.from_dsn("sqlite:///./audit.db")
    monkeypatch.setenv("FASTEN_AUDIT_DSN", "sqlite:///./audit.db")
    out = _run(capsys)
    assert "sqlite ./audit.db (connected" in out



@pytest.mark.parametrize("form", ["sqlite:///{}", "{}", "sqlite:///./{}"])
def test_absolute_and_relative_sqlite_dsns_are_opened(doctor_env, monkeypatch, capsys, tmp_path, form):
    path = tmp_path / "abs.db" if form != "sqlite:///./{}" else "abs.db"
    sqlite_exec(tmp_path / "abs.db", "CREATE TABLE audit_log (id TEXT)")
    monkeypatch.setenv("FASTEN_AUDIT_DSN", form.format(path))
    out = _run(capsys)
    assert "SQLite file not found" not in out
    assert "(connected, sample query returned 0 row[s])" in out


@pytest.mark.parametrize("form", ["./api;v2.db", "api.db", "sqlite:///./api.db",
                                  "sqlite:///{}/api.db", "{}/api.db"])
def test_api_dsn_probes_the_path_the_stream_store_opens(
        doctor_env, monkeypatch, capsys, tmp_path, form):
    from fasten.engine import _stream_store_from_dsn
    dsn = form.format(tmp_path)
    store = _stream_store_from_dsn(dsn, "api_log", "api")
    monkeypatch.setenv("FASTEN_API_DSN", dsn)
    out = _run(capsys)
    assert f"api_dsn       sqlite {store._path} (connected" in out


def test_a_missing_sqlite_file_fails_and_is_not_created(doctor_env, monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("FASTEN_AUDIT_DSN", "sqlite:///./audit.db")
    monkeypatch.setenv("FASTEN_API_DSN", "./api.db")
    out = _run(capsys)
    assert "SQLite file not found" in out
    assert list(tmp_path.iterdir()) == []


def test_doctor_does_not_alter_the_schema(doctor_env, monkeypatch, capsys, tmp_path):
    sqlite_exec(tmp_path / "audit.db", "CREATE TABLE audit_log (id TEXT)")
    monkeypatch.setenv("FASTEN_AUDIT_DSN", "sqlite:///./audit.db")
    out = _run(capsys)
    assert "(connected, sample query returned 0 row[s])" in out
    cols = [r[1] for r in sqlite_exec(tmp_path / "audit.db", "PRAGMA table_info(audit_log)")]
    assert cols == ["id"]


def test_a_libpq_keyword_dsn_is_not_printed_or_opened(doctor_env, monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("FASTEN_AUDIT_DSN", "host=db password=s3cret")
    monkeypatch.setenv("FASTEN_API_DSN", "host=x dbname=y")
    out = _run(capsys)
    assert "s3cret" not in out and out.count("unrecognised DSN") == 4
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("dsn, table", [
    ("./my dir/audit.db", "audit_log"),
    ("./plain.db?table=audit_x", "audit_x"),
])
def test_sqlite_paths_with_a_space_or_table_param_are_opened(
        doctor_env, monkeypatch, capsys, tmp_path, dsn, table):
    path = tmp_path / dsn.split("?")[0]
    path.parent.mkdir(exist_ok=True)
    sqlite_exec(path, f"CREATE TABLE {table} (id TEXT)")
    monkeypatch.setenv("FASTEN_AUDIT_DSN", dsn)
    out = _run(capsys)
    assert "unrecognised DSN" not in out
    assert "(connected, sample query returned 0 row[s])" in out


def test_an_unsupported_api_dsn_scheme_fails(doctor_env, monkeypatch, capsys):
    monkeypatch.setenv("FASTEN_API_DSN", "mysql://db/api")
    out = _run(capsys)
    assert "unsupported DSN scheme 'mysql'" in out


def test_an_unsupported_audit_dsn_scheme_names_only_the_scheme(doctor_env, monkeypatch, capsys,
                                                               tmp_path):
    monkeypatch.setenv("FASTEN_AUDIT_DSN", "mysql://u:hunter2@db/app")
    out = _run(capsys)
    assert out.count("unsupported DSN scheme 'mysql'") == 2
    assert not any(w in out for w in ("hunter2", "u:", "@db", "/app"))
    assert list(tmp_path.iterdir()) == []


def test_an_unparseable_dsn_is_reported_without_it(doctor_env, monkeypatch, capsys, tmp_path):
    dsn = "postgresql://admin:s3\uff20cret@db.internal/app"
    monkeypatch.setenv("FASTEN_AUDIT_DSN", dsn)
    monkeypatch.setenv("FASTEN_API_DSN", dsn)
    out = _run(capsys)
    assert out.count("unparseable DSN") == 4
    assert not any(w in out for w in ("admin", "s3", "cret", "db.internal"))
    assert list(tmp_path.iterdir()) == []


def test_a_libpq_keyword_dsn_with_an_at_sign_is_reported_as_init_refuses_it(
        doctor_env, monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("FASTEN_AUDIT_DSN", "host=db password=s3@cret")
    out = _run(capsys)
    assert "s3@cret" not in out and out.count("unrecognised DSN") == 2
    assert list(tmp_path.iterdir()) == []


def test_a_path_with_a_space_before_a_key_is_a_sqlite_path_as_init_opens_it(
        doctor_env, monkeypatch, capsys, tmp_path):
    (tmp_path / "sub").mkdir()
    sqlite_exec(tmp_path / "sub" / "my db=1.db", "CREATE TABLE audit_log (id TEXT)")
    monkeypatch.setenv("FASTEN_AUDIT_DSN", "sub/my db=1.db")
    out = _run(capsys)
    assert "unrecognised DSN" not in out
    assert out.count("sqlite sub/my db=1.db (connected") == 2


def test_a_postgres_url_after_a_space_is_a_sqlite_path_as_init_opens_it(
        doctor_env, monkeypatch, capsys, tmp_path):
    monkeypatch.setenv("FASTEN_AUDIT_DSN", " postgres://u:pw@h/db")
    monkeypatch.setenv("FASTEN_API_DSN", " postgres://u:pw@h/db")
    out = _run(capsys)
    assert out.count("sqlite (path hidden") == 4
    assert "pw@h" not in out and "postgres://" not in out
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("dsn", [
    "admin:s3cret@db.internal:5432/app", "db.internal:5432/app", "user:pw@host/db"])
def test_dsn_errors_name_a_scheme_only_when_the_dsn_has_one(doctor_env, monkeypatch, capsys,
                                                             tmp_path, dsn):
    monkeypatch.setenv("FASTEN_AUDIT_DSN", dsn)
    monkeypatch.setenv("FASTEN_API_DSN", dsn)
    out = _run(capsys)
    assert out.count("DSN form not recognised") == 4
    assert not any(w in out for w in ("admin", "s3cret", "db.internal", "pw@", "5432"))
    assert list(tmp_path.iterdir()) == []


def test_error_hides_details_that_contain_the_password(doctor_env, monkeypatch, capsys):
    dsn = "postgresql://app:s3cret@db"
    monkeypatch.setenv("FASTEN_AUDIT_DSN", dsn)
    monkeypatch.setattr("fasten.cli._doctor._probe",
                        lambda d, *a: (_ for _ in ()).throw(ValueError(f"bad dsn {d!r}")))
    out = _run(capsys)
    assert "s3cret" not in out
    assert "ValueError (details hidden" in out


@pytest.mark.parametrize("dsn, shown", [
    ("mysql://app:ab\\cdEFGH@127.0.0.1:1/db", "ab\\\\cdEFGH"),
    ("postgresql://db/a?password=s3cret%20PW", "s3cret+PW"),
])
def test_error_hides_escaped_and_query_passwords(doctor_env, monkeypatch, capsys, dsn, shown):
    monkeypatch.setenv("FASTEN_AUDIT_DSN", dsn)
    monkeypatch.setattr("fasten.cli._doctor._probe",
                        lambda d, *a: (_ for _ in ()).throw(ValueError(f"bad {shown}")))
    out = _run(capsys)
    assert "cdEFGH" not in out and "s3cret" not in out


def test_error_keeps_details_without_the_password(doctor_env, monkeypatch, capsys):
    monkeypatch.setenv("FASTEN_AUDIT_DSN", "postgresql://app:s3cret@db/audit")
    monkeypatch.setattr("fasten.cli._doctor._probe",
                        lambda d, *a: (_ for _ in ()).throw(OSError("connection refused")))
    out = _run(capsys)
    assert "OSError: connection refused" in out


@pytest.mark.skipif(not os.environ.get("FASTEN_TEST_POSTGRES_DSN"),
                    reason="set FASTEN_TEST_POSTGRES_DSN")
def test_the_postgres_audit_probe_connects_as_init_does(doctor_env, monkeypatch, capsys):
    # A password only in PGPASSWORD reached the server through libpq, so the
    # check passed while fasten.init failed on the same DSN.
    from urllib.parse import urlsplit, urlunsplit

    from fasten.store.postgres import PostgresStore
    full = os.environ["FASTEN_TEST_POSTGRES_DSN"]
    PostgresStore(full).close()
    u = urlsplit(full)
    bare = urlunsplit(u._replace(netloc=f"{u.username}@{u.hostname}:{u.port}"))
    monkeypatch.setenv("PGPASSWORD", u.password)
    with pytest.raises(RuntimeError):
        PostgresStore.from_dsn(bare)
    monkeypatch.setenv("FASTEN_AUDIT_DSN", bare)
    out = _run(capsys)
    assert "audit_dsn     postgres (connected" not in out
    assert "audit_dsn     postgres: " in out
    monkeypatch.setenv("FASTEN_AUDIT_DSN", full)
    assert "audit_dsn     postgres (connected" in _run(capsys)


@pytest.mark.skipif(not os.environ.get("FASTEN_TEST_POSTGRES_DSN"),
                    reason="set FASTEN_TEST_POSTGRES_DSN")
def test_the_postgres_api_probe_connects_as_init_does(doctor_env, monkeypatch, capsys):
    # The api table is probed through fasten-core, as the engine's stream
    # store opens it: a password only in PGPASSWORD fails both.
    from urllib.parse import urlsplit, urlunsplit

    from fasten.store.stream_postgres import PostgresStreamStore
    full = os.environ["FASTEN_TEST_POSTGRES_DSN"]
    PostgresStreamStore(full, "api_log", stream="api").close()
    u = urlsplit(full)
    bare = urlunsplit(u._replace(netloc=f"{u.username}@{u.hostname}:{u.port}"))
    monkeypatch.setenv("PGPASSWORD", u.password)
    with pytest.raises(RuntimeError):
        PostgresStreamStore.from_dsn(bare, "api_log", "api")
    monkeypatch.setenv("FASTEN_API_DSN", bare)
    out = _run(capsys)
    assert "api_dsn       postgres (connected" not in out
    assert "api_dsn       postgres: " in out
    monkeypatch.setenv("FASTEN_API_DSN", full)
    assert "api_dsn       postgres (connected" in _run(capsys)


@pytest.mark.skipif(not os.environ.get("FASTEN_TEST_POSTGRES_DSN"),
                    reason="set FASTEN_TEST_POSTGRES_DSN")
def test_the_postgres_syslog_probe_opens_a_sys_table():
    # A sys table has no method, path or status, so it opens only as sys.
    import uuid
    from urllib.parse import urlencode, urlsplit, urlunsplit

    from fasten.store.stream_postgres import PostgresStreamStore
    full = os.environ["FASTEN_TEST_POSTGRES_DSN"]
    table = f"doctor_sys_{uuid.uuid4().hex[:12]}"
    store = PostgresStreamStore(full, table, stream="sys")
    store.insert({"event": "e", "request_id": "r"})
    store.close()
    u = urlsplit(full)
    dsn = urlunsplit(u._replace(query="&".join(filter(None, [u.query, urlencode({"table": table})]))))
    assert _doctor._probe(dsn, True, "", "syslog") == 1
    with pytest.raises(RuntimeError, match="not a log table"):
        _doctor._probe(dsn, True, "", "api_log")
