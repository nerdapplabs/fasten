"""fasten verify: per-node rows, sealed and first break, read-only, with the
exit code an inspection script reads (0 clean, 1 break, 2 unverified).

Postgres is skipped unless FASTEN_TEST_POSTGRES_DSN is set."""
from __future__ import annotations

import dataclasses
import io
import json
import os
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from fasten.attrs import AuditRow
from fasten.chain import seal
from fasten.checkpoints import FileCheckpointSink, publish_checkpoints
from fasten import core_ffi
from fasten.cli import main as cli_main
from fasten.cli._verify import main as verify
from fasten.cli._verify import target
from fasten.store.sqlite import SQLiteStore

from .test_go_tables import _GO_INSERT, _go_ddl, _go_params

T0 = datetime(2026, 6, 15, 10, 30, 0, 123456, tzinfo=timezone.utc)


def _row(seq: int, node: str = "node-1", **overrides) -> AuditRow:
    fields = dict(
        id=f"evt-{node}-{seq}", origin_id=f"evt-{node}-{seq}", monotonic_seq=seq,
        timestamp=T0 + timedelta(seconds=seq), code="USER_CREATED", action="create",
        severity="info", service_id="svc", source_node_id=node, actor="a",
        actor_kind="user", target=f"u/{seq}", category="account", domain="user",
        method="sdk", request_id=f"r-{seq}", detail={"n": seq, "f": 75.0},
    )
    fields.update(overrides)
    return AuditRow(**fields)


def _chain(seqs, node: str = "node-1", **overrides) -> list[AuditRow]:
    out, prev = [], "genesis"
    for seq in seqs:
        row = seal(prev, _row(seq, node, **overrides))
        prev = row.hash
        out.append(row)
    return out


def run(*args: str) -> tuple[int, str, str]:
    """verify's exit code, stdout and stderr, parsed from CLI-style args."""
    out, err = io.StringIO(), io.StringIO()
    opts = {"dsn": None, "node": None, "checkpoints": None, "json": False, "purged-at": None}
    it = iter(args)
    for a in it:
        if a == "--json":
            opts["json"] = True
        else:
            opts[a.lstrip("-")] = next(it)
    code = verify(opts["dsn"], opts["node"], opts["checkpoints"], opts["json"], out, err,
                  purged_at=opts["purged-at"])
    return code, out.getvalue(), err.getvalue()


def report(*args: str) -> tuple[int, dict]:
    code, out, _ = run(*args, "--json")
    return code, json.loads(out)


@pytest.fixture
def sqlite_dsn(tmp_path):
    """A Python SQLite store and its DSN."""
    path = tmp_path / "audit.db"
    return SQLiteStore(str(path)), f"sqlite:///{path}"


def _fill(store, rows):
    for r in rows:
        store.insert_replicated(r)


def test_clean_chain_exits_0(sqlite_dsn):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2, 3]) + _chain([1, 2], node="node-2"))
    code, out, err = run("--dsn", dsn)
    assert (code, err) == (0, "")
    lines = out.splitlines()
    assert lines[0].startswith("table audit_log (sqlite)")
    assert lines[1].split() == ["NODE", "ROWS", "SEALED", "FIRST", "BREAK", "REASON"]
    assert lines[2].split() == ["node-1", "3", "3", "-"]
    assert lines[3].split() == ["node-2", "2", "2", "-"]
    assert lines[4] == "result: clean, 5 sealed rows on 2 nodes"


def test_json_report_is_stable(sqlite_dsn):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2]))
    code, r = report("--dsn", dsn)
    assert code == 0
    assert r == {
        "backend": "sqlite", "table": "audit_log", "node": None, "checkpoints": None,
        "purged_at": None, "checkpoints_skipped": 0,
        "result": "clean", "exit": 0,
        "nodes": [
            {"node": "node-1", "rows": 2, "sealed": 2, "unsealed": 0, "first_seq": 1,
             "starts_at_genesis": True, "first_break_at": None, "reason": None,
             "unverified": None, "purged": False},
        ],
    }


def test_a_tampered_row_exits_1_naming_node_and_seq(sqlite_dsn, tmp_path):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2, 3]) + _chain([1, 2], node="node-2"))
    with sqlite3.connect(tmp_path / "audit.db") as conn:
        conn.execute("UPDATE audit_log SET actor = 'mallory' WHERE id = 'evt-node-1-2'")
    code, r = report("--dsn", dsn)
    assert (code, r["result"]) == (1, "break")
    n1, n2 = r["nodes"]
    assert (n1["node"], n1["first_break_at"]) == ("node-1", 2)
    assert n1["reason"] == "row evt-node-1-2: hash mismatch"
    assert n2["first_break_at"] is None
    _, out, _ = run("--dsn", dsn)
    assert out.splitlines()[-1] == "result: break on 1 of 2 nodes"


def test_a_node_with_nothing_sealed_cannot_be_verified(sqlite_dsn):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2]))
    store.insert_originated(dataclasses.replace(_row(1, node="legacy"), hash="", prev_hash=""))
    code, r = report("--dsn", dsn)
    assert (code, r["result"]) == (2, "unverified")
    got = [(n["node"], n["rows"], n["sealed"]) for n in r["nodes"]]
    assert got == [("legacy", 1, 0), ("node-1", 2, 2)]
    _, out, _ = run("--dsn", dsn)
    assert "nothing sealed" in out
    assert out.splitlines()[-1] == "result: unverified on 1 of 2 nodes"


def test_an_empty_table_cannot_be_verified(sqlite_dsn):
    _, dsn = sqlite_dsn
    code, r = report("--dsn", dsn)
    assert (code, r["nodes"]) == (2, [])
    assert run("--dsn", dsn)[1].splitlines() == [
        "table audit_log (sqlite)", "NODE  ROWS  SEALED  FIRST BREAK  REASON",
        "result: unverified, no rows to check",
    ]


def test_a_missing_table_or_file_exits_2_and_creates_nothing(tmp_path):
    path = tmp_path / "none.db"
    code, out, err = run("--dsn", f"sqlite:///{path}")
    assert (code, out) == (2, "")
    assert err.startswith("fasten verify: ") and "no such database file" in err
    assert not path.exists()

    path = tmp_path / "other.db"
    sqlite3.connect(path).execute("CREATE TABLE users (id TEXT)").connection.commit()
    code, r = report("--dsn", f"sqlite:///{path}?table=audit_log")
    assert (code, r["result"]) == (2, "unverified")
    assert r["error"] == "table audit_log does not exist"
    code, r = report("--dsn", f"sqlite:///{path}?table=users")
    assert "users is not an audit table" in r["error"]
    tables = sqlite3.connect(path).execute("SELECT name FROM sqlite_master").fetchall()
    assert tables == [("users",)]


def test_no_dsn_exits_2(monkeypatch):
    monkeypatch.delenv("FASTEN_AUDIT_DSN", raising=False)
    code, _, err = run()
    assert code == 2 and "pass --dsn or set FASTEN_AUDIT_DSN" in err


def test_dsn_defaults_to_the_audit_dsn_variable(sqlite_dsn, monkeypatch):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1]))
    monkeypatch.setenv("FASTEN_AUDIT_DSN", dsn)
    assert run()[0] == 0


def test_node_option_verifies_one_node(sqlite_dsn, tmp_path):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2]) + _chain([1, 2], node="node-2"))
    with sqlite3.connect(tmp_path / "audit.db") as conn:
        conn.execute("UPDATE audit_log SET actor = 'mallory' WHERE id = 'evt-node-2-1'")
    code, r = report("--dsn", dsn, "--node", "node-1")
    assert (code, [n["node"] for n in r["nodes"]], r["node"]) == (0, ["node-1"], "node-1")
    assert report("--dsn", dsn, "--node", "node-2")[0] == 1


def test_checkpoints_catch_a_chain_resealed_from_genesis(sqlite_dsn, tmp_path):
    """A wholesale re-seal is internally consistent, so only checkpoints
    published before it can show it."""
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2, 3]))
    cp_file = tmp_path / "checkpoints.jsonl"
    publish_checkpoints(store, FileCheckpointSink(str(cp_file)))
    assert report("--dsn", dsn, "--checkpoints", str(cp_file))[0] == 0

    with sqlite3.connect(tmp_path / "audit.db") as conn:
        conn.execute("DELETE FROM audit_log")
    _fill(store, _chain([1, 2, 3], actor="rewritten"))
    assert report("--dsn", dsn)[0] == 0
    code, r = report("--dsn", dsn, "--checkpoints", str(cp_file))
    assert (code, r["checkpoints"]) == (1, str(cp_file))
    assert r["nodes"][0]["reason"] == "row evt-node-1-3: hash differs from checkpoint at seq 3"


def test_purged_at_drops_checkpoints_taken_before_the_purge(sqlite_dsn, tmp_path):
    """After a purge, a checkpoint taken before it falls among the purged
    rows and fails; --purged-at leaves it out."""
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2, 3]))
    cp_file = tmp_path / "checkpoints.jsonl"
    publish_checkpoints(store, FileCheckpointSink(str(cp_file)))
    with sqlite3.connect(tmp_path / "audit.db") as conn:
        conn.execute("DELETE FROM audit_log WHERE monotonic_seq < 3")
    # The chain no longer starts at genesis: only --purged-at accounts for it.
    code, r = report("--dsn", dsn, "--checkpoints", str(cp_file))
    assert (code, r["nodes"][0]["first_seq"], r["nodes"][0]["starts_at_genesis"]) == (2, 3, False)
    assert report("--dsn", dsn, "--checkpoints", str(cp_file),
                  "--purged-at", "2026-01-01T00:00:00Z")[0] == 0
    # Purge the rest; the next row is the node's first sealed row left.
    with sqlite3.connect(tmp_path / "audit.db") as conn:
        conn.execute("DELETE FROM audit_log WHERE monotonic_seq = 3")
    # The next row is written after the purge.
    _fill(store, [seal("genesis", _row(4, timestamp=datetime.now(timezone.utc) + timedelta(seconds=5)))])
    assert report("--dsn", dsn, "--checkpoints", str(cp_file))[0] == 1
    later = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    publish_checkpoints(store, FileCheckpointSink(str(cp_file)))
    code, r = report("--dsn", dsn, "--checkpoints", str(cp_file), "--purged-at", later)
    assert (code, r["purged_at"]) == (0, later)
    assert run("--dsn", dsn, "--purged-at", later)[0] == 0


def test_a_checkpointed_node_with_no_rows_is_a_break(sqlite_dsn, tmp_path):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2]) + _chain([1], node="gone"))
    cp_file = tmp_path / "checkpoints.jsonl"
    publish_checkpoints(store, FileCheckpointSink(str(cp_file)))
    with sqlite3.connect(tmp_path / "audit.db") as conn:
        conn.execute("DELETE FROM audit_log WHERE source_node_id = 'gone'")
    code, r = report("--dsn", dsn, "--checkpoints", str(cp_file))
    gone = next(n for n in r["nodes"] if n["node"] == "gone")
    assert (code, gone["rows"]) == (1, 0)
    assert gone["reason"] == "node 'gone': no rows, but checkpointed at seq 1"


def test_the_cli_entry_point_runs_verify(sqlite_dsn, capsys):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1]))
    assert cli_main(["verify", "--dsn", dsn, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["result"] == "clean"


def test_verify_never_writes_to_the_table(sqlite_dsn, tmp_path):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2]))
    path = tmp_path / "audit.db"
    before = path.read_bytes()
    assert run("--dsn", dsn)[0] == 0
    assert path.read_bytes() == before


# Postgres

@pytest.fixture
def pg_dsn():
    dsn = os.getenv("FASTEN_TEST_POSTGRES_DSN")
    if not dsn:
        pytest.skip("FASTEN_TEST_POSTGRES_DSN not set")
    return dsn


def test_postgres_python_table(pg_dsn):
    import psycopg

    from fasten.store.postgres import PostgresStore
    table = f"vfy_{uuid.uuid4().hex[:10]}"
    store = PostgresStore(pg_dsn, table=table)
    try:
        _fill(store, _chain([1, 2, 3]))
        sep = "&" if "?" in pg_dsn else "?"
        code, r = report("--dsn", f"{pg_dsn}{sep}table={table}")
        assert (code, r["backend"], r["table"]) == (0, "postgres", table)
        assert r["nodes"][0]["sealed"] == 3
    finally:
        store.close()
        with psycopg.connect(pg_dsn) as conn:
            conn.execute(f"DROP TABLE IF EXISTS {table}")


def test_postgres_go_table_with_timestamptz(pg_dsn):
    """The Go SDK's own table: TIMESTAMPTZ timestamps, read in the form Go
    hashed. A tampered row is still found."""
    import psycopg
    table = f"vfy_go_{uuid.uuid4().hex[:10]}"
    rows = _chain([1, 2, 3])
    try:
        with psycopg.connect(pg_dsn) as conn:
            conn.execute(_go_ddl(table, postgres=True))
            for r in rows:
                conn.execute(_GO_INSERT.format(t=table), _go_params(r, r.timestamp))
        sep = "&" if "?" in pg_dsn else "?"
        dsn = f"{pg_dsn}{sep}table={table}"
        code, r = report("--dsn", dsn)
        assert (code, r["nodes"][0]["sealed"]) == (0, 3), r
        with psycopg.connect(pg_dsn) as conn:
            conn.execute(f"UPDATE {table} SET target = 'x' WHERE monotonic_seq = 2")
        code, r = report("--dsn", dsn)
        assert (code, r["nodes"][0]["first_break_at"]) == (1, 2)
    finally:
        with psycopg.connect(pg_dsn) as conn:
            conn.execute(f"DROP TABLE IF EXISTS {table}")


# DSN forms

@pytest.mark.parametrize(("dsn", "want"), [
    ("postgresql://u@h/db?sslmode=require&table=t", ("postgres", "postgresql://u@h/db?sslmode=require", "t")),
    ("postgres://u@h/db?options=-c%20search_path%3Dx&table=t",
     ("postgres", "postgres://u@h/db?options=-c%20search_path%3Dx", "t")),
    ("postgres://u@h/db", ("postgres", "postgres://u@h/db", "audit_log")),
    ("postgres://u:p%40ss@h/db?table=t", ("postgres", "postgres://u:p%40ss@h/db", "t")),
    ("sqlite:////var/a.db?table=x", ("sqlite", "/var/a.db", "x")),
    ("/var/a.db", ("sqlite", "/var/a.db", "audit_log")),
])
def test_target_reads_the_dsn_without_changing_the_rest(dsn, want):
    assert target(dsn) == want


@pytest.mark.parametrize("dsn", ["postgres://u@h/db?table=", "sqlite:///", "sqlite:////a.db?table="])
def test_target_refuses_an_empty_path_or_table(dsn):
    with pytest.raises(ValueError):
        target(dsn)


def test_sqlite_dsn_forms_name_the_same_table(tmp_path, monkeypatch):
    path = tmp_path / "audit.db"
    store = SQLiteStore(str(path), table="custom")
    _fill(store, _chain([1]))
    monkeypatch.chdir(tmp_path)
    for dsn in (f"sqlite:///{path}?table=custom", f"{path}?table=custom", "sqlite:///./audit.db?table=custom"):
        code, r = report("--dsn", dsn)
        assert (code, r["table"]) == (0, "custom"), dsn


# Results across nodes

def test_a_break_wins_over_a_node_that_cannot_be_verified(sqlite_dsn, tmp_path):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2]) + _chain([1, 2], node="node-2"))
    store.insert_originated(dataclasses.replace(_row(1, node="legacy"), hash="", prev_hash=""))
    with sqlite3.connect(tmp_path / "audit.db") as conn:
        conn.execute("UPDATE audit_log SET actor = 'mallory' WHERE id = 'evt-node-2-1'")
    code, r = report("--dsn", dsn)
    assert (code, r["result"]) == (1, "break")
    _, out, _ = run("--dsn", dsn)
    lines = out.splitlines()
    assert lines[-1] == "result: break on 1 of 3 nodes"
    assert lines[2].split() == ["legacy", "1", "0", "-", "nothing", "sealed"]
    assert lines[4].split() == ["node-2", "2", "2", "1", "row", "evt-node-2-1:", "hash", "mismatch"]


def _go_sqlite_table(path, rows_by_node):
    """A table the Go SDK created on SQLite, its rows sealed by core over
    detail text written with number tokens Python renders differently."""
    with sqlite3.connect(path) as conn:
        conn.executescript(_go_ddl("audit_log", postgres=False))
        for node, n in rows_by_node.items():
            prev = "genesis"
            for seq in range(1, n + 1):
                detail = '{"big":12345678901234567890,"f":75,"g":1e3,"neg":-0.0}'
                base = dataclasses.replace(_row(seq, node), detail={})
                text = json.dumps(base.to_dict()).replace('"detail": {}', f'"detail": {detail}')
                sealed = json.loads(core_ffi.chain_seal(prev, text).replace(detail, "{}"))
                conn.execute(_GO_INSERT.format(t="audit_log").replace("%s", "?"), (
                    base.id, base.origin_id, seq, sealed["timestamp"], base.code, base.action,
                    base.severity, base.service_id, node, None, base.actor, base.actor_kind,
                    base.target, base.category, base.domain, base.method, base.request_id, detail,
                    0, None, "1", sealed["hash"], prev, "2", sealed["detail_salt"],
                    sealed["detail_commitment"]))
                prev = sealed["hash"]


@pytest.mark.parametrize("nodes", [{"go-1": 3}, {"go-1": 3, "go-2": 2}])
def test_rows_another_sdk_wrote_verify_from_their_stored_text(tmp_path, nodes):
    """Both paths: one node, whose rows are verified from the first read, and
    several, each read again on its own."""
    path = tmp_path / "go.db"
    _go_sqlite_table(path, nodes)
    code, r = report("--dsn", f"sqlite:///{path}")
    assert (code, [n["sealed"] for n in r["nodes"]]) == (0, list(nodes.values())), r
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE audit_log SET detail = replace(detail, '1e3', '1e4') WHERE id = 'evt-go-1-2'")
    code, r = report("--dsn", f"sqlite:///{path}")
    assert (code, r["nodes"][0]["first_break_at"]) == (1, 2)


# Options through the real argument parser

def test_every_option_reaches_verify_through_the_cli(sqlite_dsn, tmp_path, capsys):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2]) + _chain([1, 2], node="node-2"))
    cp_file = str(tmp_path / "checkpoints.jsonl")
    since = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    publish_checkpoints(store, FileCheckpointSink(cp_file))
    with sqlite3.connect(tmp_path / "audit.db") as conn:
        conn.execute("UPDATE audit_log SET actor = 'mallory' WHERE id = 'evt-node-2-1'")

    args = ["verify", "--dsn", dsn, "--checkpoints", cp_file, "--purged-at", since, "--json"]
    assert cli_main(args + ["--node", "node-1"]) == 0
    r = json.loads(capsys.readouterr().out)
    assert (r["node"], r["checkpoints"], r["purged_at"]) == ("node-1", cp_file, since)
    assert r["nodes"] == [{"node": "node-1", "rows": 2, "sealed": 2, "unsealed": 0,
                           "first_seq": 1, "starts_at_genesis": True, "checkpoints": 1,
                           "checkpoints_before_purge": 0, "first_break_at": None,
                           "reason": None, "unverified": None, "purged": False}]
    assert cli_main(args + ["--node", "node-2"]) == 1
    capsys.readouterr()

    assert cli_main(["verify", "--dsn", dsn]) == 1
    out, err = capsys.readouterr()
    assert out.startswith("table audit_log (sqlite)") and err == ""
    assert cli_main(["verify", "--dsn", f"sqlite:///{tmp_path}/none.db"]) == 2
    out, err = capsys.readouterr()
    assert out == "" and err.startswith("fasten verify: ")


def test_node_with_checkpoints(sqlite_dsn, tmp_path):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2]) + _chain([1], node="gone"))
    cp_file = str(tmp_path / "checkpoints.jsonl")
    publish_checkpoints(store, FileCheckpointSink(cp_file))
    with sqlite3.connect(tmp_path / "audit.db") as conn:
        conn.execute("DELETE FROM audit_log WHERE source_node_id = 'gone'")
    code, r = report("--dsn", dsn, "--node", "node-1", "--checkpoints", cp_file)
    assert (code, [n["node"] for n in r["nodes"]]) == (0, ["node-1"])
    code, r = report("--dsn", dsn, "--node", "gone", "--checkpoints", cp_file)
    assert (code, r["nodes"][0]["reason"]) == (1, "node 'gone': no rows, but checkpointed at seq 1")
    code, r = report("--dsn", dsn, "--node", "nosuch")
    assert (code, r["nodes"]) == (2, [{"node": "nosuch", "rows": 0, "sealed": 0, "unsealed": 0,
                                       "first_seq": None, "starts_at_genesis": None,
                                       "first_break_at": None, "reason": None,
                                       "unverified": "nothing sealed", "purged": False}])
    assert report("--dsn", dsn, "--node", "")[1]["error"] == "--node is empty"


def test_a_node_without_a_checkpoint_cannot_be_verified_against_them(sqlite_dsn, tmp_path):
    """Asked to verify against checkpoints, a node that has none is not
    reported clean: its tail is not covered."""
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2]))
    cp_file = str(tmp_path / "checkpoints.jsonl")
    publish_checkpoints(store, FileCheckpointSink(cp_file))
    _fill(store, _chain([1], node="new"))
    code, r = report("--dsn", dsn, "--checkpoints", cp_file)
    assert (code, r["result"]) == (2, "unverified")
    assert [(n["node"], n["checkpoints"]) for n in r["nodes"]] == [("new", 0), ("node-1", 1)]
    _, out, _ = run("--dsn", dsn, "--checkpoints", cp_file)
    lines = out.splitlines()
    assert lines[1].split() == ["NODE", "ROWS", "SEALED", "CHECKPOINTS", "FIRST", "BREAK", "REASON"]
    assert lines[2].split() == ["new", "1", "1", "0", "-", "no", "checkpoint", "for", "this", "node"]
    assert lines[-1] == "result: unverified on 1 of 2 nodes"


# Checkpoint files and --purged-at

def test_checkpoints_that_do_not_apply_are_an_error(sqlite_dsn, tmp_path):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1]))
    empty = tmp_path / "empty.jsonl"
    empty.write_text("\n")
    assert report("--dsn", dsn, "--checkpoints", str(empty))[1]["error"] == f"{empty} has no checkpoints"
    cp_file = str(tmp_path / "checkpoints.jsonl")
    publish_checkpoints(store, FileCheckpointSink(cp_file))
    # A checkpoint among the rows still there is checked whatever --purged-at says.
    code, r = report("--dsn", dsn, "--checkpoints", cp_file, "--purged-at", "2099-01-01T00:00:00Z")
    assert (code, r["nodes"][0]["checkpoints"], r["nodes"][0]["checkpoints_before_purge"]) == (0, 1, 0)


def test_an_unfinished_last_checkpoint_line_is_reported(sqlite_dsn, tmp_path):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1]))
    cp_file = tmp_path / "checkpoints.jsonl"
    publish_checkpoints(store, FileCheckpointSink(str(cp_file)))
    with open(cp_file, "a") as f:
        f.write('{"source_node_id": "node-1", "monot')
    code, r = report("--dsn", dsn, "--checkpoints", str(cp_file))
    assert (code, r["checkpoints_skipped"]) == (0, 1)
    assert "note: 1 unfinished checkpoint line skipped" in run("--dsn", dsn, "--checkpoints", str(cp_file))[1]


@pytest.mark.parametrize(("purged_at", "error"), [
    ("yesterday", "Invalid isoformat string"),
    ("2026-06-15T10:30:00", "--purged-at needs a UTC offset or Z"),
    ("0001-01-01T00:00:00+01:00", ""),
])
def test_a_bad_purged_at_is_an_error_not_a_break(sqlite_dsn, tmp_path, purged_at, error):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1]))
    cp_file = str(tmp_path / "checkpoints.jsonl")
    publish_checkpoints(store, FileCheckpointSink(cp_file))
    code, out, err = run("--dsn", dsn, "--checkpoints", cp_file, "--purged-at", purged_at)
    assert (code, out) == (2, "")
    assert err.startswith("fasten verify: ") and error in err


@pytest.mark.parametrize("args", [
    (),
    ("--purged-at", "yesterday"),
    ("--checkpoints", "/nonexistent/checkpoints.jsonl"),
])
def test_errors_in_json_mode_are_one_object_on_stdout(sqlite_dsn, monkeypatch, args):
    _, dsn = sqlite_dsn
    monkeypatch.delenv("FASTEN_AUDIT_DSN", raising=False)
    full = args if not args else ("--dsn", dsn) + args
    code, out, err = run(*full, "--json")
    assert (code, err, out.count("\n")) == (2, "", 1)
    got = json.loads(out)
    assert set(got) == {"result", "exit", "error"} and (got["result"], got["exit"]) == ("unverified", 2)


def test_a_malformed_checkpoints_file_is_an_error(sqlite_dsn, tmp_path):
    _, dsn = sqlite_dsn
    bad = tmp_path / "bad.jsonl"
    bad.write_text('{"x": 1}\n')
    assert report("--dsn", dsn, "--checkpoints", str(bad))[0] == 2


def test_an_unexpected_error_is_unverified_not_a_break(sqlite_dsn, monkeypatch):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1]))
    def boom(*_args):
        raise MemoryError
    monkeypatch.setattr(core_ffi, "store_verify_node", boom)
    code, r = report("--dsn", dsn)
    assert (code, r["error"]) == (2, "MemoryError")


# Unsealed rows next to a chain

def _add_unsealed(store, path, seq: int, node: str = "node-1") -> None:
    """A row with no hash, as a store holds one written before sealing."""
    _fill(store, [seal("genesis", _row(seq, node))])
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE audit_log SET hash = '', prev_hash = '' WHERE id = ?",
                     (f"evt-{node}-{seq}",))


def test_an_unsealed_row_below_the_chain_cannot_be_verified(sqlite_dsn, tmp_path):
    """The chain does not cover a row below its first sealed seq, so it could
    have been added at any time: not clean."""
    store, dsn = sqlite_dsn
    _fill(store, _chain([2, 3]))
    _add_unsealed(store, tmp_path / "audit.db", 1)
    code, r = report("--dsn", dsn)
    assert (code, r["result"]) == (2, "unverified")
    n = r["nodes"][0]
    assert (n["rows"], n["sealed"], n["unsealed"], n["first_break_at"]) == (3, 2, 1, None)
    _, out, _ = run("--dsn", dsn)
    assert out.splitlines()[2].endswith("1 unsealed row not covered by the chain")
    assert out.splitlines()[-1] == "result: unverified on 1 of 1 nodes"


def test_an_unsealed_row_after_the_chain_started_is_a_break(sqlite_dsn, tmp_path):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2]))
    _add_unsealed(store, tmp_path / "audit.db", 3)
    code, r = report("--dsn", dsn)
    assert (code, r["result"], r["nodes"][0]["first_break_at"]) == (1, "break", 3)


# Empty values and failed writes

@pytest.mark.parametrize(("flag", "as_json"), [
    ("--dsn", False), ("--dsn", True), ("--checkpoints", False), ("--checkpoints", True),
    ("--purged-at", False), ("--purged-at", True),
])
def test_an_empty_option_value_is_an_error_not_unset(sqlite_dsn, tmp_path, monkeypatch, flag, as_json):
    """An unset shell variable gives an empty value: a verify asked for
    checkpoints must not pass without them, nor --dsn "" read another table."""
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2]))
    cp_file = str(tmp_path / "checkpoints.jsonl")
    publish_checkpoints(store, FileCheckpointSink(cp_file))
    monkeypatch.setenv("FASTEN_AUDIT_DSN", dsn)
    args = {"--dsn": ("--dsn", ""), "--checkpoints": ("--dsn", dsn, "--checkpoints", ""),
            "--purged-at": ("--dsn", dsn, "--checkpoints", cp_file, "--purged-at", "")}[flag]
    code, out, err = run(*args, *(("--json",) if as_json else ()))
    assert code == 2
    message = json.loads(out)["error"] if as_json else err
    assert f"{flag} is empty" in message


class _Unwritable(io.StringIO):
    def __init__(self, exc: Exception) -> None:
        super().__init__()
        self.exc = exc

    def write(self, _s: str) -> int:
        raise self.exc


@pytest.mark.parametrize("exc", [
    BrokenPipeError(32, "Broken pipe"),
    UnicodeEncodeError("ascii", "n\u00f6de", 1, 2, "ordinal not in range"),
])
@pytest.mark.parametrize("as_json", [False, True])
def test_a_report_that_cannot_be_written_is_unverified_not_a_break(sqlite_dsn, tmp_path, exc, as_json):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2]))
    with sqlite3.connect(tmp_path / "audit.db") as conn:
        conn.execute("UPDATE audit_log SET actor = 'mallory' WHERE id = 'evt-node-1-2'")
    out, err = _Unwritable(exc), io.StringIO()
    assert verify(dsn, None, None, as_json, out, err) == 2


def test_the_cli_entry_point_is_unverified_when_stdout_is_closed(sqlite_dsn, monkeypatch):
    store, dsn = sqlite_dsn
    _fill(store, _chain([1]))
    monkeypatch.setattr("sys.stdout", _Unwritable(BrokenPipeError(32, "Broken pipe")))
    assert cli_main(["verify", "--dsn", dsn]) == 2


# Purges claimed by the operator, the chain's start, one snapshot, output

def _cp_file(store, path) -> str:
    publish_checkpoints(store, FileCheckpointSink(str(path)))
    return str(path)


def _delete(path, where: str) -> None:
    with sqlite3.connect(path) as conn:
        conn.execute(f"DELETE FROM audit_log WHERE {where}")


def test_purged_at_cannot_hide_a_cut_off_tail(sqlite_dsn, tmp_path):
    """Rows 8-10 cut off and a new checkpoint at 7: the checkpoint at 10 is
    among the rows still there (seq 10 is above the first row), so it is
    checked whatever --purged-at says."""
    store, dsn = sqlite_dsn
    db = tmp_path / "audit.db"
    _fill(store, _chain(range(1, 11)))
    cp_file = _cp_file(store, tmp_path / "checkpoints.jsonl")
    _delete(db, "monotonic_seq >= 8")
    between = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    _cp_file(store, cp_file)
    code, r = report("--dsn", dsn, "--checkpoints", cp_file, "--purged-at", between)
    assert code == 1
    assert "seq 10" in r["nodes"][0]["reason"], r["nodes"][0]["reason"]


def test_purged_at_cannot_hide_a_resealed_tail(sqlite_dsn, tmp_path):
    store, dsn = sqlite_dsn
    db = tmp_path / "audit.db"
    rows = _chain(range(1, 6))
    _fill(store, rows)
    cp_file = _cp_file(store, tmp_path / "checkpoints.jsonl")
    _delete(db, "monotonic_seq >= 4")
    prev = rows[2].hash
    for seq in (4, 5):
        row = seal(prev, _row(seq, actor="mallory"))
        _fill(store, [row])
        prev = row.hash
    between = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    _cp_file(store, cp_file)
    code, r = report("--dsn", dsn, "--checkpoints", cp_file, "--purged-at", between)
    assert (code, r["nodes"][0]["first_break_at"]) == (1, 5)


def test_rows_deleted_from_the_start_are_unverified_without_purged_at(sqlite_dsn, tmp_path):
    store, dsn = sqlite_dsn
    _fill(store, _chain(range(1, 6)))
    _delete(tmp_path / "audit.db", "monotonic_seq IN (1, 2)")
    code, r = report("--dsn", dsn)
    n = r["nodes"][0]
    assert (code, n["first_seq"], n["starts_at_genesis"]) == (2, 3, False)
    assert n["unverified"].startswith("chain starts at seq 3, not at genesis")
    _, out, _ = run("--dsn", dsn)
    assert "chain starts at seq 3, not at genesis" in out.splitlines()[2]
    code, out, _ = run("--dsn", dsn, "--purged-at", "2026-01-01T00:00:00Z")
    assert code == 0 and out.splitlines()[2].endswith("rows before seq 3 purged")


def test_a_node_whose_rows_and_checkpoints_all_predate_the_purge_is_reported_as_purged(sqlite_dsn, tmp_path):
    """Deleting a whole node looks the same as purging it, so the node stays
    in the report rather than dropping out."""
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2]) + _chain([1], node="old"))
    cp_file = _cp_file(store, tmp_path / "checkpoints.jsonl")
    _delete(tmp_path / "audit.db", "source_node_id = 'old'")
    later = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    _cp_file(store, cp_file)
    assert report("--dsn", dsn, "--checkpoints", cp_file)[0] == 1
    code, r = report("--dsn", dsn, "--checkpoints", cp_file, "--purged-at", later)
    assert code == 0
    assert [(n["node"], n["purged"], n["checkpoints_before_purge"]) for n in r["nodes"]] == [
        ("node-1", False, 0), ("old", True, 1)]
    _, out, _ = run("--dsn", dsn, "--checkpoints", cp_file, "--purged-at", later)
    assert any(line.startswith("old") and line.endswith("every row purged") for line in out.splitlines())


def test_a_node_emptied_by_a_purge_and_restarted_is_unverified_not_broken(sqlite_dsn, tmp_path):
    """A purge that empties a node lets its seqs start again at 1, so an
    older checkpoint at seq 3 meets a different row: that looks the same as
    a re-seal, so the node is unverified, not broken (and not clean)."""
    store, dsn = sqlite_dsn
    db = tmp_path / "audit.db"
    _fill(store, _chain([1, 2, 3]))
    cp_file = _cp_file(store, tmp_path / "checkpoints.jsonl")
    _delete(db, "1 = 1")
    later = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    _fill(store, _chain([1, 2, 3, 4], target="restarted",
                        timestamp=datetime.now(timezone.utc) + timedelta(seconds=5)))
    assert report("--dsn", dsn, "--checkpoints", cp_file)[0] == 1
    code, r = report("--dsn", dsn, "--checkpoints", cp_file, "--purged-at", later)
    n = r["nodes"][0]
    assert (code, n["first_break_at"], n["starts_at_genesis"]) == (2, None, True)
    assert "looks the same as a re-seal" in n["unverified"]


def test_a_chain_continued_from_a_forged_row_breaks_at_the_checkpoint_below(sqlite_dsn, tmp_path):
    """Rows 1-10 deleted with the checkpointed tail, and sealed rows 11-12
    added that do not link to row 10: the checkpoint at 10 is below the first
    row, but still pins what row 11 must link to."""
    store, dsn = sqlite_dsn
    db = tmp_path / "audit.db"
    rows = _chain(range(1, 11))
    _fill(store, rows)
    cp_file = _cp_file(store, tmp_path / "checkpoints.jsonl")
    _delete(db, "monotonic_seq <= 10")
    later = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    forged, prev = [], "f" * 64
    for seq in (11, 12):
        row = seal(prev, _row(seq))
        forged.append(row)
        prev = row.hash
    _fill(store, forged)
    code, r = report("--dsn", dsn, "--checkpoints", cp_file, "--purged-at", later)
    assert (code, r["nodes"][0]["first_break_at"]) == (1, 11)
    assert "does not link to the checkpoint at seq 10" in r["nodes"][0]["reason"]
    # The real continuation of row 10 is clean.
    _delete(db, "1 = 1")
    real, prev = [], rows[-1].hash
    for seq in (11, 12):
        row = seal(prev, _row(seq))
        real.append(row)
        prev = row.hash
    _fill(store, real)
    _cp_file(store, cp_file)  # published again after the purge
    assert report("--dsn", dsn, "--checkpoints", cp_file, "--purged-at", later)[0] == 0


def test_a_node_emptied_while_verify_runs_is_not_reported_clean(sqlite_dsn, tmp_path, monkeypatch):
    """Each node is read in its own pages, one node after another: a node
    whose rows are deleted after the list of nodes was read shows as having
    nothing sealed, never as clean."""
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2]) + _chain([1, 2], node="node-2"))
    real = core_ffi.store_verify_node
    calls = []

    def then_delete(handle, node, cps, partial, page_rows=0):
        calls.append(node)
        out = real(handle, node, cps, partial, page_rows)
        _delete(tmp_path / "audit.db", "source_node_id = 'node-2'")
        return out

    monkeypatch.setattr(core_ffi, "store_verify_node", then_delete)
    code, r = report("--dsn", dsn)
    assert calls == ["node-1", "node-2"]
    assert (code, [(n["node"], n["rows"], n["unverified"]) for n in r["nodes"]]) == (
        2, [("node-1", 2, None), ("node-2", 0, "nothing sealed")])


def test_rows_keep_their_stored_text_when_split_by_node(sqlite_dsn, tmp_path):
    """75.0 and an integer past 64 bits reach the hash as stored."""
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2], detail={"f": 75.0, "big": 2 ** 70})
          + _chain([1], node="node-2", detail={"f": 75.0, "big": 2 ** 70}))
    code, r = report("--dsn", dsn)
    assert (code, [n["sealed"] for n in r["nodes"]]) == (0, [2, 1])


def test_control_characters_in_stored_names_are_escaped(tmp_path):
    path = tmp_path / "audit.db"
    store = SQLiteStore(str(path))
    evil = "a\nresult: clean, 5 sealed rows on 2 nodes\n\x1b[8m\u202e"
    _fill(store, _chain([1, 2], node=evil))
    with sqlite3.connect(path) as conn:
        conn.execute("UPDATE audit_log SET actor = 'mallory' WHERE monotonic_seq = 2")
    code, out, _ = run("--dsn", f"sqlite:///{path}")
    assert code == 1
    assert "\x1b" not in out and "\u202e" not in out
    lines = out.splitlines()
    assert lines[-1] == "result: break on 1 of 1 nodes"
    assert len(lines) == 4 and lines[2].startswith("a\\x0aresult: clean")
    assert "\\x1b[8m\\u202e" in lines[2]


def _flaky_verify(monkeypatch, changes):
    """store_verify_node whose second call per node sees a different first
    sealed row `changes` times, as a purge between the reads would."""
    real = core_ffi.store_verify_node
    calls = {"n": 0, "left": changes}

    def fake(handle, node, cps_text, partial):
        out = json.loads(real(handle, node, cps_text, partial))
        calls["n"] += 1
        if calls["n"] % 2 == 0 and calls["left"] > 0 and out["first_sealed"]:
            calls["left"] -= 1
            out["first_sealed"] = dict(out["first_sealed"], monotonic_seq=out["first_sealed"]["monotonic_seq"] + 1)
        return json.dumps(out)

    monkeypatch.setattr(core_ffi, "store_verify_node", fake)
    return calls


def _purge_case(sqlite_dsn, tmp_path):
    """A table whose node needs a second read: a checkpoint from before the
    purge above the first row."""
    store, dsn = sqlite_dsn
    _fill(store, _chain([1, 2, 3, 4]))
    cp_file = _cp_file(store, tmp_path / "checkpoints.jsonl")
    later = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return dsn, cp_file, later


def test_a_purge_between_the_reads_of_a_node_is_read_again(sqlite_dsn, tmp_path, monkeypatch):
    dsn, cp_file, later = _purge_case(sqlite_dsn, tmp_path)
    calls = _flaky_verify(monkeypatch, changes=1)
    code, r = report("--dsn", dsn, "--checkpoints", cp_file, "--purged-at", later)
    assert (code, r["nodes"][0]["first_seq"]) == (0, 1)
    assert calls["n"] == 4  # two reads, then two again


def test_a_node_that_keeps_changing_is_an_error(sqlite_dsn, tmp_path, monkeypatch):
    dsn, cp_file, later = _purge_case(sqlite_dsn, tmp_path)
    _flaky_verify(monkeypatch, changes=10)
    code, r = report("--dsn", dsn, "--checkpoints", cp_file, "--purged-at", later)
    assert code == 2 and "kept changing" in r["error"]
