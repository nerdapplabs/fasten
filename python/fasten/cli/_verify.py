"""fasten verify: check an audit table's hash chain.

Rows are read through libfasten_core's read-only open, so the table is never
written, and each node's chain is verified by fasten_chain_verify on the rows
exactly as core read them. Nothing but the database is contacted.
"""
from __future__ import annotations

import io
import json
import sys
from typing import Any, Optional, TextIO

from .. import core_ffi

EXIT_CLEAN = 0
EXIT_BREAK = 1
EXIT_UNVERIFIED = 2


def target(dsn: str) -> tuple[str, str, str]:
    """``(backend, connection string, table)`` for an audit DSN in a form
    FASTEN_AUDIT_DSN takes: ``postgres[ql]://...?table=X``, ``sqlite:///path``
    or a bare path, with the table ``audit_log`` unless ``table=`` names one.

    For Postgres only the ``table`` pair is taken out of the query; the rest
    is passed on as written, so its percent-encoding is kept."""
    from urllib.parse import parse_qs, unquote, urlparse, urlunparse

    from ..engine import _check_dsn_scheme
    from ..store.sqlite import sqlite_dsn_params, sqlite_dsn_path

    scheme = _check_dsn_scheme(dsn, "audit", "audit.db")
    if scheme in ("postgres", "postgresql"):
        u = urlparse(dsn)
        kept, tables = [], []
        for pair in u.query.split("&") if u.query else []:
            key, _, value = pair.partition("=")
            if unquote(key) == "table":
                tables.append(unquote(value))
            else:
                kept.append(pair)
        if tables and not tables[0]:
            raise ValueError("the DSN's table= is empty")
        table = tables[0] if tables else "audit_log"
        return "postgres", urlunparse(u._replace(query="&".join(kept))), table
    path = sqlite_dsn_path(dsn)
    if not path:
        raise ValueError("the DSN has no database path")
    # sqlite_dsn_params drops a blank value, which would read as the default.
    named = parse_qs(dsn.partition("?")[2], keep_blank_values=True).get("table")
    if named is not None and not named[0]:
        raise ValueError("the DSN's table= is empty")
    return "sqlite", path, sqlite_dsn_params(dsn).get("table", "audit_log")


def _node_filter(node: str) -> str:
    return json.dumps({"source_node_id": node})


def verify_table(
    dsn: str, node: Optional[str] = None, checkpoints: "Optional[list[Any]]" = None,
) -> dict[str, Any]:
    """The verification report for the table ``dsn`` names: one entry per
    node, in node order, and an overall result and exit code.

    Each node is verified as one whole chain, from one read of its rows. With
    ``checkpoints`` (a list, possibly empty, rather than None) each node is
    also verified against its own: a checkpointed node with no rows is
    broken, and a node with sealed rows but no checkpoint cannot be verified
    against them. A node with rows but none sealed cannot be verified, and
    neither can one with unsealed rows below its first sealed seq: the chain
    does not cover them, so they could have been added at any time.
    """
    if node == "":
        raise ValueError("--node is empty")
    backend, connstr, table = target(dsn)
    report: dict[str, Any] = {"backend": backend, "table": table, "node": node, "nodes": []}
    anchored = checkpoints is not None
    by_node: dict[str, list[dict[str, Any]]] = {}
    for cp in checkpoints or ():
        by_node.setdefault(cp.source_node_id, []).append(cp.to_dict())
    if node is not None:
        by_node = {node: by_node.get(node, [])}

    handle = core_ffi.store_open_readonly(backend, connstr, table)
    try:
        only = _node_filter(node) if node is not None else None
        rows_text = core_ffi.store_chain_rows(handle, only)
        present = {row["source_node_id"] for row in json.loads(rows_text)}
        for name in sorted(present | set(by_node)):
            # One node's rows as core read them, so each number token and
            # string reaches the hash as it was stored.
            if name not in present:
                node_rows = "[]"
            elif len(present) == 1:
                node_rows = rows_text
            else:
                node_rows = core_ffi.store_chain_rows(handle, _node_filter(name))
            cps = by_node.get(name, [])
            cps_text = json.dumps(cps) if cps else None
            r = json.loads(core_ffi.chain_verify(node_rows, cps_text, False))
            # Core skips an unsealed row below the chain's start; a sealed
            # copy of the same seq wins over an unsealed one.
            parsed = json.loads(node_rows)
            sealed_seqs = {row["monotonic_seq"] for row in parsed if row.get("hash")}
            unsealed = {row["monotonic_seq"] for row in parsed if not row.get("hash")}
            entry: dict[str, Any] = {
                "node": name, "rows": r["total_rows"], "sealed": r["sealed_rows"],
                "unsealed": len(unsealed - sealed_seqs),
                "first_break_at": r["first_break_at"], "reason": r["reason"],
            }
            if anchored:
                entry["checkpoints"] = len(cps)
            report["nodes"].append(entry)
    finally:
        core_ffi.store_close(handle)

    def unverified(n: dict[str, Any]) -> bool:
        return (n["sealed"] == 0 or n["unsealed"] > 0
                or (anchored and n["checkpoints"] == 0))

    nodes = report["nodes"]
    if any(n["first_break_at"] is not None for n in nodes):
        report["result"], report["exit"] = "break", EXIT_BREAK
    elif not nodes or any(unverified(n) for n in nodes):
        report["result"], report["exit"] = "unverified", EXIT_UNVERIFIED
    else:
        report["result"], report["exit"] = "clean", EXIT_CLEAN
    return report


def _why(n: dict[str, Any]) -> str:
    if n["reason"]:
        return str(n["reason"])
    if n["sealed"] == 0:
        return "nothing sealed"
    if n["unsealed"]:
        rows = "row" if n["unsealed"] == 1 else "rows"
        return f"{n['unsealed']} unsealed {rows} not covered by the chain"
    if n.get("checkpoints") == 0:
        return "no checkpoint for this node"
    return ""


def _print_table(report: dict[str, Any], out: TextIO) -> None:
    out.write(f"table {report['table']} ({report['backend']})\n")
    anchored = report.get("checkpoints") is not None
    head = ["NODE", "ROWS", "SEALED"] + (["CHECKPOINTS"] if anchored else []) + ["FIRST BREAK"]
    lines = [head] + [
        [n["node"], str(n["rows"]), str(n["sealed"])]
        + ([str(n["checkpoints"])] if anchored else [])
        + ["-" if n["first_break_at"] is None else str(n["first_break_at"])]
        for n in report["nodes"]
    ]
    reasons = ["REASON"] + [_why(n) for n in report["nodes"]]
    widths = [max(len(line[i]) for line in lines) for i in range(len(head))]
    for line, reason in zip(lines, reasons, strict=True):
        cells = "  ".join(c.ljust(w) for c, w in zip(line, widths, strict=True))
        out.write(f"{cells}  {reason}".rstrip() + "\n")
    if report.get("checkpoints_skipped"):
        out.write(f"note: {report['checkpoints_skipped']} unfinished checkpoint line skipped\n")
    nodes = report["nodes"]
    if report["result"] == "break":
        broken = sum(n["first_break_at"] is not None for n in nodes)
        out.write(f"result: break on {broken} of {len(nodes)} nodes\n")
    elif report["result"] == "unverified":
        if not nodes:
            out.write("result: unverified, no rows to check\n")
        else:
            left = sum(n["sealed"] == 0 or n["unsealed"] > 0 or n.get("checkpoints") == 0
                       for n in nodes)
            out.write(f"result: unverified on {left} of {len(nodes)} nodes\n")
    else:
        out.write(f"result: clean, {sum(n['sealed'] for n in nodes)} sealed rows on "
                  f"{len(nodes)} nodes\n")


def _load_checkpoints(path: str, purged_at: Optional[str]) -> tuple[list[Any], int]:
    """The checkpoints to verify against, and how many file lines were
    skipped as unfinished. None applying is an error: a verify that names a
    checkpoints file must not pass without them."""
    from datetime import datetime

    from ..checkpoints import checkpoints_since, load_checkpoints

    cps = load_checkpoints(path)
    with open(path, encoding="utf-8") as f:
        skipped = sum(1 for line in f if line.strip()) - len(cps)
    if not cps:
        raise ValueError(f"{path} has no checkpoints")
    if purged_at:
        cutoff = datetime.fromisoformat(purged_at.replace("Z", "+00:00"))
        if cutoff.tzinfo is None:
            raise ValueError("--purged-at needs a UTC offset or Z")
        cps = checkpoints_since(cps, cutoff)
        if not cps:
            raise ValueError(f"{path} has no checkpoints taken since {purged_at}")
    return cps, skipped


def main(dsn: Optional[str], node: Optional[str], checkpoints_path: Optional[str],
         as_json: bool, out: Optional[TextIO] = None, err: Optional[TextIO] = None,
         purged_at: Optional[str] = None) -> int:
    """Run ``fasten verify`` and return its exit code: 0 every node clean
    with sealed rows, 1 a break found, 2 the table or a node in it could not
    be verified. An unexpected error, even one writing the report, is 2 as
    well, never 1.

    ``purged_at``, when the store has retention, is when the latest purge
    finished: only checkpoints taken since then are used, since an older one
    can fall among the purged rows."""
    import os

    out = out or sys.stdout
    err = err or sys.stderr
    try:
        # An empty value, such as an unset shell variable, must not read as
        # "not given": a verify asked for checkpoints must not pass without.
        for flag, value in (("--dsn", dsn), ("--checkpoints", checkpoints_path),
                            ("--purged-at", purged_at)):
            if value == "":
                raise ValueError(f"{flag} is empty")
        if dsn is None:
            dsn = os.environ.get("FASTEN_AUDIT_DSN")
        if not dsn:
            raise ValueError("no DSN: pass --dsn or set FASTEN_AUDIT_DSN")
        if purged_at is not None and checkpoints_path is None:
            raise ValueError("--purged-at needs --checkpoints")
        cps, skipped = (_load_checkpoints(checkpoints_path, purged_at)
                        if checkpoints_path is not None else (None, 0))
        report = verify_table(dsn, node, cps)
        report["checkpoints"] = checkpoints_path
        report["checkpoints_skipped"] = skipped
        report["purged_at"] = purged_at
        if as_json:
            text = json.dumps(report) + "\n"
        else:
            buf = io.StringIO()
            _print_table(report, buf)
            text = buf.getvalue()
    except Exception as e:  # noqa: BLE001 - every failure to verify is exit 2, never "break"
        message = str(e) or type(e).__name__
        if as_json:
            failure = {"result": "unverified", "exit": EXIT_UNVERIFIED, "error": message}
            _write(out, json.dumps(failure) + "\n")
        else:
            _write(err, f"fasten verify: {message}\n")
        return EXIT_UNVERIFIED
    if not _write(out, text):
        return EXIT_UNVERIFIED
    return int(report["exit"])


def _write(stream: TextIO, text: str) -> bool:
    """Write and flush ``text``; False when it could not be written, such as
    a closed pipe (``fasten verify | head``), a closed stdout or a stream that
    cannot encode a node name. A closed stdout is pointed at devnull so the interpreter's
    own flush at exit does not fail again."""
    import os

    try:
        stream.write(text)
        stream.flush()
        return True
    except Exception:  # noqa: BLE001 - a report not written is exit 2, never "break"
        if stream is not None and (stream is sys.stdout or stream is sys.stderr):
            try:
                devnull = os.open(os.devnull, os.O_WRONLY)
                os.dup2(devnull, stream.fileno())
                os.close(devnull)
            except (OSError, ValueError):
                pass
        return False
