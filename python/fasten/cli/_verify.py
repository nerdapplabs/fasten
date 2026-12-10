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


def verify_table(
    dsn: str, node: Optional[str] = None, checkpoints: "Optional[list[Any]]" = None,
    purged_at: Optional[str] = None,
) -> dict[str, Any]:
    """The verification report for the table ``dsn`` names: one entry per
    node, in node order, and an overall result and exit code.

    Each node is verified as one whole chain, read from the store a page at
    a time by fasten-core, so memory holds one page whatever the table's
    size. A node's pages come from one snapshot; nodes are read one after
    another. With ``checkpoints`` (a list,
    possibly empty, rather than None) each node is also verified against its
    own: a checkpointed node with no rows is broken, and a node with sealed
    rows but no checkpoint cannot be verified against them.

    A node with rows but no sealed row is a break: the chain covers none of
    them. A node cannot be verified when it has unsealed rows below its
    first sealed seq (the chain does not cover them, so they could have been
    added at any time), or when its chain does not start at genesis and
    ``purged_at`` does not say rows were purged.

    ``purged_at`` (canonical UTC) is when the latest purge finished. It is
    the audited operator's claim, so it never hides a row that is still
    there: a checkpoint taken before it is left out only when its seq is
    below the node's first sealed row, since a purge removes only a node's
    oldest rows, and one right below that row must still be what the row
    links to. On a chain that starts at genesis, a purge that emptied the
    node restarts its seqs, so an older checkpoint at or above the first row
    that does not match leaves the node unverified rather than broken. A
    node whose rows and checkpoints all predate the purge is reported as
    purged.
    """
    if node == "":
        raise ValueError("--node is empty")
    backend, connstr, table = target(dsn)
    report: dict[str, Any] = {"backend": backend, "table": table, "node": node, "nodes": []}
    anchored = checkpoints is not None
    by_node: dict[str, list[Any]] = {}
    for cp in checkpoints or ():
        by_node.setdefault(cp.source_node_id, []).append(cp)
    if node is not None:
        by_node = {node: by_node.get(node, [])}

    def canonical(ts: str) -> str:
        """A stored timestamp in canonical UTC, or "" (never after a purge)
        when it does not parse."""
        from datetime import datetime

        from ..canonical_ts import canonical_ts

        try:
            return canonical_ts(datetime.fromisoformat(ts.replace("Z", "+00:00")))
        except ValueError:
            return ""

    def check(handle: Any, name: str) -> None:
        def verify(cps: "list[Any]") -> dict[str, Any]:
            text = json.dumps([cp.to_dict() for cp in cps]) if cps else None
            result: dict[str, Any] = json.loads(
                core_ffi.store_verify_node(handle, name, text, False))
            return result

        cps = by_node.pop(name, [])
        pre = [cp for cp in cps if purged_at is not None and cp.anchored_at < purged_at]
        post = [cp for cp in cps if cp not in pre]
        # Checkpoints from before the purge are chosen from the node's first
        # sealed row, so the first read leaves them out. When a second read
        # is needed and its first sealed row differs, a purge ran in between:
        # read again rather than mix two states in one report.
        for _attempt in range(3):
            r = verify(post if pre else cps)
            first = r["first_sealed"]
            first_seq = first["monotonic_seq"] if first else None
            genesis = first["prev_hash"] in ("", "genesis") if first else None
            # A purge that emptied the node lets its seqs start again at 1:
            # such a chain starts at genesis with a row written after it.
            restart = bool(genesis and purged_at is not None
                           and canonical(first["timestamp"]) >= purged_at)
            # Below the first row: purged. At or above it: still checked,
            # except on a restarted chain, where it would meet a newer row.
            dropped = [cp for cp in pre if first_seq is None or cp.monotonic_seq < first_seq]
            above = [cp for cp in pre if cp not in dropped]
            kept = post + ([] if restart else above)
            if r["total_rows"] == 0 and cps and not post:
                # Every row purged: reported as such, not left out, since
                # deleting a whole node looks the same.
                purged: dict[str, Any] = {
                    "node": name, "rows": 0, "sealed": 0, "unsealed": 0, "first_seq": None,
                    "starts_at_genesis": None, "first_break_at": None, "reason": None,
                    "unverified": None, "purged": True}
                if anchored:
                    purged["checkpoints"] = 0
                    purged["checkpoints_before_purge"] = len(cps)
                report["nodes"].append(purged)
                return
            extra = verify(kept if not restart else above) if above else None
            if extra is None or extra["first_sealed"] == first:
                break
        else:
            raise ValueError(f"node {name!r} kept changing while it was read; run verify again")
        restarted = False
        if extra is not None and not restart:
            r = extra
        elif extra is not None:
            restarted = extra["first_break_at"] is not None and r["first_break_at"] is None
        # The checkpoint right below the first row still pins its link: a
        # chain continued from a forged row would not reach it.
        joint = next((cp for cp in dropped
                      if first_seq is not None and cp.monotonic_seq == first_seq - 1), None)
        if (joint is not None and not restart and first["prev_hash"] != joint.hash
                and (r["first_break_at"] is None or r["first_break_at"] > first_seq)):
            r["first_break_at"] = first_seq
            r["reason"] = (f"node '{name}': the row at seq {first_seq} does not link to the "
                           f"checkpoint at seq {joint.monotonic_seq}")
        unsealed = r["unsealed_below"]
        why: Optional[str]
        # Rows with none sealed are a break core reports; this is a node with
        # no rows at all.
        if r["sealed_rows"] == 0 and r["first_break_at"] is None:
            why = "nothing sealed"
        elif unsealed:
            rows_word = "row" if unsealed == 1 else "rows"
            why = f"{unsealed} unsealed {rows_word} not covered by the chain"
        elif not genesis and purged_at is None:
            why = (f"chain starts at seq {first_seq}, not at genesis: rows before it are "
                   "missing (pass --purged-at if a purge removed them)")
        elif restarted:
            why = ("a checkpoint from before the purge does not match: the chain restarted at "
                   "genesis after the purge, which looks the same as a re-seal")
        elif anchored and not kept:
            why = "no checkpoint for this node"
        else:
            why = None
        entry: dict[str, Any] = {
            "node": name, "rows": r["total_rows"], "sealed": r["sealed_rows"],
            "unsealed": unsealed, "first_seq": first_seq, "starts_at_genesis": genesis,
            "first_break_at": r["first_break_at"], "reason": r["reason"], "unverified": why,
            "purged": False,
        }
        if anchored:
            entry["checkpoints"] = len(kept)
            entry["checkpoints_before_purge"] = len(cps) - len(kept)
        report["nodes"].append(entry)

    handle = core_ffi.store_open_readonly(backend, connstr, table)
    try:
        names = json.loads(core_ffi.store_chain_nodes(handle))
        if node is not None:
            names = [n for n in names if n == node]
        for name in sorted(set(names) | set(by_node)):
            check(handle, name)
    finally:
        core_ffi.store_close(handle)
    report["nodes"].sort(key=lambda n: n["node"])

    nodes = report["nodes"]
    if any(n["first_break_at"] is not None for n in nodes):
        report["result"], report["exit"] = "break", EXIT_BREAK
    elif not any(not n["purged"] for n in nodes) or any(n["unverified"] for n in nodes):
        report["result"], report["exit"] = "unverified", EXIT_UNVERIFIED
    else:
        report["result"], report["exit"] = "clean", EXIT_CLEAN
    return report


def _safe(text: str) -> str:
    """``text`` with control and format characters escaped, so a stored node
    name or row id cannot move the cursor, hide output or print a line of
    its own."""
    out = []
    for c in text:
        if c == "\\":
            out.append("\\\\")
        elif c.isprintable() or c == " ":
            out.append(c)
        else:
            n = ord(c)
            out.append(f"\\x{n:02x}" if n < 0x100
                       else f"\\u{n:04x}" if n < 0x10000 else f"\\U{n:08x}")
    return "".join(out)


def _why(n: dict[str, Any]) -> str:
    if n["reason"]:
        return _safe(str(n["reason"]))
    if n["unverified"]:
        return _safe(str(n["unverified"]))
    if n["purged"]:
        return "every row purged"
    if n["starts_at_genesis"] is False:
        return f"rows before seq {n['first_seq']} purged"
    return ""


def _print_table(report: dict[str, Any], out: TextIO) -> None:
    out.write(f"table {_safe(report['table'])} ({report['backend']})\n")
    anchored = report.get("checkpoints") is not None
    head = ["NODE", "ROWS", "SEALED"] + (["CHECKPOINTS"] if anchored else []) + ["FIRST BREAK"]
    lines = [head] + [
        [_safe(n["node"]), str(n["rows"]), str(n["sealed"])]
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
        if not any(not n["purged"] for n in nodes):
            out.write("result: unverified, no rows to check\n")
        else:
            left = sum(bool(n["unverified"]) for n in nodes)
            out.write(f"result: unverified on {left} of {len(nodes)} nodes\n")
    else:
        out.write(f"result: clean, {sum(n['sealed'] for n in nodes)} sealed rows on "
                  f"{len(nodes)} nodes\n")


def _load_checkpoints(path: str) -> tuple[list[Any], int]:
    """The checkpoints to verify against, and how many file lines were
    skipped as unfinished. None at all is an error: a verify that names a
    checkpoints file must not pass without them."""
    from ..canonical_ts import parse_canonical
    from ..checkpoints import load_checkpoints

    cps = load_checkpoints(path)
    with open(path, encoding="utf-8") as f:
        skipped = sum(1 for line in f if line.strip()) - len(cps)
    if not cps:
        raise ValueError(f"{path} has no checkpoints")
    for cp in cps:
        parse_canonical(cp.anchored_at)  # compared as text with --purged-at
    return cps, skipped


def _purge_cutoff(purged_at: str) -> str:
    """``--purged-at`` as canonical UTC, the form checkpoints are anchored in."""
    from datetime import datetime

    from ..canonical_ts import canonical_ts

    cutoff = datetime.fromisoformat(purged_at.replace("Z", "+00:00"))
    if cutoff.tzinfo is None:
        raise ValueError("--purged-at needs a UTC offset or Z")
    return canonical_ts(cutoff)


def main(dsn: Optional[str], node: Optional[str], checkpoints_path: Optional[str],
         as_json: bool, out: Optional[TextIO] = None, err: Optional[TextIO] = None,
         purged_at: Optional[str] = None) -> int:
    """Run ``fasten verify`` and return its exit code: 0 every node clean
    with sealed rows, 1 a break found, 2 the table or a node in it could not
    be verified. An unexpected error, even one writing the report, is 2 as
    well, never 1.

    ``purged_at``, when the store has retention, is when the latest purge
    finished: a chain may then start after genesis, and a checkpoint taken
    before it is left out when its seq is below the node's first sealed row
    (see verify_table)."""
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
        cutoff = _purge_cutoff(purged_at) if purged_at is not None else None
        cps, skipped = (_load_checkpoints(checkpoints_path)
                        if checkpoints_path is not None else (None, 0))
        report = verify_table(dsn, node, cps, cutoff)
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
