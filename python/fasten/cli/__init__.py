"""Debugging CLI.

  fasten dump            print the codes in --catalog files as id,domain,severity
  fasten tail            poll /logs/* from a service with the reader mounted
  fasten doctor          check config, stores and correlation
  fasten verify          check an audit table's hash chain, read-only
  fasten upgrade-tenant-column
                         fill tenant_id on an api or sys table made before it
  fasten tui             multi-pane live view (needs fasten-sdk[tui])
  fasten codes typegen   write type stubs for a yaml catalog
"""
from __future__ import annotations

import argparse
import sys

from ..codes import dump as dump_codes


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="fasten")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_dump = sub.add_parser("dump", help="print id,domain,severity sorted")
    p_dump.add_argument("--catalog", action="append", default=[], metavar="PATH",
                        help="load a *.codes.yaml catalog first (repeatable)")

    p_doctor = sub.add_parser("doctor", help="verify init config + store + correlation wiring")
    p_doctor.add_argument("--json", action="store_true", help="emit results as JSON")

    p_verify = sub.add_parser(
        "verify",
        help="check an audit table's hash chain per node, read-only, contacting only "
             "the database; exit 0 clean, 1 break, 2 could not verify",
    )
    p_verify.add_argument("--dsn", default=None,
                          help="the audit DSN, as FASTEN_AUDIT_DSN (default: that variable)")
    p_verify.add_argument("--node", default=None, help="verify only this source_node_id")
    p_verify.add_argument("--checkpoints", default=None, metavar="FILE",
                          help="checkpoints file published earlier; detects a cut-off "
                               "tail or a re-sealed chain")
    p_verify.add_argument("--purged-at", default=None, metavar="TIME",
                          help="when the latest retention purge finished (RFC 3339): "
                               "a chain may start after genesis, and older checkpoints "
                               "below a node's first row are left out")
    p_verify.add_argument("--json", action="store_true", help="emit the report as JSON")

    p_upgrade = sub.add_parser(
        "upgrade-tenant-column",
        help="give an api or sys table created before tenant_id the column, fill it from "
             "each row's payload and build its index; run it once every writer is "
             "upgraded, again whenever; exit 0 done, 1 failed",
    )
    p_upgrade.add_argument("--stream", choices=["api", "sys"], required=True)
    p_upgrade.add_argument("--dsn", default=None,
                           help="the stream's DSN, as FASTEN_API_DSN or FASTEN_SYSLOG_DSN "
                                "(default: that variable)")
    p_upgrade.add_argument("--json", action="store_true", help="emit the result as JSON")

    p_tail = sub.add_parser("tail", help="stream /logs/* from a fasten-mounted service")
    p_tail.add_argument("--url", default="http://localhost:9000/api/v1/logs")
    p_tail.add_argument("--stream", choices=["audit", "sys", "api"], default="audit")
    p_tail.add_argument("--request-id", default=None, help="filter by request_id")
    p_tail.add_argument("--interval", type=float, default=2.0, help="poll interval (sec)")
    p_tail.add_argument("--json", action="store_true", help="emit rows as NDJSON")
    p_tail.add_argument("--token", default=None,
                        help="bearer token for the reader (overrides FASTEN_READER_TOKEN)")

    # `fasten codes typegen <yaml> --lang <lang>`
    p_codes = sub.add_parser("codes", help="catalog tools (typegen, ...)")
    codes_sub = p_codes.add_subparsers(dest="codes_cmd", required=True)
    p_typegen = codes_sub.add_parser(
        "typegen",
        help="emit IDE/type-checker stubs from a yaml catalog "
             "(.pyi / .d.ts / .go / .rs)",
    )
    p_typegen.add_argument("yaml", help="path to a *.codes.yaml file")
    p_typegen.add_argument(
        "--lang",
        choices=["python", "py", "ts", "typescript", "go", "rust", "rs"],
        required=True,
        help="target language for the stub",
    )
    p_typegen.add_argument(
        "-o", "--out",
        default=None,
        help="write to file (default: stdout). '-' is also stdout.",
    )

    p_tui = sub.add_parser("tui", help="multi-pane live audit/sys/api feed")
    p_tui.add_argument("--url", default="http://localhost:9000/api/v1/logs")
    p_tui.add_argument("--stream", choices=["audit", "sys", "api"], default="audit",
                       help="primary pane")
    p_tui.add_argument("--request-id", default=None, help="filter by request_id")
    p_tui.add_argument("--interval", type=float, default=2.0, help="poll interval (sec)")
    p_tui.add_argument("--token", default=None,
                       help="bearer token for the reader (overrides FASTEN_READER_TOKEN)")

    args = p.parse_args(argv)
    if args.cmd == "dump":
        from ..codes import AuditCatalogError
        from ..codes import load as load_catalog
        for path in args.catalog:
            try:
                load_catalog(path)
            # ValueError covers a YAML syntax error and a file that isn't
            # UTF-8. The message goes on one line, without the path twice.
            except (OSError, RuntimeError, ValueError, AuditCatalogError) as e:
                msg = " ".join(str(e).split())
                if msg.startswith(f"{path}:"):
                    msg = msg[len(path) + 1:].lstrip()
                sys.stderr.write(f"fasten dump: {path}: {msg}\n")
                return 1
        out = dump_codes()
        if not out:
            hint = "the catalog has no codes" if args.catalog else "pass --catalog PATH"
            sys.stderr.write(f"fasten dump: no codes registered; {hint}\n")
            return 1
        print(out)
        return 0
    if args.cmd == "doctor":
        from ._doctor import run as doctor_run
        return doctor_run(as_json=args.json)
    if args.cmd == "verify":
        from ._verify import main as verify_main
        return verify_main(args.dsn, args.node, args.checkpoints, args.json,
                           purged_at=args.purged_at)
    if args.cmd == "upgrade-tenant-column":
        return _upgrade_tenant_column(args.stream, args.dsn, args.json)
    if args.cmd == "tail":
        from ._tail import run as tail_run
        return tail_run(
            url=args.url,
            stream=args.stream,
            request_id=args.request_id,
            interval=args.interval,
            as_json=args.json,
            token=args.token,
        )
    if args.cmd == "tui":
        from ..tui import run as tui_run
        return tui_run(
            url=args.url,
            stream=args.stream,
            request_id=args.request_id,
            interval=args.interval,
            token=args.token,
        )
    if args.cmd == "codes":
        if args.codes_cmd == "typegen":
            from ._typegen import run as typegen_run
            return typegen_run(
                yaml_path=args.yaml,
                lang=args.lang,
                out=args.out,
            )
        return 1
    return 1


def _upgrade_tenant_column(stream: str, dsn: str | None, as_json: bool) -> int:
    import json
    import os

    from ..engine import _stream_store_from_dsn

    var = "FASTEN_API_DSN" if stream == "api" else "FASTEN_SYSLOG_DSN"
    dsn = dsn or os.environ.get(var)
    if not dsn:
        sys.stderr.write(f"fasten upgrade-tenant-column: pass --dsn or set {var}\n")
        return 1
    try:
        store = _stream_store_from_dsn(dsn, "api_log" if stream == "api" else "syslog", stream)
        try:
            got = store.upgrade_tenant_column()
        finally:
            store.close()
    except (OSError, RuntimeError, ValueError) as e:
        sys.stderr.write(f"fasten upgrade-tenant-column: {e}\n")
        return 1
    if as_json:
        print(json.dumps(got, sort_keys=True))
    else:
        built = "built" if got["index_built"] else "already there"
        print(f"filled {got['filled']} rows, skipped {got['skipped']}; tenant_id index {built}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
