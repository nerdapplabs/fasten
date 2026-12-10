"""SQL on a store's SQLite file from outside the store.

fasten-core bundles its own SQLite. A second SQLite library in this process,
such as the sqlite3 module, does not see that one's locks, and closing its
connection drops them (POSIX locks belong to the process), so the store then
fails with "disk I/O error". The SQL runs in another process instead.
"""
from __future__ import annotations

import json
import subprocess
import sys
from typing import Any

_SCRIPT = """
import json, sqlite3, sys
c = sqlite3.connect(sys.argv[1])
if sys.argv[3] == "script":
    c.executescript(sys.argv[2])
    rows = []
else:
    rows = c.execute(sys.argv[2], json.loads(sys.argv[3])).fetchall()
c.commit()
c.close()
print(json.dumps(rows))
"""


def sqlite_exec(path: Any, sql: str, params: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    """Run one statement on the SQLite file at ``path``; return its rows."""
    return _run(path, sql, json.dumps(list(params)))


def sqlite_script(path: Any, sql: str) -> None:
    """Run several statements on the SQLite file at ``path``."""
    _run(path, sql, "script")


def _run(path: Any, sql: str, arg: str) -> list[tuple[Any, ...]]:
    out = subprocess.run([sys.executable, "-c", _SCRIPT, str(path), sql, arg],
                         check=True, capture_output=True, text=True).stdout
    return [tuple(r) for r in json.loads(out)]
