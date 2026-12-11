// @ts-check
// Stores opened from a DSN, for FASTEN_AUDIT_DSN, FASTEN_API_DSN and
// FASTEN_SYSLOG_DSN. The DSN forms are the Python SDK's.
import { upgradeTable } from "./core.js";
import { PostgresStore } from "./postgres.js";
import { SqliteStore } from "./sqlite.js";
import { PostgresStreamStore } from "./stream_postgres.js";
import { SqliteStreamStore } from "./stream_sqlite.js";

// A DSN split as Python's urlparse splits it. The scheme is lowercased; a
// bare path has none.
function _split(dsn) {
	const m = /^([A-Za-z][A-Za-z0-9+.-]*):([\s\S]*)$/.exec(dsn);
	const scheme = m ? m[1].toLowerCase() : "";
	let rest = m ? m[2] : dsn;
	const hash = rest.indexOf("#");
	if (hash >= 0) rest = rest.slice(0, hash);
	const q = rest.indexOf("?");
	const query = new URLSearchParams(q >= 0 ? rest.slice(q + 1) : "");
	if (q >= 0) rest = rest.slice(0, q);
	if (m && rest.startsWith("//")) {
		const slash = rest.indexOf("/", 2);
		rest = slash >= 0 ? rest.slice(slash) : "";
	}
	return { scheme, path: rest, query };
}

// The file path of a SQLite DSN. Only the separator slash is stripped:
// sqlite:///rel.db is relative, sqlite:////abs/path.db and a bare
// /abs/path.db are absolute.
function _sqlitePath({ scheme, path }) {
	return scheme && path.startsWith("/") ? path.slice(1) : path;
}

// A query parameter, or `def` when it is missing or empty.
const _param = (query, name, def) => query.get(name) || def;

// A postgres:// DSN without its table parameter, which libpq would refuse,
// and that table.
function _postgres(dsn, defaultTable) {
	const q = dsn.indexOf("?");
	if (q < 0) return { conn: dsn, table: defaultTable };
	let query = dsn.slice(q + 1);
	let fragment = "";
	const hash = query.indexOf("#");
	if (hash >= 0) {
		fragment = query.slice(hash);
		query = query.slice(0, hash);
	}
	const params = new URLSearchParams(query);
	const table = params.get("table") || defaultTable;
	params.delete("table");
	const left = params.toString();
	return {
		conn: `${dsn.slice(0, q)}${left ? `?${left}` : ""}${fragment}`,
		table,
	};
}

const _SCHEMES = ["sqlite", "postgres", "postgresql", ""];

// The DSN split, after checking its scheme. The error names the scheme
// only, since the rest of a DSN can hold a password, and only when "//"
// follows it: in user:password@host/db or host:5432/db the text before the
// colon is not a scheme.
function _checked(dsn, kind) {
	const file = kind === "stream" ? "streams.db" : "audit.db";
	// libpq's keyword form ("host=db dbname=app") is refused, as in Python
	// and Go.
	if (/^\s*[A-Za-z_]+\s*=/.test(dsn)) {
		throw new Error(
			`fasten: ${kind} DSN in libpq keyword form not supported. Use postgres://user@host/db, sqlite:///./${file}, or a bare filesystem path.`,
		);
	}
	const d = _split(dsn);
	if (!_SCHEMES.includes(d.scheme)) {
		if (!dsn.slice(d.scheme.length + 1).startsWith("//")) {
			throw new Error(
				`fasten: ${kind} DSN form not recognised. Use postgres://..., sqlite:///./${file}, or a bare filesystem path.`,
			);
		}
		throw new Error(
			`fasten: ${kind} DSN scheme '${d.scheme}' not supported. Use sqlite:///./${file}, postgres://..., or a bare filesystem path.`,
		);
	}
	return d;
}

/**
 * The audit store for a DSN: PostgresStore for postgres:// and
 * postgresql://, SqliteStore on the DSN's path for sqlite:///rel.db,
 * sqlite:////abs.db or a bare path. `?table=` names the table and
 * `?wal=false` turns WAL off, as in Python. Any other scheme, or libpq's
 * keyword form, is an error, and no file is created.
 * @param {string} dsn
 */
export function auditStoreFromDsn(dsn) {
	const d = _checked(dsn, "audit");
	if (d.scheme === "postgres" || d.scheme === "postgresql") {
		const { conn, table } = _postgres(dsn, "audit_log");
		return new PostgresStore(conn, { table });
	}
	const path = _sqlitePath(d);
	if (!path) {
		throw new Error(
			"fasten SqliteStore: the DSN has no path. Audit storage must be durable — use sqlite:///./audit.db or similar.",
		);
	}
	return new SqliteStore(path, {
		table: _param(d.query, "table", "audit_log"),
		wal: d.query.get("wal") !== "false",
	});
}

/**
 * Upgrade a table of `stream` created before tenant_id: add the column if
 * the table lacks it, fill it from each row's payload in batches that each
 * commit, until a pass fills nothing, then build its index. `dsn` takes the
 * forms of FASTEN_API_DSN; `table` names the table, or when absent the
 * DSN's ?table= does, else api_log or syslog. It runs on a connection of its
 * own, never a store's, so a store's insert waits for one fill batch at
 * most; a missing table or SQLite file rejects and nothing is created.
 * Until it has built the index, a store rejects a tenant-scoped query or
 * count of the table, since rows not yet filled would be missed. Upgrade
 * every writer of the table first. It resolves once done; running it again is safe.
 *
 * On PostgreSQL the index is built with CREATE INDEX CONCURRENTLY, and
 * upgrades of one table wait for each other up to 60 s on a session lock,
 * so use a direct connection rather than a pooler in transaction mode. A
 * run that adds the column or builds or rebuilds the index needs the
 * table's owner; once both exist, SELECT and UPDATE suffice. On SQLite the
 * index build holds off writers in every process while it runs.
 * @param {{ dsn: string, table?: string, stream: "api" | "sys" }} opts
 * @returns {Promise<{ filled: number, skipped: number, indexBuilt: boolean }>}
 */
export async function upgradeTenantColumn({ dsn, table, stream }) {
	if (stream !== "api" && stream !== "sys") {
		throw new Error(
			`fasten: stream must be "api" or "sys", not ${JSON.stringify(stream)}`,
		);
	}
	const def = stream === "api" ? "api_log" : "syslog";
	const d = _checked(dsn, "stream");
	if (d.scheme === "postgres" || d.scheme === "postgresql") {
		const { conn, table: named } = _postgres(dsn, def);
		return upgradeTable("postgres", conn, table || named, stream);
	}
	const path = _sqlitePath(d);
	if (!path) {
		throw new Error(
			"fasten: the stream DSN has no path. Use sqlite:///./streams.db",
		);
	}
	return upgradeTable(
		"sqlite",
		path,
		table || _param(d.query, "table", def),
		stream,
	);
}

/**
 * The store of `stream` for a DSN: PostgresStreamStore for postgres:// and
 * postgresql://, SqliteStreamStore for sqlite:///path or a bare path. Any
 * other scheme, or libpq's keyword form, is an error, not a file.
 * @param {string} dsn
 * @param {string} defaultTable
 * @param {"api" | "sys"} stream
 */
export function streamStoreFromDsn(dsn, defaultTable, stream) {
	const d = _checked(dsn, "stream");
	if (d.scheme === "postgres" || d.scheme === "postgresql") {
		const { conn, table } = _postgres(dsn, defaultTable);
		return new PostgresStreamStore(conn, { table, stream });
	}
	const path = _sqlitePath(d);
	if (!path) {
		throw new Error(
			"fasten: the stream DSN has no path. Use sqlite:///./streams.db",
		);
	}
	return new SqliteStreamStore(path, {
		table: _param(d.query, "table", defaultTable),
		stream,
		wal: d.query.get("wal") !== "false",
	});
}
