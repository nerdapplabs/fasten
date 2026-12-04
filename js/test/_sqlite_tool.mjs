// Raw SQL on a SQLite file in a child process. fasten-core bundles its own
// SQLite, and opening and closing a node:sqlite connection on a file a core
// store has open in this process drops that store's POSIX locks.
import { execFileSync } from "node:child_process";

const SCRIPT = `
import { DatabaseSync } from "node:sqlite";
const [path, sql, params] = JSON.parse(process.argv[1]);
const db = new DatabaseSync(path);
db.exec("PRAGMA busy_timeout = 5000");
try {
	let rows = [];
	if (params.length === 0 && sql.trim().replace(/;$/, "").includes(";")) {
		db.exec(sql);
	} else {
		const st = db.prepare(sql);
		st.setReadBigInts(true);
		rows = st.columns().length ? st.all(...params) : (st.run(...params), []);
	}
	process.stdout.write(JSON.stringify(rows, (_k, v) =>
		typeof v === "bigint" ? (v >= -(2n ** 53n) && v <= 2n ** 53n ? Number(v) : v.toString()) : v));
} finally {
	db.close();
}
`;

/**
 * Run `sql` on the SQLite file at `path` in another process and return the
 * rows it selects. SQL of several statements takes no params and returns
 * no rows.
 * @param {string} path
 * @param {string} sql
 * @param {...(string | number | null)} params
 * @returns {Record<string, any>[]}
 */
export function sqliteExec(path, sql, ...params) {
	const out = execFileSync(
		process.execPath,
		[
			"--no-warnings",
			"--input-type=module",
			"-e",
			SCRIPT,
			JSON.stringify([path, sql, params]),
		],
		{ encoding: "utf8" },
	);
	return out ? JSON.parse(out) : [];
}
