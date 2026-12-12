// @ts-check
/**
 * SQLite store for the api or sys stream, one table per stream:
 * fasten-core's, through the native addon. Each row is stored whole as
 * JSON, with the filterable fields copied into indexed columns. As for
 * SqliteStore, don't open the file through another SQLite library in the
 * same process.
 */
import { resolve } from "node:path";
import { CoreStreamStore } from "./core.js";

export { CoreError, TenantUpgradePendingError } from "./core.js";

const _SAFE_TABLE = /^[A-Za-z_][A-Za-z0-9_]*$/;

export class SqliteStreamStore extends CoreStreamStore {
	/**
	 * The table is created by init() or on first use.
	 * @param {string} path database file (created owner-only, 0600), or
	 *   ":memory:".
	 * @param {{ table: string, stream: "api" | "sys", wal?: boolean }} opts
	 */
	constructor(path, { table, stream, wal = true } = /** @type {any} */ ({})) {
		if (!table) {
			throw new Error(
				'fasten SqliteStreamStore: table name is required (no default: pass "api_log" or "syslog")',
			);
		}
		if (!_SAFE_TABLE.test(table)) {
			throw new Error(
				`fasten SqliteStreamStore: table name ${JSON.stringify(table)} is not a valid SQL identifier. Use only letters, digits, and underscores.`,
			);
		}
		// Resolved now: the file opens on first use, and a process.chdir
		// before then must not move it.
		const file = path === ":memory:" ? path : resolve(path);
		super("sqlite", file, table, stream, wal ? null : { wal: false });
		this._table = table;
	}
}
