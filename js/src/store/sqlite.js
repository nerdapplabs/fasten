// @ts-check
/**
 * SQLite audit store for fasten: fasten-core's, through the native addon.
 *
 * Usage:
 *   import { SqliteStore } from 'fasten-sdk/store/sqlite';
 *   const store = new SqliteStore('./audit.db');
 *   fasten.init({ auditStore: store });
 *
 * fasten-core carries its own SQLite. Don't open the store's file through
 * another SQLite library in the same process, such as node:sqlite, while the
 * store is open: two SQLite libraries in one process don't see each other's
 * file locks.
 */
import { resolve } from "node:path";
import { CoreAuditStore } from "./core.js";

export { CoreError } from "./core.js";

const _SAFE_IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*$/;

export class SqliteStore extends CoreAuditStore {
	/**
	 * The database at `path` (created owner-only, 0600) or ":memory:", a
	 * database of this store's own. The table is created by init() or on
	 * first use.
	 *
	 * @param {string} path
	 * @param {{ table?: string, wal?: boolean }} [opts]
	 */
	constructor(path, { table = "audit_log", wal = true } = {}) {
		if (!_SAFE_IDENTIFIER.test(table)) {
			throw new Error(
				`fasten SqliteStore: table name ${JSON.stringify(table)} is not a valid SQL identifier. Use only letters, digits and underscores.`,
			);
		}
		// Resolved now: the file opens on first use, and a process.chdir
		// before then must not move it.
		const file = path === ":memory:" ? path : resolve(path);
		super("sqlite", file, table, wal ? null : { wal: false });
		this._table = table;
	}
}
