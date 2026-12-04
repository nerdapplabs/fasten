// @ts-check
/**
 * PostgreSQL audit store for fasten: fasten-core's, through the native
 * addon. It holds up to `poolSize` connections (fasten-core's default, 4),
 * opened as calls overlap; writes on one node still make one chain.
 */
import { CoreAuditStore } from "./core.js";

export { CoreError } from "./core.js";

const _SAFE_IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$/;

export class PostgresStore extends CoreAuditStore {
	/**
	 * Nothing connects until init() or the first call, which creates the
	 * table if it is absent.
	 *
	 * @param {string} dsn  A connection URL or key=value string; set sslmode
	 *   in it (see docs/security.md).
	 * @param {{ table?: string, poolSize?: number }} [opts]
	 */
	constructor(dsn, { table = "audit_log", poolSize } = {}) {
		if (typeof dsn !== "string") {
			throw new TypeError(
				"fasten PostgresStore: pass a connection string; a pg Pool is not taken",
			);
		}
		if (!_SAFE_IDENTIFIER.test(table)) {
			throw new Error(
				`fasten PostgresStore: table name ${JSON.stringify(table)} is not a valid SQL identifier. Use only letters, digits, underscores, and an optional 'schema.' prefix.`,
			);
		}
		super(
			"postgres",
			dsn,
			table,
			poolSize === undefined ? null : { pool_size: poolSize },
		);
		this._table = table;
	}
}
