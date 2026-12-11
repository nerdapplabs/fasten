// @ts-check
/**
 * PostgreSQL store for the api or sys stream: fasten-core's, through the
 * native addon, for streams too busy for SQLite's single writer.
 */
import { SAFE_STREAM_TABLE } from "../streams.js";
import { CoreStreamStore } from "./core.js";

export { CoreError, TenantUpgradePendingError } from "./core.js";

export class PostgresStreamStore extends CoreStreamStore {
	/**
	 * @param {string} dsn  A connection URL or key=value string.
	 * @param {{ table: string, stream: "api" | "sys", poolSize?: number }} opts
	 *   table name, optionally schema-qualified. Required, so api rows cannot
	 *   land in the syslog table. stream decides the table's columns.
	 */
	constructor(dsn, { table, stream, poolSize } = /** @type {any} */ ({})) {
		if (typeof dsn !== "string") {
			throw new TypeError(
				"fasten PostgresStreamStore: pass a connection string; a pg Pool is not taken",
			);
		}
		if (!table) {
			throw new Error(
				'fasten PostgresStreamStore: table name is required (no default: pass "api_log" or "syslog")',
			);
		}
		if (!SAFE_STREAM_TABLE.test(table)) {
			throw new Error(
				`fasten PostgresStreamStore: table name ${JSON.stringify(table)} is not a valid SQL identifier. Use only letters, digits, underscores, and an optional 'schema.' prefix.`,
			);
		}
		super(
			"postgres",
			dsn,
			table,
			stream,
			poolSize === undefined ? null : { pool_size: poolSize },
		);
		this._table = table;
	}
}
