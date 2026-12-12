// Types for fasten-sdk/store/stream_postgres.
import type { StreamFilter, StreamRow, StreamStore } from "../index.js";

export { CoreError } from "./sqlite.js";

/**
 * The store refusing a tenant-scoped read of `table` before the table's
 * tenant upgrade has finished, as rows it has not filled would be missed.
 * The reader answers it with a 503.
 */
export class TenantUpgradePendingError extends Error {
	constructor(table: string);
	readonly table: string;
}

/**
 * Store for the api or sys stream on PostgreSQL: fasten-core's, through the
 * native addon, on the table Python's and Go's stream stores use.
 */
export class PostgresStreamStore implements StreamStore {
	/**
	 * Nothing connects until init() or the first call. Throws TypeError for
	 * anything but a string, such as a pg Pool.
	 * @param dsn A connection URL or key=value string.
	 * @param opts.table Required, optionally schema-qualified: "api_log",
	 *   "syslog".
	 * @param opts.stream The stream the table holds, which decides its
	 *   columns: a sys table has no method, path or status, and a filter on
	 *   one rejects.
	 * @param opts.poolSize Most connections held. Defaults to fasten-core's,
	 *   4.
	 */
	constructor(
		dsn: string,
		opts: { table: string; stream: "api" | "sys"; poolSize?: number },
	);
	init(): Promise<void>;
	/**
	 * Queue the row; rows are stored one at a time, in the order inserted.
	 * The promise settles once this row is stored or refused.
	 */
	insert(row: StreamRow): Promise<void>;
	noteWriteFailure(): void;
	readonly writeFailures: number;
	readonly degraded: boolean;
	query(opts?: StreamFilter & { limit?: number }): Promise<StreamRow[]>;
	countMatching(filters?: StreamFilter): Promise<number>;
	count(): Promise<number>;
	search(opts: {
		q: string;
		since: string;
		until?: string | null;
		limit?: number;
	}): Promise<StreamRow[]>;
	/** before is a Date or a timestamp in any offset, canonicalised. */
	purge(opts: { before: Date | string }): Promise<number>;
	/**
	 * Store the rows already queued, then close once the calls running
	 * return; a later insert or call rejects.
	 */
	close(): Promise<void>;
}
