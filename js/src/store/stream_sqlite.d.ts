// Types for fasten-sdk/store/stream_sqlite.
import type { StreamFilter, StreamRow, StreamStore } from "../index.js";

export { CoreError } from "./sqlite.js";

/**
 * Store for the api or sys stream on SQLite: fasten-core's, through the
 * native addon, on the table Python's and Go's SQLite stream stores use.
 * Calls run off the event loop. As for SqliteStore, don't open the file
 * through another SQLite library in the same process.
 */
export class SqliteStreamStore implements StreamStore {
	/**
	 * Nothing is opened until init() or the first call, which creates the
	 * table.
	 * @param path Database file (created 0600; a relative path is resolved
	 *   now) or ":memory:".
	 * @param opts.table Required: "api_log", "syslog".
	 * @param opts.stream The stream the table holds, which decides its
	 *   columns: a sys table has no method, path or status, and a filter on
	 *   one rejects.
	 * @param opts.wal WAL journal mode. Defaults to true.
	 */
	constructor(
		path: string,
		opts: { table: string; stream: "api" | "sys"; wal?: boolean },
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
	 * Upgrade a table created before tenant_id: add the column if the table
	 * lacks it, fill it from each row's payload in batches that each commit,
	 * until a pass fills nothing, then build its index (on PostgreSQL
	 * concurrently). Until it has run, rows stored before the column existed
	 * match no tenant scope. Upgrade every writer of the table first.
	 * Resolves once done with the rows filled, the rows left without one
	 * whose payload mentions tenant_id but gives no string for it, and
	 * whether it built the index. Running it again is safe.
	 */
	upgradeTenantColumn(): Promise<{
		filled: number;
		skipped: number;
		indexBuilt: boolean;
	}>;
	/**
	 * Store the rows already queued, then close once the calls running
	 * return; a later insert or call rejects.
	 */
	close(): Promise<void>;
}
