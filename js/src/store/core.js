// @ts-check
// The bundled stores are fasten-core's, through the native addon in
// prebuilds/ (built from js/native), so every SDK numbers, seals, reads and
// purges rows the same way. Each call runs on the addon's own threads, not
// on the event loop or libuv's thread pool.
import { AuditRowRejectedError } from "../audit_queue.js";
import {
	bigintReplacer,
	bigintReviver,
	ChainError,
	parseJson,
	toChainRow,
} from "../chain.js";
import { CoreError, native } from "../native.js";
import {
	FILTER_COLUMNS,
	parsePayload,
	payloadText,
	statusFilter,
} from "../streams.js";
import { cutoffTS, mapRow, snakeRow, unshippedIdentity } from "./rows.js";

export { CoreError, nativeTarget } from "../native.js";

// fasten-core's Postgres pool size when poolSize is not given.
const DEFAULT_POOL_SIZE = 4;

// FastenErrorCode values the stores act on.
const ERR_ROW_REJECTED = 11;
const ERR_BAD_JSON = 3;
const ERR_TENANT_UPGRADE_PENDING = 12;

/**
 * A fasten stream store refusing a tenant-scoped read of `table` before the
 * table's tenant upgrade has finished, as rows it has not filled would be
 * missed. The reader answers it with a 503.
 */
export class TenantUpgradePendingError extends Error {
	/** @param {string} table */
	constructor(table) {
		super(
			`${table} has not finished its tenant upgrade (no valid tenant_id index): run the tenant upgrade on it before a tenant-scoped read`,
		);
		this.name = "TenantUpgradePendingError";
		this.table = table;
	}
}

// Await a native call's [code, value]: the value, or an error with the code.
// A row the store can never take is AuditRowRejectedError, which the drainer
// dead-letters.
async function call(fn, ...args) {
	const [code, value] = await fn(...args);
	if (code === 0) return value;
	const err =
		code === ERR_ROW_REJECTED
			? new AuditRowRejectedError(value)
			: new CoreError(code, value);
	/** @type {any} */ (err).code = code;
	throw err;
}

// fasten-core cannot read the row's JSON, so no retry can store it.
function rejectBadJson(err) {
	if (err instanceof CoreError && err.code === ERR_BAD_JSON) {
		throw new AuditRowRejectedError(err.message);
	}
	throw err;
}

const json = (v) => JSON.stringify(v, bigintReplacer);

// A row as fasten-core takes it: snake_case keys, a BigInt as its digits.
const rowJson = (row) => json(snakeRow(row));

// A row read back: detail numbers past 2^53 as BigInt, as mapRow returns.
const readRow = (r) => mapRow(r);

// A JSON array of rows as they were hashed, for verifyChain: detail numbers
// keep their tokens.
const chainRows = (text) => parseJson(text).map(toChainRow);

class CoreHandle {
	/**
	 * @param {"store" | "stream"} kind
	 * @param {string} backend
	 * @param {string} connstr
	 * @param {string} table
	 * @param {Record<string, unknown> | null} options
	 * @param {string} [stream] "api" or "sys", for a stream table
	 */
	constructor(kind, backend, connstr, table, options, stream) {
		this._kind = kind;
		this._args = [
			backend,
			connstr,
			table,
			...(kind === "stream" ? [stream] : []),
			options ? JSON.stringify(options) : null,
		];
		/** @type {Promise<bigint> | null} */
		this._opening = null;
		this._closed = false;
		/** @type {Promise<void> | null} */
		this._closing = null;
		this._calls = 0;
		/** @type {(() => void) | null} */
		this._idle = null;
		// A call holds a thread until the database answers, but a store runs
		// only as many at once as it has connections: SQLite's one, or the
		// Postgres pool. The rest wait here rather than each take a thread.
		this._slots =
			backend === "sqlite"
				? 1
				: Math.max(1, Number(options?.pool_size ?? DEFAULT_POOL_SIZE) || 1);
		this._running = 0;
		/** @type {(() => void)[]} */
		this._waiting = [];
		this._writeFailures = 0;
	}

	_open() {
		if (!this._opening) {
			const n = native();
			const opening = call(
				this._kind === "store" ? n.storeConnect : n.streamOpen,
				...this._args,
			);
			this._opening = opening;
			// A failed open is not kept, so the next call tries again: the
			// database may not have been up yet.
			opening.catch(() => {
				if (this._opening === opening) this._opening = null;
			});
		}
		return this._opening;
	}

	/**
	 * Run `fn` with the handle, counted until it returns so close waits.
	 * @template T
	 * @param {(h: bigint, n: any) => Promise<T>} fn
	 * @returns {Promise<T>}
	 */
	async _use(fn) {
		if (this._closed) throw new Error("fasten: the store is closed");
		this._calls++;
		try {
			const h = await this._open();
			if (this._running >= this._slots) {
				await new Promise((resolve) => this._waiting.push(resolve));
			} else {
				this._running++;
			}
			try {
				return await fn(h, native());
			} finally {
				const next = this._waiting.shift();
				if (next) next();
				else this._running--;
			}
		} finally {
			this._calls--;
			if (this._calls === 0 && this._idle) this._idle();
		}
	}

	/** Open the store now, creating its table; otherwise the first call does. */
	async init() {
		await this._use(async () => {});
	}

	/** Close the store once the calls running return. A call after it throws. */
	close() {
		this._closing ??= this._shutdown();
		return this._closing;
	}

	async _shutdown() {
		this._closed = true;
		if (!this._opening) return;
		let h;
		try {
			h = await this._opening;
		} catch {
			return; // it never opened
		}
		if (this._calls > 0) await new Promise((resolve) => (this._idle = resolve));
		const n = native();
		await call(this._kind === "store" ? n.storeClose : n.streamClose, h);
	}

	noteWriteFailure() {
		this._writeFailures++;
	}

	get writeFailures() {
		return this._writeFailures;
	}

	get degraded() {
		return this._writeFailures > 0;
	}
}

// fasten-core reads a limit of 0 as no limit; spec persistent-streams §4
// refuses one below 1.
export function readLimit(limit) {
	if (!Number.isInteger(limit) || limit < 1 || limit > 0xffffffff) {
		throw new RangeError(
			`fasten: limit must be a whole number of 1 or more (got ${limit})`,
		);
	}
	return limit;
}

// Spec persistent-streams §4 caps a stream read at 1000 rows.
const streamLimit = (limit) => Math.min(readLimit(limit), 1000);

// A reader query from the stores' camelCase filters. tenantId "" asks for
// rows stored with an empty tenant; null or undefined is no tenant filter.
function readQuery(
	{ limit, offset, afterSeq, ...f } = /** @type {any} */ ({}),
) {
	/** @type {Record<string, unknown>} */
	const q = {};
	const keys = {
		requestId: "request_id",
		code: "code",
		domain: "domain",
		sourceNodeId: "source_node_id",
		actor: "actor",
		target: "target",
		since: "since",
		until: "until",
	};
	for (const [k, col] of Object.entries(keys)) if (f[k]) q[col] = f[k];
	if (f.tenantId != null) q.tenant_id = f.tenantId;
	if (limit !== undefined) q.limit = readLimit(limit);
	if (offset) q.offset = offset;
	if (afterSeq) q.after_seq = afterSeq;
	return JSON.stringify(q);
}

/** An audit store in fasten-core: SqliteStore and PostgresStore. */
export class CoreAuditStore extends CoreHandle {
	/**
	 * @param {string} backend  "sqlite" or "postgres"
	 * @param {string} connstr  A file path or ":memory:", or a Postgres DSN.
	 * @param {string} table
	 * @param {Record<string, unknown> | null} options  {wal} or {pool_size}
	 */
	constructor(backend, connstr, table, options) {
		super("store", backend, connstr, table, options);
	}

	/**
	 * Store `row`. At `monotonic_seq` 0 it is numbered and sealed in the
	 * insert's transaction (spec §2.1); with a seq of its own it is stored as
	 * given, at a seq no other row on its node holds. The same row again
	 * returns the stored one. Throws AuditRowRejectedError for a row it can
	 * never take, such as a different row under a stored id.
	 * @param {Record<string, unknown>} row
	 * @returns {Promise<Record<string, unknown>>} The row as stored.
	 */
	async insert(row) {
		const text = await this._use((h, n) =>
			call(n.storeInsertReturning, h, rowJson(row)).catch(rejectBadJson),
		);
		return readRow(JSON.parse(text, bigintReviver));
	}

	/**
	 * Store a row sealed elsewhere as it was sealed. `row` is a row object or
	 * one line of JSON text; `detailText`, JSON text, is the detail in place
	 * of the row's. The detail is stored with each number token and string as
	 * it was hashed, its keys sorted and no spaces. Storing the same row
	 * again is a no-op. Throws AuditRowRejectedError for a row or detail it
	 * cannot read, or another hash under a stored id.
	 * @param {Record<string, unknown> | string} row
	 * @param {{ detailText?: string }} [opts]
	 * @returns {Promise<void>}
	 */
	async insertSealed(row, { detailText } = {}) {
		let obj = row;
		if (typeof row === "string") {
			try {
				obj = parseJson(row);
			} catch (err) {
				throw new AuditRowRejectedError(`insertSealed: ${err.message}`);
			}
		}
		let text = typeof row === "string" ? row : json(row);
		if (detailText !== undefined) {
			const { detail: _detail, ...rest } = /** @type {any} */ (obj);
			const head = json(rest);
			text = `${head.slice(0, -1)}${head.length > 2 ? "," : ""}"detail":${detailText}}`;
		}
		const flag =
			/** @type {any} */ (obj).pii_in_detail ??
			/** @type {any} */ (obj).piiInDetail;
		// As toChainRow reads it: parseJson gives a JsonNumber, an object.
		const pii = flag === true || Number(flag) === 1;
		await this._use((h, n) =>
			call(n.storeInsertSealed, h, text, pii).catch(rejectBadJson),
		);
	}

	/**
	 * insertSealed, for a row shipped from another node.
	 * @param {Record<string, unknown> | string} row
	 * @param {{ detailText?: string }} [opts]
	 */
	async insertReplicated(row, opts) {
		return this.insertSealed(row, opts);
	}

	/**
	 * Verify a batch of rows replicated from other nodes and store its
	 * verified prefix in one transaction (spec §4). A break is reported, not
	 * thrown. With `localNodeId`, a row from that node stops the batch.
	 * @param {Iterable<Record<string, unknown> | string>} rows
	 * @param {{ localNodeId?: string }} [opts]
	 * @returns {Promise<{ inserted: number, rejectedFromSeq: number | null, reason: string | null }>}
	 */
	async ingestReplicated(rows, { localNodeId } = {}) {
		const text = `[${[...rows].map((r) => (typeof r === "string" ? r : json(r))).join(",")}]`;
		const res = JSON.parse(
			await this._use((h, n) =>
				call(n.storeIngestReplicated, h, text, localNodeId ?? null).catch(
					(err) => {
						// A row with no seq to resync from refuses the batch (spec §4).
						if (err instanceof CoreError && err.code === ERR_BAD_JSON) {
							throw new ChainError(err.message);
						}
						throw err;
					},
				),
			),
		);
		return {
			inserted: res.inserted,
			rejectedFromSeq: res.rejected_from_seq ?? null,
			reason: res.reason ?? null,
		};
	}

	/** The store seals rows with seq 0 (spec §2.1); the engine checks this. */
	seals() {
		return true;
	}

	/**
	 * The rows of `sourceNodeId` by seq, as they were hashed, for verifyChain.
	 * @param {string} sourceNodeId
	 */
	async chainRows(sourceNodeId) {
		const text = await this._use((h, n) =>
			call(
				n.storeChainRows,
				h,
				JSON.stringify({ source_node_id: sourceNodeId }),
			),
		);
		return chainRows(text);
	}

	/** Every row, by node and seq, as hashed: the whole chain. */
	async allChainRows() {
		const text = await this._use((h, n) => call(n.storeChainRows, h, null));
		return chainRows(text);
	}

	/**
	 * Each node's latest sealed row: what a checkpoint records.
	 * @returns {Promise<{ source_node_id: string, monotonic_seq: number, hash: string }[]>}
	 */
	async chainTips() {
		return JSON.parse(await this._use((h, n) => call(n.storeChainTips, h)));
	}

	/**
	 * Rows newest first (timestamp, then seq). Filters are exact; tenantId ""
	 * asks for rows stored with an empty tenant. `afterSeq` keeps rows with a
	 * lower seq, for paging on from the last row of a page.
	 * @param {Record<string, any>} [opts]
	 */
	async query({ limit = 100, offset = 0, afterSeq = 0, ...filters } = {}) {
		const q = readQuery({ limit, offset, afterSeq, ...filters });
		const text = await this._use((h, n) => call(n.storeRead, h, q));
		return JSON.parse(text, bigintReviver).map(readRow);
	}

	/**
	 * How many rows match the filters, ignoring limit, offset and afterSeq.
	 * @param {Record<string, any>} [opts]
	 * @returns {Promise<number>}
	 */
	async count({ limit: _l, offset: _o, afterSeq: _a, ...filters } = {}) {
		const q = readQuery(filters);
		return this._use((h, n) => call(n.storeReadCount, h, q));
	}

	/**
	 * Rows whose detail holds `q`, ignoring case, within [since, until],
	 * newest first. %, _ and \ in q match literally.
	 * @param {{ q: string, since: string, until?: string | null, limit?: number, tenantId?: string | null }} opts
	 */
	async search({ q, since, until = null, limit = 50, tenantId = null }) {
		/** @type {Record<string, unknown>} */
		const s = { q, since, limit: readLimit(limit) };
		if (until) s.until = until;
		if (tenantId != null) s.tenant_id = tenantId;
		const text = await this._use((h, n) =>
			call(n.storeSearch, h, JSON.stringify(s)),
		);
		return JSON.parse(text, bigintReviver).map(readRow);
	}

	/**
	 * Row count and first and last timestamp per (source_node_id, service_id,
	 * tenant_id), busiest first.
	 * @param {{ since?: string, until?: string }} [opts]
	 */
	async sources({ since, until } = {}) {
		return JSON.parse(
			await this._use((h, n) =>
				call(n.storeSources, h, since || null, until || null),
			),
		);
	}

	/**
	 * The node's newest `limit` rows by seq, oldest first, as hashed.
	 * @param {string} sourceNodeId
	 * @param {number} limit
	 */
	async chainTail(sourceNodeId, limit) {
		const max = readLimit(limit);
		const text = await this._use((h, n) =>
			call(n.storeChainTail, h, sourceNodeId, max),
		);
		return chainRows(text);
	}

	/**
	 * Rows not shipped yet, oldest seq first: with both `serviceId` and
	 * `sourceNodeId`, only the rows that identity originated; with `exact`,
	 * rows as hashed, each with its pii_in_detail.
	 * @param {number} [limit]
	 * @param {{ serviceId?: string, sourceNodeId?: string, exact?: boolean }} [opts]
	 */
	async listUnshipped(limit = 100, { serviceId, sourceNodeId, exact } = {}) {
		unshippedIdentity(serviceId, sourceNodeId);
		const max = readLimit(limit);
		const text = await this._use((h, n) =>
			call(
				n.storeListUnshipped,
				h,
				max,
				serviceId ?? null,
				sourceNodeId ?? null,
			),
		);
		return exact
			? chainRows(text)
			: JSON.parse(text, bigintReviver).map(readRow);
	}

	/**
	 * Set shipped_at on the given rows.
	 * @param {string[]} ids
	 */
	async markShipped(ids) {
		if (!ids || ids.length === 0) return;
		await this._use((h, n) => call(n.storeMarkShipped, h, JSON.stringify(ids)));
	}

	/**
	 * Delete rows older than `before`, per node only below the oldest row
	 * kept, so what is left still verifies (spec §2.3).
	 * @param {{ before: Date | string, respectUnshipped?: boolean }} opts
	 * @returns {Promise<number>}
	 */
	async purge({ before, respectUnshipped = true }) {
		const cutoff = cutoffTS("store", before);
		return this._use((h, n) => call(n.storePurge, h, cutoff, respectUnshipped));
	}

	/**
	 * Rows of `codes` older than `before` that redaction would clear (spec
	 * §7.1), oldest seq first, and how many sealed form-"1" rows were left
	 * out because their detail is hashed.
	 * @param {{ before: Date | string, codes: string[] }} opts
	 */
	async listRedactionCandidates({ before, codes }) {
		if (!codes || codes.length === 0) return { candidates: [], skipped: 0 };
		const cutoff = cutoffTS("store", before);
		const [text, skipped] = await this._use((h, n) =>
			call(n.storeRedactionCandidates, h, cutoff, JSON.stringify(codes)),
		);
		return {
			candidates: JSON.parse(text).map((c) => ({
				id: c.id,
				monotonicSeq: c.monotonic_seq,
			})),
			skipped,
		};
	}

	/**
	 * Clear detail on the given rows whose detail no hash covers, keeping the
	 * rows, so the chain still verifies (spec §7.1). Returns `ids` as given.
	 * @param {{ ids: string[] }} opts
	 * @returns {Promise<string[]>}
	 */
	async redactRows({ ids }) {
		if (!ids || ids.length === 0) return [];
		return JSON.parse(
			await this._use((h, n) =>
				call(n.storeRedactRows, h, JSON.stringify(ids)),
			),
		);
	}
}

// A stream filter from the stream stores' camelCase options.
function streamFilter(f = /** @type {any} */ ({})) {
	/** @type {Record<string, unknown>} */
	const out = {};
	for (const [opt, col] of Object.entries(FILTER_COLUMNS))
		if (f[opt]) out[col] = f[opt];
	const status = statusFilter(f.status);
	if (status !== null) out.status = status;
	if (f.since) out.since = f.since;
	if (f.until) out.until = f.until;
	return JSON.stringify(out);
}

/**
 * Whether a stream's counts honour tenantId: the ring's (no store) and
 * fasten's own stores' do. A store of the app's own, or one whose
 * countMatching the app overrides, may not.
 * @param {any} store
 */
export function countsByTenant(store) {
	return (
		!store || store.countMatching === CoreStreamStore.prototype.countMatching
	);
}

/**
 * Whether an audit store's count honours tenantId: fasten's own stores' does.
 * A store of the app's own, or one whose count the app overrides, may not.
 * @param {any} store
 */
export function auditCountsByTenant(store) {
	return store?.count === CoreAuditStore.prototype.count;
}

/** A stream table in fasten-core: SqliteStreamStore and PostgresStreamStore. */
export class CoreStreamStore extends CoreHandle {
	/**
	 * @param {string} backend
	 * @param {string} connstr
	 * @param {string} table
	 * @param {"api" | "sys"} stream decides the table's columns: a sys
	 *   table has no method, path or status, and a filter on one rejects.
	 * @param {Record<string, unknown> | null} options
	 */
	constructor(backend, connstr, table, stream, options) {
		if (stream !== "api" && stream !== "sys") {
			throw new Error(
				`fasten: a stream store's stream must be "api" or "sys", not ${JSON.stringify(stream)}`,
			);
		}
		super("stream", backend, connstr, table, options, stream);
		/** @type {Promise<unknown>} */
		this._tail = Promise.resolve();
		this._draining = false;
	}

	// Inserts queued before close are stored; one after it rejects.
	async _shutdown() {
		this._draining = true;
		await this._tail;
		return super._shutdown();
	}

	/**
	 * Store one row, stored whole as JSON with the filterable fields copied
	 * into indexed columns.
	 * @param {Record<string, unknown>} row
	 */
	insert(row) {
		if (this._draining) {
			return Promise.reject(new Error("fasten: the store is closed"));
		}
		const text = payloadText(row);
		const run = () => this._use((h, n) => call(n.streamInsert, h, text));
		// One insert at a time, so rows are stored (and get their seq) in the
		// order they were logged; reads order by seq.
		const p = this._tail.then(run, run);
		this._tail = p.catch(() => {});
		return p.then(() => {});
	}

	/**
	 * Up to `limit` rows (at most 1000), newest first. Every filter but since
	 * and until is exact; those bound the timestamp, inclusive.
	 * @param {Record<string, any>} [opts]
	 */
	async query({ limit = 100, ...filters } = {}) {
		const max = streamLimit(limit);
		const f = streamFilter(filters);
		const text = await this._use((h, n) =>
			call(n.streamQuery, h, f, max),
		).catch((err) => this._refused(err));
		return parsePayload(text);
	}

	/** @param {Record<string, any>} [filters] @returns {Promise<number>} */
	async countMatching(filters = {}) {
		const f = streamFilter(filters);
		return this._use((h, n) => call(n.streamCount, h, f)).catch((err) =>
			this._refused(err),
		);
	}

	// A read's error, with fasten-core's FASTEN_ERR_TENANT_UPGRADE_PENDING as
	// TenantUpgradePendingError for this table.
	/** @param {unknown} err @returns {never} */
	_refused(err) {
		if (err instanceof CoreError && err.code === ERR_TENANT_UPGRADE_PENDING) {
			throw new TenantUpgradePendingError(this._args[2]);
		}
		throw err;
	}

	/** @returns {Promise<number>} */
	async count() {
		return this.countMatching();
	}

	/**
	 * Rows whose stored JSON holds `q`, ignoring case, within [since, until],
	 * newest first. %, _ and \ in q match literally.
	 * @param {{ q: string, since: string, until?: string | null, limit?: number }} opts
	 */
	async search({ q, since, until = null, limit = 50 }) {
		const max = streamLimit(limit);
		const text = await this._use((h, n) =>
			call(n.streamSearch, h, q, since, until || null, max),
		);
		return parsePayload(text);
	}

	/**
	 * Delete rows older than `before` and return how many. Rows without a
	 * timestamp are kept.
	 * @param {{ before: Date | string }} opts
	 * @returns {Promise<number>}
	 */
	async purge({ before }) {
		const cutoff = cutoffTS("stream", before);
		return this._use((h, n) => call(n.streamPurge, h, cutoff));
	}
}

/**
 * fasten-core's tenant upgrade of `table`, on a connection of its own.
 * @param {"sqlite" | "postgres"} backend
 * @param {string} connstr
 * @param {string} table
 * @param {"api" | "sys"} stream
 * @returns {Promise<{ filled: number, skipped: number, indexBuilt: boolean }>}
 */
export async function upgradeTable(backend, connstr, table, stream) {
	const text = await call(
		native().streamUpgrade,
		backend,
		connstr,
		table,
		stream,
	);
	const { filled, skipped, index_built } = JSON.parse(text);
	return { filled, skipped, indexBuilt: index_built };
}
