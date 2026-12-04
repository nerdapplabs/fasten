// @ts-check
// The bundled stores are fasten-core's, through the native addon in
// prebuilds/ (built from js/native), so every SDK numbers, seals, reads and
// purges rows the same way. Each call runs on libuv's thread pool, not on
// the event loop.
import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { AuditRowRejectedError } from "../audit_queue.js";
import {
	bigintReplacer,
	bigintReviver,
	ChainError,
	parseJson,
	toChainRow,
} from "../chain.js";
import {
	FILTER_COLUMNS,
	parsePayload,
	payloadText,
	statusFilter,
} from "../streams.js";
import { cutoffTS, mapRow, snakeRow, unshippedIdentity } from "./rows.js";

// FastenErrorCode values the stores act on.
const ERR_ROW_REJECTED = 11;
const ERR_BAD_JSON = 3;

/** An error fasten-core returned, with its FastenErrorCode as `code`. */
export class CoreError extends Error {
	/** @param {number} code @param {string} message */
	constructor(code, message) {
		super(`fasten: ${message}`);
		this.name = "CoreError";
		this.code = code;
	}
}

/** @type {any} */
let _native = null;

/**
 * This platform's prebuilds/ directory name: linux-x64-gnu,
 * linux-arm64-musl, darwin-arm64 and so on.
 * @returns {string}
 */
export function nativeTarget() {
	let target = `${process.platform}-${process.arch}`;
	if (process.platform === "linux") {
		// A glibc runtime reports its version; musl does not. The report
		// otherwise resolves each open socket's host name, which can be slow.
		const report = /** @type {any} */ (process.report);
		let header;
		if (report) {
			const excludeNetwork = report.excludeNetwork;
			report.excludeNetwork = true;
			try {
				header = report.getReport().header;
			} finally {
				report.excludeNetwork = excludeNetwork;
			}
		}
		target += header?.glibcVersionRuntime ? "-gnu" : "-musl";
	}
	return target;
}

// The prebuilt addon for this platform. FASTEN_NATIVE_ADDON names another
// file, which must end in .node; a relative path is from the working
// directory.
function native() {
	if (_native) return _native;
	let path = process.env.FASTEN_NATIVE_ADDON;
	if (path) {
		path = resolve(path);
	} else {
		const target = nativeTarget();
		path = fileURLToPath(
			new URL(`../../prebuilds/${target}/fasten.node`, import.meta.url),
		);
		if (!existsSync(path)) {
			throw new Error(
				`fasten: no native addon for ${target} (looked for ${path}); set FASTEN_NATIVE_ADDON to its path`,
			);
		}
	}
	_native = createRequire(import.meta.url)(path);
	return _native;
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
	 */
	constructor(kind, backend, connstr, table, options) {
		this._kind = kind;
		this._args = [
			backend,
			connstr,
			table,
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
		const h = await this._open();
		if (this._closed) throw new Error("fasten: the store is closed");
		this._calls++;
		try {
			return await fn(h, native());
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
	if (limit !== undefined) q.limit = limit;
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
		const s = { q, since, limit };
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
		const text = await this._use((h, n) =>
			call(n.storeChainTail, h, sourceNodeId, limit),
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
		const text = await this._use((h, n) =>
			call(
				n.storeListUnshipped,
				h,
				limit,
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

/** A stream table in fasten-core: SqliteStreamStore and PostgresStreamStore. */
export class CoreStreamStore extends CoreHandle {
	/**
	 * @param {string} backend
	 * @param {string} connstr
	 * @param {string} table
	 * @param {Record<string, unknown> | null} options
	 */
	constructor(backend, connstr, table, options) {
		super("stream", backend, connstr, table, options);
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
	 * Up to `limit` rows, newest first. Every filter but since and until is
	 * exact; those bound the timestamp, inclusive.
	 * @param {Record<string, any>} [opts]
	 */
	async query({ limit = 100, ...filters } = {}) {
		const f = streamFilter(filters);
		const text = await this._use((h, n) => call(n.streamQuery, h, f, limit));
		return parsePayload(text);
	}

	/** @param {Record<string, any>} [filters] @returns {Promise<number>} */
	async countMatching(filters = {}) {
		const f = streamFilter(filters);
		return this._use((h, n) => call(n.streamCount, h, f));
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
		const text = await this._use((h, n) =>
			call(n.streamSearch, h, q, since, until || null, limit),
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
