// The api and sys streams: in-memory rings, the store write-through, and
// what the stream stores share (spec persistent-streams.md).
import { errorType } from "./audit_queue.js";
import { bigintReplacer, bigintReviver } from "./chain.js";
import { mintSentinelId, ringMaxBytes } from "./core.js";
import { countsByTenant, readLimit } from "./store/core.js";

export const SENTINEL_KINDS = Object.freeze([
	"boot",
	"sched",
	"bg",
	"lib",
	"orphan",
]);

/**
 * A sentinel request_id such as "orphan-svc-ab12cd34ef56" (spec §7), for
 * rows written outside a request, minted by fasten-core.
 */
export function mintSentinel(kind, serviceId = "") {
	if (!SENTINEL_KINDS.includes(kind)) {
		throw new Error(
			`unknown sentinel kind ${JSON.stringify(kind)}; expected one of ${SENTINEL_KINDS.join(", ")}`,
		);
	}
	return mintSentinelId(kind, serviceId);
}

/** True when requestId starts with a sentinel prefix such as "boot-". */
export function isSentinel(requestId) {
	return (
		typeof requestId === "string" &&
		SENTINEL_KINDS.some((k) => requestId.startsWith(`${k}-`))
	);
}

// Bare name ("syslog") or schema-qualified ("fasten.syslog").
export const SAFE_STREAM_TABLE =
	/^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$/;

// The equality filters a read takes, by option name, and their column.
export const FILTER_COLUMNS = Object.freeze({
	level: "level",
	requestId: "request_id",
	serviceId: "service_id",
	event: "event",
	method: "method",
	path: "path",
	tenantId: "tenant_id",
});

/** `row` as payload text: JSON, with a BigInt as its digits. */
export function payloadText(row) {
	return JSON.stringify(row, bigintReplacer);
}

/** A stored payload as a row; an integer past 2^53 is a BigInt. */
export function parsePayload(text) {
	return JSON.parse(String(text), bigintReviver);
}

/** A status filter as an integer, or null for none. */
export function statusFilter(status) {
	if (status === undefined || status === null || status === "") return null;
	const n = typeof status === "number" ? status : Number(String(status));
	if (!Number.isInteger(n)) {
		throw new Error(`status must be an integer (got ${String(status)})`);
	}
	return n;
}

function _ts(row) {
	const t = row.timestamp;
	return t === undefined || t === null ? "" : String(t);
}

// A ring row's status against a status filter, compared as integers.
// The status column is INTEGER: an integer, or a string of digits, is
// stored; anything else is left NULL.
function _status(v) {
	const n = typeof v === "string" && /^-?\d+$/.test(v.trim()) ? Number(v) : v;
	return Number.isInteger(n) && Math.abs(n) <= 2147483647 ? n : null;
}

function _statusEquals(v, want) {
	return _status(v) === want;
}

// A row's size in a ring: its JSON's UTF-8 bytes.
function rowBytes(row) {
	try {
		return Buffer.byteLength(payloadText(row) ?? "");
	} catch {
		return 0;
	}
}

/**
 * The rows of one stream kept in memory, newest first: at most `maxlen`,
 * and at most `maxBytes` of their JSON (FASTEN_RING_MAX_BYTES, 64 MiB
 * unset). The oldest go first.
 */
export class Ring {
	constructor(maxlen = 2000, maxBytes = ringMaxBytes()) {
		this._max = maxlen;
		this._maxBytes = maxBytes;
		this._buf = [];
		this._sizes = [];
		this._bytes = 0;
	}

	push(row) {
		if (this._max <= 0) return;
		const size = rowBytes(row);
		this._buf.unshift(row);
		this._sizes.unshift(size);
		this._bytes += size;
		while (
			this._buf.length > 0 &&
			(this._buf.length > this._max || this._bytes > this._maxBytes)
		) {
			this._buf.pop();
			this._bytes -= this._sizes.pop();
		}
	}

	get length() {
		return this._buf.length;
	}

	_matching(f = {}) {
		const status = statusFilter(f.status);
		return this._buf.filter((r) => {
			for (const [opt, col] of Object.entries(FILTER_COLUMNS)) {
				if (f[opt] && r[col] !== f[opt]) return false;
			}
			if (status !== null && !_statusEquals(r.status, status)) return false;
			if (f.since && _ts(r) < f.since) return false;
			if (f.until && _ts(r) > f.until) return false;
			return true;
		});
	}

	query({ limit = 100, ...filters } = {}) {
		return this._matching(filters).slice(0, readLimit(limit));
	}

	countMatching(filters = {}) {
		return this._matching(filters).length;
	}
}

// Rows waiting on one store's insert at most; past that a row is dropped
// and counted as a write failure.
export const MAX_PENDING = 10_000;

// During an outage stderr gets the first failure, then one line with the
// count every this many ms, as the drainer reports its first failure and
// then a summary.
export const REPORT_EVERY_MS = 60_000;

/**
 * One stream: its ring and, if attached, its store. A row is pushed to the
 * ring and written to the store; a failed or dropped store write marks the
 * stream degraded and is reported on stderr by error type only. Reads come
 * from the store when there is one.
 */
export class Stream {
	constructor(name, store, maxlen = 2000) {
		this.name = name;
		this.store = store ?? null;
		this.ring = new Ring(maxlen);
		this._pending = new Set();
		this.writeFailures = 0;
		// Failures since the last stderr line, and when that was.
		this._unreported = 0;
		this._reportedAt = null;
	}

	push(row) {
		this.ring.push(row);
		const store = this.store;
		if (!store) return;
		if (this._pending.size >= MAX_PENDING) {
			this._failed(new Error("too many pending writes"), "QueueFull");
			return;
		}
		let p;
		try {
			p = store.insert(row);
		} catch (err) {
			this._failed(err);
			return;
		}
		if (typeof p?.then !== "function") {
			this._stored();
			return;
		}
		const tracked = p.then(
			() => this._stored(),
			(err) => this._failed(err),
		);
		this._pending.add(tracked);
		tracked.finally(() => this._pending.delete(tracked));
	}

	_label() {
		return this.name === "sys" ? "syslog" : this.name;
	}

	_stderr(line) {
		try {
			process.stderr.write(line);
		} catch {
			// Nothing left to report to.
		}
	}

	// A write succeeded: failures not yet reported get their line now.
	_stored() {
		if (this._reportedAt === null) return;
		if (this._unreported > 0) {
			this._stderr(
				`fasten: ${this._label()} persist failed: ${this._unreported} more, then a write succeeded\n`,
			);
		}
		this._unreported = 0;
		this._reportedAt = null;
	}

	// The message is left out: a driver error can quote the row's values.
	_failed(err, type) {
		this.writeFailures++;
		try {
			this.store.noteWriteFailure?.();
		} catch {
			// The stream's own count still marks it degraded.
		}
		const now = Date.now();
		const label = this._label();
		if (this._reportedAt === null) {
			this._reportedAt = now;
			this._stderr(
				`fasten: ${label} persist failed: ${type ?? errorType(err)}\n`,
			);
			return;
		}
		this._unreported++;
		if (now - this._reportedAt >= REPORT_EVERY_MS) {
			this._stderr(
				`fasten: ${label} persist failed: ${type ?? errorType(err)} (${this._unreported} since the last report)\n`,
			);
			this._unreported = 0;
			this._reportedAt = now;
		}
	}

	/**
	 * Resolves once the store writes started so far, and any started while
	 * it waits, have settled.
	 */
	async settle() {
		// A tick first, so a row pushed right after the call is waited for.
		await null;
		while (this._pending.size) await Promise.all([...this._pending]);
	}

	/** Whether store writes are still running. */
	get pending() {
		return this._pending.size;
	}

	source() {
		if (!this.store) return "ring";
		return this.writeFailures > 0 || this.store.degraded === true
			? "store-degraded"
			: "store";
	}

	query(opts) {
		return (this.store ?? this.ring).query(opts);
	}

	countMatching(filters) {
		return (this.store ?? this.ring).countMatching(filters);
	}

	countsByTenant() {
		return countsByTenant(this.store);
	}

	// Search covers stored history only: null without a store.
	search(opts) {
		return this.store ? this.store.search(opts) : null;
	}
}
