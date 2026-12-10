/**
 * In queue mode (the default) emit() puts rows on a fasten-core queue,
 * which keeps them, retries a failed insert with backoff, dead-letters and
 * reports; the store is the one passed to init(), driven from here.
 *
 * emit() can't block when the queue is full, so `queueCapacity` only sets
 * the warning thresholds (fasten-core's "warn_only").
 */
import { bigintReplacer, bigintReviver } from "./chain.js";
import { native } from "./native.js";

// Some SQLite drivers name the result code in `code`; fasten-core reads
// the number.
const SQLITE_CODES = [
	["SQLITE_CONSTRAINT", 19],
	["SQLITE_MISMATCH", 20],
];

/**
 * A store error as fasten_queue_settle takes it: its type, and what the
 * driver says of it, from which fasten-core tells a row the store refused,
 * which no retry can store, from a failure worth retrying. `pg` puts the
 * SQLSTATE in `code`; node:sqlite puts ERR_SQLITE_ERROR there and the
 * extended result code in `errcode`. The message is left out: a driver
 * message can quote row values.
 * @param {any} err
 */
export function settleFailure(err) {
	const out = { ok: false, error_type: errorType(err) };
	if (err instanceof AuditRowRejectedError) out.rejected = true;
	const code = err?.code;
	if (code === "ERR_SQLITE_ERROR" && Number.isInteger(err.errcode)) {
		out.sqlite_code = err.errcode;
	} else if (typeof code === "string") {
		const sqlite = SQLITE_CODES.find(([name]) => code.startsWith(name));
		if (sqlite) out.sqlite_code = sqlite[1];
		else if (code.length === 5) out.sqlstate = code;
	}
	return out;
}

/**
 * The type of an error: its name, or its class name when it has none or a
 * custom store's driver names it a bare "error". The drainer records the error type, as the other SDKs do.
 * @param {any} err
 * @returns {string}
 */
export function errorType(err) {
	const name = err?.name;
	if (typeof name === "string" && name && name !== "error") return name;
	return err?.constructor?.name || "Error";
}

/**
 * The store refused the row itself, so retrying cannot help: a different row
 * under an id already stored, or a row it cannot seal as given. The drainer
 * dead-letters it.
 */
export class AuditRowRejectedError extends Error {
	constructor(message) {
		super(message);
		this.name = "AuditRowRejectedError";
	}
}

/**
 * For a store of your own that cannot tell whether a row was stored: its
 * commit failed and the row could not be read back. Storing it again under
 * the same id is safe, since a store takes a stored id as stored; a new
 * emit() would store it a second time under a new id. The bundled stores do
 * not throw it. The drainer retries it.
 */
export class AuditOutcomeUnknownError extends Error {
	constructor(id, cause) {
		super(
			`row ${id}: the commit failed and the row could not be read back, so whether it is stored is unknown`,
		);
		this.name = "AuditOutcomeUnknownError";
		this.cause = cause;
	}
}

export class AuditStoreError extends Error {
	constructor(cause) {
		super(`fasten audit store: ${cause?.message ?? cause}`);
		this.name = "AuditStoreError";
		this.cause = cause;
	}
}

// A fasten-core pull-mode queue over `store`. Its pump hands each insert
// here; what stays here is driving the store, its error type, and keeping
// the process alive while rows are held.
class AuditQueueDrainer {
	constructor({
		store,
		sysLog,
		capacity = 100,
		retryInitialMs = 100,
		retryMaxMs = 60_000,
		retryJitter = true,
		maxAttempts = 50,
		replaces = null,
		onInsertError = () => {},
	}) {
		this._store = store;
		this._sysLog = sysLog;
		this._onInsertError = onInsertError;
		this._queued = 0; // rows put on the queue
		this._finished = 0; // of those, rows stored, dead-lettered or lost
		this._unstored = 0;
		this._deadLettered = 0; // audit_drain_dead_letter events passed on
		this._waits = 0; // flush and close calls not yet settled
		this._inStore = false;
		this._refd = false;
		this._open = true;
		/** Resolves once the queue is closed and every insert settled. */
		this.done = new Promise((r) => {
			this._closed = r;
		});
		const ms = (v) => Math.max(1, Math.ceil(v));
		this._h = native().queueOpen(
			(text) => this._item(text),
			JSON.stringify({
				capacity: capacity > 0 ? Math.ceil(capacity) : 2 ** 31 - 1,
				retry_initial_ms: ms(retryInitialMs),
				retry_max_ms: ms(retryMaxMs),
				retry_jitter: Boolean(retryJitter),
				// Infinity retries without end, as the u32 maximum does in core.
				max_attempts: Math.min(ms(maxAttempts), 2 ** 32 - 1),
				on_full: "warn_only",
			}),
			replaces?._h ?? null,
		);
	}

	// False once the queue is closed, for the caller to store the row
	// itself. A row a closing queue refuses is stored here, inline.
	put(row) {
		const [rc, text] = native().queueSubmit(
			this._h,
			JSON.stringify(row, bigintReplacer),
		);
		if (rc !== 0) return false;
		const r = JSON.parse(text);
		if (r.queued) {
			this._queued++;
			this._ref();
		} else if (r.insert_token !== undefined) {
			this._insert(row, r.insert_token, false);
		}
		return true;
	}

	stats() {
		const text = native().queueStats(this._h);
		if (text === null) return null;
		const s = JSON.parse(text);
		if (typeof s.last_error === "string") s.last_error = _type(s.last_error);
		this._unstored = s.unstored_total;
		return s;
	}

	// Rows dead-lettered or lost at stop.
	unstoredTotal() {
		return this.stats()?.unstored_total ?? this._unstored;
	}

	async flush(timeoutMs = 5000) {
		return this._wait(native().queueFlush(this._h, timeoutMs));
	}

	// Spec §10: rows still queued get one attempt each, and an insert
	// still running at timeoutMs is reported lost (fasten-core's bounded
	// close). Resolves false if a row was lost. A second stop waits for the
	// first up to its own timeout.
	async stop(timeoutMs = 5000) {
		const text = await this._wait(native().queueClose(this._h, timeoutMs));
		const r = JSON.parse(text);
		return r.stopped && r.lost_row_ids.length === 0;
	}

	_item(text) {
		const item = JSON.parse(text, bigintReviver);
		switch (item.kind) {
			case "insert":
				this._insert(item.row, item.token, true);
				break;
			case "sys":
				this._event(item.line);
				break;
			case "finished":
				this._finished = item.rows;
				this._ref();
				break;
			case "closed":
				this._open = false;
				this._refd = false;
				this._closed();
				break;
		}
	}

	// Stores a row the pump handed over (`pumped`) or a closing queue
	// refused, and settles its token.
	_insert(row, token, pumped) {
		if (pumped) {
			this._inStore = true;
			this._ref();
		}
		let settled = false;
		const settle = (result) => {
			if (settled) return;
			settled = true;
			if (pumped) this._inStore = false;
			this._settle(token, result);
			this._ref();
		};
		const failed = (err) => {
			settle(settleFailure(err));
			try {
				this._onInsertError(row, err);
			} catch {
				// Reporting must not fail the insert's settle.
			}
		};
		try {
			Promise.resolve(this._store.insert(row)).then(
				() => settle({ ok: true }),
				failed,
			);
		} catch (err) {
			failed(err);
		}
	}

	// A settle fasten-core refuses is reported on stderr by its code.
	_settle(token, result) {
		const rc = native().queueSettle(this._h, token, JSON.stringify(result));
		if (rc !== 0) {
			process.stderr.write(
				`fasten: audit queue settle failed: fasten-core error ${rc}\n`,
			);
		}
	}

	_event(line) {
		const { level, event, shape: _s, timestamp: _t, ...fields } = line;
		if (event === "audit_drain_dead_letter") this._deadLettered++;
		for (const k of ["error", "last_error", "error_type"]) {
			if (typeof fields[k] === "string") fields[k] = _type(fields[k]);
		}
		this._sysLog(level ?? "info", event, fields);
	}

	_wait(p) {
		this._waits++;
		this._ref();
		return p.finally(() => {
			this._waits--;
			this._ref();
		});
	}

	// Keeps the process alive while the queue holds rows, as a pending
	// retry did, but not during a store call: that call keeps the process
	// alive itself or not.
	_ref() {
		const held = this._queued > this._finished;
		const on = this._open && (this._waits > 0 || (held && !this._inStore));
		if (on === this._refd) return;
		this._refd = on;
		native().queueRef(this._h, on);
	}
}

// fasten-core names an insert a bounded close gave up on "stop_timeout";
// events name it as JS names a timeout.
function _type(t) {
	return t === "stop_timeout" ? "TimeoutError" : t;
}

// Module-level helpers that act on the default Engine (set by index.js).

export { AuditQueueDrainer };

let _defaultEngine = null;
export function _setDefaultEngine(engine) {
	_defaultEngine = engine;
}

export function installDrainer(opts) {
	_defaultEngine?._installDrainer(opts);
	return _defaultEngine?._drainer ?? null;
}

export function uninstallDrainer(timeoutMs) {
	return _defaultEngine?._uninstallDrainer(timeoutMs) ?? Promise.resolve(true);
}

// A sys line through the default engine, for code with no engine of its
// own, such as the stores. Never throws.
export function sysLog(level, event, fields) {
	try {
		_defaultEngine?._drainerSysLog(level, event, fields);
	} catch {
		// Logging must not fail the caller.
	}
}

export function activeDrainer() {
	return _defaultEngine?._drainer ?? null;
}

export function queueStats() {
	return _defaultEngine?.queueStats() ?? null;
}

export async function flush(timeoutMs = 5000) {
	return _defaultEngine ? _defaultEngine.flush(timeoutMs) : true;
}
