/**
 * In queue mode (the default) emit() puts rows on fasten-core's queue, whose
 * drain thread writes them to the store, retrying with exponential backoff
 * (100 ms to 60 s, 20% jitter), so store failures don't reach the caller.
 *
 * emit() can't block when the queue is full, so `queueCapacity` only sets
 * the warning thresholds: `audit_queue_high_water` at 50% and
 * `audit_queue_near_full` at 80% (fasten-core's "warn_only").
 */
import { bigintReplacer, bigintReviver } from "./chain.js";
import { native } from "./native.js";

// FASTEN_ERR_DRAINER_STOPPED: fasten-core logged audit_drain_abandoned.
const DRAINER_STOPPED = 10;

// For a store of your own: whether a store error means the row itself was
// refused, so retrying cannot help. `pg` puts the SQLSTATE in `code`: class 22 is a data
// exception, 23 an integrity violation, 54 a program limit (for example a
// value too long for an index). Class 42 is retried: a revoked grant or a
// renamed table is the deploy, not the row. Some SQLite drivers put
// SQLITE_CONSTRAINT (with its extended forms such as
// SQLITE_CONSTRAINT_UNIQUE) or SQLITE_MISMATCH in `code`; node:sqlite puts
// ERR_SQLITE_ERROR there and the extended result code in `errcode`, whose
// low byte is 19 (SQLITE_CONSTRAINT) or 20 (SQLITE_MISMATCH). Same rules
// as fasten-core's sqlstate_rejects_row and the Python and Go drainers.
// An AuditRowRejectedError is the store refusing the row itself.
export function rejectsRow(err) {
	if (err instanceof AuditRowRejectedError) return true;
	const code = err?.code;
	if (code === "ERR_SQLITE_ERROR" && typeof err.errcode === "number") {
		const primary = err.errcode & 0xff;
		return primary === 19 || primary === 20;
	}
	if (typeof code !== "string") return false;
	if (code.startsWith("SQLITE_CONSTRAINT") || code === "SQLITE_MISMATCH") {
		return true;
	}
	return code.length === 5 && ["22", "23", "54"].includes(code.slice(0, 2));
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

// fasten-core's drainer with `store` as its callback store. The drain thread
// waits on the JS thread for each insert; what stays here is what fasten-core
// cannot see: the store's error type, counts for close, and keeping the
// process alive while rows are held.
class AuditQueueDrainer {
	constructor({
		store,
		sysLog,
		capacity,
		retryInitialMs,
		retryMaxMs,
		retryJitter,
		maxAttempts = 50,
	}) {
		this._store = store;
		this._sysLog = sysLog;
		this._stopped = false;
		this._closing = null;
		this._lastError = "Error";
		this._unstored = 0;
		this._held = 0; // rows fasten-core holds
		this._waits = 0; // flush and close calls not yet settled
		this._inStore = false;
		this._refd = false;
		this._givenUp = new Promise((r) => {
			this._giveUp = () => r(false);
		});
		const ms = (v) => Math.max(1, Math.ceil(v));
		this._h = native().drainerStart(
			(kind, text, id) =>
				kind === 0 ? this._insert(text, id) : this._event(text),
			JSON.stringify({
				capacity: capacity > 0 ? Math.ceil(capacity) : 2 ** 31 - 1,
				retry_initial_ms: ms(retryInitialMs),
				retry_max_ms: ms(retryMaxMs),
				retry_jitter: Boolean(retryJitter),
				// Infinity retries without end, as the u32 maximum does in core.
				max_attempts: Math.min(ms(maxAttempts), 2 ** 32 - 1),
				on_full: "warn_only",
			}),
		);
	}

	// False when fasten-core refused the row, for the caller to store it.
	put(row) {
		if (this._stopped) {
			this._sysLog("error", "audit_drain_abandoned", {
				reason: "drainer_stopped",
				row_id: row?.id ?? null,
			});
			return true;
		}
		const [rc, events] = native().drainerEnqueue(
			this._h,
			JSON.stringify(row, bigintReplacer),
		);
		for (const e of events) this._event(e);
		if (rc === 0) this._hold(1);
		return rc === 0 || rc === DRAINER_STOPPED;
	}

	stats() {
		const s = JSON.parse(native().drainerStats(this._h) ?? "null");
		if (s?.last_error) s.last_error = this._type(s.last_error);
		return s;
	}

	// Rows dead-lettered or lost at stop.
	unstoredTotal() {
		return this._unstored;
	}

	async flush(timeoutMs = 5000) {
		if (this._closing) {
			return _within(
				this._closing.then(() => true),
				timeoutMs,
			);
		}
		return this._wait(native().drainerFlush(this._h, timeoutMs));
	}

	// Spec §10: rows still queued get one attempt each, and an insert
	// still running at timeoutMs is reported lost (audit_drain_lost_at_stop).
	// Resolves false if a row was lost. A later stop with a shorter timeout
	// gives up at its own deadline, and ends every stop still waiting.
	stop(timeoutMs = 5000) {
		this._stopped = true;
		if (!this._closing) {
			this._closing = this._wait(
				native().drainerClose(this._h, timeoutMs),
			).then((text) => {
				const r = JSON.parse(text);
				return r.stopped && r.lost_row_ids.length === 0;
			});
			return Promise.race([this._closing, this._givenUp]);
		}
		return _within(this._closing, timeoutMs).then((ok) => {
			if (!ok) this._giveUp();
			return ok;
		});
	}

	_insert(text, id) {
		this._inStore = true;
		this._ref();
		const reply = (rc) => {
			this._inStore = false;
			if (rc === 0) this._hold(-1);
			else this._ref();
			native().drainerReply(this._h, id, rc);
		};
		const failed = (err) => {
			this._lastError = errorType(err);
			reply(rejectsRow(err) ? -1 : 1);
		};
		try {
			const p = this._store.insert(JSON.parse(text, bigintReviver));
			Promise.resolve(p).then(() => reply(0), failed);
		} catch (err) {
			failed(err);
		}
	}

	_event(text) {
		const { level, event, ...fields } = JSON.parse(text);
		delete fields.shape;
		delete fields.timestamp;
		for (const k of ["error", "last_error", "error_type"]) {
			if (typeof fields[k] === "string") fields[k] = this._type(fields[k]);
		}
		if (
			event === "audit_drain_dead_letter" ||
			event === "audit_drain_lost_at_stop"
		) {
			this._unstored++;
			this._hold(-1);
		}
		this._sysLog(level ?? "info", event, fields);
	}

	// fasten-core names a failed insert callback by its rc and a stop
	// timeout "stop_timeout"; events name the store's error type.
	_type(t) {
		if (t === "stop_timeout") return "TimeoutError";
		return t === "CallbackFailed" || t.startsWith("insert callback returned")
			? this._lastError
			: t;
	}

	_hold(n) {
		this._held = Math.max(0, this._held + n);
		this._ref();
	}

	_wait(p) {
		this._waits++;
		this._ref();
		return p.finally(() => {
			this._waits--;
			this._ref();
		});
	}

	// Keeps the process alive while fasten-core holds rows, as a pending
	// retry did, but not during a store call: that call keeps the process
	// alive itself or not.
	_ref() {
		const on = this._waits > 0 || (this._held > 0 && !this._inStore);
		if (on === this._refd) return;
		this._refd = on;
		native().drainerRef(this._h, on);
	}
}

// What `p` resolves to, or false if timeoutMs runs out first.
function _within(p, timeoutMs) {
	let timer;
	const late = new Promise((r) => {
		timer = setTimeout(() => r(false), timeoutMs);
		timer.unref?.();
	});
	return Promise.race([p, late]).finally(() => clearTimeout(timer));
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
