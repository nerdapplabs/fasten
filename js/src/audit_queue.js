/**
 * In queue mode (the default) emit() puts rows on an in-memory queue and
 * this drainer writes them to the store, retrying with exponential backoff
 * (100 ms to 60 s, 20% jitter), so store failures don't reach the caller.
 *
 * Unlike Python and Go, emit() can't block when the queue is full, so
 * `queueCapacity` only sets the warning thresholds: `audit_queue_high_water`
 * at 50% and `audit_queue_near_full` at 80%.
 */

const HW_WARN_PCT = 0.5;
const HW_ERR_PCT = 0.8;
const DEGRADED_AFTER = 5;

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
		this._capacity = capacity;
		this._retryInitialMs = retryInitialMs;
		this._retryMaxMs = retryMaxMs;
		this._retryJitter = retryJitter;
		this._maxAttempts = maxAttempts;

		this._q = [];
		this._inFlight = 0; // row popped but insert not yet resolved
		this._current = null; // that row, until stop() gives up on it
		this._stopped = false;
		this._wake = null; // resolves the drain loop's wait for a row
		this._givenUp = new Promise((r) => {
			this._giveUp = r; // ends every pending stop() once one times out
		});

		// Stats
		this._highWater = 0;
		this._drainedTotal = 0;
		this._retryCount = 0;
		this._inBackoffUntilMs = 0;
		this._lastError = null;
		this._failureBurstStartedAt = null;
		this._deadLetteredTotal = 0;
		this._dlq = []; // bounded ring, max 10 entries
		this._lostTotal = 0; // rows not stored at stop (audit_drain_lost_at_stop)

		// Threshold debouncing
		this._warnHWFired = false;
		this._errHWFired = false;
		this._degradedFired = false;

		// Kick the drainer loop. stop() resolves when it has finished.
		this._done = new Promise((resolve) => {
			setImmediate(() => this._tick().then(resolve));
		});
	}

	put(row) {
		// After stop() nothing drains the queue, so log the row as abandoned
		// instead of queueing it.
		if (this._stopped) {
			this._sysLog("error", "audit_drain_abandoned", {
				reason: "drainer_stopped",
				row_id: row?.id ?? null,
			});
			return;
		}
		this._q.push(row);
		this._wake?.();
		const used = this._q.length + this._inFlight;
		if (used > this._highWater) this._highWater = used;
		if (this._capacity > 0) {
			const pct = used / this._capacity;
			if (pct >= HW_ERR_PCT && !this._errHWFired) {
				this._errHWFired = true;
				this._sysLog("error", "audit_queue_near_full", {
					depth: used,
					capacity: this._capacity,
				});
			} else if (pct >= HW_WARN_PCT && !this._warnHWFired) {
				this._warnHWFired = true;
				this._sysLog("warn", "audit_queue_high_water", {
					depth: used,
					capacity: this._capacity,
				});
			} else if (pct < HW_WARN_PCT) {
				this._warnHWFired = false;
				this._errHWFired = false;
			}
		}
	}

	stats() {
		const remMs = this._inBackoffUntilMs - Date.now();
		return {
			depth: this._q.length + this._inFlight,
			capacity: this._capacity,
			high_water: this._highWater,
			drained_total: this._drainedTotal,
			retry_count_active: this._retryCount,
			in_backoff_seconds: remMs > 0 ? Math.round(remMs) / 1000 : 0,
			last_error: this._lastError,
			dead_lettered_total: this._deadLetteredTotal,
			dead_letter_depth: this._dlq.length,
			capacity_semantics: "warn_only",
		};
	}

	// Rows dead-lettered or lost at stop.
	unstoredTotal() {
		return this._deadLetteredTotal + this._lostTotal;
	}

	async flush(timeoutMs = 5000) {
		// Wait only for rows queued before this call (spec §6), so new rows
		// can't keep flush() waiting forever. A dead-lettered or lost row
		// counts as done.
		const done = () =>
			this._drainedTotal + this._deadLetteredTotal + this._lostTotal;
		const target = done() + this._q.length + this._inFlight;
		if (done() >= target) return true;
		const deadline = Date.now() + timeoutMs;
		while (Date.now() < deadline) {
			if (done() >= target) return true;
			await new Promise((r) => setTimeout(r, 10));
		}
		return done() >= target;
	}

	// Spec §10: rows still queued get one attempt each. A row that fails it,
	// or is still unstored after timeoutMs, is reported lost
	// (audit_drain_lost_at_stop). Resolves false if a row was lost.
	stop(timeoutMs = 5000) {
		this._stopped = true;
		this._wake?.();
		const lost = this._lostTotal;
		let timer;
		const timeout = new Promise((r) => {
			timer = setTimeout(() => {
				this._loseUnstored();
				r(false);
			}, timeoutMs);
		});
		return Promise.race([
			this._done.then(() => this._lostTotal === lost),
			this._givenUp.then(() => false),
			timeout,
		]).finally(() => clearTimeout(timer));
	}

	async _tick() {
		while (!this._stopped || this._q.length > 0) {
			if (this._q.length === 0) {
				// A pending promise holds no handle, so an idle drainer
				// doesn't keep the process alive.
				await new Promise((r) => {
					this._wake = r;
				});
				this._wake = null;
				continue;
			}
			const row = this._q.shift();
			this._inFlight++;
			this._current = row;
			try {
				await this._drainOne(row);
			} finally {
				this._inFlight--;
				this._current = null;
			}
		}
	}

	async _drainOne(row) {
		let attempt = 0;
		for (;;) {
			attempt++;
			try {
				await this._store.insert(row);
				this._onSuccess();
				return;
			} catch (err) {
				if (this._stopped) {
					// stop() may have reported it already, on timeout.
					if (this._current === row) this._onLostAtStop(row, err);
					return;
				}
				if (attempt >= this._maxAttempts || rejectsRow(err)) {
					this._onDeadLetter(row, attempt, err);
					return;
				}
				this._onFailure(err);
				// A stop cuts the wait short; the next pass is the row's last.
				await this._waitBackoff();
			}
		}
	}

	_onDeadLetter(row, attempt, err) {
		const msg = errorType(err);
		this._deadLetteredTotal++;
		this._retryCount = 0;
		this._inBackoffUntilMs = 0;
		this._lastError = msg;
		if (this._dlq.length >= 10) this._dlq.shift();
		this._dlq.push(row);
		this._sysLog("error", "audit_drain_dead_letter", {
			row_id: row?.id ?? null,
			attempt_count: attempt,
			last_error: msg,
		});
	}

	_onLostAtStop(row, err) {
		this._lostTotal++;
		this._sysLog("error", "audit_drain_lost_at_stop", {
			error_type: errorType(err),
			row_id: row?.id ?? null,
		});
	}

	// stop() timed out: what is still queued or in flight is reported lost
	// now, since the process may exit before it is tried.
	_loseUnstored() {
		this._giveUp();
		const timedOut = { name: "TimeoutError" };
		if (this._current) {
			this._onLostAtStop(this._current, timedOut);
			this._current = null;
		}
		for (const row of this._q.splice(0)) this._onLostAtStop(row, timedOut);
	}

	_onFailure(err) {
		const msg = errorType(err);
		// Spec: failed fires when retry_count goes from 0 to 1, so once per
		// failing row. The burst start is kept from the first failure until a
		// row is stored, across dead letters, so recovery is timed from it.
		const first = this._retryCount === 0;
		if (this._failureBurstStartedAt === null) {
			this._failureBurstStartedAt = Date.now();
		}
		this._retryCount++;
		this._lastError = msg;
		const crossedDegraded =
			this._retryCount >= DEGRADED_AFTER && !this._degradedFired;
		if (crossedDegraded) this._degradedFired = true;
		// Set before the degraded event so it reports this retry's wait.
		this._inBackoffUntilMs = Date.now() + this._backoffMs();

		if (first) {
			this._sysLog("warn", "audit_drain_failed", { error: msg });
		}
		if (crossedDegraded) {
			const remMs = this._inBackoffUntilMs - Date.now();
			this._sysLog("error", "audit_drain_degraded", {
				retry_count: this._retryCount,
				in_backoff_seconds: remMs > 0 ? Math.round(remMs) / 1000 : 0,
				last_error: msg,
			});
		}
	}

	_onSuccess() {
		// Spec: recovered fires when an insert succeeds after failures, a
		// success straight after a dead letter included.
		let recoveredAfter = null;
		if (this._failureBurstStartedAt !== null) {
			recoveredAfter = (Date.now() - this._failureBurstStartedAt) / 1000;
		}
		this._retryCount = 0;
		this._inBackoffUntilMs = 0;
		this._failureBurstStartedAt = null;
		this._lastError = null;
		this._degradedFired = false;
		this._drainedTotal++;
		if (recoveredAfter !== null) {
			this._sysLog("info", "audit_drain_recovered", {
				recovery_after_seconds: Math.round(recoveredAfter * 1000) / 1000,
			});
		}
	}

	_backoffMs() {
		const n = this._retryCount;
		let delay = this._retryInitialMs * 2 ** Math.max(0, n - 1);
		if (delay > this._retryMaxMs) delay = this._retryMaxMs;
		if (this._retryJitter) {
			const j = delay * 0.2;
			delay += (Math.random() * 2 - 1) * j;
			if (delay < 0) delay = 0;
		}
		return delay;
	}

	// Sleeps until _inBackoffUntilMs, checking _stopped so shutdown is prompt.
	async _waitBackoff() {
		const end = this._inBackoffUntilMs;
		while (Date.now() < end && !this._stopped) {
			await new Promise((r) => setTimeout(r, Math.min(50, end - Date.now())));
		}
	}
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
