// Queue mode and raise mode against stub stores. Mirrors
// python/tests/test_audit_queue.py, except emit() never blocks here.
import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import {
    init, emit, register, _clearCatalog,
    AuditStoreError, queueStats, flush, close, defaultEngine,
} from '../src/index.js';
import { DatabaseSync } from 'node:sqlite';
import { AuditQueueDrainer, uninstallDrainer, settleFailure, activeDrainer } from '../src/audit_queue.js';
import { native } from '../src/native.js';
import { SqliteStore } from '../src/store/sqlite.js';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sqliteExec } from './_sqlite_tool.mjs';

// Stub stores

class RecordingStore {
    constructor() { this.rows = []; }
    insert(row) { this.rows.push(row); }
}

class SlowStore extends RecordingStore {
    constructor(delayMs) { super(); this.delayMs = delayMs; }
    async insert(row) {
        await new Promise(r => setTimeout(r, this.delayMs));
        super.insert(row);
    }
}

class BrokenStore {
    constructor(msg = 'store down') { this.msg = msg; this.attempts = 0; }
    insert(_row) {
        this.attempts++;
        throw new Error(this.msg);
    }
}

class FlakyStore {
    constructor(failFirst) {
        this.failFirst = failFirst;
        this.attempts = 0;
        this.success = 0;
    }
    insert(_row) {
        this.attempts++;
        if (this.attempts <= this.failFirst) {
            throw new Error(`transient #${this.attempts}`);
        }
        this.success++;
    }
}

// Fixtures

const TEST_META = {
    USER_CREATED: {
        id: 'USER_CREATED', domain: 'user', category: 'account',
        action: 'create', severity: 'info',
        retention_class: 'short', description: 'test', emitter: 'test',
    },
};

beforeEach(async () => {
    await defaultEngine.resetForTests();
    _clearCatalog();
    register('user', TEST_META);
});

afterEach(async () => {
    await defaultEngine.resetForTests();
});

function _initQueue(store, opts = {}) {
    init({
        serviceId: 'svc',
        nodeId: 'node',
        auditStore: store,
        auditStoreFailureStrategy: 'queue',
        queueCapacity: 100,
        ...opts,
    });
}

function _initRaise(store) {
    init({
        serviceId: 'svc',
        nodeId: 'node',
        auditStore: store,
        auditStoreFailureStrategy: 'raise',
    });
}

// Happy path

test('queue mode drains within one second', async () => {
    const store = new RecordingStore();
    _initQueue(store);
    emit({ code: 'USER_CREATED', target: 'u-1' });
    emit({ code: 'USER_CREATED', target: 'u-2' });
    assert.equal(await flush(1000), true, 'flush should succeed');
    assert.equal(store.rows.length, 2);
});

test('queue mode emit returns immediately under slow store', async () => {
    // Ten inserts take 3 s, so an emit that waited on one would show.
    const store = new SlowStore(300);
    _initQueue(store);
    const t0 = Date.now();
    for (let i = 0; i < 10; i++) emit({ code: 'USER_CREATED', target: `u-${i}` });
    const elapsed = Date.now() - t0;
    assert.ok(elapsed < 1000, `emit() should return immediately; took ${elapsed}ms`);
    assert.equal(await flush(10000), true, 'flush should drain the slow store');
    assert.equal(store.rows.length, 10);
});

// Raise mode

test('raise mode throws AuditStoreError on failure', () => {
    const store = new BrokenStore();
    _initRaise(store);
    assert.throws(
        () => emit({ code: 'USER_CREATED', target: 'u-1' }),
        (err) => err instanceof AuditStoreError && /store down/.test(err.message),
    );
});

test('raise mode does not install drainer', () => {
    const store = new RecordingStore();
    _initRaise(store);
    assert.equal(queueStats(), null);
});

// Outage + recovery

test('outage then recovery drains pending rows', async () => {
    const store = new FlakyStore(2);
    _initQueue(store, {
        queueRetryInitialMs: 10,
        queueRetryMaxMs: 50,
        queueRetryJitter: false,
    });
    emit({ code: 'USER_CREATED', target: 'u-1' });
    assert.equal(await flush(2000), true, 'drainer should retry past 2 failures');
    assert.equal(store.success, 1);
    assert.ok(store.attempts >= 3, `want >=3 attempts (2 fail + 1 success); got ${store.attempts}`);
});

// A row the database refuses is dead-lettered after one attempt, and the
// rows behind it are stored.
test('a rejected row is dead-lettered at once', async () => {
    const store = {
        attempts: 0,
        stored: [],
        insert(row) {
            this.attempts++;
            if (row.target === 'bad') {
                const err = new Error('index row size exceeds maximum');
                err.code = '54000';
                throw err;
            }
            this.stored.push(row.target);
        },
    };
    _initQueue(store, { queueRetryInitialMs: 60000, queueRetryMaxMs: 60000, queueRetryJitter: false });
    emit({ code: 'USER_CREATED', target: 'bad' });
    emit({ code: 'USER_CREATED', target: 'good' });
    await flush(2000);
    assert.deepEqual(store.stored, ['good']);
    assert.equal(store.attempts, 2, 'one attempt per row');
    assert.equal(queueStats().dead_lettered_total, 1);
});

// fasten_queue_next failing while the queue is open leaves its rows to the
// pump's next try, not to a queue nobody takes items from.
test('the pump goes on taking items after fasten_queue_next fails', async () => {
    const store = new RecordingStore();
    _initQueue(store);
    native().queueFault(defaultEngine._drainer._h, ['error', 'error']);
    emit({ code: 'USER_CREATED', target: 'u-1' });
    emit({ code: 'USER_CREATED', target: 'u-2' });
    assert.equal(await flush(5000), true);
    emit({ code: 'USER_CREATED', target: 'u-3' });
    assert.equal(await flush(5000), true);
    assert.deepEqual(store.rows.map(r => r.target), ['u-1', 'u-2', 'u-3']);
    assert.notEqual(queueStats(), null, 'the queue is still open');
});

// While every fasten_queue_next fails the pump never finds the outbox
// empty, so flush and close resolve at their deadline instead.
test('flush and close stay bounded while fasten_queue_next keeps failing', async () => {
    const store = new RecordingStore();
    _initQueue(store);
    native().queueFault(defaultEngine._drainer._h, Array(40).fill('error'));
    emit({ code: 'USER_CREATED', target: 'u-1' });
    const within = (p, ms) => Promise.race([
        p, new Promise((_, rej) => setTimeout(() => rej(new Error(`still pending after ${ms} ms`)), ms)),
    ]);
    await within(flush(50), 1000);
    await within(close(100), 1000);
});

// A row waiting out its backoff gives the pump nothing to do: it waits in
// fasten-core, which wakes it when the row finishes, instead of polling,
// and flush resolves as soon as the row is stored.
test('the pump waits in fasten-core while a row is in flight', async () => {
    const store = new FlakyStore(1);
    _initQueue(store, { queueRetryInitialMs: 1000, queueRetryMaxMs: 1000, queueRetryJitter: false });
    const h = defaultEngine._drainer._h;
    const start = Date.now();
    emit({ code: 'USER_CREATED', target: 'u-1' });
    await new Promise(r => setTimeout(r, 200));
    assert.equal(queueStats().depth, 1, 'the row is still queued');
    const before = native().queueNextCalls(h);
    await new Promise(r => setTimeout(r, 500));
    const calls = native().queueNextCalls(h) - before;
    assert.ok(calls <= 1, `the pump called fasten_queue_next ${calls} times in 500 ms while the row waited`);
    assert.equal(await flush(3000), true);
    const took = Date.now() - start;
    assert.ok(took < 1500, `flush resolved ${took} ms after the emit; want soon after the retry at 1 s`);
    assert.equal(store.success, 1);
});

// An insert item the pump cannot read is settled as refused, so the queue
// dead-letters it and takes the next row.
test('an insert item the pump cannot read is dead-lettered and the pump goes on', async () => {
    const store = new RecordingStore();
    _initQueue(store, { queueRetryInitialMs: 60000, queueRetryMaxMs: 60000, queueRetryJitter: false });
    native().queueFault(defaultEngine._drainer._h, ['garble']);
    emit({ code: 'USER_CREATED', target: 'unread' });
    assert.equal(await flush(5000), true);
    emit({ code: 'USER_CREATED', target: 'good' });
    assert.equal(await flush(5000), true);
    assert.deepEqual(store.rows.map(r => r.target), ['good']);
    assert.equal(queueStats().dead_lettered_total, 1);
});

// One row per code through a queue that tries a row at most twice:
// returns how many attempts the rows took and how many were dead-lettered.
async function attemptsFor(codes) {
    let attempts = 0;
    const store = {
        insert(row) {
            attempts++;
            throw Object.assign(new Error('refused'), codes[Number(row.target)]);
        },
    };
    _initQueue(store, {
        queueRetryInitialMs: 1, queueRetryMaxMs: 1, queueRetryJitter: false, queueDrainMaxAttempts: 2,
    });
    for (let i = 0; i < codes.length; i++) emit({ code: 'USER_CREATED', target: String(i) });
    assert.equal(await flush(5000), true);
    return { attempts, dead: queueStats().dead_lettered_total };
}

test('fasten-core reads the SQLSTATE class and SQLite codes a store error carries', async () => {
    const rejected = ['22021', '23505', '54000', 'SQLITE_CONSTRAINT', 'SQLITE_CONSTRAINT_UNIQUE', 'SQLITE_MISMATCH']
        .map((code) => ({ code }));
    assert.deepEqual(await attemptsFor(rejected), { attempts: rejected.length, dead: rejected.length });
    await defaultEngine.resetForTests();
    const retried = ['08006', '40001', '42501', '42P01', '53300', '57P01', 'SQLITE_BUSY', 'ECONNRESET', undefined, 54000]
        .map((code) => ({ code }));
    assert.deepEqual(await attemptsFor(retried), { attempts: 2 * retried.length, dead: retried.length });
});

test('a store error is settled by its type and driver fields, never its message', () => {
    class DriverError extends Error { name = 'DriverError'; }
    const err = Object.assign(new DriverError('value alice@example.com'), { code: '23505' });
    assert.deepEqual(settleFailure(err), { ok: false, error_type: 'DriverError', sqlstate: '23505' });
    assert.deepEqual(settleFailure({ code: 'SQLITE_CONSTRAINT_UNIQUE' }).sqlite_code, 19);
    assert.deepEqual(settleFailure({ code: 'ERR_SQLITE_ERROR', errcode: 2067 }).sqlite_code, 2067);
});

test('node:sqlite\'s extended result code reaches fasten-core', () => {
    const db = new DatabaseSync(':memory:');
    db.exec('CREATE TABLE t (a TEXT NOT NULL, b INTEGER CHECK (b > 0))');
    for (const sql of ['INSERT INTO t VALUES (NULL, 1)', 'INSERT INTO t VALUES (\'x\', 0)']) {
        let err;
        try {
            db.exec(sql);
        } catch (e) {
            err = e;
        }
        assert.equal(err.code, 'ERR_SQLITE_ERROR');
        assert.equal(err.errcode & 0xff, 19);
        assert.equal(settleFailure(err).sqlite_code, err.errcode, sql);
    }
    let noTable;
    try {
        db.exec('SELECT * FROM missing');
    } catch (e) {
        noTable = e;
    }
    assert.equal(settleFailure(noTable).sqlite_code & 0xff, 1);
    db.close();
});

test('a row a SqliteStore constraint refuses is dead-lettered at once', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'fasten-aq-'));
    const path = join(dir, 'audit.db');
    const store = new SqliteStore(path);
    await store.init();
    sqliteExec(path, `CREATE TRIGGER refuse_bad BEFORE INSERT ON audit_log
        WHEN NEW.target = 'bad' BEGIN SELECT RAISE(ABORT, 'refused'); END`);
    let attempts = 0;
    const insert = store.insert.bind(store);
    store.insert = (row) => {
        attempts++;
        return insert(row);
    };
    _initQueue(store, { queueRetryInitialMs: 60000, queueRetryMaxMs: 60000, queueRetryJitter: false });
    emit({ code: 'USER_CREATED', target: 'bad' });
    emit({ code: 'USER_CREATED', target: 'good' });
    assert.equal(await flush(2000), true);
    assert.equal(attempts, 2, 'one attempt per row');
    assert.equal(queueStats().dead_lettered_total, 1);
    assert.deepEqual((await store.query({})).map((r) => r.target), ['good']);
    await store.close();
    rmSync(dir, { recursive: true, force: true });
});

// Sys self-report

test('drainer first failure emits warn to sys (captured via stderr)', async () => {
    const store = new FlakyStore(1);
    const captured = [];
    const origWrite = process.stderr.write.bind(process.stderr);
    process.stderr.write = (chunk, ...rest) => {
        try {
            const obj = JSON.parse(String(chunk).trim());
            if (obj.shape === 'sys') captured.push(obj);
        } catch { /* not json */ }
        return origWrite(chunk, ...rest);
    };
    try {
        _initQueue(store, {
            queueRetryInitialMs: 5,
            queueRetryMaxMs: 20,
            queueRetryJitter: false,
        });
        emit({ code: 'USER_CREATED', target: 'u-1' });
        assert.equal(await flush(2000), true);
    } finally {
        process.stderr.write = origWrite;
    }
    const events = captured.map(r => r.event);
    assert.ok(events.includes('audit_drain_failed'),
        `expected audit_drain_failed; got ${JSON.stringify(events)}`);
    assert.ok(events.includes('audit_drain_recovered'),
        `expected audit_drain_recovered; got ${JSON.stringify(events)}`);
});

test('changing the row emit() returned does not change what is stored', async () => {
    const store = new RecordingStore();
    _initQueue(store);
    const row = emit({ code: 'USER_CREATED', target: 'u-1', detail: { note: 'ok', password: 'hunter2' } });
    assert.equal(row.detail.password, '***');
    row.detail.password = 'hunter2';
    row.detail.note = 'changed';
    assert.equal(await flush(2000), true);
    assert.equal(store.rows.length, 1);
    assert.equal(store.rows[0].detail.password, '***');
    assert.equal(store.rows[0].detail.note, 'ok');
});

// Emits one row per target through `store` and returns the drainer's
// audit_drain_* events in order.
async function drainEvents(store, targets, opts = {}) {
    const captured = [];
    const origWrite = process.stderr.write.bind(process.stderr);
    process.stderr.write = (chunk, ...rest) => {
        try {
            const obj = JSON.parse(String(chunk).trim());
            if (obj.shape === 'sys') captured.push(obj.event);
        } catch { /* not json */ }
        return origWrite(chunk, ...rest);
    };
    try {
        _initQueue(store, {
            queueRetryInitialMs: 5,
            queueRetryMaxMs: 5,
            queueRetryJitter: false,
            ...opts,
        });
        for (const target of targets) emit({ code: 'USER_CREATED', target });
        assert.equal(await flush(2000), true);
    } finally {
        process.stderr.write = origWrite;
    }
    return captured.filter((e) => e.startsWith('audit_drain_'));
}

// Rejects the row whose target is 'bad' (SQLSTATE 23505), stores the rest.
class RejectBadStore extends RecordingStore {
    insert(row) {
        if (row.target === 'bad') throw Object.assign(new Error('duplicate'), { code: '23505' });
        super.insert(row);
    }
}

test('a row stored right after a dead letter reports recovery (spec §4)', async () => {
    assert.deepEqual(
        await drainEvents(new FlakyStore(2), ['a', 'b'], { queueDrainMaxAttempts: 2 }),
        ['audit_drain_failed', 'audit_drain_dead_letter', 'audit_drain_recovered'],
    );
});

test('the row after a dead letter reports its own first failure', async () => {
    assert.deepEqual(
        await drainEvents(new FlakyStore(3), ['a', 'b'], { queueDrainMaxAttempts: 2 }),
        ['audit_drain_failed', 'audit_drain_dead_letter', 'audit_drain_failed', 'audit_drain_recovered'],
    );
});

test('a row rejected on its first attempt, then a success, reports no recovery', async () => {
    assert.deepEqual(
        await drainEvents(new RejectBadStore(), ['bad', 'good']),
        ['audit_drain_dead_letter'],
    );
});

test('drainer degraded after 5 failures', async () => {
    const store = new BrokenStore();
    const captured = [];
    const origWrite = process.stderr.write.bind(process.stderr);
    process.stderr.write = (chunk, ...rest) => {
        try {
            const obj = JSON.parse(String(chunk).trim());
            if (obj.shape === 'sys') captured.push(obj);
        } catch { /* not json */ }
        return origWrite(chunk, ...rest);
    };
    try {
        _initQueue(store, {
            queueRetryInitialMs: 5,
            queueRetryMaxMs: 20,
            queueRetryJitter: false,
        });
        emit({ code: 'USER_CREATED', target: 'u-1' });
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
            if (captured.some(r => r.event === 'audit_drain_degraded')) break;
            await new Promise(r => setTimeout(r, 50));
        }
    } finally {
        process.stderr.write = origWrite;
    }
    assert.ok(
        captured.some(r => r.event === 'audit_drain_degraded'),
        `audit_drain_degraded never fired; got ${JSON.stringify(captured.map(c => c.event))}`,
    );
});

test('queue high water emits warn at 50%', async () => {
    const store = new BrokenStore();
    const captured = [];
    const origWrite = process.stderr.write.bind(process.stderr);
    process.stderr.write = (chunk, ...rest) => {
        try {
            const obj = JSON.parse(String(chunk).trim());
            if (obj.shape === 'sys') captured.push(obj);
        } catch { /* not json */ }
        return origWrite(chunk, ...rest);
    };
    try {
        _initQueue(store, {
            queueCapacity: 4,
            queueRetryInitialMs: 5_000,
            queueRetryJitter: false,
        });
        for (let i = 0; i < 2; i++) emit({ code: 'USER_CREATED', target: `u-${i}` });
        await new Promise(r => setTimeout(r, 100));
    } finally {
        process.stderr.write = origWrite;
    }
    assert.ok(
        captured.some(r => r.event === 'audit_queue_high_water'),
        `expected audit_queue_high_water; got ${JSON.stringify(captured.map(c => c.event))}`,
    );
});

// QueueStats + flush

test('public flush blocks until drained', async () => {
    const store = new RecordingStore();
    _initQueue(store);
    for (let i = 0; i < 5; i++) emit({ code: 'USER_CREATED', target: `u-${i}` });
    assert.equal(await flush(2000), true);
    assert.equal(store.rows.length, 5);
});

test('flush(Infinity) waits until drained', async () => {
    const store = new SlowStore(30);
    _initQueue(store);
    for (let i = 0; i < 3; i++) emit({ code: 'USER_CREATED', target: `u-${i}` });
    assert.equal(await flush(Infinity), true);
    assert.equal(store.rows.length, 3);
});

test('a timeout too long for a deadline means no deadline', async () => {
    const store = new RecordingStore();
    _initQueue(store);
    emit({ code: 'USER_CREATED', target: 'u-1' });
    assert.equal(await flush(Number.MAX_VALUE), true);
    assert.equal(await uninstallDrainer(Number.MAX_VALUE), true);
    assert.equal(store.rows.length, 1);
});

test('flush waits for the rows queued at its call, not later ones', async () => {
    const store = new SlowStore(20);
    _initQueue(store, { queueCapacity: 1000 });
    for (let i = 0; i < 5; i++) emit({ code: 'USER_CREATED', target: `u-${i}` });
    const flushed = flush(1500);
    // Rows keep arriving faster than they drain, so the queue never empties.
    const until = Date.now() + 1000;
    let n = 0;
    while (Date.now() < until) {
        emit({ code: 'USER_CREATED', target: `late-${n++}` });
        await new Promise((r) => setTimeout(r, 5));
    }
    assert.equal(await flushed, true);
});

test('flush resolves by its timeout while rows keep arriving', async () => {
    const store = new RecordingStore();
    _initQueue(store, { queueCapacity: 100_000 });
    let on = true;
    const feed = (async () => {
        for (let n = 0; on; n++) {
            emit({ code: 'USER_CREATED', target: `u-${n}` });
            if (n % 20 === 0) await new Promise(r => setImmediate(r));
        }
    })();
    try {
        await new Promise(r => setTimeout(r, 100));
        for (let i = 0; i < 5; i++) {
            const t0 = Date.now();
            await flush(50);
            assert.ok(Date.now() - t0 < 1000, `flush(50) took ${Date.now() - t0} ms`);
        }
    } finally {
        on = false;
        await feed;
    }
});

test('queueDrainMaxAttempts Infinity retries past the default', async () => {
    const store = new FlakyStore(60);
    _initQueue(store, {
        queueRetryInitialMs: 1, queueRetryMaxMs: 1, queueRetryJitter: false,
        queueDrainMaxAttempts: Infinity,
    });
    emit({ code: 'USER_CREATED', target: 'u-1' });
    assert.equal(await flush(10000), true);
    assert.equal(store.success, 1);
    assert.equal(queueStats().dead_lettered_total, 0);
});

test('queueDrainMaxAttempts past u32 is the u32 maximum, not an error', async () => {
    for (const v of [2 ** 32, Number.MAX_SAFE_INTEGER]) {
        await defaultEngine.resetForTests();
        _initQueue(new RecordingStore(), { queueDrainMaxAttempts: v });
        emit({ code: 'USER_CREATED', target: 'u-1' });
        assert.equal(await flush(1000), true);
    }
});

test('public flush is no-op in raise mode', async () => {
    const store = new RecordingStore();
    _initRaise(store);
    emit({ code: 'USER_CREATED', target: 'u-1' });
    assert.equal(await flush(100), true);
});

test('queue stats fields', async () => {
    const store = new RecordingStore();
    _initQueue(store);
    emit({ code: 'USER_CREATED', target: 'u-1' });
    assert.equal(await flush(1000), true);
    const s = queueStats();
    assert.ok(s !== null, 'expected non-null stats');
    assert.equal(s.depth, 0);
    assert.equal(s.capacity, 100);
    assert.ok(s.high_water >= 1);
    assert.equal(s.drained_total, 1);
    assert.equal(s.retry_count_active, 0);
    assert.equal(s.last_error, null);
});

test('queue stats high water monotonic', async () => {
    const store = new RecordingStore();
    _initQueue(store, { queueCapacity: 10 });
    for (let i = 0; i < 5; i++) emit({ code: 'USER_CREATED', target: `u-${i}` });
    assert.equal(await flush(1000), true);
    const high = queueStats().high_water;
    emit({ code: 'USER_CREATED', target: 'u-x' });
    assert.equal(await flush(1000), true);
    assert.ok(queueStats().high_water >= high);
});

// ── async stores, stop, degraded backoff (#137) ────────────────────────────

class AsyncBrokenStore {
    constructor(msg = 'store down') { this.msg = msg; this.attempts = 0; }
    async insert(_row) {
        this.attempts++;
        await new Promise(r => setTimeout(r, 1));
        throw new Error(this.msg);
    }
}

// Runs fn(captured) with sys lines on stderr captured; returns them.
async function captureSys(fn) {
    const captured = [];
    const origWrite = process.stderr.write.bind(process.stderr);
    process.stderr.write = (chunk, ...rest) => {
        try {
            const obj = JSON.parse(String(chunk).trim());
            if (obj.shape === 'sys') { captured.push(obj); return true; }
        } catch { /* not json */ }
        return origWrite(chunk, ...rest);
    };
    try {
        await fn(captured);
    } finally {
        process.stderr.write = origWrite;
    }
    return captured;
}

// Fails the test if a promise rejection goes unhandled while fn runs.
async function noUnhandledRejection(fn) {
    const seen = [];
    const onRejection = (err) => seen.push(err);
    process.on('unhandledRejection', onRejection);
    try {
        await fn();
        await new Promise(r => setTimeout(r, 20));
    } finally {
        process.off('unhandledRejection', onRejection);
    }
    assert.deepEqual(seen, []);
}

test('raise mode rejects with AuditStoreError for an async store', async () => {
    await noUnhandledRejection(async () => {
        _initRaise(new AsyncBrokenStore());
        await assert.rejects(
            emit({ code: 'USER_CREATED', target: 'u-1' }),
            (err) => err instanceof AuditStoreError && /store down/.test(err.message),
        );
    });
});

test('raise mode resolves to the row for an async store', async () => {
    const store = new SlowStore(1);
    _initRaise(store);
    const row = await emit({ code: 'USER_CREATED', target: 'u-1' });
    assert.equal(row.target, 'u-1');
    assert.equal(store.rows.length, 1);
});

test('sync fallback logs a failed async insert', async () => {
    let captured;
    await noUnhandledRejection(async () => {
        captured = await captureSys(async () => {
            _initQueue(new AsyncBrokenStore());
            await uninstallDrainer();
            emit({ code: 'USER_CREATED', target: 'u-1' });
            await new Promise(r => setTimeout(r, 20));
        });
    });
    assert.ok(captured.some(r => r.event === 'audit_sync_fallback_failed'),
        `got ${JSON.stringify(captured.map(c => c.event))}`);
});

// An error shaped like pg's DatabaseError, whose name is "error" and whose
// message can carry a row value.
class DatabaseError extends Error {
    constructor(message, code) {
        super(message);
        this.name = 'error';
        this.code = code;
        this.severity = 'ERROR';
    }
}

test('the drainer records the error type, as the other SDKs do', async () => {
    const secret = 'Key (id)=(alice@example.com) already exists';
    let failFor = 6;
    const store = {
        insert() {
            if (failFor-- > 0) throw new DatabaseError(secret, '57P01');
            throw new DatabaseError(secret, '23505');
        },
    };
    const captured = await captureSys(async () => {
        _initQueue(store, { queueRetryInitialMs: 1, queueRetryMaxMs: 1, queueRetryJitter: false });
        emit({ code: 'USER_CREATED', target: 'u-1' });
        await flush(2000);
    });
    // This test's events: a drainer an earlier test left stopping can log
    // the same ones with another error type.
    const by = (e) => captured.find((r) => r.event === e && (r.error ?? r.last_error) === 'DatabaseError');
    assert.ok(by('audit_drain_failed'), JSON.stringify(captured));
    assert.ok(by('audit_drain_degraded'), JSON.stringify(captured));
    assert.ok(by('audit_drain_dead_letter'), JSON.stringify(captured));
    assert.equal(queueStats().last_error, 'DatabaseError');
    assert.ok(!JSON.stringify(captured).includes('alice'), JSON.stringify(captured));
});

test('sync fallback records the error type, as the other SDKs do', async () => {
    let row;
    const captured = await captureSys(async () => {
        _initQueue(new AsyncBrokenStore('value (id)=(alice@example.com)'));
        await uninstallDrainer();
        row = emit({ code: 'USER_CREATED', target: 'u-1' });
        await new Promise(r => setTimeout(r, 20));
    });
    const ev = captured.find((r) => r.event === 'audit_sync_fallback_failed' && r.row_id === row.id);
    assert.equal(ev.error_type, 'Error');
    assert.equal(ev.error, undefined);
    assert.ok(!JSON.stringify(captured).includes('alice'));
});

test('stop writes the rows still queued', async () => {
    const store = new SlowStore(5);
    _initQueue(store);
    for (let i = 0; i < 5; i++) emit({ code: 'USER_CREATED', target: `u-${i}` });
    await uninstallDrainer();
    assert.equal(store.rows.length, 5);
});

test('stop reports rows whose last attempt fails as lost', async () => {
    const store = new BrokenStore();
    const ids = new Set();
    let stopped;
    const captured = await captureSys(async () => {
        _initQueue(store, {
            queueRetryInitialMs: 60_000,
            queueRetryMaxMs: 60_000,
            queueRetryJitter: false,
        });
        ids.add(emit({ code: 'USER_CREATED', target: 'u-1' }).id);
        ids.add(emit({ code: 'USER_CREATED', target: 'u-2' }).id);
        while (store.attempts === 0) await new Promise(r => setTimeout(r, 5));
        const t0 = Date.now();
        stopped = await uninstallDrainer();
        assert.ok(Date.now() - t0 < 1000, 'stop must cut the backoff short');
    });
    const events = captured.map(c => c.event);
    const lost = captured.filter(r => r.event === 'audit_drain_lost_at_stop' && ids.has(r.row_id));
    assert.equal(lost.length, 2, `got ${JSON.stringify(events)}`);
    assert.equal(lost[0].error_type, 'Error');
    assert.ok(!events.includes('audit_drain_dead_letter'));
    assert.equal(stopped, false);
    // u-1: its first attempt, then one after the stop. u-2: one, after the stop.
    assert.equal(store.attempts, 3);
});

test('stop resolves after every lost-at-stop event it caused', async () => {
    for (let round = 0; round < 25; round++) {
        await defaultEngine.resetForTests();
        const store = new BrokenStore();
        const ids = new Set();
        const captured = await captureSys(async () => {
            _initQueue(store, {
                queueRetryInitialMs: 60_000,
                queueRetryMaxMs: 60_000,
                queueRetryJitter: false,
            });
            ids.add(emit({ code: 'USER_CREATED', target: 'u-1' }).id);
            ids.add(emit({ code: 'USER_CREATED', target: 'u-2' }).id);
            while (store.attempts === 0) await new Promise(r => setTimeout(r, 1));
            await uninstallDrainer(1000);
        });
        const lost = captured.filter(r => r.event === 'audit_drain_lost_at_stop' && ids.has(r.row_id));
        assert.equal(lost.length, 2, `round ${round}`);
    }
});

test('drainer degraded reports the backoff it is about to wait', async () => {
    // An error type of its own: a drainer an earlier test left stopping can
    // report degraded too.
    class BackoffProbeError extends Error {
        name = 'BackoffProbeError';
    }
    const store = { insert() { throw new BackoffProbeError('down'); } };
    const ours = (r) => r.event === 'audit_drain_degraded' && r.last_error === 'BackoffProbeError';
    const captured = await captureSys(async (seen) => {
        _initQueue(store, {
            queueRetryInitialMs: 200,
            queueRetryMaxMs: 200,
            queueRetryJitter: false,
        });
        emit({ code: 'USER_CREATED', target: 'u-1' });
        const deadline = Date.now() + 5000;
        while (!seen.some(ours) && Date.now() < deadline) {
            await new Promise(r => setTimeout(r, 20));
        }
    });
    const degraded = captured.find(ours);
    assert.ok(degraded, 'audit_drain_degraded never fired');
    assert.equal(degraded.retry_count, 5);
    assert.ok(degraded.in_backoff_seconds > 0.15 && degraded.in_backoff_seconds <= 0.2,
        `in_backoff_seconds was ${degraded.in_backoff_seconds}`);
});

test('stop gives up after its timeout and reports what it holds as lost', async () => {
    const store = { insert: () => new Promise(() => {}) };
    const ids = new Set();
    const captured = await captureSys(async () => {
        _initQueue(store);
        ids.add(emit({ code: 'USER_CREATED', target: 'u-1' }).id);
        ids.add(emit({ code: 'USER_CREATED', target: 'u-2' }).id);
        await new Promise(r => setTimeout(r, 20));
        const t0 = Date.now();
        assert.equal(await uninstallDrainer(100), false);
        assert.ok(Date.now() - t0 < 1000);
    });
    const lost = captured.filter(r => r.event === 'audit_drain_lost_at_stop' && ids.has(r.row_id));
    assert.deepEqual(lost.map(r => r.error_type), ['TimeoutError', 'TimeoutError']);
});

test('close resolves true once every row is stored', async () => {
    const store = new SlowStore(5);
    _initQueue(store);
    for (let i = 0; i < 3; i++) emit({ code: 'USER_CREATED', target: `u-${i}` });
    assert.equal(await close(2000), true);
    assert.equal(store.rows.length, 3);
    assert.equal(queueStats(), null);
    // After close the row skips the queue.
    emit({ code: 'USER_CREATED', target: 'u-after' });
    await new Promise(r => setTimeout(r, 20));
    assert.equal(store.rows.at(-1).target, 'u-after');
});

test('close resolves false for a row in backoff, and a second close agrees', async () => {
    const store = new BrokenStore();
    let results;
    let row;
    const captured = await captureSys(async () => {
        _initQueue(store, {
            queueRetryInitialMs: 60_000,
            queueRetryMaxMs: 60_000,
            queueRetryJitter: false,
        });
        row = emit({ code: 'USER_CREATED', target: 'u-1' });
        while (store.attempts === 0) await new Promise(r => setTimeout(r, 5));
        results = await Promise.all([close(200), close(200)]);
    });
    assert.deepEqual(results, [false, false]);
    assert.equal(captured.filter(r => r.event === 'audit_drain_lost_at_stop' && r.row_id === row.id).length, 1);
});

// A row emitted while the queue is closing is refused by fasten-core and
// stored inline: one audit_drain_abandoned, then audit_drain_stored_inline.
test('an emit into a closing queue is stored inline and reported once', async () => {
    let release;
    const held = new Promise(r => { release = r; });
    let holding = false;
    const store = {
        rows: [],
        async insert(row) {
            if (row.target === 'u-held') { holding = true; await held; }
            this.rows.push(row.target);
        },
    };
    let refused;
    let closed;
    const captured = await captureSys(async (seen) => {
        _initQueue(store);
        emit({ code: 'USER_CREATED', target: 'u-held' });
        while (!holding) await new Promise(r => setTimeout(r, 5));
        const closing = defaultEngine._drainer.stop(5000);
        await new Promise(r => setTimeout(r, 100));
        refused = emit({ code: 'USER_CREATED', target: 'u-refused' });
        release();
        closed = await closing;
        const until = Date.now() + 5000;
        while (!seen.some(r => r.event === 'audit_drain_stored_inline') && Date.now() < until) {
            await new Promise(r => setTimeout(r, 5));
        }
    });
    const of = captured.filter(r => r.row_id === refused.id);
    assert.equal(closed, true);
    assert.deepEqual([...store.rows].sort(), ['u-held', 'u-refused']);
    assert.deepEqual(of.map(r => r.event), ['audit_drain_abandoned', 'audit_drain_stored_inline']);
    assert.equal(of[0].reason, 'drainer_stopped');
});

// The events name only the error's type; the store's message goes to
// stderr, redacted.
test('a failed insert writes the store message to stderr, redacted', async () => {
    const store = {
        calls: 0,
        insert() {
            this.calls++;
            if (this.calls === 1) throw new Error('disk full');
            throw new Error('connect to postgres://app:hunter2@db.internal/audit failed');
        },
    };
    const lines = [];
    const origWrite = process.stderr.write.bind(process.stderr);
    process.stderr.write = (chunk, ...rest) => {
        const text = String(chunk);
        if (text.startsWith('fasten: audit row ')) { lines.push(text); return true; }
        return origWrite(chunk, ...rest);
    };
    let row;
    try {
        _initQueue(store, {
            queueDrainMaxAttempts: 2, queueRetryInitialMs: 1, queueRetryMaxMs: 5, queueRetryJitter: false,
        });
        row = emit({ code: 'USER_CREATED', target: 'u-1' });
        assert.equal(await flush(2000), true);
    } finally {
        process.stderr.write = origWrite;
    }
    assert.deepEqual(lines, [
        `fasten: audit row ${row.id} not stored: Error: disk full\n`,
        `fasten: audit row ${row.id} not stored: ***URL_CREDENTIALS***\n`,
    ]);
});

// A row dead-lettered while close runs is not stored, so close resolves
// false, as for a row lost at stop.
test('close resolves false for a row dead-lettered while it runs', async () => {
    const store = new BrokenStore();
    let closed;
    await captureSys(async () => {
        // The second, last attempt comes once close has begun.
        _initQueue(store, {
            queueRetryInitialMs: 200, queueRetryMaxMs: 200, queueRetryJitter: false, queueDrainMaxAttempts: 2,
        });
        emit({ code: 'USER_CREATED', target: 'u-1' });
        closed = await close(2000);
    });
    assert.equal(closed, false);
    assert.equal(store.attempts, 2);
});

test('flush counts a dead-lettered row as done', async () => {
    _initQueue(new BrokenStore(), {
        queueRetryInitialMs: 1,
        queueRetryMaxMs: 5,
        queueRetryJitter: false,
        queueDrainMaxAttempts: 3,
    });
    emit({ code: 'USER_CREATED', target: 'u-1' });
    const t0 = Date.now();
    assert.equal(await flush(2000), true);
    assert.ok(Date.now() - t0 < 1000);
    assert.equal(queueStats().dead_lettered_total, 1);
    assert.equal(queueStats().in_backoff_seconds, 0);
});

// Re-init (spec §10)

test('close waits for the drainer a re-init is retiring', async () => {
    const a = new SlowStore(20);
    const b = new RecordingStore();
    _initQueue(a);
    for (let i = 0; i < 5; i++) emit({ code: 'USER_CREATED', target: `u-${i}` });
    _initQueue(b);
    assert.equal(await close(5000), true);
    assert.equal(a.rows.length, 5);
});

test('flush waits for the drainer a re-init is retiring', async () => {
    const a = new SlowStore(20);
    _initQueue(a);
    for (let i = 0; i < 3; i++) emit({ code: 'USER_CREATED', target: `u-${i}` });
    _initQueue(new RecordingStore());
    assert.equal(await flush(5000), true);
    assert.equal(a.rows.length, 3);
});

test('re-init reports rows the old drainer could not store', async () => {
    const store = { insert: () => new Promise(() => {}) };
    const ids = new Set();
    let closed;
    const captured = await captureSys(async () => {
        _initQueue(store);
        ids.add(emit({ code: 'USER_CREATED', target: 'u-1' }).id);
        ids.add(emit({ code: 'USER_CREATED', target: 'u-2' }).id);
        _initQueue(new RecordingStore());
        const t0 = Date.now();
        closed = await close(300);
        assert.ok(Date.now() - t0 < 1500, 'close must keep to its timeout');
    });
    assert.equal(closed, false);
    const lost = captured.filter(r => r.event === 'audit_drain_lost_at_stop' && ids.has(r.row_id));
    assert.equal(lost.length, 2);
    const inc = captured.filter(r => r.event === 'audit_drain_install_incomplete');
    assert.equal(inc.length, 1, `got ${JSON.stringify(captured.map(c => c.event))}`);
    assert.equal(inc[0].level, 'warn');
    assert.equal(inc[0].unstored, 2);
    assert.equal(typeof inc[0].flushed, 'boolean');
});

test('re-init that stores every row reports nothing', async () => {
    const captured = await captureSys(async () => {
        _initQueue(new SlowStore(5));
        emit({ code: 'USER_CREATED', target: 'u-1' });
        _initQueue(new RecordingStore());
        assert.equal(await close(2000), true);
    });
    assert.ok(!captured.some(r => r.event === 'audit_drain_install_incomplete'));
});

for (const [name, reinit] of [
    ['queue mode', () => _initQueue(new RecordingStore())],
    ['raise mode with no store', () => init({
        serviceId: 'svc', nodeId: 'node', auditStoreFailureStrategy: 'raise',
    })],
]) {
    test(`re-init to ${name} flushes the old drainer and reports its loss`, async () => {
        const store = new BrokenStore();
        let closed;
        const captured = await captureSys(async (seen) => {
            _initQueue(store, {
                queueRetryInitialMs: 60_000,
                queueRetryMaxMs: 60_000,
                queueRetryJitter: false,
            });
            emit({ code: 'USER_CREATED', target: 'u-1' });
            while (store.attempts === 0) await new Promise(r => setTimeout(r, 5));
            reinit();
            await new Promise(r => setTimeout(r, 50));
            assert.equal(store.attempts, 1, 'the row waits out the flush first');
            const deadline = Date.now() + 8000;
            while (!seen.some(r => r.event === 'audit_drain_install_incomplete')
                && Date.now() < deadline) {
                await new Promise(r => setTimeout(r, 20));
            }
            closed = await close(1000);
        });
        const inc = captured.filter(r => r.event === 'audit_drain_install_incomplete');
        assert.equal(inc.length, 1, `got ${JSON.stringify(captured.map(c => c.event))}`);
        assert.equal(inc[0].flushed, false);
        assert.equal(inc[0].unstored, 1);
        // The loss is reported by the re-init's events; a close() with
        // nothing pending afterwards loses nothing, as in Python and Go.
        assert.equal(closed, true);
    });
}

test('close keeps to its timeout while a re-init is stopping the old drainer', async () => {
    const store = { insert: () => new Promise(() => {}) };
    let closed;
    await captureSys(async () => {
        _initQueue(store);
        emit({ code: 'USER_CREATED', target: 'u-1' });
        _initQueue(new RecordingStore());
        // The re-init's 5 s flush times out and fasten-core starts closing
        // the old queue.
        await new Promise(r => setTimeout(r, 5200));
        const t0 = Date.now();
        closed = await close(300);
        assert.ok(Date.now() - t0 < 1000, `close took ${Date.now() - t0} ms`);
    });
    assert.equal(closed, false);
});

test('close keeps the retired queues inside its timeout when the new store hangs too', async () => {
    const hung = () => ({ insert: () => new Promise(() => {}) });
    let closed;
    await captureSys(async () => {
        _initQueue(hung());
        emit({ code: 'USER_CREATED', target: 'u-1' });
        _initQueue(hung());
        emit({ code: 'USER_CREATED', target: 'u-2' });
        await new Promise(r => setTimeout(r, 20));
        const t0 = Date.now();
        closed = await close(300);
        assert.ok(Date.now() - t0 < 1500, `close(300) took ${Date.now() - t0} ms`);
    });
    assert.equal(closed, false);
});

// Idle drainer

test('an idle drainer lets the process exit', async () => {
    const { spawn } = await import('node:child_process');
    const src = new URL('../src/index.js', import.meta.url).href;
    const script = `
        import { init, emit, register, flush } from ${JSON.stringify(src)};
        register('user', { USER_CREATED: { domain: 'user', action: 'create' } });
        const rows = [];
        init({ serviceId: 's', nodeId: 'n', auditStore: { insert: (r) => { rows.push(r); } } });
        emit({ code: 'USER_CREATED', target: 'u-1' });
        await flush(1000);
        process.stderr.write('stored ' + rows.length + '\\n');
    `;
    const child = spawn(process.execPath, ['--input-type=module', '-e', script], {
        stdio: ['ignore', 'ignore', 'pipe'],
    });
    let err = '';
    child.stderr.on('data', (d) => { err += d; });
    const t0 = Date.now();
    const code = await new Promise((resolve) => {
        const timer = setTimeout(() => { child.kill(); resolve('timeout'); }, 5000);
        child.on('exit', (c) => { clearTimeout(timer); resolve(c); });
    });
    assert.equal(code, 0, `child did not exit on its own (${Date.now() - t0} ms)`);
    assert.match(err, /stored 1/);
});

test('queueCapacity 0 means the default, as in the other SDKs', async () => {
    _initQueue(new RecordingStore(), { queueCapacity: 0 });
    assert.equal(queueStats().capacity, 100);
});

// fasten-core's queue hands each insert to the JS thread through its pump.

test('a closed queue\'s id is stale: put, stats, flush, stop and settle say so', async () => {
    const q = new AuditQueueDrainer({ store: new RecordingStore(), sysLog: () => {} });
    assert.equal(await q.stop(1000), true);
    await q.done;
    assert.equal(q.put({ id: 'x' }), false);
    assert.equal(q.stats(), null);
    assert.equal(await q.flush(1000), true);
    assert.equal(await q.stop(1000), true);
    assert.equal(native().queueSettle(q._h, 1, '{"ok":true}'), 10);
});

test('an insert that settles after a bounded close is reported recovered, and the queue then closes', async () => {
    let release;
    const store = { insert: () => new Promise((r) => { release = r; }) };
    let row;
    let q;
    const captured = await captureSys(async () => {
        _initQueue(store);
        q = defaultEngine._drainer;
        row = emit({ code: 'USER_CREATED', target: 'u-1' });
        while (!release) await new Promise((r) => setTimeout(r, 5));
        assert.equal(await uninstallDrainer(100), false);
        release();
        await q.done;
    });
    const lost = captured.filter((r) => r.event === 'audit_drain_lost_at_stop' && r.row_id === row.id);
    const back = captured.filter((r) => r.event === 'audit_drain_recovered_at_stop');
    assert.equal(lost.length, 1);
    assert.deepEqual(back.map((r) => r.row_ids), [[row.id]]);
});

test('a re-init while an insert is in flight stores the row and opens a new queue', async () => {
    const a = new SlowStore(50);
    const b = new RecordingStore();
    _initQueue(a);
    const old = defaultEngine._drainer;
    emit({ code: 'USER_CREATED', target: 'old' });
    await new Promise((r) => setTimeout(r, 10));
    _initQueue(b);
    assert.notEqual(defaultEngine._drainer, old);
    emit({ code: 'USER_CREATED', target: 'new' });
    assert.equal(await flush(2000), true);
    await old.done;
    assert.deepEqual(a.rows.map((r) => r.target), ['old']);
    assert.deepEqual(b.rows.map((r) => r.target), ['new']);
});

test('a store that throws synchronously is retried, and a refused row dead-lettered at once', async () => {
    const { AuditRowRejectedError } = await import('../src/index.js');
    let calls = 0;
    const stored = [];
    const store = {
        insert(row) {
            calls++;
            if (row.target === 'bad') throw new AuditRowRejectedError('no');
            if (calls === 2) throw new TypeError('once');
            stored.push(row.target);
        },
    };
    const captured = await captureSys(async () => {
        _initQueue(store, { queueRetryInitialMs: 1, queueRetryMaxMs: 1, queueRetryJitter: false });
        emit({ code: 'USER_CREATED', target: 'bad' });
        emit({ code: 'USER_CREATED', target: 'good' });
        assert.equal(await flush(2000), true);
    });
    assert.deepEqual(stored, ['good']);
    const dead = captured.filter((r) => r.event === 'audit_drain_dead_letter' && r.last_error === 'AuditRowRejectedError');
    assert.equal(dead.length, 1);
    assert.equal(dead[0].attempt_count, 1);
    assert.ok(captured.some((r) => r.event === 'audit_drain_failed' && r.error === 'TypeError'));
});

test('close waits for an insert in flight', async () => {
    let started;
    const inFlight = new Promise((r) => { started = r; });
    const store = new RecordingStore();
    const insert = store.insert.bind(store);
    store.insert = async (row) => {
        started();
        await new Promise((r) => setTimeout(r, 100));
        insert(row);
    };
    _initQueue(store);
    emit({ code: 'USER_CREATED', target: 'u-1' });
    await inFlight;
    assert.equal(await close(2000), true);
    assert.deepEqual(store.rows.map((r) => r.target), ['u-1']);
});

test('close keeps to its timeout when an insert never settles, and the next init works', async () => {
    let calls = 0;
    const captured = await captureSys(async () => {
        _initQueue({ insert: () => { calls++; return new Promise(() => {}); } });
        emit({ code: 'USER_CREATED', target: 'u-1' });
        emit({ code: 'USER_CREATED', target: 'u-2' });
        while (calls === 0) await new Promise((r) => setTimeout(r, 5));
        const t0 = Date.now();
        assert.equal(await close(200), false);
        assert.ok(Date.now() - t0 < 1500, `close took ${Date.now() - t0} ms`);
    });
    assert.equal(captured.filter((r) => r.event === 'audit_drain_lost_at_stop').length >= 2, true);
    assert.equal(calls, 1, 'the row left waiting is not tried again');
    const store = new RecordingStore();
    _initQueue(store);
    emit({ code: 'USER_CREATED', target: 'u-3' });
    assert.equal(await flush(2000), true);
    assert.deepEqual(store.rows.map((r) => r.target), ['u-3']);
});

// Runs `script` (an ES module importing `src`) in a child process; returns
// its exit code, or 'timeout', and its stderr.
async function runChild(script, ms = 10_000) {
    const { spawn } = await import('node:child_process');
    const child = spawn(process.execPath, ['--input-type=module', '-e', script], {
        stdio: ['ignore', 'ignore', 'pipe'],
        env: process.env,
    });
    let err = '';
    child.stderr.on('data', (d) => { err += d; });
    const code = await new Promise((resolve) => {
        const timer = setTimeout(() => { child.kill('SIGKILL'); resolve('timeout'); }, ms);
        child.on('exit', (c, sig) => { clearTimeout(timer); resolve(c ?? sig); });
    });
    return { code, err };
}

const SRC = JSON.stringify(new URL('../src/index.js', import.meta.url).href);
const PRELUDE = `
    import { init, emit, register, flush } from ${SRC};
    register('user', { USER_CREATED: { domain: 'user', action: 'create' } });
`;

test('the process stays up until queued rows are stored, then exits', async () => {
    const { code, err } = await runChild(`${PRELUDE}
        const rows = [];
        process.on('exit', () => process.stderr.write('stored ' + rows.length + '\\n'));
        init({ serviceId: 's', nodeId: 'n', auditStore: {
            insert: (r) => new Promise((ok) => setTimeout(() => { rows.push(r); ok(); }, 20)),
        } });
        for (let i = 0; i < 3; i++) emit({ code: 'USER_CREATED', target: 'u-' + i });
    `);
    assert.equal(code, 0, err);
    assert.match(err, /stored 3/);
});

for (const [name, end] of [['process.exit()', 'process.exit(0);'], ['the end of the script', '']]) {
    test(`${name} with rows queued behind an insert that never settles`, async () => {
        const { code, err } = await runChild(`${PRELUDE}
            let calls = 0;
            init({ serviceId: 's', nodeId: 'n', auditStore: { insert: () => { calls++; return new Promise(() => {}); } } });
            for (let i = 0; i < 3; i++) emit({ code: 'USER_CREATED', target: 'u-' + i });
            while (calls === 0) await new Promise((r) => setTimeout(r, 5));
            ${end}
        `);
        assert.equal(code, 0, err);
    });
}

test('a worker torn down while the drain thread waits on it', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'fasten-aq-w-'));
    const worker = join(dir, 'worker.mjs');
    writeFileSync(worker, `${PRELUDE}
        import { parentPort, workerData } from 'node:worker_threads';
        init({ serviceId: 's', nodeId: 'n', auditStore: { insert: () => {
            parentPort.postMessage('blocked');
            return new Promise(() => {});
        } } });
        for (let i = 0; i < 3; i++) emit({ code: 'USER_CREATED', target: 'u-' + i });
        if (workerData.keep) setInterval(() => {}, 1000);
    `);
    try {
        const { code, err } = await runChild(`${PRELUDE}
            import { Worker } from 'node:worker_threads';
            // Terminated while blocked, then one that ends on its own.
            for (const keep of [true, false]) {
                const w = new Worker(${JSON.stringify(worker)}, { workerData: { keep }, execArgv: [] });
                // Before the message: a worker that already ended emits exit in the same turn.
                const exited = new Promise((r) => w.once('exit', r));
                await new Promise((r) => w.once('message', r));
                if (keep) await w.terminate();
                await exited;
            }
            const rows = [];
            init({ serviceId: 's', nodeId: 'n', auditStore: { insert: (r) => { rows.push(r); } } });
            emit({ code: 'USER_CREATED', target: 'main' });
            process.stderr.write('main ' + (await flush(2000)) + ' ' + rows.length + '\\n');
        `);
        assert.equal(code, 0, err);
        assert.match(err, /main true 1/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('an emit from the output of a sealed line, with the queue full, does not stall', async () => {
    const stored = [];
    const store = { insert: async (row) => { stored.push(row.target); return { ...row, hash: 'h'.repeat(64) }; } };
    let chained = 0;
    _initQueue(store, {
        queueCapacity: 1,
        output: (line) => {
            const l = JSON.parse(line);
            if (l.shape === 'audit' && l.hash && chained < 5) {
                chained++;
                // Two per sealed line, so the one-slot queue is over capacity.
                emit({ code: 'USER_CREATED', target: `c-${chained}a` });
                emit({ code: 'USER_CREATED', target: `c-${chained}b` });
            }
        },
    });
    emit({ code: 'USER_CREATED', target: 'first' });
    // flush() covers only the rows queued when it is called, and these
    // rows are emitted while it runs.
    const deadline = Date.now() + 2000;
    while (stored.length < 11 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 5));
    assert.equal(stored.length, 11);
    assert.equal(await flush(1000), true);
    assert.equal(stored[0], 'first');
});

// A settle fasten-core refuses is reported on stderr by its code, not
// dropped.
test('a settle fasten-core refuses is reported on stderr', async () => {
    _initQueue(new RecordingStore());
    const lines = [];
    const origWrite = process.stderr.write.bind(process.stderr);
    process.stderr.write = (chunk, ...rest) => {
        const text = String(chunk);
        if (text.startsWith('fasten: audit queue settle')) { lines.push(text); return true; }
        return origWrite(chunk, ...rest);
    };
    try {
        // Stored, then settled under a token core never handed out.
        activeDrainer()._insert({ id: 'evt-x' }, 2 ** 40, false);
        await new Promise((r) => setImmediate(r));
    } finally {
        process.stderr.write = origWrite;
    }
    assert.deepEqual(lines, ['fasten: audit queue settle failed: fasten-core error 4\n']);
});
