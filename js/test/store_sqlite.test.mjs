/**
 * Tests for SqliteStore. They need nothing else and always run. Raw SQL on
 * a store's file goes through sqliteExec, in another process.
 */
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { Worker } from 'node:worker_threads';
import { SqliteStore } from '../src/store/sqlite.js';
import { SqliteStreamStore } from '../src/store/stream_sqlite.js';
import {
    AuditRowRejectedError, Engine,
    checkpointsSince, register as registerCodes, seal, takeCheckpoints, verifyChain,
} from '../src/index.js';
import { canonicalJSON, detailCommitment, detailText, parseJson } from '../src/chain.js';
import { CoreError, nativeTarget } from '../src/store/core.js';
import { sqliteExec } from './_sqlite_tool.mjs';

const DIR = mkdtempSync(join(tmpdir(), 'fasten-sqlite-'));
after(() => rmSync(DIR, { recursive: true, force: true }));

const dbPath = () => join(DIR, `${randomUUID()}.db`);

const stores = [];
function open(path = dbPath(), opts = {}) {
    const s = new SqliteStore(path, opts);
    stores.push(s);
    return s;
}
after(async () => { for (const s of stores) await s.close(); });

let _seq = 0;
function makeRow(overrides = {}) {
    _seq++;
    const id = `evt-${randomUUID().replace(/-/g, '').slice(0, 20)}`;
    return {
        id,
        origin_id: id,
        monotonic_seq: _seq,
        timestamp: new Date().toISOString().replace(/Z$/, '000Z'),
        code: 'USER_CREATED',
        action: 'create',
        severity: 'info',
        service_id: 'svc',
        source_node_id: 'node-1',
        tenant_id: null,
        actor: 'system',
        actor_kind: 'service',
        target: 'u-1',
        category: 'account',
        domain: 'user',
        method: 'sdk',
        request_id: randomUUID().replace(/-/g, '').slice(0, 12),
        detail: { email: 'a@b.com' },
        pii_in_detail: false,
        shipped_at: null,
        ...overrides,
    };
}

const _daysAgo = (n) => new Date(Date.now() - n * 86_400_000).toISOString().replace(/Z$/, '000Z');
const CANONICAL = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;
const seqsOf = async (s, node) =>
    (await s.query({ sourceNodeId: node, limit: 1000 })).map((r) => r.monotonic_seq).sort((a, b) => a - b);

// Runs fn with fasten's own stdout and stderr lines dropped.
async function quiet(fn) {
    const [ow, ew] = [process.stdout.write, process.stderr.write];
    const drop = (orig, stream) => (chunk, ...rest) =>
        typeof chunk === 'string' && chunk.startsWith('{"shape":') ? true : orig.call(stream, chunk, ...rest);
    process.stdout.write = drop(ow, process.stdout);
    process.stderr.write = drop(ew, process.stderr);
    try {
        return await fn();
    } finally {
        process.stdout.write = ow;
        process.stderr.write = ew;
    }
}
const VECTORS = new URL('../../', import.meta.url);
const loadVector = (path) => parseJson(readFileSync(new URL(path, VECTORS), 'utf8'));

registerCodes('tsq', {
    TSQ_EVENT: { domain: 'tsq', action: 'do', severity: 'info', retentionClass: 'long' },
    TSQ_PII: { domain: 'tsq', action: 'do', severity: 'info', piiInDetail: true, detailPassthroughKeys: ['email'] },
    TSQ_PLAIN: { domain: 'tsq', action: 'do', severity: 'info', retentionClass: 'long' },
});

// ── Repository basics ──────────────────────────────────────────────────────

test('insert, query, count and the filters', async () => {
    const s = open();
    const rid = 'req-basics';
    await s.insert(makeRow({ request_id: rid, tenant_id: 'tenant-a' }));
    await s.insert(makeRow({ request_id: rid, tenant_id: 'tenant-b', code: 'USER_DELETED' }));
    assert.equal((await s.query({ requestId: rid })).length, 2);
    assert.equal(await s.count({ requestId: rid }), 2);
    assert.equal(await s.count({ requestId: rid, code: 'USER_DELETED' }), 1);
    assert.deepEqual((await s.query({ requestId: rid, tenantId: 'tenant-a' })).map((r) => r.tenant_id), ['tenant-a']);
    assert.equal((await s.query({ requestId: rid, limit: 1 })).length, 1);
});

test('a new database file is created owner-only', { skip: process.platform === 'win32' }, async () => {
    const path = dbPath();
    await open(path).init();
    assert.equal(statSync(path).mode & 0o777, 0o600);
});

test('the table name must be a plain identifier', () => {
    assert.throws(() => new SqliteStore(':memory:', { table: 'x; DROP TABLE y' }), /not a valid SQL identifier/);
    assert.throws(() => new SqliteStore(':memory:', { table: 'main.audit' }), /not a valid SQL identifier/);
});

test('WAL is on, and off with wal: false', async () => {
    const path = dbPath();
    await open(path).init();
    assert.equal(sqliteExec(path, 'PRAGMA journal_mode')[0].journal_mode, 'wal');
    const off = dbPath();
    await open(off, { wal: false }).init();
    assert.equal(sqliteExec(off, 'PRAGMA journal_mode')[0].journal_mode, 'delete');
});

test('round-trip detail and pii_in_detail; query rows are snake_case like Row', async () => {
    const s = open();
    const detail = { nested: { k: [1, 2, 3] }, flag: true, n: null };
    const row = makeRow({ detail, pii_in_detail: true, monotonic_seq: 0 });
    await s.insert(row);
    const [back] = await s.query({ requestId: row.request_id });
    assert.deepEqual(back.detail, detail);
    assert.equal(back.pii_in_detail, true);
    assert.deepEqual(Object.keys(back).sort(), [
        'action', 'actor', 'actor_kind', 'canonical_form_id', 'category', 'code', 'detail',
        'detail_commitment', 'detail_salt', 'domain', 'hash', 'id', 'method', 'monotonic_seq',
        'origin_id', 'pii_in_detail', 'prev_hash', 'request_id', 'service_id', 'severity',
        'shipped_at', 'source_node_id', 'target', 'tenant_id', 'timestamp', 'wire_version']);
    assert.ok(verifyChain([back]).ok);
});

test('listUnshipped, markShipped and the originated-only scope', async () => {
    const s = open();
    const mine = await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-ship' }));
    // A row from another node, as ingest stores it.
    await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-other' }));
    const replicated = makeRow({ monotonic_seq: 0, source_node_id: 'n-ship', origin_id: 'evt-elsewhere' });
    replicated.monotonic_seq = 9;
    await s.insert(replicated);
    assert.equal((await s.listUnshipped(100)).length, 3);
    const scoped = await s.listUnshipped(100, { serviceId: 'svc', sourceNodeId: 'n-ship' });
    assert.deepEqual(scoped.map((r) => r.id), [mine.id]);
    await s.markShipped([mine.id]);
    assert.deepEqual(await s.listUnshipped(100, { serviceId: 'svc', sourceNodeId: 'n-ship' }), []);
    const [got] = await s.query({ requestId: mine.request_id });
    assert.match(got.shipped_at, CANONICAL);
    // shipped_at is hashed as null, so marking a row shipped keeps the chain.
    assert.ok(verifyChain((await s.chainRows('n-ship')).filter((r) => r.id === mine.id)).ok);
});

test('listUnshipped with exact keeps detail numbers as they were hashed', async () => {
    const s = open();
    const row = makeRow({ monotonic_seq: 0, source_node_id: 'n-exact', detail: '{"price": 75.0, "big": 123456789012345678901234567890}' });
    await s.insert(row);
    const [plain] = await s.listUnshipped(10);
    assert.equal(plain.detail.price, 75);
    const [exact] = await s.listUnshipped(10, { exact: true });
    const line = JSON.stringify(exact);
    assert.ok(line.includes('"price":75.0'), line);
    assert.ok(verifyChain([line]).ok);
    assert.equal(verifyChain([JSON.stringify(plain, (k, v) => typeof v === 'bigint' ? JSON.rawJSON(String(v)) : v)]).ok, false);
});

test('purge respects unshipped rows and deletes only a seq prefix of each node', async () => {
    const s = open();
    const old = makeRow({ timestamp: _daysAgo(31), source_node_id: 'n-p1', monotonic_seq: 1 });
    await s.insert(old);
    assert.equal(await s.purge({ before: _daysAgo(30) }), 0);
    await s.markShipped([old.id]);
    assert.equal(await s.purge({ before: _daysAgo(30) }), 1);

    // Seq 2 is newer than the cutoff and seq 3 older: a timestamp-only
    // delete takes 3 and keeps 2 and 4.
    for (const [seq, days] of [[1, 40], [2, 20], [3, 35], [4, 10]]) {
        await s.insert(makeRow({ source_node_id: 'n-p2', monotonic_seq: seq, timestamp: _daysAgo(days) }));
    }
    assert.equal(await s.purge({ before: _daysAgo(30), respectUnshipped: false }), 1);
    assert.deepEqual(await seqsOf(s, 'n-p2'), [2, 3, 4]);
});

// ── Sealing (spec §2.1) ────────────────────────────────────────────────────

test('a row with seq 0 is sealed, and the detail column holds the committed detail', async () => {
    const path = dbPath();
    const s = open(path);
    const detail = {
        whole: 75, half: 75.5, tiny: 1e-7, safe: Number.MAX_SAFE_INTEGER,
        exact: 123456789012345678901234567890n, text: 'café ✓ 日本', del: 'a\x7fb',
        nested: { list: [1, 2.5, { x: 0.0001 }], none: null, ok: true },
    };
    const first = await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-seal', detail }));
    const second = await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-seal' }));
    assert.deepEqual([first.monotonic_seq, first.prev_hash, second.prev_hash, first.canonical_form_id],
        [1, 'genesis', first.hash, '2']);
    assert.deepEqual(first.detail, detail);
    const [raw] = sqliteExec(path, 'SELECT detail, detail_commitment FROM audit_log WHERE id = ?', first.id);
    assert.equal(canonicalJSON(parseJson(raw.detail)),
        '{"del":"a\\u007fb","exact":123456789012345678901234567890,"half":75.5,'
        + '"nested":{"list":[1,2.5,{"x":0.0001}],"none":null,"ok":true},"safe":9007199254740991,'
        + '"text":"caf\\u00e9 \\u2713 \\u65e5\\u672c","tiny":1e-07,"whole":75}');
    assert.equal(raw.detail_commitment, detailCommitment(first.detail_salt, parseJson(raw.detail)));
    const res = verifyChain(await s.chainRows('n-seal'));
    assert.ok(res.ok, res.reason);
    assert.equal(res.sealedRows, 2);
    const [back] = await s.query({ requestId: first.request_id });
    assert.equal(back.detail.exact, 123456789012345678901234567890n);
});

test('a new store continues the chain from the stored tip', async () => {
    const path = dbPath();
    const before = new SqliteStore(path);
    await before.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-restart' }));
    const tip = await before.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-restart' }));
    await before.close();
    const later = open(path);
    const next = await later.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-restart' }));
    assert.deepEqual([next.monotonic_seq, next.prev_hash], [3, tip.hash]);
    assert.ok(verifyChain(await later.chainRows('n-restart')).ok);
});

test('two handles on one file writing in turn give one chain', async () => {
    const path = dbPath();
    const [a, b] = [open(path), open(path)];
    await Promise.all([a.init(), b.init()]);
    await Promise.all(Array.from({ length: 20 }, (_, i) =>
        (i % 2 ? a : b).insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-two' }))));
    assert.deepEqual(await seqsOf(a, 'n-two'), Array.from({ length: 20 }, (_, i) => i + 1));
    assert.ok(verifyChain(await b.chainRows('n-two')).ok);
});

// Each worker thread opens its own store on the file, so the writers really
// run at once and wait on SQLite's write lock.
const WORKER = `
import { workerData, parentPort } from 'node:worker_threads';
const { SqliteStore } = await import(workerData.store);
const s = new SqliteStore(workerData.path);
const go = new Int32Array(workerData.go);
Atomics.wait(go, 0, 0);
for (let i = 0; i < workerData.n; i++) {
    const id = 'evt-w' + workerData.w + '-' + i;
    await s.insert({ id, origin_id: id, monotonic_seq: 0, timestamp: '2026-08-21T10:00:00.000000Z',
        code: 'C', action: 'a', severity: 'info', service_id: 'svc', source_node_id: 'n-threads',
        tenant_id: null, actor: 'x', actor_kind: 'user', target: 'w' + workerData.w, category: 'c',
        domain: 'd', method: 'm', request_id: 'r', detail: { i } });
}
await s.close();
parentPort.postMessage('done');
`;

test('four threads writing one node at once give one unbroken chain', async () => {
    const path = dbPath();
    await open(path).init();
    const go = new SharedArrayBuffer(4);
    const N = 25;
    const store = new URL('../src/store/sqlite.js', import.meta.url).href;
    const workers = [0, 1, 2, 3].map((w) => new Worker(WORKER, {
        eval: true, workerData: { path, w, n: N, go, store },
    }));
    const done = workers.map((wk) => new Promise((resolve, reject) => {
        wk.once('message', resolve);
        wk.once('error', reject);
    }));
    await new Promise((r) => setTimeout(r, 100));
    Atomics.store(new Int32Array(go), 0, 1);
    Atomics.notify(new Int32Array(go), 0);
    await Promise.all(done);
    const s = open(path);
    const rows = await s.chainRows('n-threads');
    assert.deepEqual(rows.map((r) => r.monotonic_seq), Array.from({ length: 4 * N }, (_, i) => i + 1));
    assert.deepEqual(new Set(rows.map((r) => r.target)), new Set(['w0', 'w1', 'w2', 'w3']));
    const res = verifyChain(rows);
    assert.ok(res.ok, res.reason);
    assert.equal(res.sealedRows, 4 * N);
});

// A process that takes the write lock on `path`, says so, and lets go
// after `ms`. A thread would not do: SQLite's file locks are per process.
const LOCKER = `
import { DatabaseSync } from 'node:sqlite';
const [path, ms] = JSON.parse(process.argv[1]);
const db = new DatabaseSync(path);
db.exec('BEGIN IMMEDIATE');
process.stdout.write('held');
setTimeout(() => { db.exec('ROLLBACK'); db.close(); }, ms);
`;

async function holdLock(path, ms) {
    const child = spawn(process.execPath, ['--no-warnings', '--input-type=module', '-e', LOCKER, JSON.stringify([path, ms])],
        { stdio: ['ignore', 'pipe', 'inherit'] });
    const released = new Promise((resolve, reject) => {
        child.once('exit', (code) => (code === 0 ? resolve() : reject(new Error(`locker exited ${code}`))));
    });
    await new Promise((resolve, reject) => {
        child.stdout.once('data', resolve);
        child.once('error', reject);
    });
    // Wrapped: an async function returning a promise would wait for it.
    return { released };
}

test('an insert waits out a write lock held for 150 ms, then takes seq 1', async () => {
    const path = dbPath();
    const s = open(path);
    await s.init();
    const { released } = await holdLock(path, 150);
    const t0 = Date.now();
    const row = await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-wait' }));
    const waited = Date.now() - t0;
    await released;
    assert.equal(row.monotonic_seq, 1);
    assert.ok(waited >= 100, `waited ${waited} ms`);
});

test('SqliteStreamStore waits for the write lock as SqliteStore does', async () => {
    const path = dbPath();
    const s = new SqliteStreamStore(path, { table: 'syslog' });
    await s.init();
    const { released } = await holdLock(path, 150);
    const t0 = Date.now();
    await s.insert({ event: 'waited' });
    const waited = Date.now() - t0;
    await released;
    assert.ok(waited >= 100, `waited ${waited} ms`);
    assert.equal(await s.count(), 1);
    await s.close();
});

test('calls waiting on a write lock leave the libuv pool to fs', async () => {
    const path = dbPath();
    const waiting = Array.from({ length: 6 }, () => open(path));
    await Promise.all(waiting.map((s) => s.init()));
    const { released } = await holdLock(path, 1500);
    const inserts = waiting.map((s, i) => s.insert(makeRow({ monotonic_seq: 0, source_node_id: `n-pool-${i}` })));
    await new Promise((r) => setTimeout(r, 100));
    const t0 = Date.now();
    await readFile(path);
    const took = Date.now() - t0;
    await Promise.all(inserts);
    await released;
    assert.ok(took < 500, `fs.readFile took ${took} ms`);
});

test('calls made before close() in the same tick run', async () => {
    const s = open();
    const inserts = Array.from({ length: 50 }, () => s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-close' })));
    const closed = s.close();
    const settled = await Promise.allSettled(inserts);
    assert.deepEqual(settled.filter((r) => r.status === 'rejected').map((r) => r.reason.message), []);
    await closed;
    await assert.rejects(s.insert(makeRow()), /the store is closed/);
});

test('a limit below 1 is refused, not read as no limit', async () => {
    const s = open();
    await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-lim' }));
    const since = '2000-01-01T00:00:00.000000Z';
    for (const limit of [0, -1, 1.5]) {
        await assert.rejects(s.query({ limit }), RangeError, `query ${limit}`);
        await assert.rejects(s.search({ q: 'a', since, limit }), RangeError, `search ${limit}`);
    }
    const st = new SqliteStreamStore(dbPath(), { table: 'syslog' });
    await st.insert({ event: 'lim', timestamp: '2026-01-01T00:00:00.000000Z' });
    for (const limit of [0, -1]) {
        await assert.rejects(st.query({ limit }), RangeError, `stream query ${limit}`);
        await assert.rejects(st.search({ q: 'lim', since, limit }), RangeError, `stream search ${limit}`);
    }
    assert.equal((await st.query({ limit: 1 })).length, 1);
    await st.close();
});

test('listUnshipped and chainTail refuse a limit below 1', async () => {
    const s = open();
    await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-lim2' }));
    await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-lim2' }));
    for (const limit of [0, -1, 1.5]) {
        await assert.rejects(s.listUnshipped(limit), RangeError, `listUnshipped ${limit}`);
        await assert.rejects(s.chainTail('n-lim2', limit), RangeError, `chainTail ${limit}`);
    }
    assert.equal((await s.listUnshipped(1)).length, 1);
    assert.equal((await s.chainTail('n-lim2', 1)).length, 1);
});

test('stream reads return at most 1000 rows (spec persistent-streams §4)', async () => {
    const st = new SqliteStreamStore(dbPath(), { table: 'syslog' });
    for (let i = 0; i < 1001; i++) st.insert({ event: 'cap', timestamp: '2026-01-01T00:00:00.000000Z' });
    await st.insert({ event: 'cap', timestamp: '2026-01-01T00:00:00.000000Z' });
    assert.equal(await st.count(), 1002);
    assert.equal((await st.query({ limit: 1001 })).length, 1000);
    const since = '2000-01-01T00:00:00.000000Z';
    assert.equal((await st.search({ q: 'cap', since, limit: 1001 })).length, 1000);
    await st.close();
});

// Threads in this process, from /proc: one per thread the addon started.
const threadCount = () => readdirSync('/proc/self/task').length;

test('calls queued on one store do not each take a thread', { skip: process.platform !== 'linux' }, async () => {
    const path = dbPath();
    const s = open(path);
    await s.init();
    const { released } = await holdLock(path, 1000);
    const before = threadCount();
    const inserts = Array.from({ length: 60 }, () => s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-threads-cap' })));
    await new Promise((r) => setTimeout(r, 300));
    const during = threadCount();
    await Promise.all(inserts);
    await released;
    assert.ok(during - before <= 4, `${during - before} threads started for 60 calls on one store`);
});

// Run in a child, as the abort it guards against ends the process.
const TERMINATED_WORKER = `
import { Worker } from 'node:worker_threads';
const [store, path] = JSON.parse(process.argv[1]);
const w = new Worker(\`
    import { workerData, parentPort } from 'node:worker_threads';
    const { SqliteStore } = await import(workerData.store);
    const s = new SqliteStore(workerData.path);
    for (let i = 0; i < 20; i++) {
        const id = 'evt-term-' + i;
        s.insert({ id, origin_id: id, monotonic_seq: 0, timestamp: '2026-08-21T10:00:00.000000Z',
            code: 'C', action: 'a', severity: 'info', service_id: 'svc', source_node_id: 'n-term',
            tenant_id: null, actor: 'x', actor_kind: 'user', target: 't', category: 'c',
            domain: 'd', method: 'm', request_id: 'r', detail: {} }).catch(() => {});
    }
    parentPort.postMessage('sent');
\`, { eval: true, workerData: { store, path } });
await new Promise((r) => w.once('message', r));
await w.terminate();
await new Promise((r) => setTimeout(r, 2000));
process.stdout.write('survived');
`;

test('a worker ended with calls in flight leaves the process running', async () => {
    const path = dbPath();
    await open(path).init();
    const { released } = await holdLock(path, 1000);
    const store = new URL('../src/store/sqlite.js', import.meta.url).href;
    const child = spawn(process.execPath, ['--no-warnings', '--input-type=module', '-e', TERMINATED_WORKER, JSON.stringify([store, path])],
        { stdio: ['ignore', 'pipe', 'inherit'] });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    const [code, signal] = await new Promise((resolve) => child.once('exit', (c, sig) => resolve([c, sig])));
    await released;
    assert.deepEqual({ code, signal, out }, { code: 0, signal: null, out: 'survived' });
});

// Many calls settle while each worker's env is torn down, so some are still
// queued for its event loop when Node drains them without one.
const LOOPING_WORKERS = `
import { Worker } from 'node:worker_threads';
const [store] = JSON.parse(process.argv[1]);
for (let round = 0; round < 6; round++) {
    const workers = Array.from({ length: 8 }, () => new Worker(\`
        import { workerData, parentPort } from 'node:worker_threads';
        const { SqliteStore } = await import(workerData.store);
        let started = 0;
        for (let k = 0; k < 16; k++) {
            const s = new SqliteStore(':memory:');
            (async () => {
                for (let n = 0; ; n++) {
                    const id = 'evt-loop-' + k + '-' + n;
                    await s.insert({ id, origin_id: id, monotonic_seq: 0, timestamp: '2026-08-21T10:00:00.000000Z',
                        code: 'C', action: 'a', severity: 'info', service_id: 'svc', source_node_id: 'n-loop',
                        tenant_id: null, actor: 'x', actor_kind: 'user', target: 't', category: 'c',
                        domain: 'd', method: 'm', request_id: 'r', detail: {} });
                    if (n === 0 && ++started === 16) parentPort.postMessage('started');
                }
            })();
        }
    \`, { eval: true, workerData: { store } }));
    await Promise.all(workers.map((w) => new Promise((r) => w.once('message', r))));
    await new Promise((r) => setTimeout(r, 100));
    await Promise.all(workers.map((w) => w.terminate()));
}
process.stdout.write('survived');
`;

test('workers ended while their calls settle leave the process running', async () => {
    const store = new URL('../src/store/sqlite.js', import.meta.url).href;
    const child = spawn(process.execPath, ['--no-warnings', '--input-type=module', '-e', LOOPING_WORKERS, JSON.stringify([store])],
        { stdio: ['ignore', 'pipe', 'inherit'] });
    let out = '';
    child.stdout.on('data', (d) => { out += d; });
    const [code, signal] = await new Promise((resolve) => child.once('exit', (c, sig) => resolve([c, sig])));
    assert.deepEqual({ code, signal, out }, { code: 0, signal: null, out: 'survived' });
});

test('the WAL and shared-memory files are owner-only too', { skip: process.platform === 'win32' }, async () => {
    const path = dbPath();
    const s = open(path);
    await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-wal' }));
    for (const f of [path, `${path}-wal`, `${path}-shm`]) {
        assert.equal(statSync(f).mode & 0o777, 0o600, f);
    }
    const spath = dbPath();
    const st = new SqliteStreamStore(spath, { table: 'syslog' });
    await st.insert({ event: 'x' });
    for (const f of [spath, `${spath}-wal`, `${spath}-shm`]) {
        assert.equal(statSync(f).mode & 0o777, 0o600, f);
    }
    await st.close();
});

test('a relative path stays the file it named after process.chdir', async () => {
    const cwd = process.cwd();
    const a = mkdtempSync(join(DIR, 'rel-a-'));
    const b = mkdtempSync(join(DIR, 'rel-b-'));
    process.chdir(a);
    let s;
    let st;
    try {
        s = new SqliteStore('rel.db');
        st = new SqliteStreamStore('rel-streams.db', { table: 'syslog' });
        process.chdir(b);
        await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-rel' }));
        await st.insert({ event: 'rel' });
    } finally {
        process.chdir(cwd);
    }
    await s.close();
    await st.close();
    assert.deepEqual(readdirSync(b), []);
    assert.equal(sqliteExec(join(a, 'rel.db'), 'SELECT COUNT(*) AS n FROM audit_log')[0].n, 1);
    assert.equal(sqliteExec(join(a, 'rel-streams.db'), 'SELECT COUNT(*) AS n FROM syslog')[0].n, 1);
});

// Threads that ingest a batch (JSON lines, so detail tokens stay as sent)
// or insert seq-0 rows, all released at once.
const MIXED = `
import { workerData, parentPort } from 'node:worker_threads';
const { SqliteStore } = await import(workerData.store);
const s = new SqliteStore(workerData.path);
const go = new Int32Array(workerData.go);
Atomics.wait(go, 0, 0);
const out = [];
if (workerData.batches) {
    for (const batch of workerData.batches) out.push(await s.ingestReplicated(batch));
} else {
    for (let i = 0; i < workerData.n; i++) {
        const id = 'evt-e' + workerData.w + '-' + i;
        await s.insert({ id, origin_id: id, monotonic_seq: 0, timestamp: '2026-08-21T10:00:00.000000Z',
            code: 'C', action: 'a', severity: 'info', service_id: 'svc', source_node_id: workerData.node,
            tenant_id: null, actor: 'x', actor_kind: 'user', target: 't', category: 'c',
            domain: 'd', method: 'm', request_id: 'r', detail: { i } });
    }
}
await s.close();
parentPort.postMessage(out);
`;

async function runThreads(path, jobs) {
    const go = new SharedArrayBuffer(4);
    const store = new URL('../src/store/sqlite.js', import.meta.url).href;
    const workers = jobs.map((job, w) => new Worker(MIXED, { eval: true, workerData: { path, go, store, w, ...job } }));
    const done = workers.map((wk) => new Promise((resolve, reject) => {
        wk.once('message', resolve);
        wk.once('error', reject);
    }));
    await new Promise((r) => setTimeout(r, 100));
    Atomics.store(new Int32Array(go), 0, 1);
    Atomics.notify(new Int32Array(go), 0);
    return Promise.all(done);
}

function sealedChain(node, n) {
    const rows = [];
    let prev = 'genesis';
    for (let i = 1; i <= n; i++) {
        const r = seal(prev, makeRow({ source_node_id: node, monotonic_seq: i, detail: parseJson(`{"i": ${i}, "f": 1.50}`) }));
        prev = r.hash;
        rows.push(JSON.stringify(r));
    }
    return rows;
}

test('two threads ingesting overlapping batches give one chain', async () => {
    const path = dbPath();
    await open(path).init();
    const rows = sealedChain('n-overlap', 45);
    const results = await runThreads(path, [
        { batches: [rows.slice(0, 30)] },
        { batches: [rows.slice(14, 45)] },
    ]);
    for (const [res] of results) assert.equal(res.rejectedFromSeq, null, res.reason);
    const back = await open(path).chainRows('n-overlap');
    assert.deepEqual(back.map((r) => r.monotonic_seq), Array.from({ length: 45 }, (_, i) => i + 1));
    const v = verifyChain(back);
    assert.ok(v.ok, v.reason);
});

test('a thread emitting on one node while another ingests another node', async () => {
    const path = dbPath();
    await open(path).init();
    const rows = sealedChain('n-remote', 40);
    const batches = Array.from({ length: 8 }, (_, i) => rows.slice(i * 5, i * 5 + 5));
    const [, ingested] = await runThreads(path, [{ node: 'n-local', n: 40 }, { batches }]);
    assert.ok(ingested.every((r) => r.inserted === 5 && r.rejectedFromSeq === null));
    const s = open(path);
    for (const node of ['n-local', 'n-remote']) {
        const back = await s.chainRows(node);
        assert.deepEqual(back.map((r) => r.monotonic_seq), Array.from({ length: 40 }, (_, i) => i + 1), node);
        const v = verifyChain(back);
        assert.ok(v.ok, `${node}: ${v.reason}`);
    }
});

test('a retried row returns the stored row; a different row under its id is rejected', async () => {
    const s = open();
    const row = makeRow({ monotonic_seq: 0, source_node_id: 'n-retry', detail: { n: 1.5 } });
    const first = await s.insert(row);
    const again = await s.insert(row);
    assert.deepEqual(
        [again.monotonic_seq, again.hash, again.prev_hash, again.detail_salt],
        [first.monotonic_seq, first.hash, first.prev_hash, first.detail_salt]);
    assert.equal(await s.count(), 1);
    for (const other of [{ target: 'u-2' }, { detail: { n: 2.5 } }, { code: 'USER_DELETED' }]) {
        await assert.rejects(s.insert({ ...row, ...other }), (err) =>
            err instanceof AuditRowRejectedError && /differs from the stored row/.test(err.message));
    }
    await assert.rejects(s.insert({ ...row, monotonic_seq: 5 }), AuditRowRejectedError);
    // Redacted since: the detail is not compared.
    await s.redactRows({ ids: [row.id] });
    assert.equal((await s.insert(row)).hash, first.hash);
});

test('a seq-0 row needs origin_id === id', async () => {
    const s = open();
    await assert.rejects(s.insert(makeRow({ monotonic_seq: 0, origin_id: 'evt-elsewhere' })), (err) =>
        err instanceof AuditRowRejectedError && /origin_id/.test(err.message));
    assert.equal(await s.count(), 0);
});

test('a seq-0 row gets a new salt even when it carries one', async () => {
    const s = open();
    const stored = await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-salt', detail_salt: 'ab'.repeat(32) }));
    assert.notEqual(stored.detail_salt, 'ab'.repeat(32));
    assert.ok(verifyChain(await s.chainRows('n-salt')).ok);
});

test('a row the store cannot seal is rejected, and a string detail must be a JSON object', async () => {
    const path = dbPath();
    const s = open(path);
    const lone = `doc/${'\u{1f600}'.slice(0, 1)}`;
    for (const bad of [{ target: lone }, { actor: 42 }]) {
        await assert.rejects(s.insert(makeRow({ monotonic_seq: 0, ...bad })), AuditRowRejectedError);
    }
    const row = makeRow({
        monotonic_seq: 0, source_node_id: 'n-text',
        detail: '{"qty": 3, "price": 75.0, "tiny": 1e-7, "big": 123456789012345678901234567890}',
    });
    const stored = await s.insert(row);
    const [{ detail: raw }] = sqliteExec(path, 'SELECT detail FROM audit_log WHERE id = ?', row.id);
    assert.equal(canonicalJSON(parseJson(raw)), '{"big":123456789012345678901234567890,"price":75.0,"qty":3,"tiny":1e-07}');
    assert.ok(verifyChain(await s.chainRows('n-text')).ok);
    assert.equal((await s.insert(row)).hash, stored.hash);
    for (const bad of ['[1]', 'null', '"x"', '7', 'not json', '{"a":']) {
        await assert.rejects(s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-text', detail: bad })),
            AuditRowRejectedError, bad);
    }
    assert.equal(await s.count(), 1);
});

test('a row with its own seq is refused when another row holds that seq', async () => {
    const path = dbPath();
    // Python's table: its (node, seq) index is not unique.
    sqliteExec(path, PY_DDL('audit_log'));
    const s = open(path);
    const first = await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-own' }));
    const held = (err) => err instanceof AuditRowRejectedError && /seq 1 on node "n-own" is stored as row /.test(err.message);
    await assert.rejects(s.insert(makeRow({ monotonic_seq: 1, source_node_id: 'n-own' })), held);
    await assert.rejects(s.insertSealed({ ...first, id: 'evt-other', origin_id: 'evt-other' }), held);
    const own = makeRow({ monotonic_seq: 7, source_node_id: 'n-own' });
    await s.insert(own);
    await s.insert(own);
    await s.insertSealed(first);
    assert.equal(await s.count({ sourceNodeId: 'n-own' }), 2);
});

test('a seq-0 row after an unsealed row with its own seq takes the next seq and links to the sealed tip', async () => {
    const s = open();
    const sealed = await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-gap' }));
    await s.insert(makeRow({ monotonic_seq: 500, source_node_id: 'n-gap' }));
    const next = await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-gap' }));
    assert.deepEqual([next.monotonic_seq, next.prev_hash], [501, sealed.hash]);
    const res = verifyChain(await s.chainRows('n-gap'));
    assert.deepEqual([res.ok, res.firstBreakAt], [false, 500]);
});

test('a row changed in SQL breaks the chain at its seq, and an unreadable row is named', async () => {
    const path = dbPath();
    const s = open(path);
    for (let i = 0; i < 4; i++) await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-tamper', detail: { i } }));
    assert.ok(verifyChain(await s.chainRows('n-tamper')).ok);
    const at = (seq) => `source_node_id = 'n-tamper' AND monotonic_seq = ${seq}`;
    sqliteExec(path, `UPDATE audit_log SET target = 'elsewhere' WHERE ${at(3)}`);
    let res = verifyChain(await s.chainRows('n-tamper'));
    assert.deepEqual([res.firstBreakAt, /hash mismatch/.test(res.reason)], [3, true]);
    sqliteExec(path, `UPDATE audit_log SET detail = '{"i":99}' WHERE ${at(2)}`);
    res = verifyChain(await s.chainRows('n-tamper'));
    assert.deepEqual([res.firstBreakAt, /detail does not match its commitment/.test(res.reason)], [2, true]);
    const [{ id }] = sqliteExec(path, `UPDATE audit_log SET detail = 'not json' WHERE ${at(1)} RETURNING id`);
    await assert.rejects(s.chainRows('n-tamper'), (err) => err instanceof CoreError && err.message.includes(`row ${id}: `));
});

test('an unpaired surrogate, a __proto__ key and big integers go through emit, SQLite and verifyChain', async () => {
    const path = dbPath();
    const s = open(path);
    const e = new Engine();
    const detail = JSON.parse('{"__proto__": {"x": 1}, "name": "\\udcff.txt"}');
    Object.assign(detail, { over: 2n ** 53n + 1n, neg: -(2n ** 64n), list: [2n ** 60n], half: 0.1 + 0.2 });
    e.init({ serviceId: 'svc', nodeId: 'n-e2e', auditStore: s, auditStoreFailureStrategy: 'raise' });
    let row;
    try {
        row = await quiet(() => e.emit({ code: 'TSQ_EVENT', target: 'x', detail }));
    } finally {
        await e.resetForTests();
    }
    const [{ detail: raw }] = sqliteExec(path, 'SELECT detail FROM audit_log WHERE id = ?', row.id);
    assert.equal(canonicalJSON(parseJson(raw)), '{"__proto__":{"x":1},"half":0.30000000000000004,"list":[1152921504606846976],'
        + '"name":"\\udcff.txt","neg":-18446744073709551616,"over":9007199254740993}');
    const [back] = await s.chainRows('n-e2e');
    assert.equal(back.detail.name, '\udcff.txt');
    assert.ok(verifyChain([back]).ok);
});

test('redaction keeps the chain valid, and redactExpired records each row', async () => {
    const path = dbPath();
    const s = open(path);
    const e = new Engine();
    e.init({ serviceId: 'svc', nodeId: 'n-redact', auditStore: s, auditStoreFailureStrategy: 'raise' });
    try {
        const old = _daysAgo(40);
        const pii = makeRow({ monotonic_seq: 0, source_node_id: 'n-redact', code: 'TSQ_PII', timestamp: old, pii_in_detail: true });
        const plain = makeRow({ monotonic_seq: 0, source_node_id: 'n-redact', code: 'TSQ_PLAIN', timestamp: old });
        const fresh = makeRow({ monotonic_seq: 0, source_node_id: 'n-redact', code: 'TSQ_PII', pii_in_detail: true });
        for (const r of [pii, plain, fresh]) await s.insert(r);
        // A form-"1" row sealed by another SDK: its detail is hashed, so it stays.
        const sealed = makeRow({ monotonic_seq: 99, source_node_id: 'n-redact', code: 'TSQ_PII', timestamp: old });
        await s.insert(sealed);
        sqliteExec(path, `UPDATE audit_log SET hash = '${'c'.repeat(64)}', prev_hash = 'genesis' WHERE id = ?`, sealed.id);
        const cutoff = new Date(Date.now() - 30 * 86_400_000);
        assert.deepEqual(await s.listRedactionCandidates({ before: cutoff, codes: ['TSQ_PII'] }).then((c) => c.skipped), 1);
        assert.deepEqual(await quiet(() => e.redactExpired({ before: cutoff })), [pii.id]);
        const byId = (id) => sqliteExec(path, 'SELECT detail, detail_salt, hash FROM audit_log WHERE id = ?', id)[0];
        assert.deepEqual([byId(pii.id).detail, byId(pii.id).detail_salt], ['null', '']);
        const mine = (await s.chainRows('n-redact')).filter((r) => r.monotonic_seq <= 4);
        const res = verifyChain(mine);
        assert.ok(res.ok, res.reason);
        assert.equal(mine.find((r) => r.id === pii.id).detail, null);
        assert.notEqual(byId(fresh.id).detail, 'null');
        assert.notEqual(byId(sealed.id).detail, 'null');
        assert.equal(await s.count({ code: 'AUDIT_ROW_REDACTED' }), 1);
        assert.deepEqual(await quiet(() => e.redactExpired({ before: cutoff })), []);
        assert.deepEqual(await s.redactRows({ ids: [pii.id, sealed.id] }), [pii.id, sealed.id]);
    } finally {
        await e.resetForTests();
    }
});

test('chain tips give checkpoints that the stored chain verifies against', async () => {
    const path = dbPath();
    const s = open(path);
    for (const node of ['n-a', 'n-b', 'n-b']) await s.insert(makeRow({ monotonic_seq: 0, source_node_id: node }));
    await s.insert(makeRow({ monotonic_seq: 9, source_node_id: 'n-c' }));
    const tips = await s.chainTips();
    assert.deepEqual(tips.map((x) => [x.source_node_id, x.monotonic_seq]), [['n-a', 1], ['n-b', 2]]);
    const checkpoints = await takeCheckpoints(s);
    // n-c holds no sealed row, so it is the one node that breaks.
    const all = verifyChain(await s.allChainRows(), { checkpoints });
    assert.deepEqual([all.ok, all.firstBreakNode], [false, 'n-c']);
    assert.ok(verifyChain((await s.allChainRows()).filter((r) => r.source_node_id !== 'n-c'), { checkpoints }).ok);
    sqliteExec(path, `DELETE FROM audit_log WHERE source_node_id = 'n-b' AND monotonic_seq = 2`);
    const res = verifyChain(await s.allChainRows(), { checkpoints });
    assert.equal(res.reason, "node 'n-b': chain ends at seq 1 before checkpoint at seq 2");
    assert.ok(verifyChain(await s.chainRows('n-b'), { checkpoints, partial: true }).ok);
});

test('two engines on one node get seqs 1..N in one chain', async () => {
    const path = dbPath();
    const engines = [new Engine(), new Engine()];
    engines.forEach((e) => e.init({ serviceId: 'svc', nodeId: 'node-2e', auditStore: open(path) }));
    try {
        await quiet(async () => {
            for (let i = 0; i < 20; i++) engines[i % 2].emit({ code: 'TSQ_EVENT', target: `x-${i}` });
            for (const e of engines) assert.equal(await e.flush(10_000), true);
        });
    } finally {
        for (const e of engines) await e.resetForTests();
    }
    const rows = await open(path).chainRows('node-2e');
    assert.deepEqual(rows.map((r) => r.monotonic_seq), Array.from({ length: 20 }, (_, i) => i + 1));
    assert.ok(verifyChain(rows).ok);
});

test('insertSealed stores a row from elsewhere with its number tokens', async () => {
    const path = dbPath();
    const s = open(path);
    const [row] = loadVector('spec/go-sealed-numbers.json');
    await s.insertSealed(row);
    await s.insertSealed(row);
    const back = await s.chainRows(row.source_node_id);
    assert.equal(back.length, 1);
    assert.ok(verifyChain(back).ok);
    const detailOf = (id) => sqliteExec(path, 'SELECT detail FROM audit_log WHERE id = ?', id)[0].detail;
    assert.equal(detailText(parseJson(detailOf(row.id))), detailText(row.detail));
    await assert.rejects(s.insertSealed({ ...row, hash: 'f'.repeat(64) }), AuditRowRejectedError);
    await assert.rejects(s.insertSealed({ ...row, id: 'evt-unsealed', hash: '' }), AuditRowRejectedError);
    const [py] = loadVector('go/xlang_form2.json').map((c) => c.row);
    const text = '{"sku": "WIDGET", "qty": 3}';
    await s.insertReplicated({ ...py, source_node_id: 'n-py' }, { detailText: text });
    assert.equal(detailOf(py.id), '{"qty":3,"sku":"WIDGET"}');
});

// ── Tables the Python and Go stores created ────────────────────────────────

// The tables python/fasten/store/sqlite.py and go/store.go create.
const PY_DDL = (t) => `CREATE TABLE ${t} (
    id TEXT PRIMARY KEY, origin_id TEXT NOT NULL, monotonic_seq INTEGER NOT NULL,
    timestamp TEXT NOT NULL, code TEXT NOT NULL, action TEXT NOT NULL,
    severity TEXT NOT NULL, service_id TEXT NOT NULL, source_node_id TEXT NOT NULL,
    tenant_id TEXT, actor TEXT NOT NULL, actor_kind TEXT NOT NULL,
    target TEXT NOT NULL, category TEXT NOT NULL, domain TEXT NOT NULL,
    method TEXT NOT NULL, request_id TEXT NOT NULL, detail TEXT NOT NULL,
    shipped_at TEXT, canonical_form_id TEXT NOT NULL DEFAULT '1',
    detail_salt TEXT, detail_commitment TEXT,
    prev_hash TEXT NOT NULL DEFAULT 'genesis', hash TEXT NOT NULL DEFAULT '');
    CREATE INDEX idx_${t}_node_seq ON ${t}(source_node_id, monotonic_seq);`;
const GO_DDL = (t) => `CREATE TABLE ${t} (
    id TEXT PRIMARY KEY, origin_id TEXT NOT NULL, monotonic_seq INTEGER NOT NULL,
    timestamp TEXT NOT NULL, code TEXT NOT NULL, action TEXT NOT NULL,
    severity TEXT NOT NULL, service_id TEXT NOT NULL, source_node_id TEXT NOT NULL,
    tenant_id TEXT, actor TEXT NOT NULL, actor_kind TEXT NOT NULL,
    target TEXT NOT NULL, category TEXT NOT NULL, domain TEXT NOT NULL,
    method TEXT NOT NULL, request_id TEXT NOT NULL, detail TEXT NOT NULL,
    pii_in_detail INTEGER NOT NULL DEFAULT 0, shipped_at TEXT,
    wire_version TEXT NOT NULL DEFAULT '1', hash TEXT NOT NULL DEFAULT '',
    prev_hash TEXT NOT NULL DEFAULT '', canonical_form_id TEXT NOT NULL DEFAULT '1',
    detail_salt TEXT NOT NULL DEFAULT '', detail_commitment TEXT NOT NULL DEFAULT '');
    CREATE UNIQUE INDEX uq_${t}_node_seq ON ${t}(source_node_id, monotonic_seq);`;
// The table fasten-core/src/store/sqlite.rs creates.
const RUST_DDL = (t) => `CREATE TABLE ${t} (
    id TEXT PRIMARY KEY, wire_version TEXT NOT NULL DEFAULT '1', origin_id TEXT NOT NULL,
    monotonic_seq INTEGER NOT NULL DEFAULT 0, timestamp TEXT NOT NULL, code TEXT NOT NULL,
    action TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'info',
    service_id TEXT NOT NULL DEFAULT '', source_node_id TEXT NOT NULL DEFAULT '', tenant_id TEXT,
    actor TEXT NOT NULL DEFAULT '', actor_kind TEXT NOT NULL DEFAULT '', target TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT '', domain TEXT NOT NULL DEFAULT '', method TEXT NOT NULL DEFAULT '',
    request_id TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}',
    pii_in_detail INTEGER NOT NULL DEFAULT 0, shipped_at TEXT,
    prev_hash TEXT NOT NULL DEFAULT '', hash TEXT NOT NULL DEFAULT '',
    canonical_form_id TEXT NOT NULL DEFAULT '1', detail_salt TEXT, detail_commitment TEXT,
    UNIQUE (source_node_id, monotonic_seq));`;
// A Python table from before chaining, without the chain columns.
const OLD_PY_DDL = (t) => `CREATE TABLE ${t} (
    id TEXT PRIMARY KEY, origin_id TEXT NOT NULL, monotonic_seq INTEGER NOT NULL,
    timestamp TEXT NOT NULL, code TEXT NOT NULL, action TEXT NOT NULL,
    severity TEXT NOT NULL, service_id TEXT NOT NULL, source_node_id TEXT NOT NULL,
    tenant_id TEXT, actor TEXT NOT NULL, actor_kind TEXT NOT NULL,
    target TEXT NOT NULL, category TEXT NOT NULL, domain TEXT NOT NULL,
    method TEXT NOT NULL, request_id TEXT NOT NULL, detail TEXT NOT NULL, shipped_at TEXT)`;

const ALL_COLUMNS = ['id', 'wire_version', 'origin_id', 'monotonic_seq', 'timestamp', 'code', 'action',
    'severity', 'service_id', 'source_node_id', 'tenant_id', 'actor', 'actor_kind', 'target', 'category',
    'domain', 'method', 'request_id', 'detail', 'shipped_at', 'canonical_form_id', 'prev_hash', 'hash',
    'detail_salt', 'detail_commitment', 'pii_in_detail'];

// The table's indexes on (source_node_id, monotonic_seq), constraints included.
const nodeSeqIndexes = (path, t) => sqliteExec(path, `SELECT l.name, l."unique" AS "unique" FROM pragma_index_list(?) AS l
    WHERE (SELECT group_concat(name, ',') FROM (SELECT name FROM pragma_index_info(l.name) ORDER BY seqno))
        = 'source_node_id,monotonic_seq'`, t);
const columnsOf = (path, t) => sqliteExec(path, 'SELECT name FROM pragma_table_info(?)', t).map((r) => r.name);

const UNIQUE = new Set(['Go', 'Rust']);
for (const [name, ddl] of [['Python', PY_DDL], ['Go', GO_DDL], ['Rust', RUST_DDL], ['older Python', OLD_PY_DDL]]) {
    test(`writes into a table the ${name} store created`, async () => {
        const path = dbPath();
        sqliteExec(path, ddl('audit'));
        // An unchained row at seq 0, twice: such a table may repeat a seq.
        if (!UNIQUE.has(name)) {
            for (const id of ['evt-u1', 'evt-u2']) {
                sqliteExec(path, `INSERT INTO audit (id, origin_id, monotonic_seq, timestamp, code, action, severity, service_id, source_node_id, actor, actor_kind, target, category, domain, method, request_id, detail) VALUES (?, ?, 0, '2026-01-01T00:00:00.000000Z', 'C', 'a', 'info', 's', 'node-old', 'x', 'user', 't', 'c', 'd', 'm', 'r', '{}')`, id, id);
            }
        }
        const s = open(path, { table: 'audit' });
        const first = await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'node-shared', pii_in_detail: true }));
        await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'node-shared' }));
        assert.deepEqual(await seqsOf(s, 'node-shared'), [1, 2]);
        const [raw] = sqliteExec(path, 'SELECT prev_hash, hash, canonical_form_id, detail_salt FROM audit WHERE id = ?', first.id);
        assert.deepEqual([raw.prev_hash, raw.canonical_form_id, raw.detail_salt], ['genesis', '2', first.detail_salt]);
        assert.ok(verifyChain(await s.chainRows('node-shared')).ok);
        const cols = columnsOf(path, 'audit');
        for (const c of ALL_COLUMNS) assert.ok(cols.includes(c), `${name} table lacks ${c}`);
        // The (node, seq) index is the table's own, or a plain one: the old
        // rows repeat seq 0.
        const nodeSeq = nodeSeqIndexes(path, 'audit');
        assert.equal(nodeSeq.length, 1);
        assert.equal(nodeSeq[0].unique, UNIQUE.has(name) ? 1 : 0);
        await s.markShipped([first.id]);
        const [got] = await s.query({ requestId: first.request_id });
        assert.deepEqual([CANONICAL.test(got.shipped_at), got.pii_in_detail], [true, true]);
    });
}

test('a table the store creates has spec/store-schema.json\'s columns, a unique (node, seq) index and no NULL salts', async () => {
    const path = dbPath();
    const s = open(path);
    const sealed = await s.insert(makeRow({ monotonic_seq: 0 }));
    const unsealed = makeRow({ source_node_id: 'own-seq' });
    await s.insert(unsealed);
    const schema = JSON.parse(readFileSync(new URL('spec/store-schema.json', VECTORS), 'utf8'));
    assert.deepEqual(columnsOf(path, 'audit_log'), schema.audit.columns.map((c) => c.name));
    assert.deepEqual(nodeSeqIndexes(path, 'audit_log').map((i) => i.unique), [1]);
    assert.deepEqual(sqliteExec(path, 'SELECT detail_salt, detail_commitment FROM audit_log WHERE id = ?', unsealed.id),
        [{ detail_salt: '', detail_commitment: '' }]);
    assert.match(sealed.detail_salt, /^[0-9a-f]{64}$/);
    // A second row at a seq fails in SQL too, whoever writes it.
    assert.throws(() => sqliteExec(path, `INSERT INTO audit_log (id, origin_id, monotonic_seq, timestamp, code, action, severity, service_id, source_node_id, actor, actor_kind, target, category, domain, method, request_id, detail) SELECT 'evt-dup', 'evt-dup', monotonic_seq, timestamp, code, action, severity, service_id, source_node_id, actor, actor_kind, target, category, domain, method, request_id, detail FROM audit_log WHERE id = ?`, sealed.id), /UNIQUE/);
});

// Inserts a sealed row by plain SQL, the way another SDK's store writes it.
function sqlInsert(path, t, row, detail) {
    const cols = ['id', 'origin_id', 'monotonic_seq', 'timestamp', 'code', 'action', 'severity',
        'service_id', 'source_node_id', 'tenant_id', 'actor', 'actor_kind', 'target', 'category',
        'domain', 'method', 'request_id', 'detail', 'prev_hash', 'hash', 'canonical_form_id',
        'detail_salt', 'detail_commitment'];
    const vals = cols.map((c) => {
        if (c === 'detail') return detail;
        if (c === 'monotonic_seq') return Number(row[c]);
        return row[c] ?? (c === 'detail_salt' || c === 'detail_commitment' ? '' : null);
    });
    sqliteExec(path, `INSERT INTO ${t} (${cols.join(',')}) VALUES (${cols.map(() => '?').join(',')})`, ...vals);
}

for (const [name, ddl, path, pick, render] of [
    // Go's json.Marshal writes compact text.
    ['Go', GO_DDL, 'spec/go-sealed-form2.json', (v) => v, (d) => detailText(d)],
    // Python's json.dumps writes ", " and ": ".
    ['Python', PY_DDL, 'spec/checkpoint-vectors.json', (v) => v.cases[0].rows.filter((r) => r.source_node_id === 'node-1'),
        (d) => detailText(d).replaceAll(',"', ', "').replaceAll('":', '": ')],
]) {
    test(`appends to a ${name}-sealed chain inserted by SQL`, async () => {
        const file = dbPath();
        sqliteExec(file, ddl('audit'));
        const rows = pick(loadVector(path));
        assert.ok(rows.length >= 2);
        for (const r of rows) sqlInsert(file, 'audit', r, render(r.detail));
        const s = open(file, { table: 'audit' });
        const node = rows[0].source_node_id;
        const next = await s.insert(makeRow({ monotonic_seq: 0, source_node_id: node, detail: { after: 1.25 } }));
        assert.deepEqual([next.monotonic_seq, next.prev_hash], [rows.length + 1, rows.at(-1).hash]);
        const back = await s.chainRows(node);
        const res = verifyChain(back);
        assert.ok(res.ok, res.reason);
        assert.equal(res.sealedRows, rows.length + 1);
        back.slice(0, rows.length).forEach((r, i) => assert.equal(r.hash, rows[i].hash));
    });
}

// ── What the reader reads ──────────────────────────────────────────────────

test('search: case-insensitive substring of the detail, newest first, %, _ and \\ literal', async () => {
    const s = open();
    const at = (min) => `2026-03-01T10:${String(min).padStart(2, '0')}:00.000000Z`;
    const put = (min, detail, extra = {}) =>
        s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-search', timestamp: at(min), detail, ...extra }));
    await put(1, { note: 'Disk FULL on /var' });
    await put(2, { note: 'disk full again', tenant: 'x' }, { tenant_id: 't-1' });
    await put(3, { note: '100% done' });
    await put(4, { note: 'a_b c\\d' });
    await put(5, { note: 'axb' });
    await put(6, { note: 'aQb 100Z' });
    const notes = async (o) => (await s.search({ since: at(0), ...o })).map((r) => r.detail.note);
    assert.deepEqual(await notes({ q: 'DISK full' }), ['disk full again', 'Disk FULL on /var']);
    assert.deepEqual(await notes({ q: 'disk', tenantId: 't-1' }), ['disk full again']);
    assert.deepEqual(await notes({ q: 'disk', limit: 1 }), ['disk full again']);
    assert.deepEqual(await notes({ q: 'disk', until: at(1) }), ['Disk FULL on /var']);
    assert.deepEqual(await notes({ q: 'disk', since: at(2) }), ['disk full again']);
    assert.deepEqual(await notes({ q: '100%' }), ['100% done']);
    assert.deepEqual(await notes({ q: '0%d' }), []);
    assert.deepEqual(await notes({ q: 'a_b' }), ['a_b c\\d']);
    assert.deepEqual(await notes({ q: 'x_b' }), []);
    assert.deepEqual(await notes({ q: 'c\\\\d' }), ['a_b c\\d']);
    const [row] = await s.search({ q: 'axb', since: at(0) });
    assert.equal(row.code, 'USER_CREATED');
    assert.equal(typeof row.monotonic_seq, 'number');
});

test('sources: rows and first and last timestamp per node, service and tenant, busiest first', async () => {
    const s = open();
    const at = (d) => `2026-03-0${d}T00:00:00.000000Z`;
    for (const [node, tenant, d] of [['n-a', null, 1], ['n-a', null, 3], ['n-b', 't-1', 2], ['n-a', null, 2]]) {
        await s.insert(makeRow({ monotonic_seq: 0, source_node_id: node, tenant_id: tenant, timestamp: at(d) }));
    }
    assert.deepEqual(await s.sources(), [
        { source_node_id: 'n-a', service_id: 'svc', tenant_id: null, rows: 3, first_seen: at(1), last_seen: at(3) },
        { source_node_id: 'n-b', service_id: 'svc', tenant_id: 't-1', rows: 1, first_seen: at(2), last_seen: at(2) },
    ]);
    assert.deepEqual((await s.sources({ since: at(2), until: at(2) })).map((x) => [x.source_node_id, x.rows]),
        [['n-a', 1], ['n-b', 1]].sort((a, b) => b[1] - a[1]));
});

test('query pages on with afterSeq; count ignores it', async () => {
    const s = open();
    for (let i = 1; i <= 5; i++) {
        await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-page', timestamp: `2026-03-01T00:00:0${i}.000000Z` }));
    }
    const page = await s.query({ sourceNodeId: 'n-page', limit: 2 });
    assert.deepEqual(page.map((r) => r.monotonic_seq), [5, 4]);
    const next = await s.query({ sourceNodeId: 'n-page', limit: 2, afterSeq: page.at(-1).monotonic_seq });
    assert.deepEqual(next.map((r) => r.monotonic_seq), [3, 2]);
    assert.deepEqual((await s.query({ afterSeq: 2 })).map((r) => r.monotonic_seq), [1]);
    assert.equal(await s.count({ sourceNodeId: 'n-page', afterSeq: 3 }), 5);
});

test('chainTail reads the detail text as stored, so a Python-sealed tail verifies', async () => {
    const file = dbPath();
    sqliteExec(file, PY_DDL('audit'));
    const rows = loadVector('spec/checkpoint-vectors.json').cases[0].rows.filter((r) => r.source_node_id === 'node-1');
    for (const r of rows) sqlInsert(file, 'audit', r, detailText(r.detail).replaceAll(',"', ', "').replaceAll('":', '": '));
    const s = open(file, { table: 'audit' });
    await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'node-1', detail: { price: JSON.rawJSON('75.0') } }));
    const tail = await s.chainTail('node-1', 2);
    assert.deepEqual(tail.map((r) => r.monotonic_seq), [rows.length, rows.length + 1]);
    const res = verifyChain(tail);
    assert.ok(res.ok, res.reason);
    assert.equal(res.sealedRows, 2);
    assert.equal(verifyChain(await s.chainTail('node-1', 100)).sealedRows, rows.length + 1);
    assert.deepEqual(await s.chainTail('nobody', 5), []);
});

// ── Age purge and the chain (spec §2.3, §9) ───────────────────────────────

test('after a purge the chain still verifies, and so do the checkpoints taken since', async () => {
    const s = open();
    for (const days of [40, 39, 38, 10, 5]) {
        await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-age', timestamp: _daysAgo(days) }));
    }
    await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-gone', timestamp: _daysAgo(50) }));
    const before = await takeCheckpoints(s);
    await s.markShipped((await s.query({ limit: 100 })).map((r) => r.id));
    assert.equal(await s.purge({ before: _daysAgo(30) }), 4);
    assert.deepEqual(await seqsOf(s, 'n-age'), [4, 5]);
    const rows = await s.allChainRows();
    const res = verifyChain(rows);
    assert.ok(res.ok, res.reason);
    assert.equal(res.sealedRows, 2);
    // A checkpoint of a node whose rows are all gone fails a whole-chain verify.
    assert.equal(verifyChain(rows, { checkpoints: before }).ok, false);
    const purgedAt = new Date().toISOString().replace(/Z$/, '000Z');
    await new Promise((r) => setTimeout(r, 2));
    const since = checkpointsSince([...before, ...(await takeCheckpoints(s))], purgedAt);
    assert.deepEqual(since.map((c) => c.source_node_id), ['n-age']);
    const res2 = verifyChain(rows, { checkpoints: since });
    assert.ok(res2.ok, res2.reason);
    // The next row links to the kept tail.
    const next = await s.insert(makeRow({ monotonic_seq: 0, source_node_id: 'n-age' }));
    assert.equal(next.monotonic_seq, 6);
    assert.ok(verifyChain(await s.chainRows('n-age')).ok);
});

// ── The handle: opening, closing, the addon's path ────────────────────────

test('a failed open is tried again by the next call', async () => {
    const dir = join(DIR, randomUUID());
    const s = open(join(dir, 'audit.db'));
    await assert.rejects(s.init(), CoreError);
    mkdirSync(dir);
    await s.init();
    await s.insert(makeRow({ monotonic_seq: 0 }));
    assert.equal(await s.count(), 1);
});

test('a second close returns the first close\'s promise', async () => {
    const s = new SqliteStore(':memory:');
    await s.init();
    const first = s.close();
    assert.equal(s.close(), first);
    await first;
});

test('close stores the stream rows queued before it, and refuses an insert after it', async () => {
    const path = dbPath();
    const s = new SqliteStreamStore(path, { table: 'syslog' });
    const inserts = [];
    for (let i = 0; i < 5; i++) inserts.push(s.insert({ event: `queued-${i}` }));
    const closing = s.close();
    await assert.rejects(s.insert({ event: 'late' }), /closed/);
    await closing;
    await Promise.all(inserts);
    const back = new SqliteStreamStore(path, { table: 'syslog' });
    assert.equal(await back.count(), 5);
    await back.close();
});

test('insertSealed reads pii_in_detail 0 and 1 in a string row as false and true', async () => {
    const path = dbPath();
    const s = open(path);
    const raw = readFileSync(new URL('spec/go-sealed-numbers.json', VECTORS), 'utf8').trim().slice(1, -1);
    assert.ok(raw.includes('"pii_in_detail": false'));
    const piiOf = (id) => sqliteExec(path, 'SELECT pii_in_detail FROM audit_log WHERE id = ?', id)[0].pii_in_detail;
    await s.insertSealed(raw.replace('"pii_in_detail": false', '"pii_in_detail": 0'));
    assert.equal(piiOf('evt-go-numbers'), 0);
    const other = open();
    await other.insertSealed(raw.replace('"pii_in_detail": false', '"pii_in_detail": 1'));
    const [row] = await other.query({ limit: 1 });
    assert.equal(row.pii_in_detail, true);
});

test('insertSealed refuses a row or detail fasten-core cannot read as AuditRowRejectedError', async () => {
    const s = open();
    const [row] = loadVector('spec/go-sealed-numbers.json');
    await assert.rejects(s.insertSealed('{"id": "evt-x", '), AuditRowRejectedError);
    await assert.rejects(s.insertSealed(row, { detailText: '{"a": ' }), AuditRowRejectedError);
    assert.equal(await s.count(), 0);
});

// A copy of the package where the addon is found from import.meta.url, run in
// another process so FASTEN_NATIVE_ADDON and the loaded addon are its own.
function packageCopy(dir) {
    const pkg = new URL('../', import.meta.url);
    const target = nativeTarget();
    const addon = process.env.FASTEN_NATIVE_ADDON
        ? resolve(process.env.FASTEN_NATIVE_ADDON)
        : new URL(`prebuilds/${target}/fasten.node`, pkg);
    cpSync(new URL('src', pkg), join(dir, 'src'), { recursive: true });
    copyFileSync(new URL('package.json', pkg), join(dir, 'package.json'));
    mkdirSync(join(dir, 'prebuilds', target), { recursive: true });
    copyFileSync(addon, join(dir, 'prebuilds', target, 'fasten.node'));
    mkdirSync(join(dir, 'lib'));
    copyFileSync(addon, join(dir, 'lib', 'fasten.node'));
    return (env = {}) => {
        const { FASTEN_NATIVE_ADDON: _, ...rest } = process.env;
        return execFileSync(process.execPath, ['--input-type=module', '-e', `
            import { SqliteStore } from './src/store/sqlite.js';
            const s = new SqliteStore(':memory:');
            await s.init();
            await s.close();
            process.stdout.write('opened');
        `], { cwd: dir, env: { ...rest, ...env }, encoding: 'utf8' });
    };
}

test('the prebuilt addon loads from a path with a space and non-ASCII letters', () => {
    const run = packageCopy(join(DIR, 'with space é'));
    assert.equal(run(), 'opened');
});

test('a relative FASTEN_NATIVE_ADDON is from the working directory', () => {
    const run = packageCopy(join(DIR, 'relative-addon'));
    assert.equal(run({ FASTEN_NATIVE_ADDON: 'lib/fasten.node' }), 'opened');
});
