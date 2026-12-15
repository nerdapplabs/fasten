// The HTTP reader against in-memory stores: auth, tenant scope on every
// route, limits, paging, search, correlate, topology and the doctor.
import { test, describe, before, after } from 'node:test';
import http from 'node:http';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Engine, register } from '../src/index.js';
import { reader, requireBearer } from '../src/reader.js';
import { MemoryAuditStore, MemoryStreamStore, captureLines, serve } from './reader_fixtures.mjs';
import { SqliteStreamStore, TenantUpgradePendingError } from '../src/store/stream_sqlite.js';
import { sqliteExec } from './_sqlite_tool.mjs';

delete process.env.FASTEN_SEARCH_ENABLED;
delete process.env.FASTEN_PERSIST_STREAMS;

const TOKEN = 's3cret-token';
const AUTH = { authorization: `Bearer ${TOKEN}` };

let seq = 0;
function ts(n) {
    return `2026-08-21T10:00:${String(n).padStart(2, '0')}.000000Z`;
}
function auditRow(over = {}) {
    seq++;
    const id = `evt-${randomUUID().replace(/-/g, '').slice(0, 20)}`;
    return {
        wire_version: '1', id, origin_id: id, monotonic_seq: 0, timestamp: ts(seq % 60),
        code: 'USER_CREATED', action: 'create', severity: 'info', service_id: 'svc',
        source_node_id: 'n1', tenant_id: 'tenant-a', actor: 'alice', actor_kind: 'user',
        target: 'u-1', category: 'account', domain: 'user', method: 'sdk',
        request_id: 'req-a', detail: { note: 'hello' }, pii_in_detail: false, ...over,
    };
}

// An engine over a store holding rows for two tenants on one node, and
// stream stores with rows for both.
async function setup({ searchEnabled = true } = {}) {
    const store = new MemoryAuditStore();
    const engine = new Engine();
    await captureLines(() => engine.init({
        serviceId: 'svc', nodeId: 'n1', tenantId: 'host-tenant', auditStore: store,
        auditStoreFailureStrategy: 'raise', searchEnabled,
    }));
    store.insert(auditRow({ detail: { note: 'alpha needle' } }));
    store.insert(auditRow({ tenant_id: 'tenant-b', request_id: 'req-b', actor: 'bob', detail: { note: 'beta needle' } }));
    store.insert(auditRow({ detail: { big: 2n ** 60n, text: 'Grüße, 世界' } }));
    const sys = new MemoryStreamStore();
    const api = new MemoryStreamStore();
    await sys.insert({ level: 'info', event: 'login needle', request_id: 'req-a', tenant_id: 'tenant-a', timestamp: ts(1) });
    await sys.insert({ level: 'error', event: 'crash needle', request_id: 'req-b', tenant_id: 'tenant-b', timestamp: ts(2) });
    await sys.insert({ level: 'info', event: 'no tenant needle', request_id: 'req-a', timestamp: ts(3) });
    await api.insert({ method: 'GET', path: '/a', status: 200, request_id: 'req-a', tenant_id: 'tenant-a', timestamp: ts(1) });
    await api.insert({ method: 'POST', path: '/b', status: 500, request_id: 'req-b', tenant_id: 'tenant-b', timestamp: ts(2) });
    return { engine, store, sys, api };
}

before(() => {
    register('user', { USER_CREATED: { domain: 'user', action: 'create', severity: 'info' } });
});

describe('construction', () => {
    test('auth is required', () => {
        assert.throws(() => reader({}), /auth is required/);
        assert.throws(() => reader(), /auth is required/);
        assert.throws(() => reader({ auth: null }), /auth is required/);
        assert.throws(() => reader({ auth: {} }), /auth is required/);
        assert.throws(() => reader({ auth: { bearer: '' } }), /non-empty string/);
        assert.throws(() => reader({ auth: { bearer: 'x', verify: () => true } }), /not both/);
        assert.throws(() => reader({ auth: { verify: 'yes' } }), /must be a function/);
    });

    test('"none" is the explicit opt-out', async () => {
        const { engine } = await setup();
        await serve(reader({ auth: 'none', engine }), async (get) => {
            assert.equal((await get('/audit')).status, 200);
        });
    });

    test('"none" warns once on the first request served on a non-loopback address', async () => {
        const { engine } = await setup();
        const call = async (h, localAddress) => {
            const res = { statusCode: 0, setHeader() {}, end() {} };
            await h({ url: '/topology', method: 'GET', headers: {}, socket: { localAddress, localPort: 8000 } }, res);
            return res.statusCode;
        };
        const warnings = async (auth, localAddress) => {
            const h = reader({ auth, engine });
            const { err } = await captureLines(async () => {
                assert.equal(await call(h, localAddress), 200);
                assert.equal(await call(h, localAddress), 200);
            });
            return err.map((l) => JSON.parse(l)).filter((r) => r.event === 'reader_no_auth_exposed');
        };
        const got = await warnings('none', '10.1.2.3');
        assert.equal(got.length, 1);
        assert.equal(got[0].level, 'warn');
        assert.equal(got[0].addr, '10.1.2.3:8000');
        assert.equal((await warnings('none', '::ffff:10.1.2.3')).length, 1);
        assert.equal((await warnings('none', '2001:db8::1'))[0].addr, '[2001:db8::1]:8000');
        for (const local of ['127.0.0.1', '127.9.9.9', '::1', '::ffff:127.0.0.1']) {
            assert.deepEqual(await warnings('none', local), [], local);
        }
        assert.deepEqual(await warnings({ verify: () => true }, '10.1.2.3'), []);
    });

    test('a reader without tenantScope warns once on the first /audit served for a named tenant', async () => {
        const { engine, store } = await setup();
        // The audit store fails a query for request_id "boom".
        const failing = {
            query: async (f) => {
                if (f.requestId === 'boom') throw new Error('store down');
                return store.query(f);
            },
            count: (f) => store.count(f),
        };
        // A 401 request has no token.
        const warnings = async (opts, requests) => {
            const h = reader({ auth: { bearer: TOKEN }, engine, prefix: '/logs', store: failing, ...opts });
            const { err } = await captureLines(() => serve(h, async (get) => {
                for (const [target, status] of requests) {
                    assert.equal((await get(`/logs${target}`, status === 401 ? {} : AUTH)).status, status, target);
                }
            }));
            return err.map((l) => JSON.parse(l)).filter((r) => r.event === 'reader_tenant_unscoped');
        };
        const got = await warnings({}, [
            ['/audit?tenant_id=tenant-a', 401],
            ['/audit?tenant_id=tenant-a&limit=x', 422],
            ['/audit?tenant_id=tenant-a&request_id=boom', 500],
            ['/audit?tenant_id=tenant-a', 200],
            ['/audit?tenant_id=tenant-b', 200],
        ]);
        assert.equal(got.length, 1);
        assert.equal(got[0].level, 'warn');
        assert.equal(got[0].path, '/logs/audit');
        assert.deepEqual(await warnings({}, [
            ['/audit', 200], ['/audit?tenant_id=', 200], ['/sys?tenant_id=tenant-a', 200],
            ['/audit?tenant_id=tenant-a', 401], ['/audit?tenant_id=tenant-a&limit=x', 422],
            ['/audit?tenant_id=tenant-a&request_id=boom', 500],
        ]), []);
        assert.deepEqual(await warnings({ store: null }, [['/audit?tenant_id=tenant-a', 200]]), []);
        assert.deepEqual(await warnings({ tenantScope: () => 'tenant-a' }, [
            ['/audit?tenant_id=tenant-b', 200], ['/audit?tenant_id=tenant-a', 200],
        ]), []);
    });

    test('the tenant warning names the path Express was sent, prefix included', async () => {
        const { engine } = await setup();
        const h = reader({ auth: 'none', engine });
        const res = { statusCode: 0, setHeader() {}, end() {} };
        const { err } = await captureLines(() => h({
            url: '/audit?tenant_id=tenant-a', originalUrl: '/api/v1/logs/audit?tenant_id=tenant-a',
            method: 'GET', headers: {}, socket: {},
        }, res));
        const got = err.map((l) => JSON.parse(l)).filter((r) => r.event === 'reader_tenant_unscoped');
        assert.equal(res.statusCode, 200);
        assert.deepEqual(got.map((r) => r.path), ['/api/v1/logs/audit']);
    });

    test('requireBearer reads the token from the environment', () => {
        delete process.env.FASTEN_READER_TOKEN;
        assert.throws(() => requireBearer(), /FASTEN_READER_TOKEN is unset or empty/);
        process.env.MY_TOKEN = 't';
        assert.deepEqual(requireBearer('MY_TOKEN'), { bearer: 't' });
        delete process.env.MY_TOKEN;
    });

    test('enforceTenantIsolation needs tenantScope', () => {
        assert.throws(() => reader({ auth: 'none', enforceTenantIsolation: true }), /requires a tenantScope/);
    });
});

describe('auth', () => {
    let ctx;
    before(async () => {
        ctx = await setup();
    });

    for (const path of ['/audit', '/audit/doctor', '/correlate?request_id=req-a', '/search?q=x&since=2026-01-01T00:00:00Z', '/sys', '/api', '/topology']) {
        test(`${path} needs the token`, async () => {
            await serve(reader({ auth: { bearer: TOKEN }, engine: ctx.engine }), async (get) => {
                for (const headers of [{}, { authorization: TOKEN }, { authorization: `Basic ${TOKEN}` }, { authorization: 'Bearer wrong' }, { authorization: `Bearer ${TOKEN}x` }]) {
                    const r = await get(path, headers);
                    assert.equal(r.status, 401);
                    assert.deepEqual(r.body, { detail: 'unauthenticated' });
                }
                assert.equal((await get(path, AUTH)).status, 200);
            });
        });
    }

    test('a verify function decides, and may be async', async () => {
        const seen = [];
        const h = reader({ auth: { verify: async (req) => { seen.push(req.url); return req.headers['x-ok'] === '1'; } }, engine: ctx.engine });
        await serve(h, async (get) => {
            assert.equal((await get('/audit')).status, 401);
            assert.equal((await get('/audit', { 'x-ok': '1' })).status, 200);
        });
        assert.equal(seen.length, 2);
    });

    test('a verify function that throws is a 500 without its message', async () => {
        const h = reader({ auth: { verify: () => { throw new Error(`token ${TOKEN} bad`); } }, engine: ctx.engine });
        const { err } = await captureLines(() => serve(h, async (get) => {
            const r = await get('/audit');
            assert.equal(r.status, 500);
            assert.deepEqual(r.body, { detail: 'internal error' });
        }));
        assert.ok(!err.join('').includes(TOKEN));
        assert.ok(err.some((l) => l.includes('reader_query_failed')));
    });

    test('unknown paths go to next, or get a 404; other methods a 405', async () => {
        const h = reader({ auth: { bearer: TOKEN }, engine: ctx.engine });
        await serve(h, async (get) => {
            assert.equal((await get('/nope', AUTH)).status, 404);
            const r = await get('/audit', AUTH, 'POST');
            assert.equal(r.status, 405);
            assert.equal(r.headers.get('allow'), 'GET');
        });
        let called = false;
        await serve((req, res) => h(req, res, () => { called = true; res.end('next'); }), async (get) => {
            assert.equal((await get('/nope')).text, 'next');
        });
        assert.ok(called);
    });

    test('a prefix is stripped', async () => {
        await serve(reader({ auth: 'none', engine: ctx.engine, prefix: '/api/v1/logs/' }), async (get) => {
            assert.equal((await get('/api/v1/logs/audit')).status, 200);
            assert.equal((await get('/audit')).status, 404);
            assert.equal((await get('/api/v1/logsaudit')).status, 404);
        });
    });
});

describe('routes', () => {
    let ctx;
    let h;
    before(async () => {
        ctx = await setup();
        h = reader({ auth: 'none', engine: ctx.engine, streams: { sys: ctx.sys, api: ctx.api } });
    });

    test('/audit returns snake_case rows, totals and completeness', async () => {
        await serve(h, async (get) => {
            const r = await get('/audit');
            assert.equal(r.status, 200);
            assert.equal(r.headers.get('content-type'), 'application/json');
            assert.equal(r.body.total, 3);
            assert.equal(r.body.limit, 100);
            assert.equal(r.body.offset, 0);
            assert.equal(r.body.completeness.audit, 'store');
            assert.ok('source_node_id' in r.body.rows[0]);
            assert.ok('monotonic_seq' in r.body.rows[0]);
        });
    });

    test('BigInt and non-ASCII values come back exact', async () => {
        await serve(h, async (get) => {
            const r = await get('/audit');
            assert.ok(r.text.includes('"big":1152921504606846976'));
            assert.ok(r.text.includes('Grüße, 世界'));
        });
    });

    test('/audit filters, and a since in another offset is made canonical', async () => {
        await serve(h, async (get) => {
            assert.equal((await get('/audit?actor=bob')).body.rows.length, 1);
            assert.equal((await get('/audit?tenant_id=tenant-b')).body.total, 1);
            const r = await get(`/audit?since=${encodeURIComponent('2026-08-21T15:30:02+05:30')}`);
            const want = ctx.store.rows.filter((x) => x.timestamp >= '2026-08-21T10:00:02.000000Z').length;
            assert.equal(r.body.rows.length, want);
            assert.equal(r.body.total, want);
            assert.deepEqual((await get('/audit?since=2026-08-21T10:00:02Z')).body.rows, r.body.rows);
        });
    });

    test('cursor and offset paging both work', async () => {
        await serve(h, async (get) => {
            const p1 = await get('/audit?limit=2');
            assert.equal(p1.body.rows.length, 2);
            assert.equal(p1.body.next_after, p1.body.rows[1].monotonic_seq);
            const p2 = await get(`/audit?limit=2&after=${p1.body.next_after}`);
            assert.equal(p2.body.rows.length, 1);
            const o = await get('/audit?limit=2&offset=2');
            assert.equal(o.body.rows.length, 1);
            assert.equal((await get('/audit?source_node_id=none')).body.next_after, null);
        });
    });

    test('bad parameters are 422s with the field named', async () => {
        await serve(h, async (get) => {
            for (const [path, re] of [
                ['/audit?limit=0', /limit must be between 1 and 1000/],
                ['/audit?limit=1001', /limit must be between 1 and 1000/],
                ['/audit?limit=x', /limit must be an integer/],
                ['/audit?offset=-1', /offset must be non-negative/],
                ['/audit?after=0', /after must be >= 1/],
                ['/audit?since=yesterday', /since must be RFC3339/],
                ['/audit?until=2026-13-01T00:00:00Z', /until must be RFC3339/],
                ['/sys?limit=1001', /limit must be between 1 and 1000/],
                ['/api?status=abc', /status must be an integer/],
                ['/correlate', /request_id is required/],
                ['/correlate?request_id=', /request_id is required/],
                ['/search?since=2026-01-01T00:00:00Z', /q is required/],
                ['/search?q=x', /since is required/],
                ['/search?q=x&since=2026-01-01T00:00:00Z&limit=201', /limit must be between 1 and 200/],
                ['/sys?q=', /q must not be empty/],
                [`/sys?q=${'a'.repeat(1025)}`, /at most 1024 characters/],
                ['/topology?since=nope', /since must be RFC3339/],
            ]) {
                const r = await get(path);
                assert.equal(r.status, 422, path);
                assert.match(r.body.detail, re, path);
            }
        });
    });

    test('since and until refuse what Python\'s parser refuses', async () => {
        await serve(h, async (get) => {
            for (const ts of [
                '2026-08-21T10:00:00+99:99', '2026-08-21T10:00:00+24:00', '2026-08-21T10:00:00-23:60',
                '0000-01-01T00:00:00Z', '2026-08-21T10:00:60Z', '2026-13-01T00:00:00Z',
                '2026-04-31T00:00:00Z', '2026-02-29T00:00:00Z',
            ]) {
                for (const name of ['since', 'until']) {
                    const r = await get(`/audit?${name}=${encodeURIComponent(ts)}`);
                    assert.equal(r.status, 422, `${name}=${ts}`);
                    assert.match(r.body.detail, new RegExp(`^${name} must be RFC3339`));
                }
            }
            for (const ts of ['2026-08-21T10:00:00+23:59', '2024-02-29T00:00:00Z', '0001-01-01T00:00:00Z']) {
                assert.equal((await get(`/audit?since=${encodeURIComponent(ts)}`)).status, 200, ts);
            }
        });
    });

    test('/sys and /api read the stream stores', async () => {
        await serve(h, async (get) => {
            const s = await get('/sys?level=error');
            assert.deepEqual(s.body.rows.map((x) => x.event), ['crash needle']);
            assert.equal(s.body.completeness.sys, 'store');
            const a = await get('/api?status=500');
            assert.deepEqual(a.body.rows.map((x) => x.path), ['/b']);
            assert.equal((await get('/sys?limit=1')).body.rows.length, 1);
        });
    });

    test('/api refuses q=', async () => {
        await serve(h, async (get) => {
            const r = await get('/api?q=x');
            assert.equal(r.status, 400);
            assert.match(r.body.detail, /not accepted on \/api/);
        });
    });

    test('/sys q= needs search on, a since, and no filters', async () => {
        await serve(h, async (get) => {
            assert.match((await get('/sys?q=needle')).body.error, /requires a 'since' bound/);
            const r = await get('/sys?q=needle&since=2026-01-01T00:00:00Z&level=info');
            assert.equal(r.status, 400);
            assert.match(r.body.detail, /cannot be combined with structured filters \(level\)/);
            const ok = await get('/sys?q=crash&since=2026-01-01T00:00:00Z');
            assert.deepEqual(ok.body.rows.map((x) => x.event), ['crash needle']);
        });
        const off = await setup({ searchEnabled: false });
        await serve(reader({ auth: 'none', engine: off.engine, streams: { sys: off.sys } }), async (get) => {
            assert.match((await get('/sys?q=x&since=2026-01-01T00:00:00Z')).body.error, /^search disabled/);
        });
    });

    test('/search covers the streams in order, with errors for those without a store', async () => {
        await serve(reader({ auth: 'none', engine: ctx.engine, streams: { sys: ctx.sys } }), async (get) => {
            const r = await get('/search?q=needle&since=2026-01-01T00:00:00Z&streams=audit,api,sys');
            assert.deepEqual([...new Set(r.body.matches.map((m) => m.stream))], ['sys', 'audit']);
            assert.equal(r.body.counts.api, 0);
            assert.equal(r.body.errors.api, 'requires api persistence: configure an api store');
            assert.equal(r.body.completeness.api, 'ring');
            const audit = r.body.matches.find((m) => m.stream === 'audit');
            assert.equal(audit.summary, 'USER_CREATED');
            assert.ok(audit.row.id);
            const bad = await get('/search?q=x&since=2026-01-01T00:00:00Z&streams=sys,bogus');
            assert.equal(bad.status, 400);
            assert.equal(bad.body.detail, "streams=['bogus', 'sys']: unknown stream(s) ['bogus']. Valid: ['api', 'audit', 'sys'].");
            const empty = await get('/search?q=x&since=');
            assert.match(empty.body.error, /requires a 'since' bound/);
        });
    });

    test('/correlate joins the streams with counts, totals and truncation', async () => {
        await serve(h, async (get) => {
            const r = await get('/correlate?request_id=req-a&limit=1');
            assert.equal(r.body.request_id, 'req-a');
            assert.deepEqual(r.body.counts, { audit: 1, api: 1, sys: 1 });
            assert.deepEqual(r.body.totals, { audit: 2, api: 1, sys: 2 });
            assert.deepEqual(r.body.truncated, { audit: true, api: false, sys: true });
            assert.deepEqual(r.body.completeness, { audit: 'store', api: 'store', sys: 'store' });
        });
    });

    test('/topology groups the writers', async () => {
        await serve(h, async (get) => {
            const r = await get('/topology');
            assert.equal(r.body.nodes, 1);
            assert.equal(r.body.services, 1);
            assert.equal(r.body.tenants, 2);
            assert.equal(r.body.sources.reduce((n, x) => n + x.rows, 0), 3);
        });
    });

    test('without a store or streams the routes say so', async () => {
        const e = new Engine();
        await serve(reader({ auth: 'none', engine: e }), async (get) => {
            const a = await get('/audit');
            assert.equal(a.body.error, 'audit store not initialised — call fasten.init() first');
            assert.equal(a.body.completeness.audit, 'ring');
            assert.equal((await get('/sys')).body.error, 'transport not initialised — call fasten.init() first');
            assert.equal((await get('/topology')).body.error, 'audit store not initialised — call fasten.init() first');
            const c = await get('/correlate?request_id=x');
            assert.deepEqual(c.body.totals, { audit: null, api: 0, sys: 0 });
        });
    });

    test('the engine rings serve sys rows without a store', async () => {
        const e = new Engine();
        await captureLines(() => {
            e.init({ serviceId: 'svc', nodeId: 'n1' });
            e.log.info('ring_event', { k: 1 });
        });
        await serve(reader({ auth: 'none', engine: e }), async (get) => {
            const r = await get('/sys?event=ring_event');
            assert.equal(r.body.rows.length, 1);
            assert.equal(r.body.completeness.sys, 'ring');
            const d = await get('/audit/doctor');
            assert.ok(d.body.transport.syslog_ring_depth >= 1);
        });
        await e.resetForTests();
    });

    test('a store error is a 500 logged by type only', async () => {
        const store = new MemoryAuditStore();
        store.query = () => { throw Object.assign(new Error('row value secret-123'), { name: 'PgError' }); };
        const { err } = await captureLines(() => serve(reader({ auth: 'none', engine: ctx.engine, store }), async (get) => {
            const r = await get('/audit');
            assert.equal(r.status, 500);
            assert.deepEqual(r.body, { detail: 'internal error' });
        }));
        const line = err.find((l) => l.includes('reader_query_failed'));
        assert.ok(line.includes('"error_type":"PgError"'));
        assert.ok(!err.join('').includes('secret-123'));
    });

    test('a degraded stream store says so', async () => {
        const sys = new MemoryStreamStore();
        sys.noteWriteFailure();
        await serve(reader({ auth: 'none', engine: ctx.engine, streams: { sys } }), async (get) => {
            assert.equal((await get('/sys')).body.completeness.sys, 'store-degraded');
        });
    });
});

describe('tenant scope', () => {
    let ctx;
    let h;
    before(async () => {
        ctx = await setup();
        h = reader({
            auth: 'none', engine: ctx.engine, streams: { sys: ctx.sys, api: ctx.api },
            tenantScope: (req) => req.headers['x-tenant'] ?? null, enforceTenantIsolation: true,
        });
    });
    const A = { 'x-tenant': 'tenant-a' };

    for (const path of ['/audit', '/audit/doctor', '/correlate?request_id=req-a', '/search?q=x&since=2026-01-01T00:00:00Z', '/sys', '/api', '/topology']) {
        test(`${path} is 401 without a tenant, or with a blank one`, async () => {
            await serve(h, async (get) => {
                for (const headers of [{}, { 'x-tenant': '' }]) {
                    const r = await get(path, headers);
                    assert.equal(r.status, 401);
                    assert.equal(r.body.detail, 'unauthenticated: tenant scope unresolved');
                }
            });
        });
    }

    test('/audit sees only its tenant and ignores ?tenant_id=', async () => {
        await serve(h, async (get) => {
            const r = await get('/audit?tenant_id=tenant-b', A);
            // The test's audit store is the app's own, so its scoped total is
            // null.
            assert.equal(r.body.total, null);
            assert.equal(r.body.rows.length, 2);
            assert.ok(r.body.rows.every((x) => x.tenant_id === 'tenant-a'));
        });
    });

    test('/correlate cannot reach another tenant by request_id', async () => {
        await serve(h, async (get) => {
            const r = await get('/correlate?request_id=req-b', A);
            assert.deepEqual(r.body.counts, { audit: 0, api: 0, sys: 0 });
            // The test's stores are the app's own, so their scoped totals
            // are null.
            assert.deepEqual(r.body.totals, { audit: null, api: null, sys: null });
            const own = await get('/correlate?request_id=req-a', A);
            assert.deepEqual(own.body.counts, { audit: 2, api: 1, sys: 1 });
        });
    });

    test('/sys and /api leave out other tenants and rows without one', async () => {
        await serve(h, async (get) => {
            assert.deepEqual((await get('/sys', A)).body.rows.map((x) => x.event), ['login needle']);
            assert.deepEqual((await get('/api', A)).body.rows.map((x) => x.path), ['/a']);
        });
    });

    test('/search is scoped on every stream', async () => {
        await serve(h, async (get) => {
            const r = await get('/search?q=needle&since=2026-01-01T00:00:00Z&streams=sys,api,audit', A);
            assert.ok(r.body.matches.length > 0);
            assert.ok(r.body.matches.every((m) => m.row.tenant_id === 'tenant-a'));
        });
    });

    test('/topology lists only its tenant', async () => {
        await serve(h, async (get) => {
            const r = await get('/topology', A);
            assert.equal(r.body.tenants, 1);
            assert.ok(r.body.sources.every((x) => x.tenant_id === 'tenant-a'));
        });
    });

    test('the doctor hides the host tenant and the count of a store of the app\'s own', async () => {
        await serve(h, async (get) => {
            const r = await get('/audit/doctor', A);
            // The test's audit store is the app's own, so a scoped caller
            // does not get its count.
            assert.equal(r.body.store.rows, null);
            assert.equal(r.body.init.tenant_id, null);
            assert.equal(r.body.chain.verified, true);
        });
    });

    test('the doctor hides the broken row from a scoped caller', async () => {
        const c = await setup();
        c.store.rows.find((r) => r.tenant_id === 'tenant-b').detail_commitment = 'f'.repeat(64);
        const scoped = reader({ auth: 'none', engine: c.engine, tenantScope: (req) => req.headers['x-tenant'] ?? null });
        await serve(scoped, async (get) => {
            const r = await get('/audit/doctor', A);
            assert.equal(r.body.chain.verified, false);
            assert.equal(r.body.chain.breaks, 1);
            assert.equal(r.body.chain.first_break_at, null);
            assert.equal(r.body.chain.reason, "chain break in this node's recent rows");
            assert.ok(!JSON.stringify(r.body).includes(c.store.rows[1].id));
        });
    });

    test('only a fasten store\'s TenantUpgradePendingError is a 503: an error that reads like it is a 500 and its text is not sent or logged', async () => {
        class Lookalike extends MemoryStreamStore {
            async query() { throw new Error('password=hunter2: run the tenant upgrade'); }
            async countMatching() { throw new Error('password=hunter2: run the tenant upgrade'); }
        }
        const h = reader({ auth: 'none', engine: ctx.engine, streams: { api: new Lookalike(), sys: new MemoryStreamStore() }, tenantScope: () => 'tenant-a' });
        const { err } = await captureLines(() => serve(h, async (get) => {
            const r = await get('/api');
            assert.equal(r.status, 500);
            assert.ok(!JSON.stringify(r.body).includes('hunter2'));
        }));
        assert.ok(!err.some((l) => l.includes('hunter2') || l.includes('reader_tenant_upgrade_pending')), JSON.stringify(err));
    });

    test('a tenant-scoped stream read before the tenant upgrade is a 503 naming the table and saying to run it', async () => {
        const dir = mkdtempSync(join(tmpdir(), 'fasten-reader-'));
        const path = join(dir, 'old.db');
        const cols = 'seq INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT, timestamp TEXT, level TEXT, service_id TEXT, event TEXT, method TEXT, path TEXT, status INTEGER, payload TEXT NOT NULL';
        sqliteExec(path, `CREATE TABLE api_old (${cols}); CREATE TABLE sys_old (${cols});`);
        const api = new SqliteStreamStore(path, { stream: 'api', table: 'api_old' });
        const sys = new SqliteStreamStore(path, { stream: 'sys', table: 'sys_old' });
        try {
            const old = reader({ auth: 'none', engine: ctx.engine, streams: { api, sys }, tenantScope: () => 'tenant-a' });
            const { err } = await captureLines(() => serve(old, async (get) => {
                for (const p of ['/api', '/sys', '/correlate?request_id=req-a']) {
                    const r = await get(p);
                    assert.equal(r.status, 503, p);
                    const tables = { '/api': ['api_old'], '/sys': ['sys_old'] }[p] ?? ['api_old', 'sys_old'];
                    assert.ok(tables.map((t) => new TenantUpgradePendingError(t).message).includes(r.body.detail), r.body.detail);
                }
            }));
            const logged = err.filter((l) => l.includes('reader_tenant_upgrade_pending'));
            assert.equal(logged.length, 3, JSON.stringify(err));
            assert.ok(logged[0].includes('run the tenant upgrade'));
            await serve(reader({ auth: 'none', engine: ctx.engine, streams: { api, sys } }), async (get) => {
                assert.equal((await get('/api')).status, 200);
            });
        } finally {
            await api.close();
            await sys.close();
            rmSync(dir, { recursive: true, force: true });
        }
    });
});

describe('doctor', () => {
    test('a clean chain verifies', async () => {
        const c = await setup();
        await serve(reader({ auth: 'none', engine: c.engine }), async (get) => {
            const r = await get('/audit/doctor');
            assert.equal(r.body.store.kind, 'MemoryAuditStore');
            assert.equal(r.body.store.reachable, true);
            assert.equal(r.body.store.rows, 3);
            assert.deepEqual(
                { verified: r.body.chain.verified, breaks: r.body.chain.breaks, reason: r.body.chain.reason, chain_unavailable: r.body.chain.chain_unavailable },
                { verified: true, breaks: 0, reason: null, chain_unavailable: false });
            assert.match(r.body.chain.last_verified_at, /\.\d{6}Z$/);
            assert.equal(r.body.init.service_id, 'svc');
            assert.equal(r.body.init.node_id, 'n1');
            assert.equal(r.body.init.tenant_id, 'host-tenant');
            assert.equal(r.body.init.failure_strategy, 'raise');
            assert.equal(r.body.init.worker_pid, process.pid);
            assert.equal(r.body.queue, null);
            assert.equal(r.body.redactor.active, true);
        });
    });

    test('a tampered row is reported at its seq', async () => {
        const c = await setup();
        c.store.rows[1].actor = 'mallory';
        await serve(reader({ auth: 'none', engine: c.engine }), async (get) => {
            const r = await get('/audit/doctor');
            assert.equal(r.body.chain.verified, false);
            assert.equal(r.body.chain.breaks, 1);
            assert.equal(r.body.chain.first_break_at, 2);
            assert.match(r.body.chain.reason, /hash/);
        });
    });

    test('no rows means not checked, not clean', async () => {
        const store = new MemoryAuditStore();
        const e = new Engine();
        await captureLines(() => e.init({ serviceId: 'svc', nodeId: 'n1', auditStore: store, auditStoreFailureStrategy: 'raise' }));
        await serve(reader({ auth: 'none', engine: e }), async (get) => {
            const r = await get('/audit/doctor');
            assert.equal(r.body.chain.verified, null);
            assert.equal(r.body.chain.breaks, null);
        });
    });

    test('a failing check is reported with a fixed text and logged by type', async () => {
        const c = await setup();
        c.store.chainTail = () => { throw Object.assign(new Error('host db.internal user fasten'), { name: 'PgError' }); };
        c.store.count = () => { throw Object.assign(new Error('host db.internal'), { name: 'PgError' }); };
        const { err } = await captureLines(() => serve(reader({ auth: 'none', engine: c.engine }), async (get) => {
            const r = await get('/audit/doctor');
            assert.equal(r.body.store.reachable, false);
            assert.equal(r.body.store.last_error, 'store check failed; see the service log');
            assert.equal(r.body.chain.verified, null);
            assert.equal(r.body.chain.error, 'PgError');
            assert.equal(r.body.chain.reason, 'chain check failed; see the service log');
        }));
        assert.ok(!err.join('').includes('db.internal'));
        assert.equal(err.filter((l) => l.includes('doctor_check_failed')).length, 2);
    });

    test('the doctor samples by seq after a clock step back', async () => {
        const c = await setup();
        c.store.insert(auditRow({ timestamp: '2020-01-01T00:00:00.000000Z' }));
        c.store.insert(auditRow());
        await serve(reader({ auth: 'none', engine: c.engine }), async (get) => {
            assert.equal((await get('/audit/doctor')).body.chain.verified, true);
        });
    });

    test('a store that does not seal is never verified', async () => {
        const store = new MemoryAuditStore();
        store.insert(auditRow());
        store.seals = () => false;
        const e = new Engine();
        await captureLines(() => e.init({ serviceId: 'svc', nodeId: 'n1', auditStore: store, auditStoreFailureStrategy: 'raise' }));
        await serve(reader({ auth: 'none', engine: e }), async (get) => {
            const r = await get('/audit/doctor');
            assert.equal(r.body.chain.chain_unavailable, true);
            assert.equal(r.body.chain.verified, false);
            assert.equal(r.body.chain.breaks, null);
        });
    });

    test('queue errors show their type only', async () => {
        class PgError extends Error { name = 'PgError'; }
        const store = { insert() { throw new PgError('duplicate key value (id)=(secret)'); } };
        const e = new Engine();
        await captureLines(async () => {
            e.init({ serviceId: 'svc', nodeId: 'n1', auditStore: store, queueRetryInitialMs: 60_000 });
            e.emit({ code: 'USER_CREATED', target: 'u-1' });
            const deadline = Date.now() + 5000;
            while (!e.queueStats().last_error && Date.now() < deadline) {
                await new Promise((r) => setTimeout(r, 10));
            }
        });
        await serve(reader({ auth: 'none', engine: e }), async (get) => {
            const r = await get('/audit/doctor');
            assert.equal(r.body.queue.last_error, 'PgError');
        });
        await e.resetForTests();
    });
});

// Sends `path` byte for byte (fetch would resolve ".." and "./").
async function serveRaw(handler, fn) {
    const server = http.createServer((req, res) => handler(req, res));
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const { port } = server.address();
    const raw = (path, method = 'GET', headers = {}) => new Promise((resolve, reject) => {
        const req = http.request({ host: '127.0.0.1', port, path, method, headers }, (res) => {
            let text = '';
            res.on('data', (d) => { text += d; });
            res.on('end', () => resolve({ status: res.statusCode, text, headers: res.headers }));
        });
        req.on('error', reject);
        req.end();
    });
    try {
        return await fn(raw);
    } finally {
        await new Promise((r) => server.close(r));
    }
}

const ROUTES = ['/audit', '/audit/doctor', '/correlate?request_id=req-a', '/search?q=x&since=2026-01-01T00:00:00Z', '/sys', '/api', '/topology'];

describe('the reader matches the request path as sent', () => {
    let ctx;
    before(async () => {
        ctx = await setup();
    });

    test('a path with dot segments, empty segments, backslashes or encoded separators is not served', async () => {
        const h = reader({ auth: 'none', engine: ctx.engine, prefix: '/api/v1/logs' });
        await serveRaw(h, async (raw) => {
            assert.equal((await raw('/api/v1/logs/audit')).status, 200);
            assert.equal((await raw('/api/v1/logs/audit?limit=1&x=/../')).status, 200);
            for (const path of [
                '/x/../api/v1/logs/audit', '//evil/api/v1/logs/audit', '/\\x/api/v1/logs/audit',
                '/api/v1/logs/x/../audit', '/api/v1/logs/./audit', '/api/v1/logs//audit',
                '/api/v1/logs/audit/.', '/api/v1/logs/audit/doctor/..', '/api/v1/logs\\audit',
                '/api/v1/logs/%61udit', '/api/v1/logs/%2e%2e/audit', '/api/v1/logs%2faudit',
                '/api/v1/logs/audit%5c', '/api/v1/logs/audit/', '/api/v1/logs', '/api/v1/logs/',
                '/audit',
            ]) {
                const r = await raw(path);
                assert.equal(r.status, 404, path);
                assert.ok(!r.text.includes('"rows"'), path);
            }
        });
    });

    test('without a prefix too, and such a path goes to next', async () => {
        const h = reader({ auth: 'none', engine: ctx.engine });
        await serveRaw(h, async (raw) => {
            for (const path of ['/x/../audit', '//audit', '/%61udit', '/audit\\', '/./audit', '/audit/']) {
                assert.equal((await raw(path)).status, 404, path);
            }
        });
        const seen = [];
        await serveRaw((req, res) => h(req, res, () => { seen.push(req.url); res.end('next'); }), async (raw) => {
            assert.equal((await raw('/x/../audit')).text, 'next');
        });
        assert.deepEqual(seen, ['/x/../audit']);
    });
});

describe('request order and methods', () => {
    let ctx;
    before(async () => {
        ctx = await setup();
    });

    test('authentication comes before the tenant, and the tenant before the parameters', async () => {
        await serve(reader({ auth: { bearer: TOKEN }, engine: ctx.engine }), async (get) => {
            assert.equal((await get('/audit?limit=0')).status, 401);
            assert.equal((await get('/audit?limit=0', AUTH)).status, 422);
        });
        const scoped = reader({
            auth: { bearer: TOKEN }, engine: ctx.engine,
            tenantScope: (req) => req.headers['x-tenant'] ?? null,
        });
        await serve(scoped, async (get) => {
            assert.equal((await get('/audit?limit=0')).status, 401);
            assert.equal((await get('/correlate', AUTH)).status, 401);
            assert.equal((await get('/correlate', AUTH)).body.detail, 'unauthenticated: tenant scope unresolved');
            assert.equal((await get('/correlate', { ...AUTH, 'x-tenant': 'tenant-a' })).status, 422);
        });
    });

    test('every route takes GET only; HEAD is a 405, as in the Python reader', async () => {
        await serveRaw(reader({ auth: { bearer: TOKEN }, engine: ctx.engine }), async (raw) => {
            for (const path of ROUTES) {
                for (const method of ['POST', 'PUT', 'DELETE', 'HEAD', 'PATCH']) {
                    const r = await raw(path, method, AUTH);
                    assert.equal(r.status, 405, `${method} ${path}`);
                    assert.equal(r.headers.allow, 'GET');
                }
            }
        });
    });

    test('a repeated parameter takes its last value, and the scope still wins', async () => {
        const scoped = reader({
            auth: 'none', engine: ctx.engine, streams: { sys: ctx.sys, api: ctx.api },
            tenantScope: () => 'tenant-a',
        });
        await serve(scoped, async (get) => {
            const a = await get('/audit?tenant_id=tenant-b&tenant_id=tenant-a&tenant_id=tenant-b');
            assert.equal(a.body.rows.length, 2);
            assert.ok(a.body.rows.every((r) => r.tenant_id === 'tenant-a'));
            const c = await get('/correlate?request_id=req-a&request_id=req-b');
            assert.equal(c.body.request_id, 'req-b');
            assert.deepEqual(c.body.counts, { audit: 0, api: 0, sys: 0 });
        });
    });

    test('offset and after past 2^53 are 422s', async () => {
        await serve(reader({ auth: 'none', engine: ctx.engine }), async (get) => {
            for (const q of ['offset=9007199254740993', 'after=9007199254740993', 'offset=99999999999999999999']) {
                const r = await get(`/audit?${q}`);
                assert.equal(r.status, 422, q);
                assert.match(r.body.detail, /^(offset|after) must be between /);
            }
            assert.equal((await get('/audit?offset=9007199254740991')).status, 200);
        });
    });
});

// Stores that leave tenantId to the caller.
class UnscopedAuditStore extends MemoryAuditStore {
    query({ tenantId: _t, ...rest } = {}) {
        return super.query(rest);
    }

    search({ tenantId: _t, ...rest }) {
        return super.search(rest);
    }
}

describe('the reader applies the tenant scope to every row it returns', () => {
    test('audit rows from /audit, /correlate and /search, whatever the store returns', async () => {
        const store = new UnscopedAuditStore();
        const e = new Engine();
        await captureLines(() => e.init({ serviceId: 'svc', nodeId: 'n1', auditStore: store, auditStoreFailureStrategy: 'raise', searchEnabled: true }));
        store.insert(auditRow({ request_id: 'req-x', detail: { note: 'needle' } }));
        store.insert(auditRow({ tenant_id: 'tenant-b', request_id: 'req-x', detail: { note: 'needle' } }));
        store.insert(auditRow({ tenant_id: null, request_id: 'req-x', detail: { note: 'needle' } }));
        await serve(reader({ auth: 'none', engine: e, tenantScope: () => 'tenant-a' }), async (get) => {
            const a = await get('/audit');
            assert.deepEqual(a.body.rows.map((r) => r.tenant_id), ['tenant-a']);
            const c = await get('/correlate?request_id=req-x');
            assert.deepEqual(c.body.audit.map((r) => r.tenant_id), ['tenant-a']);
            const s = await get('/search?q=needle&since=2026-01-01T00:00:00Z&streams=audit');
            assert.deepEqual(s.body.matches.map((m) => m.row.tenant_id), ['tenant-a']);
            assert.equal(s.body.counts.audit, 1);
        });
    });

    test('a scoped caller\'s /correlate totals count its own rows, as Python and Go do', async () => {
        const ctx = await setup();
        // fasten's own stores, whose counts the reader trusts under a scope,
        // holding setup()'s stream rows.
        const sys = new SqliteStreamStore(':memory:', { table: 'syslog', stream: 'sys' });
        const api = new SqliteStreamStore(':memory:', { table: 'api_log', stream: 'api' });
        for (const r of (await ctx.sys.query({ limit: 100 })).reverse()) await sys.insert(r);
        for (const r of (await ctx.api.query({ limit: 100 })).reverse()) await api.insert(r);
        const h = reader({ auth: 'none', engine: ctx.engine, streams: { sys, api }, tenantScope: () => 'tenant-a' });
        await serve(h, async (get) => {
            // The audit store is the app's own, so its scoped total is null.
            const all = await get('/correlate?request_id=req-a');
            assert.deepEqual(all.body.totals, { audit: null, api: 1, sys: 1 });
            assert.deepEqual(all.body.truncated, { audit: null, api: false, sys: false });
            // Two sys rows carry req-a, the newest without a tenant: the
            // tenant filter runs before the limit, so a limit of 1 fetches
            // the caller's own row.
            const one = await get('/correlate?request_id=req-a&limit=1');
            assert.equal(one.body.counts.sys, 1);
            assert.equal(one.body.totals.sys, 1);
            assert.equal(one.body.truncated.sys, false);
            assert.equal(one.body.counts.audit, 1);
            // The stream fields are the same for a request id with rows
            // only under another tenant as for one with no rows, at any
            // limit.
            const fields = (b) => ({ counts: b.counts, totals: b.totals, truncated: b.truncated });
            const none = fields((await get('/correlate?request_id=req-none')).body);
            for (const limit of [1, 2, 100]) {
                const other = fields((await get(`/correlate?request_id=req-b&limit=${limit}`)).body);
                assert.deepEqual(other, none, `limit ${limit}`);
            }
        });
        await sys.close();
        await api.close();
    });
});

describe('a scoped doctor reports only the caller\'s data', () => {
    test('no queue, rings, pid, host ids or store kind for a scoped caller', async () => {
        const store = new MemoryAuditStore();
        const e = new Engine();
        await captureLines(() => e.init({ serviceId: 'svc', nodeId: 'n1', tenantId: 'host', auditStore: store }));
        store.insert(auditRow());
        try {
            await serve(reader({ auth: 'none', engine: e, tenantScope: () => 'tenant-a' }), async (get) => {
                const r = (await get('/audit/doctor')).body;
                assert.equal(r.queue, null);
                assert.equal(r.transport, null);
                assert.deepEqual(r.init, { service_id: null, node_id: null, tenant_id: null, failure_strategy: 'queue', worker_pid: null });
                assert.equal(r.store.kind, null);
                assert.equal(r.store.rows, null);
                assert.equal(r.store.reachable, true);
                assert.equal(r.chain.verified, true);
            });
            await serve(reader({ auth: 'none', engine: e }), async (get) => {
                const r = (await get('/audit/doctor')).body;
                assert.equal(r.queue.capacity, 100);
                assert.equal(typeof r.transport.api_ring_depth, 'number');
                assert.equal(r.init.worker_pid, process.pid);
                assert.equal(r.store.kind, 'MemoryAuditStore');
                assert.equal(r.store.degraded, false);
            });
        } finally {
            await e.resetForTests();
        }
    });
});

describe('doctor chain check', () => {
    async function engineOver(store) {
        const e = new Engine();
        await captureLines(() => e.init({ serviceId: 'svc', nodeId: 'n1', auditStore: store, auditStoreFailureStrategy: 'raise' }));
        return e;
    }

    test('only unsealed rows are a break, not verified', async () => {
        const store = new MemoryAuditStore();
        store.rows.push({ ...auditRow(), monotonic_seq: 1, hash: '', prev_hash: '' });
        store.rows.push({ ...auditRow(), monotonic_seq: 2, hash: '', prev_hash: '' });
        await serve(reader({ auth: 'none', engine: await engineOver(store) }), async (get) => {
            const c = (await get('/audit/doctor')).body.chain;
            assert.equal(c.verified, false);
            assert.equal(c.breaks, 1);
            assert.equal(c.sealed_rows, 0);
            assert.match(c.reason, /no sealed row/);
        });
    });

    test('sealed_rows counts the rows checked', async () => {
        const c = await setup();
        await serve(reader({ auth: 'none', engine: c.engine }), async (get) => {
            const chain = (await get('/audit/doctor')).body.chain;
            assert.equal(chain.verified, true);
            assert.equal(chain.sealed_rows, 3);
        });
    });

    test('chainRows serves when there is no chainTail; query() rows are never verified', async () => {
        const store = new MemoryAuditStore();
        store.insert(auditRow());
        store.insert(auditRow());
        store.chainRows = (node) => store.rows.filter((r) => r.source_node_id === node);
        store.chainTail = undefined;
        await serve(reader({ auth: 'none', engine: await engineOver(store) }), async (get) => {
            const chain = (await get('/audit/doctor')).body.chain;
            assert.equal(chain.verified, true);
            assert.equal(chain.sealed_rows, 2);
        });
        store.chainRows = undefined;
        let queried = 0;
        const query = store.query.bind(store);
        store.query = (o) => { queried++; return query(o); };
        await serve(reader({ auth: 'none', engine: await engineOver(store) }), async (get) => {
            const r = (await get('/audit/doctor')).body;
            assert.equal(r.chain.verified, null);
            assert.equal(r.chain.reason, 'the store has no chainTail or chainRows');
            assert.equal(r.store.reachable, true);
        });
        assert.equal(queried, 0);
    });

    test('reachable only after a call succeeds', async () => {
        const store = { insert() {}, query: () => [], seals: () => true };
        await serve(reader({ auth: 'none', engine: await engineOver(store) }), async (get) => {
            assert.equal((await get('/audit/doctor')).body.store.reachable, false);
        });
    });
});

describe('reader options', () => {
    test('a stream left out of streams is the engine\'s; store: null is no audit store', async () => {
        const ctx = await setup();
        ctx.engine.writeApi({ method: 'GET', path: '/from-ring', status: 200 });
        await captureLines(() => ctx.engine.writeApi({ method: 'GET', path: '/from-ring', status: 200 }));
        const h = reader({ auth: 'none', engine: ctx.engine, streams: { sys: ctx.sys }, store: null });
        await serve(h, async (get) => {
            const api = await get('/api');
            assert.equal(api.body.completeness.api, 'ring');
            assert.ok(api.body.rows.some((r) => r.path === '/from-ring'));
            const sys = await get('/sys');
            assert.equal(sys.body.completeness.sys, 'store');
            assert.equal(sys.body.rows.length, 3);
            const a = await get('/audit');
            assert.equal(a.body.error, 'audit store not initialised — call fasten.init() first');
        });
    });

    test('a failed count is logged by type and the total is null', async () => {
        const ctx = await setup();
        ctx.store.count = () => { throw Object.assign(new Error('host db.internal'), { name: 'PgError' }); };
        const { err } = await captureLines(() => serve(reader({ auth: 'none', engine: ctx.engine }), async (get) => {
            const r = await get('/audit');
            assert.equal(r.status, 200);
            assert.equal(r.body.total, null);
        }));
        const line = err.find((l) => l.includes('reader_count_failed'));
        assert.ok(line?.includes('"error_type":"PgError"'));
        assert.ok(!err.join('').includes('db.internal'));
    });

    test('a stream store without noteWriteFailure or degraded still reads as degraded', async () => {
        const store = {
            insert: () => Promise.reject(new Error('down')),
            query: () => [], countMatching: () => 0, search: () => [],
        };
        const e = new Engine();
        await captureLines(async () => {
            e.init({ serviceId: 'svc', nodeId: 'n1', syslogStore: store });
            e.log.info('x', {});
            await e.flush();
        });
        await serve(reader({ auth: 'none', engine: e }), async (get) => {
            assert.equal((await get('/sys')).body.completeness.sys, 'store-degraded');
        });
        await e.resetForTests();
    });
});

after(() => {});

describe('a scoped stream read filters on the tenant_id column', () => {
    test('before its limit, with totals of the caller\'s rows', async () => {
        const { engine } = await setup();
        const sys = new SqliteStreamStore(':memory:', { table: 'syslog', stream: 'sys' });
        const api = new SqliteStreamStore(':memory:', { table: 'api_log', stream: 'api' });
        await sys.insert({ event: 'mine', request_id: 'req-a', tenant_id: 'tenant-a', timestamp: ts(1) });
        await api.insert({ method: 'GET', path: '/a', request_id: 'req-a', tenant_id: 'tenant-a', timestamp: ts(1) });
        for (let i = 0; i < 3; i++) {
            await sys.insert({ event: 'other', request_id: 'req-a', tenant_id: 'tenant-b', timestamp: ts(2) });
            await api.insert({ method: 'GET', path: '/b', request_id: 'req-a', tenant_id: 'tenant-b', timestamp: ts(2) });
        }
        const scoped = reader({ auth: 'none', engine, streams: { sys, api }, tenantScope: () => 'tenant-a' });
        await serve(scoped, async (get) => {
            for (const path of ['/sys?limit=1', '/api?limit=1']) {
                assert.deepEqual((await get(path)).body.rows.map((r) => r.tenant_id), ['tenant-a'], path);
            }
            const c = await get('/correlate?request_id=req-a&limit=1');
            assert.deepEqual([c.body.totals.api, c.body.totals.sys], [1, 1]);
            assert.deepEqual(c.body.api.map((r) => r.tenant_id), ['tenant-a']);
            assert.deepEqual(c.body.sys.map((r) => r.tenant_id), ['tenant-a']);
        });
        await sys.close();
        await api.close();
    });
});

// A stream store of the app's own that ignores tenantId.
class LooseStreamStore extends MemoryStreamStore {
    _match({ tenantId, ...f }) {
        return super._match(f);
    }
}

// `a` sys and api rows of tenant-a, then `b` of tenant-b, all with request
// id shared.
async function pushShared(push, a, b) {
    for (const [tenant, n] of [['tenant-a', a], ['tenant-b', b]]) {
        for (let i = 0; i < n; i++) {
            await push.sys({ event: 'e', request_id: 'shared', tenant_id: tenant });
            await push.api({ method: 'GET', path: '/', request_id: 'shared', tenant_id: tenant });
        }
    }
}

describe('scoped /correlate totals', () => {
    test('from a store of the app\'s own are null', async () => {
        const { engine } = await setup();
        const sys = new LooseStreamStore();
        const api = new LooseStreamStore();
        await pushShared({ sys: (r) => sys.insert(r), api: (r) => api.insert(r) }, 2, 3);
        const scoped = reader({ auth: 'none', engine, streams: { sys, api }, tenantScope: () => 'tenant-a' });
        await serve(scoped, async (get) => {
            for (const [limit, kept] of [[1, 0], [4, 1], [10, 2]]) {
                const c = (await get(`/correlate?request_id=shared&limit=${limit}`)).body;
                assert.deepEqual([c.counts.api, c.counts.sys], [kept, kept], `limit ${limit}`);
                assert.deepEqual([c.totals.api, c.totals.sys, c.truncated.api, c.truncated.sys], [null, null, null, null], `limit ${limit}`);
            }
        });
        await serve(reader({ auth: 'none', engine, streams: { sys, api } }), async (get) => {
            assert.equal((await get('/correlate?request_id=shared&limit=1')).body.totals.api, 5);
        });
    });

    test('from fasten\'s own store with countMatching set on the instance are null', async () => {
        const { engine } = await setup();
        const sys = new SqliteStreamStore(':memory:', { table: 'sys_inst', stream: 'sys' });
        const api = new SqliteStreamStore(':memory:', { table: 'api_inst', stream: 'api' });
        await pushShared({ sys: (r) => sys.insert(r), api: (r) => api.insert(r) }, 1, 1);
        for (const s of [sys, api]) {
            const own = s.countMatching.bind(s);
            s.countMatching = ({ tenantId, ...f } = {}) => own(f);
        }
        const scoped = reader({ auth: 'none', engine, streams: { sys, api }, tenantScope: () => 'tenant-a' });
        await serve(scoped, async (get) => {
            const c = (await get('/correlate?request_id=shared&limit=10')).body;
            assert.deepEqual([c.totals.api, c.totals.sys, c.truncated.api, c.truncated.sys], [null, null, null, null]);
        });
        await sys.close();
        await api.close();
    });

    test('from fasten\'s own stores are exact with a tenant named fasten.no-such-tenant', async () => {
        const { engine } = await setup();
        const sys = new SqliteStreamStore(':memory:', { table: 'sys_exact', stream: 'sys' });
        const api = new SqliteStreamStore(':memory:', { table: 'api_exact', stream: 'api' });
        await sys.insert({ event: 'e', request_id: 'shared', tenant_id: 'fasten.no-such-tenant' });
        await api.insert({ method: 'GET', path: '/', request_id: 'shared', tenant_id: 'fasten.no-such-tenant' });
        await pushShared({ sys: (r) => sys.insert(r), api: (r) => api.insert(r) }, 2, 3);
        const scoped = reader({ auth: 'none', engine, streams: { sys, api }, tenantScope: () => 'tenant-a' });
        await serve(scoped, async (get) => {
            const c = (await get('/correlate?request_id=shared&limit=1')).body;
            assert.deepEqual([c.counts.api, c.counts.sys, c.totals.api, c.totals.sys], [1, 1, 2, 2]);
            assert.deepEqual([c.truncated.api, c.truncated.sys], [true, true]);
        });
        await sys.close();
        await api.close();
    });

    test('from the ring count the caller\'s rows past the limit', async () => {
        const e = new Engine();
        try {
            await captureLines(async () => {
                e.init({ serviceId: 'svc', nodeId: 'n-ring' });
                await pushShared({ sys: (r) => e.pushSyslog(r), api: (r) => e.pushApi(r) }, 2, 3);
            });
            const scoped = reader({ auth: 'none', engine: e, tenantScope: () => 'tenant-a' });
            await serve(scoped, async (get) => {
                const c = (await get('/correlate?request_id=shared&limit=1')).body;
                assert.deepEqual([c.counts.api, c.counts.sys, c.totals.api, c.totals.sys], [1, 1, 2, 2]);
                assert.deepEqual([c.truncated.api, c.truncated.sys], [true, true]);
            });
        } finally {
            await e.resetForTests();
        }
    });
});
