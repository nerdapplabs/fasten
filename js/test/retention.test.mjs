import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Engine, parseDuration, piiCodes, register } from '../src/index.js';

test('parseDuration accepts s/m/h/d', () => {
    assert.equal(parseDuration('30d'), 30 * 86_400_000);
    assert.equal(parseDuration('24h'), 86_400_000);
    assert.equal(parseDuration(' 90M '), 90 * 60_000);
    assert.equal(parseDuration('3600s'), 3_600_000);
});

test('parseDuration rejects malformed input', () => {
    for (const bad of ['', 'd', '30', '30w', '0d', '-1d', '1.5h', '1d2h', 'abcd', null, 30]) {
        assert.throws(() => parseDuration(bad), Error, String(bad));
    }
});

test('piiCodes lists piiInDetail and SHORT codes', () => {
    register('ret', {
        RET_PII: { domain: 'ret', action: 'x', piiInDetail: true },
        RET_SHORT: { domain: 'ret', action: 'x', retentionClass: 'short' },
        RET_LONG: { domain: 'ret', action: 'x', retentionClass: 'long' },
    });
    const codes = piiCodes();
    assert.ok(codes.includes('RET_PII'));
    assert.ok(codes.includes('RET_SHORT'));
    assert.ok(!codes.includes('RET_LONG'));
});

test('init rejects retentionPii with a store that cannot redact', () => {
    const e = new Engine();
    assert.throws(() => e.init({
        serviceId: 's', nodeId: 'n', retentionPii: '30d', auditStore: { insert() {} },
    }), /retentionPii/);
    assert.throws(() => e.init({ serviceId: 's', nodeId: 'n', retentionPii: '30x' }), /unit/);
    e.resetForTests();
});

test('redactExpired refuses a store without the redaction methods', async () => {
    const e = new Engine();
    e.init({ serviceId: 's', nodeId: 'n', auditStore: { insert() {} } });
    await assert.rejects(e.redactExpired({ before: new Date() }), /listRedactionCandidates/);
    e.resetForTests();
});

test('listRedactionCandidates canonicalises a string cutoff', async () => {
    const { SqliteStore } = await import('../src/store/sqlite.js');
    const store = new SqliteStore(':memory:');
    const row = (id, timestamp) => ({
        id, origin_id: id, wire_version: '1', monotonic_seq: 0, timestamp, code: 'X', action: 'a',
        severity: 'info', service_id: 's', source_node_id: 'n', actor: 'u', actor_kind: 'user',
        target: 't', category: 'c', domain: 'd', method: 'sdk', request_id: 'r',
        detail: { email: 'a@example.com' }, pii_in_detail: false,
    });
    // 18:00Z is before the cutoff, 20:00Z after it, though both sort before
    // the cutoff's text.
    await store.insert(row('before', '2026-09-30T18:00:00.000000Z'));
    await store.insert(row('after', '2026-09-30T20:00:00.000000Z'));
    const found = await store.listRedactionCandidates({ before: '2026-10-01T00:00:00+05:30', codes: ['X'] });
    assert.deepEqual(found.candidates.map((c) => c.id), ['before']);
    await assert.rejects(store.listRedactionCandidates({ before: 'not a date', codes: ['X'] }));
    await store.close();
});

test('a re-init during a redaction pass does not redact the same row twice', async () => {
    const records = [];
    let listed = 0;
    let started;
    const firstList = new Promise((r) => { started = r; });
    const store = {
        insert: async (row) => { if (row.code === 'AUDIT_ROW_REDACTED') records.push(row.target); },
        listRedactionCandidates: async () => {
            listed++;
            started();
            await new Promise((r) => setTimeout(r, 50));
            return records.length ? { candidates: [], skipped: 0 }
                : { candidates: [{ id: 'evt-1', monotonicSeq: 1 }], skipped: 0 };
        },
        redactRows: async ({ ids }) => ids,
    };
    const e = new Engine();
    const opts = { serviceId: 's', nodeId: 'n', auditStore: store, retentionPii: '30d',
        auditStoreFailureStrategy: 'raise' };
    e.init(opts);
    await firstList;
    e.init(opts);
    await new Promise((r) => setTimeout(r, 200));
    e.resetForTests();
    assert.equal(listed, 2);
    assert.deepEqual(records, ['evt-1']);
});

test('a re-init during a redaction pass runs the new config once the pass ends', async () => {
    const cutoffs = [];
    let started;
    const firstList = new Promise((r) => { started = r; });
    const store = {
        insert: async () => {},
        listRedactionCandidates: async ({ before }) => {
            cutoffs.push(before.getTime());
            started();
            await new Promise((r) => setTimeout(r, 50));
            return { candidates: [], skipped: 0 };
        },
        redactRows: async ({ ids }) => ids,
    };
    const e = new Engine();
    const opts = { serviceId: 's', nodeId: 'n', auditStore: store, auditStoreFailureStrategy: 'raise' };
    e.init({ ...opts, retentionPii: '30d' });
    await firstList;
    e.init({ ...opts, retentionPii: '1d' });
    await new Promise((r) => setImmediate(r));
    e.init({ ...opts, retentionPii: '2d' });
    await new Promise((r) => setTimeout(r, 200));
    e.resetForTests();
    assert.equal(cutoffs.length, 2);
    const ageDays = (Date.now() - cutoffs[1]) / 86_400_000;
    assert.ok(ageDays > 1.9 && ageDays < 2.1, String(ageDays));
});
