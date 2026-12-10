/**
 * spec/store-conformance.json on the JS stores: what every audit store
 * does. Every case must pass.
 *
 * The Postgres run needs FASTEN_TEST_POSTGRES_DSN.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SqliteStore } from '../src/store/sqlite.js';
import { PostgresStore } from '../src/store/postgres.js';
import { verifyChain } from '../src/chain.js';
import { AuditRowRejectedError } from '../src/audit_queue.js';

const SPEC = JSON.parse(readFileSync(new URL('../../spec/store-conformance.json', import.meta.url), 'utf8'));

// The corpus' 0 is no limit, as in fasten-core.
const NO_LIMIT = 1_000_000;

const CAMEL = { request_id: 'requestId', source_node_id: 'sourceNodeId', tenant_id: 'tenantId', after_seq: 'afterSeq' };

function filter(f, { paging = true } = {}) {
    const out = {};
    for (const [k, v] of Object.entries(f)) {
        if (!paging && ['limit', 'offset', 'after_seq'].includes(k)) continue;
        out[CAMEL[k] ?? k] = v;
    }
    if (paging) out.limit = out.limit || NO_LIMIT;
    return out;
}

function makeRow(over) {
    const r = { ...SPEC.row_defaults, ...over };
    r.origin_id ??= r.id;
    return r;
}

const ids = (rows) => rows.map((r) => r.id);

async function step(store, s, hashes) {
    const want = s.expect;
    switch (s.op) {
    case 'insert': {
        const r = makeRow(s.row);
        let stored;
        try {
            stored = await store.insert(r);
        } catch (err) {
            assert.equal(want, 'rejected', `refused: ${err.message}`);
            assert.ok(err instanceof AuditRowRejectedError, `refused, but not as a row that cannot be stored: ${err.message}`);
            return;
        }
        assert.notEqual(want, 'rejected', 'stored, expected a refusal');
        const w = want ?? {};
        if ('monotonic_seq' in w) assert.equal(stored.monotonic_seq, w.monotonic_seq);
        if ('prev_hash' in w) assert.equal(stored.prev_hash, w.prev_hash);
        if ('prev_is' in w) assert.equal(stored.prev_hash, hashes.get(w.prev_is));
        if ('sealed' in w) assert.equal(Boolean(stored.hash), w.sealed);
        hashes.set(r.id, stored.hash);
        return;
    }
    case 'query':
        assert.deepEqual(ids(await store.query(filter(s.filter))), want.ids);
        return;
    case 'count':
        assert.equal(await store.count(filter(s.filter, { paging: false })), want.count);
        return;
    case 'search':
        assert.deepEqual(ids(await store.search({
            q: s.q, since: s.since, until: s.until ?? null, limit: s.limit || NO_LIMIT, tenantId: s.tenant_id ?? null,
        })), want.ids);
        return;
    case 'sources': {
        const keys = ['source_node_id', 'service_id', 'tenant_id', 'rows', 'first_seen', 'last_seen'];
        const got = (await store.sources()).map((x) => Object.fromEntries(keys.map((k) => [k, x[k]])));
        assert.deepEqual(got, want.sources);
        return;
    }
    case 'chain_tail':
        assert.deepEqual(ids(await store.chainTail(s.node, s.limit)), want.ids);
        return;
    case 'list_unshipped':
        assert.deepEqual(ids(await store.listUnshipped(s.limit)), want.ids);
        return;
    case 'mark_shipped':
        await store.markShipped(s.ids);
        return;
    case 'purge':
        assert.equal(await store.purge({ before: s.before, respectUnshipped: s.respect_unshipped }), want.deleted);
        return;
    case 'redaction_candidates': {
        const found = await store.listRedactionCandidates({ before: s.before, codes: s.codes });
        assert.deepEqual({ ids: ids(found.candidates), skipped: found.skipped }, want);
        return;
    }
    case 'redact':
        await store.redactRows({ ids: s.ids });
        return;
    case 'detail': {
        const r = (await store.query({ limit: NO_LIMIT })).find((x) => x.id === s.id);
        assert.ok(r, `no row ${s.id}`);
        assert.deepEqual(r.detail, want.detail);
        return;
    }
    case 'verify': {
        const rows = await store.chainRows(s.node);
        const v = verifyChain(rows);
        const sealed = rows.filter((r) => r.hash).length;
        assert.deepEqual({ ok: v.ok, total: v.total_rows ?? v.totalRows, sealed }, want, v.reason);
        return;
    }
    default:
        throw new Error(`unknown op ${s.op}`);
    }
}

async function run(open) {
    const failures = [];
    for (const c of SPEC.cases) {
        const store = await open(`conform_${randomUUID().replace(/-/g, '').slice(0, 10)}`);
        const hashes = new Map();
        try {
            for (const [i, s] of c.steps.entries()) {
                try {
                    await step(store, s, hashes);
                } catch (e) {
                    failures.push(`${c.name}: step ${i} (${s.op}): ${e.message}`);
                }
            }
        } finally {
            await store.close();
        }
    }
    assert.deepEqual(failures, []);
}

test('the SQLite store conforms', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'fasten-conform-'));
    try {
        await run(async (t) => new SqliteStore(join(dir, `${t}.db`), { table: t }));
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

const DSN = process.env.FASTEN_TEST_POSTGRES_DSN;

test('Postgres is configured when it is required', () => {
    assert.ok(DSN || process.env.FASTEN_REQUIRE_POSTGRES !== '1',
        'FASTEN_REQUIRE_POSTGRES=1 but FASTEN_TEST_POSTGRES_DSN is not set');
});

test('the Postgres store conforms', { skip: !DSN && 'set FASTEN_TEST_POSTGRES_DSN' }, async () => {
    await run(async (t) => new PostgresStore(DSN, { table: t }));
});
