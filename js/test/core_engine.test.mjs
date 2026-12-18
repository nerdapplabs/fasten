// emit(), register(), codes.load() and the log lines go through fasten-core:
// rows built by fasten_row_build, catalogs kept by fasten-core's registry,
// redaction settings, the size cap, the envelope and markers by
// fasten_redact_config and fasten_redact_opts, sentinel ids by
// fasten_mint_id.
import { test, describe, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';

import {
    AuditCatalogError, CATALOG_ERR, ChainError, Engine, _clearCatalog, codes, metaOf, mintSentinel, register,
} from '../src/index.js';
import { _loadedPaths } from '../src/codes_yaml.js';

delete process.env.FASTEN_REDACT_KEYS;
delete process.env.FASTEN_REDACT_REPLACEMENT;
delete process.env.FASTEN_REDACT_NUMBERS;
delete process.env.FASTEN_MAX_DETAIL_BYTES;

const schema = JSON.parse(readFileSync(
    path.join(path.dirname(fileURLToPath(import.meta.url)), '../../spec/row-schema.json'), 'utf8'));

const TYPES = {
    string: (v) => typeof v === 'string',
    integer: (v) => Number.isInteger(v),
    boolean: (v) => typeof v === 'boolean',
    null: (v) => v === null,
    object: (v) => v !== null && typeof v === 'object' && !Array.isArray(v),
};

// The keywords spec/row-schema.json uses for a row's properties.
function schemaErrors(row) {
    const errors = [];
    for (const k of schema.required) if (!(k in row)) errors.push(`${k}: missing`);
    for (const [k, v] of Object.entries(row)) {
        const p = schema.properties[k];
        if (!p) { errors.push(`${k}: not in the schema`); continue; }
        const types = [p.type].flat();
        if (!types.some((t) => TYPES[t](v))) errors.push(`${k}: ${JSON.stringify(v)} is not ${types}`);
        if (p.const !== undefined && v !== p.const) errors.push(`${k}: not ${p.const}`);
        if (p.enum && !p.enum.includes(v)) errors.push(`${k}: ${v} not in ${p.enum}`);
        if (p.pattern && !new RegExp(p.pattern).test(v)) errors.push(`${k}: ${v} !~ ${p.pattern}`);
        if (p.minLength && v.length < p.minLength) errors.push(`${k}: too short`);
        if (p.minimum !== undefined && typeof v === 'number' && v < p.minimum) errors.push(`${k}: below ${p.minimum}`);
        if (p.format === 'date-time' && typeof v === 'string' && Number.isNaN(Date.parse(v))) errors.push(`${k}: not a date-time`);
    }
    return errors;
}

const CODES = {
    CORE_SEEN: { domain: 'core', category: 'c', action: 'see', severity: 'info', description: 'd', emitter: 't' },
    CORE_PII: {
        domain: 'core', category: 'c', action: 'see', severity: 'info', description: 'd', emitter: 't',
        piiInDetail: true, retentionClass: 'short', detailPassthroughKeys: ['region'],
    },
};

function engine() {
    const lines = [];
    const e = new Engine();
    e.init({ serviceId: 'svc', nodeId: 'node', output: (l) => lines.push(l) });
    return { e, lines, audit: () => lines.map((l) => JSON.parse(l)).filter((l) => l.shape === 'audit') };
}

function nested(depth) {
    let v = 1;
    for (let i = 0; i < depth; i++) v = [v];
    return v;
}

describe('core engine', () => {
    beforeEach(() => {
        register('core', CODES);
    });
    afterEach(() => {
        _clearCatalog();
        delete process.env.FASTEN_MAX_DETAIL_BYTES;
    });

    test('an emitted row and its stdout line match spec/row-schema.json', () => {
        const { e, audit } = engine();
        const row = e.emit({ code: 'CORE_SEEN', target: 'u-1', detail: { n: 1 } });
        assert.deepEqual(schemaErrors(row), []);
        const [line] = audit();
        assert.deepEqual(schemaErrors(line), []);
        const { shape, ...rest } = line;
        assert.deepEqual(rest, row);
        assert.equal(row.prev_hash, '');
        assert.equal(row.hash, '');
        assert.equal(row.shipped_at, null);
        assert.equal(row.pii_in_detail, false);
        assert.equal('canonical_form_id' in row, false);
        assert.match(row.request_id, /^[0-9a-f]{12}$/);
    });

    test('timestamps carry microseconds from fasten-core', () => {
        const { e } = engine();
        const stamps = Array.from({ length: 10 }, () => e.emit({ code: 'CORE_SEEN', target: 'u' }).timestamp);
        for (const t of stamps) assert.match(t, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$/);
        assert.ok(stamps.some((t) => !t.endsWith('000Z')), stamps.join(' '));
    });

    test('detail keys are sorted and number tokens kept', () => {
        const { e, lines } = engine();
        const row = e.emit({ code: 'CORE_SEEN', target: 'u', detail: { b: 1, a: 2n ** 70n, c: { z: 1, y: 2 } } });
        assert.deepEqual(Object.keys(row.detail), ['a', 'b', 'c']);
        assert.equal(row.detail.a, 2n ** 70n);
        assert.ok(lines[0].endsWith('"detail":{"a":1180591620717411303424,"b":1,"c":{"y":2,"z":1}}}'), lines[0]);
    });

    test('a null detail is stored as {}', () => {
        const { e } = engine();
        assert.deepEqual(e.emit({ code: 'CORE_SEEN', target: 'u', detail: null }).detail, {});
    });

    test('a detail that is not an object is refused, whatever its value', () => {
        const { e, lines } = engine();
        for (const detail of [[], [1], 0, false, '', 'x', 5, () => 1]) {
            assert.throws(() => e.emit({ code: 'CORE_SEEN', target: 'u', detail }),
                (err) => err instanceof ChainError && /^emit: detail must be a JSON object/.test(err.message),
                String(detail));
        }
        assert.equal(lines.length, 0);
    });

    test('a severity outside the spec fails emit with ChainError, not a register message', () => {
        const { e } = engine();
        assert.throws(() => e.emit({ code: 'CORE_SEEN', target: 'u', severity: 'loud' }), (err) =>
            err instanceof ChainError && /^emit: code "CORE_SEEN": severity="loud"/.test(err.message)
            && !err.message.includes('register'));
        assert.equal(e.emit({ code: 'CORE_SEEN', target: 'u', severity: 'critical' }).severity, 'critical');
    });

    test('a row field fasten-core cannot take is named in the ChainError', () => {
        const { e, lines } = engine();
        for (const [input, field] of [[{ target: 'doc/\ud83d' }, 'target'], [{ actor: 'a\udc00' }, 'actor'], [{ actorKind: '\ud800' }, 'actor_kind']]) {
            assert.throws(() => e.emit({ code: 'CORE_SEEN', target: 'u', ...input }),
                (err) => err instanceof ChainError && err.message === `emit: row field "${field}": has an unpaired surrogate`, field);
        }
        const node = new Engine();
        node.init({ serviceId: 'svc', nodeId: 'n\udfff', output: (l) => lines.push(l) });
        assert.throws(() => node.emit({ code: 'CORE_SEEN', target: 'u' }),
            (err) => err instanceof ChainError && err.message === 'emit: row field "source_node_id": has an unpaired surrogate');
        const tenant = new Engine();
        tenant.init({ serviceId: 'svc', nodeId: 'n', tenantId: 7, output: (l) => lines.push(l) });
        assert.throws(() => tenant.emit({ code: 'CORE_SEEN', target: 'u' }),
            (err) => err instanceof ChainError && err.message === 'emit: row field "tenant_id": not a string');
        assert.equal(lines.filter((l) => l.includes('"shape":"audit"')).length, 0);
    });

    test('an empty method stores sdk', () => {
        const { e } = engine();
        assert.equal(e.emit({ code: 'CORE_SEEN', target: 'u', method: '' }).method, 'sdk');
        assert.equal(e.emit({ code: 'CORE_SEEN', target: 'u', method: 'cli' }).method, 'cli');
    });

    test('the cap marker counts the compact UTF-8 JSON, for plain and pii codes', () => {
        process.env.FASTEN_MAX_DETAIL_BYTES = '50';
        const { e } = engine();
        const detail = { note: 'é'.repeat(30) };
        const size = Buffer.byteLength(JSON.stringify(detail));
        const marker = {
            _truncated: true, _truncated_bytes: size, _max_detail_bytes: 50,
            _summary: `<truncated ${size} bytes; cap 50>`,
        };
        assert.deepEqual(e.emit({ code: 'CORE_SEEN', target: 'u', detail }).detail, marker);
        const kept = { region: 'é'.repeat(30) };
        const keptSize = Buffer.byteLength(JSON.stringify(kept));
        assert.deepEqual(e.emit({ code: 'CORE_PII', target: 'u', detail: { ...kept, email: 'a@b.c' } }).detail, {
            _truncated: true, _truncated_bytes: keptSize, _max_detail_bytes: 50,
            _summary: `<truncated ${keptSize} bytes; cap 50>`, _redacted: '***', _pii_in_detail: true,
        });
    });

    test('FASTEN_MAX_DETAIL_BYTES out of range keeps the default cap and never fails an emit', () => {
        const detail = { note: 'x'.repeat(70_000) };
        for (const v of ['18446744073709551616', '99999999999999999999999', '-5', '0', '1e3', 'junk']) {
            process.env.FASTEN_MAX_DETAIL_BYTES = v;
            const { e } = engine();
            assert.equal(e.emit({ code: 'CORE_SEEN', target: 'u', detail }).detail._max_detail_bytes, 65536, v);
            e.log.info('big', { blob: 'x'.repeat(70_000) });
        }
        process.env.FASTEN_MAX_DETAIL_BYTES = '18446744073709551615';
        const { e } = engine();
        assert.equal(e.emit({ code: 'CORE_SEEN', target: 'u', detail }).detail.note.length, 70_000);
    });

    test('a detail nested past 127 levels is the unredactable marker, and the row is built', () => {
        const { e } = engine();
        assert.deepEqual(e.emit({ code: 'CORE_SEEN', target: 'u', detail: { v: nested(126) } }).detail, { v: nested(126) });
        assert.deepEqual(e.emit({ code: 'CORE_SEEN', target: 'u', detail: { v: nested(127) } }).detail,
            { _redact_failed: true, _summary: '<unredactable>' });
    });

    test('a detail JSON cannot write is the unredactable marker through emit', () => {
        const { e, audit } = engine();
        const cyclic = { a: 1 };
        cyclic.self = cyclic;
        const row = e.emit({ code: 'CORE_SEEN', target: 'u', detail: cyclic });
        assert.deepEqual(row.detail, { _redact_failed: true, _summary: '<unredactable>' });
        assert.deepEqual(audit()[0].detail, row.detail);
        // A pii code keeps only its passthrough keys, so a cycle elsewhere is dropped.
        const pii = e.emit({ code: 'CORE_PII', target: 'u', detail: { region: 'eu', other: cyclic } });
        assert.deepEqual(pii.detail, { region: 'eu', _redacted: '***', _pii_in_detail: true });
    });

    test('a log field JSON cannot write is the unredactable marker, and the line is kept', () => {
        const { e, lines } = engine();
        const cyclic = {};
        cyclic.self = cyclic;
        e.log.info('loop', { cyclic, token: 'secret', n: 1 });
        const line = JSON.parse(lines.at(-1));
        assert.equal(line.shape, 'sys');
        assert.equal(line.event, 'loop');
        assert.equal(line.level, 'info');
        assert.deepEqual(line.cyclic, { _redact_failed: true, _summary: '<unredactable>' });
        assert.equal(line.token, '***');
        assert.equal(line.n, 1);
    });

    test('sentinel ids come from fasten-core', () => {
        assert.match(mintSentinel('bg', 'api'), /^bg-api-[0-9a-f]{12}$/);
        assert.match(mintSentinel('orphan'), /^orphan-svc-[0-9a-f]{12}$/);
        assert.throws(() => mintSentinel('event'));
    });
});

describe('core catalog checks', () => {
    const base = { domain: 'cat', category: 'c', action: 'a', description: 'd', emitter: 't' };
    afterEach(() => {
        _clearCatalog();
    });

    test('a severity or retention class outside the spec is refused with the batch', () => {
        for (const bad of [{ severity: 'loud' }, { severity: 'info', retentionClass: 'forever' }]) {
            assert.throws(
                () => register('cat', { CAT_OK: { ...base, severity: 'info' }, CAT_BAD: { ...base, ...bad } }),
                (err) => err instanceof AuditCatalogError && err.code === CATALOG_ERR.BAD_JSON
                    && /^register: code "CAT_BAD": (severity|retention_class)=/.test(err.message),
                JSON.stringify(bad));
            assert.equal(metaOf('CAT_OK'), undefined);
        }
        register('cat', { CAT_OK: { ...base, severity: 'info' }, CAT_BAD: { ...base, severity: 'warn' } });
        assert.equal(metaOf('CAT_BAD').severity, 'warn');
    });

    test('a field of the wrong type names the code and field', () => {
        for (const [field, value] of [['severity', 5], ['category', 5], ['detailPassthroughKeys', ['a', 1]], ['emitter', {}]]) {
            assert.throws(() => register('cat', { CAT_TYPED: { ...base, severity: 'info', [field]: value } }),
                (err) => err instanceof AuditCatalogError && err.code === CATALOG_ERR.BAD_JSON
                    && err.message.startsWith('register: code "CAT_TYPED": '), field);
        }
        assert.equal(metaOf('CAT_TYPED'), undefined);
    });

    test('fasten-core codes keep their numeric code on AuditCatalogError', () => {
        const cases = [
            [{ cat_lower: { ...base, severity: 'info' } }, CATALOG_ERR.INVALID_KEY],
            [{ CAT_ID: { ...base, severity: 'info', id: 'CAT_OTHER' } }, CATALOG_ERR.ID_MISMATCH],
            [{ CAT_DOM: { ...base, severity: 'info', domain: 'elsewhere' } }, CATALOG_ERR.DOMAIN_MISMATCH],
        ];
        for (const [batch, code] of cases) {
            assert.throws(() => register('cat', batch), (err) => err instanceof AuditCatalogError && err.code === code);
        }
    });

    test('a catalog file with a bad severity carries fasten-core message and registers nothing', async () => {
        const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'fasten-core-yaml-'));
        const p = path.join(dir, 'bad.yaml');
        await fs.writeFile(p, 'domain: cat\ncodes:\n  CAT_Y1:\n    severity: info\n  CAT_Y2:\n    retention_class: forever\n');
        try {
            await assert.rejects(codes.load(p), (err) => err instanceof AuditCatalogError
                && err.message === `fasten: ${p}: register: code "CAT_Y2": retention_class="forever" is not one of {short,medium,long}`);
            assert.equal(metaOf('CAT_Y1'), undefined);
        } finally {
            _loadedPaths.length = 0;
            await fs.rm(dir, { recursive: true });
        }
    });
});

// The addon, and so fasten-core's registry, is one per process; each isolate
// keeps its own catalog, so a code one thread registers never refuses another.
const REGISTER_IN_WORKER = `
import { parentPort, workerData } from 'node:worker_threads';
const { register, metaOf } = await import(workerData.index);
register('iso', { ISO_SHARED: { domain: 'iso', category: 'c', action: 'a', severity: workerData.severity, description: 'd', emitter: 't' } });
parentPort.postMessage(metaOf('ISO_SHARED').severity);
`;

test('each worker thread keeps its own catalog', async () => {
    const index = new URL('../src/index.js', import.meta.url).href;
    const inWorker = (severity) => new Promise((resolve, reject) => {
        const w = new Worker(REGISTER_IN_WORKER, { eval: true, workerData: { index, severity } });
        w.once('message', resolve);
        w.once('error', reject);
    });
    assert.equal(await inWorker('warn'), 'warn');
    assert.equal(await inWorker('error'), 'error');
    try {
        register('iso', { ISO_SHARED: { domain: 'iso', category: 'c', action: 'a', severity: 'info', description: 'd', emitter: 't' } });
        assert.equal(metaOf('ISO_SHARED').severity, 'info');
    } finally {
        _clearCatalog();
    }
});

// A worker's process.env is its own copy, which fasten-core's reads of the
// process environment never see.
const LOG_IN_WORKER = `
import { parentPort, workerData } from 'node:worker_threads';
if (workerData.set) Object.assign(process.env, workerData.set);
const { Engine } = await import(workerData.index);
const lines = [];
const e = new Engine();
e.init({ serviceId: 's', nodeId: 'n', output: (l) => lines.push(l) });
e.log.info('evt', { plainfield: 'kept-or-not', other: 'x' });
parentPort.postMessage(JSON.parse(lines.at(-1)));
`;

test('a worker\'s own redaction settings in its process.env apply to its lines', async () => {
    const index = new URL('../src/index.js', import.meta.url).href;
    const inWorker = (opts, set) => new Promise((resolve, reject) => {
        const w = new Worker(LOG_IN_WORKER, { eval: true, workerData: { index, set }, ...opts });
        w.once('message', resolve);
        w.once('error', reject);
    });
    const settings = { FASTEN_REDACT_KEYS: 'plainfield', FASTEN_REDACT_REPLACEMENT: '[gone]' };
    const fromOption = await inWorker({ env: { ...process.env, ...settings } });
    assert.equal(fromOption.plainfield, '[gone]');
    assert.equal(fromOption.other, 'x');
    const setInWorker = await inWorker({}, settings);
    assert.equal(setInWorker.plainfield, '[gone]');
});
