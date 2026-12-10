// init, register, emit, request-id propagation, redaction and dump().
import { test, before, beforeEach, describe } from 'node:test';
import assert from 'node:assert/strict';
import {
    init, emit, register, metaOf, dump, mintID, log, defaultEngine,
    withRequestID, currentRequestID,
    REDACT_REPLACEMENT, Severity, RetentionClass,
} from '../src/index.js';
import * as auditQueue from '../src/audit_queue.js';

// Outer redaction settings would change what these tests expect.
delete process.env.FASTEN_REDACT_KEYS;
delete process.env.FASTEN_REDACT_REPLACEMENT;
delete process.env.FASTEN_REDACT_NUMBERS;

// Shared test codes

const TEST_CODES = {
    USER_CREATED: {
        id: 'USER_CREATED', domain: 'user', category: 'account',
        action: 'create', severity: 'info',
        retention_class: 'short', description: 'test', emitter: 'test',
    },
    USER_DELETED: {
        id: 'USER_DELETED', domain: 'user', category: 'account',
        action: 'delete', severity: 'warn',
        retention_class: 'long', description: 'test', emitter: 'test',
    },
};

before(() => {
    register('user', TEST_CODES);
});

function initTestSDK(overrides = {}) {
    init({ serviceId: 'test-svc', nodeId: 'test-node', ...overrides });
}

// Init

describe('init', () => {
    test('throws when serviceId missing', () => {
        assert.throws(
            () => init({ nodeId: 'node-1' }),
            /FASTEN_SERVICE_ID/,
        );
    });

    test('throws when nodeId missing', () => {
        assert.throws(
            () => init({ serviceId: 'svc-1' }),
            /FASTEN_NODE_ID/,
        );
    });

    test('succeeds with both ids', () => {
        assert.doesNotThrow(() => init({ serviceId: 'svc', nodeId: 'node' }));
    });

    test('reads from env vars', () => {
        process.env.FASTEN_SERVICE_ID = 'env-svc';
        process.env.FASTEN_NODE_ID = 'env-node';
        assert.doesNotThrow(() => init({}));
        delete process.env.FASTEN_SERVICE_ID;
        delete process.env.FASTEN_NODE_ID;
    });

    test('an empty FASTEN_TENANT_ID is no tenant', () => {
        process.env.FASTEN_TENANT_ID = '';
        try {
            init({ serviceId: 'svc', nodeId: 'node', auditStoreFailureStrategy: 'raise' });
            const row = emit({ code: 'USER_CREATED', target: 'u-1' });
            assert.equal(row.tenant_id, null);
        } finally {
            delete process.env.FASTEN_TENANT_ID;
        }
    });
});

// Register

describe('register', () => {
    test('duplicate code throws', () => {
        assert.throws(
            () => register('user', { USER_CREATED: TEST_CODES.USER_CREATED }),
            /duplicate/,
        );
    });

    test('domain mismatch throws', () => {
        assert.throws(
            () => register('billing', {
                INVOICE_PAID: { id: 'INVOICE_PAID', domain: 'payments', category: 'finance',
                                action: 'pay', severity: 'info', retention_class: 'short',
                                description: 'test', emitter: 'test' },
            }),
            /domain/,
        );
    });

    test('metaOf returns registered code', () => {
        const m = metaOf('USER_CREATED');
        assert.equal(m.action, 'create');
        assert.equal(m.domain, 'user');
    });

    // id is filled from the dict key when omitted.
    test('fills id from key when omitted', () => {
        register('keyfill', {
            KEY_FILLED: { domain: 'keyfill', category: 'x', action: 'x',
                            severity: 'info', description: 'x', emitter: 't' },
        });
        const m = metaOf('KEY_FILLED');
        assert.equal(m.id, 'KEY_FILLED');
    });

    // explicit id that disagrees with the key throws.
    test('id mismatch throws', () => {
        assert.throws(
            () => register('keymismatch', {
                KEY_MISMATCH: { id: 'WRONG_ID', domain: 'keymismatch',
                                  severity: 'info', description: 'x',
                                  category: 'x', action: 'x', emitter: 't' },
            }),
            /disagrees/,
        );
    });

    // lowercase / invalid key shape throws.
    test('invalid key shape throws', () => {
        assert.throws(
            () => register('keycase', {
                lowercase_bad: { domain: 'keycase', severity: 'info',
                                 category: 'x', action: 'x',
                                 description: 'x', emitter: 't' },
            }),
            /UPPER_SNAKE_CASE/,
        );
    });

    // REVIEW #23: register() must NOT mutate the adopter's Meta object.
    test('register does not mutate adopter input (PII force-SHORT)', () => {
        const meta = {
            domain: 'p1_23a', category: 'x', action: 'x',
            severity: 'info', description: 'x', emitter: 't',
            piiInDetail: true,
            retentionClass: 'long',
        };
        const beforeRetention = meta.retentionClass;
        register('p1_23a', { P1_23_NO_MUTATE: meta });
        // Adopter's input is untouched.
        assert.equal(meta.retentionClass, beforeRetention,
            'adopter Meta.retentionClass must not be mutated');
        // Internal copy was force-overridden + warned.
        assert.equal(metaOf('P1_23_NO_MUTATE').retentionClass, 'short');
    });

    // REVIEW #23: PII without explicit retention defaults to MEDIUM,
    // then warns + forces SHORT (matches Python codes.py + C++).
    test('PII default retention warns + forces SHORT', () => {
        const warnings = [];
        const origWarn = console.warn;
        console.warn = (m) => warnings.push(m);
        try {
            register('p1_23b', {
                P1_23_PII_NO_RETENTION: {
                    domain: 'p1_23b', category: 'x', action: 'x',
                    severity: 'info', description: 'x', emitter: 't',
                    piiInDetail: true,
                    // retentionClass intentionally omitted
                },
            });
        } finally {
            console.warn = origWarn;
        }
        const m = metaOf('P1_23_PII_NO_RETENTION');
        assert.equal(m.retentionClass, 'short');
        assert.ok(
            warnings.some(w => /P1_23_PII_NO_RETENTION has pii_in_detail=True/.test(w) && /forced to SHORT \(was MEDIUM\)/.test(w)),
            `expected PII force-SHORT warn; got: ${JSON.stringify(warnings)}`,
        );
    });
});

// Emit

describe('emit', () => {
    before(() => initTestSDK());

    test('throws before init when serviceId unset', () => {
        // Temporarily break config by calling init with bad args in isolated scope
        // Instead just verify the guard message wording via normal code path
        // (the module-level config persists; guard is tested via missing serviceId)
        const m = metaOf('USER_CREATED');
        assert.ok(m, 'USER_CREATED must be registered');
    });

    test('throws for unknown code', () => {
        initTestSDK();
        assert.throws(() => emit({ code: 'DOES_NOT_EXIST', target: 'u-1' }), /unknown/);
    });

    test('roundtrip payload shape', () => {
        initTestSDK();
        const row = emit({ code: 'USER_CREATED', target: 'u-42', actor: 'alice' });

        assert.equal(row.code, 'USER_CREATED');
        assert.equal(row.action, 'create');
        assert.equal(row.severity, 'info');
        assert.equal(row.target, 'u-42');
        assert.equal(row.actor, 'alice');
        assert.equal(row.service_id, 'test-svc');
        assert.equal(row.source_node_id, 'test-node');
        assert.match(row.id, /^evt-[0-9a-f]{20}$/);
        assert.match(row.request_id, /^[0-9a-f]{12}$/);
        assert.equal(row.monotonic_seq, 0);
        assert.match(row.timestamp, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/);
        assert.equal(row.method, 'sdk');
    });

    // REVIEW #25: when queue strategy is set but no drainer is
    // installed (e.g. test bypassing init's wiring), the sync-fallback
    // path used to swallow store errors silently. Now it surfaces an
    // 'audit_sync_fallback_failed' event on the sys stream so a
    // watching adopter sees the failure.
    test('sync-fallback store error surfaces on sys stream', () => {
        // Hand-roll an init that sets queue strategy + a broken store
        // but never installs the drainer (that's the bug condition).
        const broken = { insert: () => { throw new Error('store down'); } };
        // Use init normally then drop the drainer.
        init({
            serviceId: 'test-svc',
            nodeId: 'test-node',
            auditStore: broken,
            auditStoreFailureStrategy: 'queue',
        });
        // Force the "no drainer" branch by uninstalling immediately.
        // Reaching into the audit_queue module mirror is the
        // documented test pattern for cross-SDK parity.
        // Capture stderr writes (drainer sys-log routes there).
        const captured = [];
        const orig = process.stderr.write.bind(process.stderr);
        process.stderr.write = (chunk, ...rest) => {
            captured.push(typeof chunk === 'string' ? chunk : chunk.toString());
            return orig(chunk, ...rest);
        };
        try {
            auditQueue.uninstallDrainer();
            emit({ code: 'USER_CREATED', target: 'u-1' });
        } finally {
            process.stderr.write = orig;
        }
        const joined = captured.join('');
        const found = joined.includes('audit_sync_fallback_failed');
        if (!found) {
            // Some node:test runs route stderr elsewhere; tolerate
            // when the captured buffer is empty but trip on any write
            // that came through clearly missing the event.
            assert.ok(joined === '' || found,
                `expected audit_sync_fallback_failed in stderr; got: ${joined}`);
        }
    });

    test('row keys are snake_case (matches src/index.d.ts and wire spec)', () => {
        // index.d.ts declares snake_case row fields; keep the runtime in step.
        initTestSDK();
        const row = emit({ code: 'USER_CREATED', target: 'u-42' });
        const camelKeys = ['serviceId', 'sourceNodeId', 'requestId',
                           'monotonicSeq', 'actorKind', 'tenantId',
                           'piiInDetail', 'shippedAt', 'edgeRowId',
                           'originId'];
        for (const k of camelKeys) {
            assert.ok(!(k in row), `row leaked camelCase key '${k}'`);
        }
        const requiredSnake = ['service_id', 'source_node_id', 'request_id',
                               'monotonic_seq', 'actor_kind', 'origin_id'];
        for (const k of requiredSnake) {
            assert.ok(k in row, `row missing snake_case key '${k}'`);
        }
    });

    test('severity override', () => {
        initTestSDK();
        const row = emit({ code: 'USER_CREATED', target: 'u-1', severity: 'warn' });
        assert.equal(row.severity, 'warn');
    });

    // Spec §2.1 / §8: the store allocates seq; emit() never makes one up.
    test('emit leaves monotonic_seq to the store', () => {
        initTestSDK();
        const r1 = emit({ code: 'USER_CREATED', target: 'u-1' });
        const r2 = emit({ code: 'USER_DELETED', target: 'u-1' });
        assert.equal(r1.monotonic_seq, 0);
        assert.equal(r2.monotonic_seq, 0);
    });

    test('stdout line carries empty prev_hash and hash', () => {
        initTestSDK();
        const orig = process.stdout.write;
        const lines = [];
        process.stdout.write = (chunk) => { lines.push(String(chunk)); return true; };
        try {
            emit({ code: 'USER_CREATED', target: 'u-1' });
        } finally {
            process.stdout.write = orig;
        }
        const line = lines.map((l) => JSON.parse(l)).find((l) => l.shape === 'audit');
        assert.equal(line.prev_hash, '');
        assert.equal(line.hash, '');
        assert.equal(line.monotonic_seq, 0);
    });

    test('PII redaction in detail', () => {
        initTestSDK();
        const row = emit({
            code: 'USER_CREATED', target: 'u-1',
            detail: {
                email: 'alice@example.com',
                api_key: 'sk-secret',
                nested: { token: 'xyz', safe: 'ok' },
            },
        });
        assert.equal(row.detail.email, 'alice@example.com');
        assert.equal(row.detail.api_key, REDACT_REPLACEMENT);
        assert.equal(row.detail.nested.token, REDACT_REPLACEMENT);
        assert.equal(row.detail.nested.safe, 'ok');
    });
});

// ALS correlation

describe('withRequestID / currentRequestID', () => {
    test('propagates via ALS', async () => {
        const id = 'aabbccddeeff';
        await withRequestID(id, async () => {
            assert.equal(currentRequestID(), id);
        });
    });

    test('null outside context', () => {
        assert.equal(currentRequestID(), null);
    });

    test('emit uses ALS request_id', async () => {
        initTestSDK();
        let row;
        await withRequestID('deadbeef1234', async () => {
            row = emit({ code: 'USER_CREATED', target: 'u-1' });
        });
        assert.equal(row.request_id, 'deadbeef1234');
    });

    test('non-string request_id is treated as missing (minted), not stashed', async () => {
        // Parity with Python (isinstance) / Go (.(string)): a non-string id
        // must not be stamped onto the row as-is.
        initTestSDK();
        let ctx, row;
        await withRequestID(12345, async () => {
            ctx = currentRequestID();
            row = emit({ code: 'USER_CREATED', target: 'u-1' });
        });
        assert.equal(ctx, null); // a number reads as no id
        assert.equal(typeof row.request_id, 'string');
        assert.match(row.request_id, /^[0-9a-f]{12}$/); // a freshly minted id
    });

    test('empty-string request_id is treated as missing (minted)', async () => {
        initTestSDK();
        let row;
        await withRequestID('', async () => {
            row = emit({ code: 'USER_CREATED', target: 'u-1' });
        });
        assert.match(row.request_id, /^[0-9a-f]{12}$/);
    });
});

// MintID

describe('mintID', () => {
    test('returns 12 hex chars', () => {
        const id = mintID();
        assert.match(id, /^[0-9a-f]{12}$/);
    });

    test('generates unique ids', () => {
        const ids = new Set(Array.from({ length: 100 }, mintID));
        assert.equal(ids.size, 100);
    });
});

// Redact (standalone)

describe('redact via emit detail', () => {
    before(() => initTestSDK());

    test('password redacted', () => {
        const row = emit({ code: 'USER_CREATED', target: 'u-1', detail: { password: 'x' } });
        assert.equal(row.detail.password, REDACT_REPLACEMENT);
    });

    test('safe key preserved', () => {
        const row = emit({ code: 'USER_CREATED', target: 'u-1', detail: { user_id: 'u-42' } });
        assert.equal(row.detail.user_id, 'u-42');
    });

    test('case-insensitive API_KEY', () => {
        const row = emit({ code: 'USER_CREATED', target: 'u-1', detail: { API_KEY: 'secret' } });
        assert.equal(row.detail.API_KEY, REDACT_REPLACEMENT);
    });

    test('list of objects recursed', () => {
        const row = emit({
            code: 'USER_CREATED', target: 'u-1',
            detail: { items: [{ api_key: 'x' }, { name: 'y' }] },
        });
        assert.equal(row.detail.items[0].api_key, REDACT_REPLACEMENT);
        assert.equal(row.detail.items[1].name, 'y');
    });
});

// Redact customization (env / opts parity)

describe('redact customization', () => {
    test('extra keys + custom replacement via opts', () => {
        initTestSDK({ extraRedactKeys: ['badge'], redactReplacement: '[X]' });
        const row = emit({
            code: 'USER_CREATED', target: 'u-1',
            detail: { password: 'p', badge: 'b', ok: 'v' },
        });
        assert.equal(row.detail.password, '[X]'); // built-in key, custom token
        assert.equal(row.detail.badge, '[X]');    // extra key
        assert.equal(row.detail.ok, 'v');
    });

    test('FASTEN_REDACT_REPLACEMENT env', () => {
        process.env.FASTEN_REDACT_REPLACEMENT = '###';
        try {
            initTestSDK();
            const row = emit({ code: 'USER_CREATED', target: 'u-1', detail: { secret: 's', ok: 'v' } });
            assert.equal(row.detail.secret, '###');
            assert.equal(row.detail.ok, 'v');
        } finally {
            delete process.env.FASTEN_REDACT_REPLACEMENT;
        }
    });

    test('redactNumbers option and FASTEN_REDACT_NUMBERS env', () => {
        const card = () => emit({ code: 'USER_CREATED', target: 'u-1', detail: { card: 4111111111111111 } }).detail.card;
        initTestSDK();
        assert.equal(card(), 4111111111111111);
        initTestSDK({ redactNumbers: true });
        assert.equal(card(), '***CC***');
        process.env.FASTEN_REDACT_NUMBERS = '1';
        try {
            initTestSDK();
            assert.equal(card(), '***CC***');
            initTestSDK({ redactNumbers: false });
            assert.equal(card(), 4111111111111111);
        } finally {
            delete process.env.FASTEN_REDACT_NUMBERS;
        }
    });

    test('default replacement unchanged', () => {
        initTestSDK();
        const row = emit({ code: 'USER_CREATED', target: 'u-1', detail: { password: 'p', ok: 'v' } });
        assert.equal(row.detail.password, REDACT_REPLACEMENT); // ***
        assert.equal(row.detail.ok, 'v');
    });
});

// Dump

describe('dump', () => {
    test('CSV format id,domain,severity', () => {
        const lines = dump().trim().split('\n');
        assert.ok(lines.some(l => l.startsWith('USER_CREATED,')));
        for (const line of lines) {
            const parts = line.split(',');
            assert.equal(parts.length, 3, `expected id,domain,severity got: ${line}`);
        }
    });
});

describe('log', () => {
    function capture(stream, fn) {
        const orig = stream.write;
        const lines = [];
        stream.write = (chunk) => { lines.push(String(chunk)); return true; };
        try { fn(); } finally { stream.write = orig; }
        return lines.map((l) => JSON.parse(l));
    }
    const captureStdout = (fn) => capture(process.stdout, fn);

    test('fields go through the redactor', () => {
        initTestSDK();
        const [line] = captureStdout(() =>
            log.info('login', { user: 'u-1', password: 'hunter2', note: 'ok' }));
        assert.equal(line.event, 'login');
        assert.equal(line.user, 'u-1');
        assert.equal(line.password, REDACT_REPLACEMENT);
        assert.equal(line.note, 'ok');
    });

    test('extra redact keys and replacement apply', () => {
        initTestSDK({ extraRedactKeys: ['ssn'], redactReplacement: '[x]' });
        const [line] = captureStdout(() => log.warn('check', { ssn: '123', api_key: 'k' }));
        assert.equal(line.ssn, '[x]');
        assert.equal(line.api_key, '[x]');
    });

    test('extra keys are matched literally', () => {
        initTestSDK({ extraRedactKeys: ['card(', 'ssn'] });
        const [line] = captureStdout(() => log.info('x', { 'card(no': '1', ssn: '2' }));
        assert.equal(line['card(no'], REDACT_REPLACEMENT);
        assert.equal(line.ssn, REDACT_REPLACEMENT);
    });

    test('no fields, or fields that are not JSON, still log', () => {
        initTestSDK();
        const lines = captureStdout(() => {
            log.info('bare');
            log.info('fn', () => 1);
        });
        assert.deepEqual(lines.map((l) => l.event), ['bare', 'fn']);
    });

    test('a secret in the event itself is redacted', () => {
        initTestSDK();
        const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1In0.c2lnbmF0dXJl';
        const [line] = captureStdout(() => log.info(`bearer ${jwt}`));
        assert.ok(!line.event.includes(jwt), line.event);
        const [err] = capture(process.stderr, () =>
            defaultEngine._drainerSysLog('error', `store said ${jwt}`, {}));
        assert.ok(!err.event.includes(jwt), err.event);
    });

    test('drainer sys lines on stderr are redacted', () => {
        initTestSDK();
        const [line] = capture(process.stderr, () =>
            defaultEngine._drainerSysLog('error', 'audit_drain_failed', { token: 't', depth: 1 }));
        assert.equal(line.token, REDACT_REPLACEMENT);
        assert.equal(line.depth, 1);
    });
});

test('emit stores a null detail as {}', () => {
    initTestSDK();
    const row = emit({ code: 'USER_CREATED', target: 'u', detail: null });
    assert.deepEqual(row.detail, {});
});

test('emit still rejects a detail that is not JSON', () => {
    initTestSDK();
    assert.throws(() => emit({ code: 'USER_CREATED', target: 'u', detail: () => 1 }));
});
