// init({ output }): each NDJSON line goes to the function instead of stdout.
// Audit rows and sys and api lines written through fasten arrive as one JSON
// object per call, without a newline; SDK self-reports stay on stderr.
import { test, before, describe } from 'node:test';
import assert from 'node:assert/strict';
import { init, emit, register, log, defaultEngine } from '../src/index.js';

before(() => {
    register('user', {
        USER_CREATED: {
            id: 'USER_CREATED', domain: 'user', category: 'account', action: 'create',
            severity: 'info', retention_class: 'short', description: 'test', emitter: 'test',
        },
    });
});

function capture(stream, fn) {
    const writes = [];
    const real = stream.write;
    stream.write = (chunk, ...rest) => {
        writes.push(String(chunk));
        const cb = rest.find((a) => typeof a === 'function');
        if (cb) cb();
        return true;
    };
    try {
        fn();
    } finally {
        stream.write = real;
    }
    return writes;
}

// Seals synchronously: insert returns the row with a hash, so the SDK writes
// the second, sealed audit line.
class SealingStore {
    rows = [];
    seals() { return true; }
    insert(row) {
        const sealed = { ...row, hash: `h${this.rows.length + 1}`, prev_hash: '' };
        this.rows.push(sealed);
        return sealed;
    }
}

const parse = (lines) => {
    assert.ok(lines.every((l) => !l.endsWith('\n')), 'no trailing newline');
    return lines.map((l) => JSON.parse(l));
};

describe('output', () => {
    test('audit (unsealed then sealed), sys and api lines go to the output, not stdout', () => {
        const lines = [];
        const store = new SealingStore();
        let row;
        const writes = capture(process.stdout, () => {
            init({ serviceId: 'svc', nodeId: 'n', auditStore: store,
                auditStoreFailureStrategy: 'raise', output: (line) => lines.push(line) });
            row = emit({ code: 'USER_CREATED', target: 'u-1' });
            log.info('worker.tick', { n: 1 });
            defaultEngine.writeApi({ method: 'GET', path: '/x', status: 200 });
        });
        const objs = parse(lines);
        assert.deepEqual(objs.map((o) => o.shape), ['audit', 'audit', 'sys', 'api']);
        assert.deepEqual(objs.slice(0, 2).map((o) => [o.id, Boolean(o.hash)]),
            [[row.id, false], [row.id, true]]);
        assert.equal(objs[2].event, 'worker.tick');
        assert.deepEqual(writes, []);
    });

    test('init again without output goes back to stdout', () => {
        const lines = [];
        init({ serviceId: 'svc', nodeId: 'n', output: (line) => lines.push(line) });
        log.info('first');
        const seen = lines.length;
        const writes = capture(process.stdout, () => {
            init({ serviceId: 'svc', nodeId: 'n' });
            log.info('second');
            emit({ code: 'USER_CREATED', target: 'u-1' });
        });
        assert.equal(lines.length, seen, 'the old output got nothing after re-init');
        const objs = writes.map((w) => JSON.parse(w));
        assert.ok(writes.every((w) => w.endsWith('\n')));
        assert.ok(objs.some((o) => o.event === 'second'));
        assert.ok(objs.some((o) => o.shape === 'audit'));
    });

    test('an output that throws costs only the line', () => {
        const store = new SealingStore();
        let calls = 0;
        let row;
        const errs = capture(process.stderr, () => {
            init({ serviceId: 'svc', nodeId: 'n', auditStore: store, auditStoreFailureStrategy: 'raise',
                output: () => { calls++; throw new Error('sink down'); } });
            row = emit({ code: 'USER_CREATED', target: 'u-1' });
            log.info('a');
            log.info('b');
        });
        assert.deepEqual(store.rows.map((r) => r.id), [row.id], 'the row is stored');
        assert.equal(calls, 4, 'two audit lines and two sys lines, no report sent to the output');
        const failed = errs.filter((e) => e.includes('"audit_stdout_failed"')).map((e) => JSON.parse(e));
        assert.deepEqual(failed.map((f) => f.sealed ?? false), [false, true], 'one per audit line');
        assert.equal(errs.filter((e) => e.includes('fasten: output write failed')).length, 1,
            'failed sys lines are said once');
    });

    test('an output whose promise rejects costs only the line, not the process', async () => {
        const store = new SealingStore();
        const unhandled = [];
        const onUnhandled = (reason) => unhandled.push(reason);
        process.on('unhandledRejection', onUnhandled);
        let row;
        const errs = [];
        const realErr = process.stderr.write;
        process.stderr.write = (chunk, ...rest) => {
            errs.push(String(chunk));
            const cb = rest.find((a) => typeof a === 'function');
            if (cb) cb();
            return true;
        };
        try {
            init({ serviceId: 'svc', nodeId: 'n', auditStore: store, auditStoreFailureStrategy: 'raise',
                output: async () => { throw new Error('shipper down'); } });
            row = emit({ code: 'USER_CREATED', target: 'u-1' });
            log.info('a');
            defaultEngine.writeApi({ method: 'GET', path: '/x', status: 200 });
            await new Promise((r) => setImmediate(r));
            await new Promise((r) => setImmediate(r));
        } finally {
            process.stderr.write = realErr;
            process.off('unhandledRejection', onUnhandled);
        }
        assert.deepEqual(unhandled, [], 'no unhandled rejection');
        assert.deepEqual(store.rows.map((r) => r.id), [row.id], 'the row is stored');
        const failed = errs.filter((e) => e.includes('"audit_stdout_failed"')).map((e) => JSON.parse(e));
        assert.deepEqual(failed.map((f) => f.sealed ?? false), [false, true], 'each audit line reported');
    });

    test('failed api lines are said once, not one audit_stdout_failed each', () => {
        const errs = capture(process.stderr, () => {
            init({ serviceId: 'svc', nodeId: 'n', output: () => { throw new Error('down'); } });
            defaultEngine.writeApi({ method: 'GET', path: '/a', status: 200 });
            defaultEngine.writeApi({ method: 'GET', path: '/b', status: 200 });
        });
        assert.equal(errs.filter((e) => e.includes('"audit_stdout_failed"')).length, 0);
        assert.ok(errs.filter((e) => e.includes('fasten: output write failed')).length <= 1);
    });

    test('self-reports stay on stderr', () => {
        const lines = [];
        const errs = capture(process.stderr, () => {
            init({ serviceId: 'svc', nodeId: 'n', output: (line) => lines.push(line) });
        });
        assert.ok(errs.some((e) => e.includes('audit_chain_unavailable')));
        assert.ok(!lines.some((l) => l.includes('audit_chain_unavailable')));
    });

    test('output must be a function', () => {
        assert.throws(() => init({ serviceId: 'svc', nodeId: 'n', output: 'stdout' }),
            /output must be a function/);
    });
});
