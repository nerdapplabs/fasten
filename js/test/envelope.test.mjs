// A sys or api row over FASTEN_MAX_DETAIL_BYTES keeps its envelope beside the
// truncation marker (spec persistent-streams §1.3), as in Python and Go.
import { test, describe, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

import { Engine } from '../src/index.js';

describe('envelope of an oversize row', () => {
    let e;
    beforeEach(() => {
        delete process.env.FASTEN_MAX_DETAIL_BYTES;
        e = new Engine();
        e.init({ serviceId: 'svc', nodeId: 'node' });
    });

    test('an api row keeps method, path, status and request_id', () => {
        e.pushApi({ method: 'GET', path: '/x', status: 200, request_id: 'r-1',
            timestamp: '2026-01-01T00:00:00.000000Z', extra: 'y'.repeat(100_000) });
        const row = e._readerState().streams.api.ring.query({})[0];
        assert.equal(row._truncated, true);
        assert.equal(row.extra, undefined);
        assert.deepEqual([row.method, row.path, row.status, row.request_id], ['GET', '/x', 200, 'r-1']);
    });

    test('a sys row pushed by the app keeps its event and request_id', () => {
        e.pushSyslog({ level: 'warn', event: 'big.payload', request_id: 'req-big',
            timestamp: '2026-01-01T00:00:00.000000Z', blob: 'x'.repeat(100_000) });
        const row = e._readerState().streams.sys.ring.query({ event: 'big.payload' })[0];
        assert.equal(row._truncated, true);
        assert.deepEqual([row.event, row.level, row.request_id], ['big.payload', 'warn', 'req-big']);
    });

    test('text is cut at code points, never inside a surrogate pair', () => {
        e.pushSyslog({ event: `${'a'.repeat(255)}😀tail`, request_id: 'r', blob: 'x'.repeat(100_000) });
        const row = e._readerState().streams.sys.ring.query({})[0];
        assert.equal(Array.from(row.event).length, 256);
        assert.ok(row.event.endsWith('😀'));
    });

    test('only scalar envelope values are put back, text cut to 256', () => {
        e.pushSyslog({ event: 'e'.repeat(300), service_id: ['s'.repeat(2000)], node_id: { k: 'v' },
            request_id: 'r', blob: 'x'.repeat(100_000) });
        const row = e._readerState().streams.sys.ring.query({})[0];
        assert.equal(row._truncated, true);
        assert.equal(row.service_id, undefined);
        assert.equal(row.node_id, undefined);
        assert.equal(row.event.length, 256);
    });
});
