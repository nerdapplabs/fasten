// codes.load() and codes.reload().
import { test, before, beforeEach, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';

import {
    register, metaOf, codes, _clearCatalog, dump,
    init, emit, piiCodes,
} from '../src/index.js';
import { _loadedPaths } from '../src/codes_yaml.js';

const FLEET_YAML = `
domain: fleet
emitter: fleet-service
codes:
  FLEET_NODE_REGISTERED:
    category: node.lifecycle
    action: registered
    severity: info
    description: Edge node claimed and registered
  FLEET_DEPLOY_FAILED:
    category: deploy
    action: failed
    severity: error
    retention_class: long
    description: Deployment failed on edge node
`;

let tmpDir;

before(async () => {
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'fasten-yaml-'));
});

async function writeFile(name, contents) {
    const p = path.join(tmpDir, name);
    await fs.writeFile(p, contents, 'utf8');
    return p;
}

function resetState() {
    _clearCatalog();
    _loadedPaths.length = 0;
}

describe('codes_yaml', () => {
    beforeEach(resetState);

    test('load round-trip', async () => {
        const p = await writeFile('round.yaml', FLEET_YAML);
        await codes.load(p);
        const m = metaOf('FLEET_NODE_REGISTERED');
        assert.equal(m.domain, 'fleet');
        assert.equal(m.action, 'registered');
        assert.equal(m.severity, 'info');
        assert.equal(metaOf('FLEET_DEPLOY_FAILED').severity, 'error');
        assert.equal(metaOf('FLEET_DEPLOY_FAILED').retentionClass, 'long');
    });

    // A yaml pii_in_detail code is handled like one from register().
    test('pii_in_detail code replaces detail and is short retention', async () => {
        const p = await writeFile('pii.yaml',
            `domain: user\ncodes:\n  USER_PII_SEEN:\n    pii_in_detail: true\n` +
            `    retention_class: long\n    detail_passthrough_keys: [tenant]\n`);
        await codes.load(p);
        const m = metaOf('USER_PII_SEEN');
        assert.equal(m.piiInDetail, true);
        assert.equal(m.retentionClass, 'short');
        assert.deepEqual(m.detailPassthroughKeys, ['tenant']);
        assert.ok(piiCodes().includes('USER_PII_SEEN'));

        init({ serviceId: 'svc', nodeId: 'node' });
        const row = emit({ code: 'USER_PII_SEEN', target: 'u-1',
            detail: { email: 'alice@example.com', tenant: 'acme' } });
        assert.deepEqual(row.detail, { _redacted: '***', _pii_in_detail: true, tenant: 'acme' });
        assert.equal(row.pii_in_detail, true);
    });

    test('a null field, entry or codes block takes the defaults', async () => {
        const p = await writeFile('nulls.yaml',
            `domain: user\ncodes:\n  USER_NULL_SEV:\n    severity:\n  NULL_ENTRY:\n`);
        await codes.load(p);
        assert.equal(metaOf('USER_NULL_SEV').severity, 'info');
        assert.equal(metaOf('NULL_ENTRY').domain, 'user');
        const empty = await writeFile('nullcodes.yaml', `domain: user\ncodes:\n  # NONE: {}\n`);
        await codes.load(empty);
    });

    test('detail_passthrough_keys: null or empty takes the default', async () => {
        for (const v of ['null', '']) {
            const p = await writeFile('nullpass.yaml',
                `domain: x\ncodes:\n  NULL_PASS:\n    detail_passthrough_keys: ${v}\n`);
            await codes.load(p);
            assert.deepEqual(metaOf('NULL_PASS').detailPassthroughKeys, [], v);
        }
    });

    test('detail_passthrough_keys: a non-list or non-string is an error', async () => {
        for (const v of ['[1, true]', 'tenant', '[tenant, 1.5]']) {
            const p = await writeFile('badpass2.yaml',
                `domain: x\ncodes:\n  BAD_PASS:\n    detail_passthrough_keys: ${v}\n`);
            await assert.rejects(codes.load(p), /:BAD_PASS: detail_passthrough_keys must be a list of strings$/, v);
        }
    });

    test('detail_passthrough_keys through an anchor', async () => {
        const p = await writeFile('alias.yaml', "domain: user\ncodes:\n  USER_A:\n    pii_in_detail: true\n    detail_passthrough_keys: &pt [tenant, region]\n  USER_B:\n    pii_in_detail: true\n    detail_passthrough_keys: *pt\n");
        await codes.load(p);
        assert.deepEqual(metaOf('USER_B').detailPassthroughKeys, ['tenant', 'region']);
    });

    test('a merge key takes the aliased defaults; own fields win', async () => {
        const p = await writeFile('merge.yaml',
            'domain: billing\ndefaults: &defaults\n  severity: warn\n  category: billing\ncodes:\n'
            + '  BILLING_CHARGED:\n    <<: *defaults\n    action: charged\n'
            + '  BILLING_REFUNDED:\n    <<: *defaults\n    severity: error\n');
        await codes.load(p);
        assert.equal(metaOf('BILLING_CHARGED').severity, 'warn');
        assert.equal(metaOf('BILLING_CHARGED').category, 'billing');
        assert.equal(metaOf('BILLING_REFUNDED').severity, 'error');
    });

    test('detail_passthrough_keys must be a list of strings', async () => {
        const p = await writeFile('badpass.yaml',
            `domain: x\ncodes:\n  BAD_PASS:\n    detail_passthrough_keys: tenant\n`);
        await assert.rejects(codes.load(p), /detail_passthrough_keys/);
    });

    test('invalid severity raises', async () => {
        const p = await writeFile('badsev.yaml',
            `domain: x\ncodes:\n  BAD_CODE:\n    severity: huge\n`);
        await assert.rejects(() => codes.load(p), /severity="huge"/);
    });

    test('lowercase key raises', async () => {
        const p = await writeFile('badkey.yaml',
            `domain: x\ncodes:\n  lowercase_bad:\n    severity: info\n`);
        await assert.rejects(() => codes.load(p), /UPPER_SNAKE_CASE/);
    });

    test('reload picks up new codes', async () => {
        const p = await writeFile('reload-add.yaml', FLEET_YAML);
        await codes.load(p);
        await fs.writeFile(p, `
domain: fleet
codes:
  FLEET_NODE_REGISTERED:
    severity: info
    description: x
  FLEET_NEW_CODE:
    severity: warn
    description: x
`, 'utf8');
        await codes.reload();
        assert.ok(metaOf('FLEET_NEW_CODE'));
        assert.equal(metaOf('FLEET_NEW_CODE').severity, 'warn');
    });

    test('reload removes codes (full-file replacement)', async () => {
        const p = await writeFile('reload-rm.yaml', FLEET_YAML);
        await codes.load(p);
        assert.ok(metaOf('FLEET_DEPLOY_FAILED'));

        await fs.writeFile(p, `
domain: fleet
codes:
  FLEET_NODE_REGISTERED:
    severity: info
    description: x
`, 'utf8');
        await codes.reload();
        assert.equal(metaOf('FLEET_DEPLOY_FAILED'), undefined);
        assert.ok(metaOf('FLEET_NODE_REGISTERED'));
    });

    test('reload with bad yaml keeps the previous catalog', async () => {
        const p = await writeFile('reload-bad.yaml', FLEET_YAML);
        await codes.load(p);
        const before = dump();

        await fs.writeFile(p, `
domain: fleet
codes:
  FLEET_NODE_REGISTERED:
    severity: completely_bogus
`, 'utf8');
        await assert.rejects(() => codes.reload());

        // Live registry untouched
        assert.equal(dump(), before);
        assert.ok(metaOf('FLEET_NODE_REGISTERED'));
        assert.ok(metaOf('FLEET_DEPLOY_FAILED'));
    });

    test('reload preserves programmatic codes', async () => {
        const p = await writeFile('reload-prog.yaml', FLEET_YAML);
        await codes.load(p);

        // Added with register(), different domain
        register('extra', {
            EXTRA_PROG_CODE: { domain: 'extra', category: 'x', action: 'x',
                                severity: 'info', description: 'x', emitter: 't' },
        });
        assert.ok(metaOf('EXTRA_PROG_CODE'));

        await fs.writeFile(p, `
domain: fleet
codes:
  FLEET_NODE_REGISTERED:
    severity: info
    description: x
`, 'utf8');
        await codes.reload();

        assert.ok(metaOf('EXTRA_PROG_CODE'));      // programmatic preserved
        assert.ok(metaOf('FLEET_NODE_REGISTERED')); // yaml reloaded
        assert.equal(metaOf('FLEET_DEPLOY_FAILED'), undefined); // yaml-removed gone
    });
});
