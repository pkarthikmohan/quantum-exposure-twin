import test from 'node:test';
import assert from 'node:assert/strict';
import seedData from '../src/data/suppliers.json';
import { assessMoscaRisk, assessNetwork, planMigrationBudget, type NetworkDataset } from '../src/score';
import { parseImportedJsonOrCbom } from '../src/importCbom';
import { parseDomainCsv } from '../src/csvScan';
import {
  buildClientHello,
  classifyScanScores,
  normalizeTargetHost,
  parseCertChain,
  parseServerHello,
  parseTlsRecords,
} from '../worker/tlsParser';

test('score.ts: seed network headline numbers hold', () => {
  const net = assessNetwork(seedData as NetworkDataset);
  assert.equal(net.suppliers.length, 8);
  const aurelia = net.byId['aurelia-pharma'];
  const zephyr = net.byId['zephyr'];
  const baltic = net.byId['baltic-customs'];
  assert.ok(aurelia && zephyr && baltic);
  assert.equal(aurelia.upgradeNowRank, 1);
  assert.ok(Math.abs(aurelia.exposure - 36.75) < 0.01);
  assert.equal(zephyr.askNowRank, 1);
  // Weighted confidence for Zephyr: 10y disclosed / (10 + 7 + 15 = 32y) => 0.3125; askNow = 19.5 * (1 - 10/32) = 13.40625
  assert.ok(Math.abs(zephyr.confidence - 10 / 32) < 0.001);
  assert.ok(Math.abs(zephyr.askNow - 13.40625) < 0.01);
  assert.equal(baltic.readinessLow, 5);
  assert.equal(baltic.readinessHigh, 10);

  // Per-document Upgrade now is computed per document
  assert.ok(aurelia.documents.every((d) => d.docUpgradeNow > 0));
  const sumDocUpgrade = aurelia.documents.reduce((acc, d) => acc + d.docUpgradeNow, 0);
  assert.ok(Math.abs(sumDocUpgrade - aurelia.upgradeNow) < 0.01);

  const mosca = assessMoscaRisk(aurelia, 2026, 2032);
  assert.equal(mosca.atRiskBeforeHorizon, true);
  assert.equal(mosca.breachYear, 2056);
});

test('score.ts: one-field What-if partial disclosure updates band and weighted confidence', () => {
  const partialDataset: NetworkDataset = {
    assessed_on: '2026-12-10',
    suppliers: [
      {
        id: 'partial-co',
        name: 'Partial Co',
        role: 'Vendor',
        tier: 1,
        business_weight: 4,
        sole_source: false,
        migration_status: 'in-progress',
        data_classes: ['partner-api'],
        depends_on: [],
        documents: [
          {
            type: 'Partner API',
            must_stay_verifiable_years: 10,
            signature: { disclosed: true, algorithm: 'ML-DSA-65' },
            transport: { disclosed: false },
            disclosed: true,
            source: 'supplier questionnaire',
          },
        ],
      },
    ],
  };
  const net = assessNetwork(partialDataset);
  const s = net.byId['partial-co'];
  assert.equal(s.readinessLow, 5);
  assert.equal(s.readinessHigh, 10);
  assert.equal(s.confidence, 0.5);
});

test('importCbom.ts: parses native JSON and CycloneDX CBOM payloads', () => {
  const nativeParsed = parseImportedJsonOrCbom(JSON.stringify(seedData), '2026-12-10');
  assert.equal(nativeParsed.suppliers.length, 8);

  const cbomPayload = {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    metadata: {
      component: {
        name: 'Acme HSM',
      },
    },
    components: [
      {
        name: 'Signing Gateway',
        type: 'cryptographic-asset',
        cryptoProperties: {
          assetType: 'algorithm',
          oid: '2.16.840.1.101.3.4.3.18',
          algorithmProperties: { primitive: 'signature' },
        },
      },
      {
        name: 'TLS 1.3 + ML-KEM',
        type: 'cryptographic-asset',
        cryptoProperties: {
          assetType: 'protocol',
          algorithmProperties: { primitive: 'key-agree' },
        },
      },
    ],
  };

  const cbomParsed = parseImportedJsonOrCbom(JSON.stringify(cbomPayload), '2026-12-10');
  assert.equal(cbomParsed.suppliers.length, 1);
  assert.equal(cbomParsed.suppliers[0].name, 'Acme HSM');
  const net = assessNetwork(cbomParsed);
  assert.ok(net.suppliers[0].readinessLow >= 5);
});

test('importCbom.ts: rejects malformed JSON cleanly', () => {
  assert.throws(() => parseImportedJsonOrCbom('{not-valid', '2026-12-10'));
  assert.throws(() => parseImportedJsonOrCbom('{"suppliers": []}', '2026-12-10'));
});

test('tlsParser.ts: normalizes hosts and blocks private/loopback SSRF targets', () => {
  assert.deepEqual(normalizeTargetHost('https://Google.COM/path?x=1'), {
    hostname: 'google.com',
    port: 443,
  });
  assert.deepEqual(normalizeTargetHost('example.org:8443'), {
    hostname: 'example.org',
    port: 8443,
  });
  for (const blocked of [
    'localhost',
    '127.0.0.1',
    '10.0.0.5',
    '192.168.1.10',
    '169.254.169.254',
    '[::1]',
    'internal.service.local',
  ]) {
    assert.throws(() => normalizeTargetHost(blocked));
  }
});

test('tlsParser.ts: builds ClientHello and parses TLS 1.3 ServerHello + scores', () => {
  const ch = buildClientHello('google.com', { includeTls13: true, sendKeyShare: true });
  assert.equal(ch[0], 0x16);
  assert.equal(ch[5], 0x01);

  // Synthetic TLS 1.3 ServerHello with X25519MLKEM768 (0x11ec) and TLS 1.3 (0x0304)
  const shBody = new Uint8Array([
    0x03, 0x03,
    ...new Array(32).fill(0xaa),
    0x00, // session_id_len
    0x13, 0x01, // TLS_AES_128_GCM_SHA256
    0x00, // compression
    0x00, 0x0e, // extensions length = 14
    0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions = 0x0304
    0x00, 0x33, 0x00, 0x04, 0x11, 0xec, 0x00, 0x00, // key_share = X25519MLKEM768
  ]);
  const hs = new Uint8Array([
    0x02,
    (shBody.length >> 16) & 0xff,
    (shBody.length >> 8) & 0xff,
    shBody.length & 0xff,
    ...shBody,
  ]);
  const rec = new Uint8Array([
    0x16, 0x03, 0x03,
    (hs.length >> 8) & 0xff,
    hs.length & 0xff,
    ...hs,
  ]);

  const parsedRec = parseTlsRecords(rec);
  assert.equal(parsedRec.messages.length, 1);
  const sh = parseServerHello(parsedRec.messages[0].data);
  assert.equal(sh.version, 'TLS 1.3');
  assert.equal(sh.keyExchange, 'X25519MLKEM768');
  assert.equal(sh.cipherSuite, '0x1301');

  assert.deepEqual(classifyScanScores('TLS 1.3', 'X25519MLKEM768', 'ECDSA P-256'), {
    transportScore: 1,
    signatureScore: 0,
  });
  assert.deepEqual(classifyScanScores('TLS 1.3', 'X25519', 'ML-DSA-65'), {
    transportScore: 0.5,
    signatureScore: 1,
  });
  assert.deepEqual(classifyScanScores('TLS 1.2', 'ECDHE (TLS 1.2)', 'RSA-2048'), {
    transportScore: 0,
    signatureScore: 0,
  });
});

test('tlsParser.ts: handles empty/short certificate chains gracefully', () => {
  assert.deepEqual(parseCertChain(new Uint8Array([0, 0, 0])), []);
});

test('csvScan.ts: parses CSV with headers, deduplicates hosts, and reads tier/retention', () => {
  const csv = [
    'domain,tier,retention_years',
    'https://Google.com/api,1,15',
    'github.com,2,20',
    'google.com,1,10',
  ].join('\n');
  assert.deepEqual(parseDomainCsv(csv), [
    { host: 'google.com', tier: 1, retentionYears: 15 },
    { host: 'github.com', tier: 2, retentionYears: 20 },
  ]);
});

test('score.ts: planMigrationBudget maximizes exposure reduction within difficulty budget', () => {
  const net = assessNetwork(seedData as NetworkDataset);
  const plan = planMigrationBudget(net, 8);
  assert.ok(plan.usedBudget <= 8);
  assert.ok(plan.totalExposureGain > 36);
  assert.ok(plan.selected.some((s) => s.supplierId === 'aurelia-pharma'));
});
