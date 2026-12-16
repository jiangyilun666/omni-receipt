import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  referenceConformanceImplementation,
  runConformanceVectors,
} from '../src/index.ts';
import type { ConformanceImplementation } from '../src/index.ts';
import {
  canonicalJson as opensslCanonicalJson,
  fingerprint as opensslFingerprint,
  opensslConformanceImplementation,
} from '../tools/openssl-verifier.ts';
import { loadVectorsDir } from '../tools/load-suite.ts';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const CLI = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const VECTORS_DIR = fileURLToPath(new URL('../vectors/receipt-v1', import.meta.url));
const vectors = loadVectorsDir(VECTORS_DIR);
const NOW = '2026-12-16T10:01:00.000Z';

function runCli(args: string[]) {
  const result = spawnSync(process.execPath, [CLI, ...args], { cwd: REPO, encoding: 'utf8', timeout: 120_000 });
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

const sortedCodes = (errors: Array<{ code: string }>): string[] => [...new Set(errors.map((issue) => issue.code))].sort();

test('all 80 committed vectors pass through BOTH the reference WebCrypto implementation and the independent node:crypto implementation', async () => {
  assert.ok(vectors.manifest.cases.length >= 80);
  const reference = await runConformanceVectors(vectors);
  const openssl = await runConformanceVectors(vectors, {
    implementation: opensslConformanceImplementation as Partial<ConformanceImplementation>,
  });

  assert.equal(reference.total, 80);
  assert.equal(reference.ok, true, JSON.stringify(reference.cases.filter((entry) => !entry.passed), null, 2));
  assert.equal(openssl.ok, true, JSON.stringify(openssl.cases.filter((entry) => !entry.passed), null, 2));
  assert.equal(openssl.total, reference.total);
  assert.equal(openssl.passed, reference.passed);
  assert.equal(openssl.failed, 0);

  // Same expected outcomes case by case (same ids, same pass/fail, same levels).
  assert.deepEqual(openssl.cases.map((entry) => entry.id), reference.cases.map((entry) => entry.id));
  assert.deepEqual(
    openssl.cases.map((entry) => ({ id: entry.id, passed: entry.passed, levels: entry.levels })),
    reference.cases.map((entry) => ({ id: entry.id, passed: entry.passed, levels: entry.levels })),
  );
  assert.deepEqual(openssl.byKind, reference.byKind);
  assert.deepEqual(openssl.levels, reference.levels);
});

test('the two implementations agree directly on every receipt, approval, chain and bundle fixture', async () => {
  const issuerKey = (vectors.files['keys/test-issuer-key.public.json'] as { publicKeyJwk: never }).publicKeyJwk;
  const approverKey = (vectors.files['keys/test-approver-key.public.json'] as { publicKeyJwk: never }).publicKeyJwk;
  const otherKey = (vectors.files['keys/test-other-key.public.json'] as { publicKeyJwk: never }).publicKeyJwk;
  const ref = referenceConformanceImplementation;
  const ossl = opensslConformanceImplementation;
  assert.ok(ref && ossl);

  // canonical values: byte-identical canonical JSON and SHA-256 fingerprint.
  let canonicalChecked = 0;
  for (const testCase of vectors.manifest.cases) {
    if (testCase.kind !== 'canonical') continue;
    const input = testCase.input as { value?: unknown; valueFile?: string };
    const value = input.valueFile !== undefined ? vectors.files[input.valueFile] : input.value;
    assert.equal(opensslCanonicalJson(value), ref.canonicalJson(value), testCase.id);
    assert.equal(opensslFingerprint(value), ref.fingerprint(value), testCase.id);
    assert.equal(opensslCanonicalJson(value), (testCase.input as { canonicalJson: string }).canonicalJson, testCase.id);
    canonicalChecked += 1;
  }
  assert.ok(canonicalChecked >= 7);

  // Every receipt fixture under a fixed option set.
  const receiptPaths = Object.keys(vectors.files).filter((path) => /^cases\/receipt\/.+\.json$/.test(path)).sort();
  assert.ok(receiptPaths.length >= 20);
  for (const path of receiptPaths) {
    const fixture = vectors.files[path];
    const options = {
      issuerPublicKeyJwk: issuerKey,
      approverPublicKeyJwk: approverKey,
      now: NOW,
      requireApproval: true,
    };
    const a = await ref.verifyReceipt(fixture, options as never);
    const b = await ossl.verifyReceipt(fixture, options as never);
    assert.equal(b.ok, a.ok, `${path}: ok`);
    assert.deepEqual(sortedCodes(b.errors), sortedCodes(a.errors), `${path}: error code set`);
    assert.equal(b.digest, a.digest, `${path}: digest`);
  }

  // Every approval fixture under a fixed option set.
  const approvalPaths = Object.keys(vectors.files).filter((path) => /^cases\/approval\/.+\.json$/.test(path)).sort();
  assert.ok(approvalPaths.length >= 6);
  for (const path of approvalPaths) {
    const fixture = vectors.files[path];
    const options = { approverPublicKeyJwk: approverKey, now: NOW, expectedApproverKeyId: 'test-approver-key' };
    const a = await ref.verifyApproval(fixture, options as never);
    const b = await ossl.verifyApproval(fixture, options as never);
    assert.equal(b.ok, a.ok, `${path}: ok`);
    assert.deepEqual(sortedCodes(b.errors), sortedCodes(a.errors), `${path}: error code set`);
    assert.equal(b.digest, a.digest, `${path}: digest`);
  }

  // A full chain, a tampered chain and an anchored slice.
  const chain = [1, 2, 3].map((step) => vectors.files[`cases/chain/receipt-${step}.json`]);
  const chainCases: Array<[string, unknown, Record<string, unknown>]> = [
    ['valid', chain, { issuerPublicKeyJwk: issuerKey }],
    ['tampered', [chain[0], vectors.files['cases/chain/receipt-2-tampered.json'], chain[2]], { issuerPublicKeyJwk: issuerKey }],
    ['wrong-key', chain, { issuerPublicKeyJwk: otherKey }],
    ['slice-anchored', [chain[1], chain[2]], { issuerPublicKeyJwk: issuerKey, start: 2, prevDigest: ref.fingerprint((chain[0] as { body: unknown }).body) }],
    ['slice-unanchored', [chain[1], chain[2]], { issuerPublicKeyJwk: issuerKey, start: 2 }],
  ];
  for (const [label, receipts, options] of chainCases) {
    const a = await ref.verifyReceiptChain(receipts, options as never);
    const b = await ossl.verifyReceiptChain(receipts, options as never);
    assert.equal(b.ok, a.ok, `${label}: ok`);
    assert.equal(b.checked, a.checked, `${label}: checked`);
    assert.deepEqual(sortedCodes(b.errors), sortedCodes(a.errors), `${label}: error codes`);
    assert.equal(b.errors[0]?.index, a.errors[0]?.index, `${label}: first error index`);
    assert.equal(b.errors[0]?.seq, a.errors[0]?.seq, `${label}: first error seq`);
  }

  // Bundles: pinned, unpinned, wrong pin, tampered, empty.
  const validBundle = vectors.files['cases/bundle/valid.bundle.json'];
  const bundleCases: Array<[string, unknown, Record<string, unknown>]> = [
    ['pinned', validBundle, { trustedIssuerKeys: [issuerKey], trustedApproverKeys: [approverKey], now: NOW, requireApproval: true }],
    ['unpinned', validBundle, { now: NOW, requireApproval: true }],
    ['wrong-pin', validBundle, { trustedIssuerKeys: [otherKey], trustedApproverKeys: [approverKey], now: NOW, requireApproval: true }],
    ['tampered', vectors.files['cases/bundle/tampered.bundle.json'], { trustedIssuerKeys: [issuerKey], trustedApproverKeys: [approverKey], now: NOW, requireApproval: true }],
    ['empty', vectors.files['cases/bundle/empty.bundle.json'], {}],
  ];
  for (const [label, bundle, options] of bundleCases) {
    const a = await ref.verifyReceiptBundle(bundle, options as never);
    const b = await ossl.verifyReceiptBundle(bundle, options as never);
    assert.equal(b.ok, a.ok, `${label}: ok`);
    assert.equal(b.trusted, a.trusted, `${label}: trusted`);
    assert.equal(b.trust.reason, a.trust.reason, `${label}: trust reason`);
    const aCodes = sortedCodes([...a.errors, ...a.receipts.flatMap((entry) => entry.errors)]);
    const bCodes = sortedCodes([...b.errors, ...b.receipts.flatMap((entry) => entry.errors)]);
    assert.deepEqual(bCodes, aCodes, `${label}: error codes`);
  }
});

test('the openssl verifier is a separate code path: node:crypto, no runtime import of the reference verifier', () => {
  const text = readFileSync(fileURLToPath(new URL('../tools/openssl-verifier.ts', import.meta.url)), 'utf8');
  assert.match(text, /from 'node:crypto'/);
  assert.match(text, /createHash\(/);
  assert.match(text, /cryptoVerify\(/);
  assert.match(text, /cryptoSign\(/);
  // Only type-only imports may point at the reference sources (TS erases them; no runtime call).
  for (const match of text.matchAll(/from '\.\.\/src\/[^']+'/g)) {
    const before = text.slice(0, match.index);
    const lastImport = before.lastIndexOf('import');
    assert.ok(lastImport >= 0, 'found a from-clause without an import');
    assert.match(text.slice(lastImport, match.index), /^import\s+type\b/, 'runtime import of reference source found');
  }
  // The library entry point never imports tools/ (tools are Node-only, outside the browser-safe graph).
  const indexText = readFileSync(fileURLToPath(new URL('../src/index.ts', import.meta.url)), 'utf8');
  assert.equal(/tools\//.test(indexText), false);
  // Sanity: the adapter exposes every operation the runner needs (no silent fallback to reference).
  for (const key of ['canonicalJson', 'fingerprint', 'verifyReceipt', 'verifyApproval', 'verifyReceiptChain', 'verifyReceiptBundle', 'issueReceipt', 'issueApprovalAttestation']) {
    assert.equal(typeof (opensslConformanceImplementation as unknown as Record<string, unknown>)[key], 'function', key);
  }
});

test('CLI conformance --implementation openssl passes the suite; default is reference; unknown names are usage errors', () => {
  const opensslRun = runCli(['conformance', '--implementation', 'openssl', '--json']);
  assert.equal(opensslRun.status, 0, opensslRun.stderr);
  const opensslReport = JSON.parse(opensslRun.stdout) as { ok: boolean; total: number; passed: number; failed: number };
  assert.equal(opensslReport.ok, true);
  assert.equal(opensslReport.total, 80);
  assert.equal(opensslReport.passed, 80);
  assert.equal(opensslReport.failed, 0);

  const opensslHuman = runCli(['conformance', '--implementation', 'openssl']);
  assert.equal(opensslHuman.status, 0, opensslHuman.stderr);
  assert.match(opensslHuman.stdout, /implementation: openssl/);
  assert.match(opensslHuman.stdout, /80\/80 cases passed, 0 failed/);

  const referenceRun = runCli(['conformance', '--implementation', 'reference', '--json']);
  assert.equal(referenceRun.status, 0, referenceRun.stderr);
  assert.equal((JSON.parse(referenceRun.stdout) as { passed: number }).passed, 80);
  const defaultRun = runCli(['conformance', '--json']);
  assert.equal(defaultRun.status, 0, defaultRun.stderr);
  assert.equal(JSON.parse(defaultRun.stdout).passed, 80);

  assert.equal(runCli(['conformance', '--implementation', 'nope']).status, 2);
  assert.equal(runCli(['conformance', '--implementation']).status, 2);
});
