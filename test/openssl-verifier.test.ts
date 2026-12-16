import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  referenceCheckpointConformanceImplementation,
  referenceConformanceImplementation,
  runCheckpointConformanceVectors,
  runConformanceVectors,
} from '../src/index.ts';
import type {
  CheckpointConformanceImplementation, CheckpointConformanceVectors, ConformanceImplementation,
} from '../src/index.ts';
import {
  canonicalJson as opensslCanonicalJson,
  fingerprint as opensslFingerprint,
  opensslCheckpointConformanceImplementation,
  opensslConformanceImplementation,
} from '../tools/openssl-verifier.ts';
import { loadVectorsDir } from '../tools/load-suite.ts';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const CLI = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const VECTORS_DIR = fileURLToPath(new URL('../vectors/receipt-v1', import.meta.url));
const CHECKPOINT_VECTORS_DIR = fileURLToPath(new URL('../vectors/checkpoint-v1', import.meta.url));
const vectors = loadVectorsDir(VECTORS_DIR);
const checkpointVectors = loadVectorsDir(CHECKPOINT_VECTORS_DIR);
const CHECKPOINT_NOW = '2026-12-16T10:01:30.000Z';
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

test('all committed checkpoint-v1 vectors pass through BOTH implementations with the same case-by-case outcomes', async () => {
  assert.equal(checkpointVectors.manifest.suite, 'omni-receipt-checkpoint-conformance');
  assert.equal(checkpointVectors.manifest['checkpointVersion'], 1);
  const reference = await runCheckpointConformanceVectors(checkpointVectors);
  const openssl = await runCheckpointConformanceVectors(checkpointVectors, {
    implementation: opensslCheckpointConformanceImplementation as Partial<CheckpointConformanceImplementation>,
  });

  assert.equal(reference.total, checkpointVectors.manifest.cases.length);
  assert.ok(reference.total >= 45, `expected a substantial checkpoint suite, got ${reference.total}`);
  assert.equal(reference.ok, true, JSON.stringify(reference.cases.filter((entry) => !entry.passed), null, 2));
  assert.equal(openssl.ok, true, JSON.stringify(openssl.cases.filter((entry) => !entry.passed), null, 2));
  assert.equal(openssl.total, reference.total);
  assert.equal(openssl.passed, reference.passed);
  assert.equal(openssl.failed, 0);

  assert.deepEqual(openssl.cases.map((entry) => entry.id), reference.cases.map((entry) => entry.id));
  assert.deepEqual(
    openssl.cases.map((entry) => ({ id: entry.id, passed: entry.passed })),
    reference.cases.map((entry) => ({ id: entry.id, passed: entry.passed })),
  );
  assert.deepEqual(openssl.byKind, reference.byKind);
});

test('the two implementations agree directly on every checkpoint and chain-checkpoint vector case', async () => {
  const ref = referenceCheckpointConformanceImplementation;
  const ossl = opensslCheckpointConformanceImplementation;
  const manifest = checkpointVectors.manifest;
  const files = checkpointVectors.files;
  const keys = new Map((manifest.keys ?? []).map((entry) => [entry.name, entry]));
  const jwk = (name: string) => {
    const entry = keys.get(name);
    assert.ok(entry?.publicKey, `unknown key ${name}`);
    const file = files[entry.publicKey] as { publicKeyJwk: never };
    return file.publicKeyJwk;
  };
  const codeSet = (errors: Array<{ code: string }>): string[] => [...new Set(errors.map((issue) => issue.code))].sort();
  let compared = 0;

  for (const testCase of manifest.cases) {
    const options = (testCase.options ?? {}) as Record<string, unknown>;
    if (testCase.kind === 'checkpoint') {
      const checkpoint = files[testCase.input as string];
      const opts = {
        ...(typeof options.signerKey === 'string' ? { signerPublicKeyJwk: jwk(options.signerKey) } : {}),
        ...(options.now !== undefined ? { now: options.now } : {}),
        ...(options.maxAgeMs !== undefined ? { maxAgeMs: options.maxAgeMs } : {}),
        ...(options.expectedSignerKeyId !== undefined ? { expectedSignerKeyId: options.expectedSignerKeyId } : {}),
      };
      const a = await ref.verifyChainCheckpoint(checkpoint, opts as never);
      const b = await ossl.verifyChainCheckpoint(checkpoint, opts as never);
      assert.equal(b.ok, a.ok, `${testCase.id}: ok`);
      assert.equal(b.trusted, a.trusted, `${testCase.id}: trusted`);
      assert.equal(b.digest, a.digest, `${testCase.id}: digest`);
      assert.deepEqual(codeSet(b.errors), codeSet(a.errors), `${testCase.id}: error code set`);
      compared += 1;
    } else if (testCase.kind === 'chain-checkpoint') {
      const input = testCase.input as { receipts: unknown; checkpoint: string };
      const receipts = Array.isArray(input.receipts) ? input.receipts.map((refPath) => files[refPath as string]) : input.receipts;
      const checkpoint = files[input.checkpoint];
      const opts = {
        ...(typeof options.issuerKey === 'string' ? { issuerPublicKeyJwk: jwk(options.issuerKey) } : {}),
        ...(typeof options.signerKey === 'string' ? { signerPublicKeyJwk: jwk(options.signerKey) } : {}),
        ...(options.now !== undefined ? { now: options.now } : {}),
        ...(options.maxAgeMs !== undefined ? { maxAgeMs: options.maxAgeMs } : {}),
        ...(options.requireApproval !== undefined ? { requireApproval: options.requireApproval } : {}),
        ...(options.expectedSignerKeyId !== undefined ? { expectedSignerKeyId: options.expectedSignerKeyId } : {}),
      };
      const a = await ref.verifyChainAgainstCheckpoint(receipts, checkpoint, opts as never);
      const b = await ossl.verifyChainAgainstCheckpoint(receipts, checkpoint, opts as never);
      assert.equal(b.ok, a.ok, `${testCase.id}: ok`);
      assert.equal(b.trusted, a.trusted, `${testCase.id}: trusted`);
      assert.equal(b.receiptsChecked, a.receiptsChecked, `${testCase.id}: receiptsChecked`);
      assert.equal(b.checkpointSeq, a.checkpointSeq, `${testCase.id}: checkpointSeq`);
      assert.equal(b.digest, a.digest, `${testCase.id}: digest`);
      assert.deepEqual(codeSet(b.errors), codeSet(a.errors), `${testCase.id}: error code set`);
      assert.equal(b.errors[0]?.index, a.errors[0]?.index, `${testCase.id}: first error index`);
      assert.equal(b.errors[0]?.seq, a.errors[0]?.seq, `${testCase.id}: first error seq`);
      compared += 1;
    }
  }
  const expectedCompared = manifest.cases.filter((entry) => entry.kind === 'checkpoint' || entry.kind === 'chain-checkpoint').length;
  assert.equal(compared, expectedCompared);
  assert.ok(compared >= 40);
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
  for (const key of ['canonicalJson', 'fingerprint', 'verifyChainCheckpoint', 'verifyChainAgainstCheckpoint', 'createChainCheckpoint']) {
    assert.equal(typeof (opensslCheckpointConformanceImplementation as unknown as Record<string, unknown>)[key], 'function', key);
  }
  // The checkpoint implementation defines its own signing prefix/digest code in tools/, not via src/ runtime imports.
  assert.match(text, /CHECKPOINT_SIGNATURE_PREFIX = 'omni-receipt-v1:checkpoint:'/);
  assert.match(text, /function verifyChainCheckpoint\(/);
  assert.match(text, /function verifyChainAgainstCheckpoint\(/);
  assert.match(text, /function createChainCheckpoint\(/);
});

test('CLI conformance --implementation openssl passes all suites; default runs receipt-v1 + checkpoint-v1; unknown names are usage errors', () => {
  const checkpointTotal = checkpointVectors.manifest.cases.length;
  const opensslRun = runCli(['conformance', '--implementation', 'openssl', '--json']);
  assert.equal(opensslRun.status, 0, opensslRun.stderr);
  const opensslReport = JSON.parse(opensslRun.stdout) as {
    ok: boolean; suite: string; total: number; passed: number; failed: number;
    suites: Array<{ name: string; total: number; passed: number; ok: boolean }>;
  };
  assert.equal(opensslReport.ok, true);
  assert.equal(opensslReport.suite, 'all');
  assert.equal(opensslReport.total, 80 + checkpointTotal);
  assert.equal(opensslReport.passed, 80 + checkpointTotal);
  assert.equal(opensslReport.failed, 0);
  assert.deepEqual(opensslReport.suites.map((suite) => suite.name), ['receipt-v1', 'checkpoint-v1']);
  assert.equal(opensslReport.suites[0]?.total, 80);
  assert.equal(opensslReport.suites[1]?.total, checkpointTotal);
  assert.equal(opensslReport.suites.every((suite) => suite.ok), true);

  const opensslHuman = runCli(['conformance', '--implementation', 'openssl']);
  assert.equal(opensslHuman.status, 0, opensslHuman.stderr);
  assert.match(opensslHuman.stdout, /implementation: openssl/);
  assert.match(opensslHuman.stdout, /80\/80 cases passed, 0 failed/);
  assert.match(opensslHuman.stdout, new RegExp(`${checkpointTotal}\\/${checkpointTotal} cases passed, 0 failed`));
  assert.match(opensslHuman.stdout, new RegExp(`TOTAL: ${80 + checkpointTotal}\\/${80 + checkpointTotal} cases passed, 0 failed`));

  // --suite selects one suite for either implementation (the 80 receipt-v1 vectors are unchanged).
  const receiptOnly = runCli(['conformance', '--suite', 'receipt-v1', '--implementation', 'openssl', '--json']);
  assert.equal(receiptOnly.status, 0, receiptOnly.stderr);
  const receiptReport = JSON.parse(receiptOnly.stdout) as { suite: string; total: number; passed: number; ok: boolean };
  assert.equal(receiptReport.suite, 'omni-receipt-conformance');
  assert.equal(receiptReport.total, 80);
  assert.equal(receiptReport.passed, 80);
  assert.equal(receiptReport.ok, true);
  const checkpointOnly = runCli(['conformance', '--suite', 'checkpoint-v1', '--implementation', 'openssl', '--json']);
  assert.equal(checkpointOnly.status, 0, checkpointOnly.stderr);
  const checkpointReport = JSON.parse(checkpointOnly.stdout) as { suite: string; total: number; passed: number; ok: boolean };
  assert.equal(checkpointReport.suite, 'omni-receipt-checkpoint-conformance');
  assert.equal(checkpointReport.total, checkpointTotal);
  assert.equal(checkpointReport.passed, checkpointTotal);
  assert.equal(checkpointReport.ok, true);

  const referenceRun = runCli(['conformance', '--implementation', 'reference', '--json']);
  assert.equal(referenceRun.status, 0, referenceRun.stderr);
  assert.equal((JSON.parse(referenceRun.stdout) as { passed: number }).passed, 80 + checkpointTotal);
  const defaultRun = runCli(['conformance', '--json']);
  assert.equal(defaultRun.status, 0, defaultRun.stderr);
  assert.equal(JSON.parse(defaultRun.stdout).passed, 80 + checkpointTotal);

  assert.equal(runCli(['conformance', '--implementation', 'nope']).status, 2);
  assert.equal(runCli(['conformance', '--implementation']).status, 2);
  assert.equal(runCli(['conformance', '--suite', 'nope']).status, 2);
  assert.equal(runCli(['conformance', '--suite', 'all', '--vectors', VECTORS_DIR]).status, 2);
});
