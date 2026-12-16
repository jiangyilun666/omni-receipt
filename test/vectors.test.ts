import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import {
  referenceConformanceImplementation,
  runConformanceVectors,
} from '../src/index.ts';
import type { ConformanceCase, ConformanceManifest, ConformanceVectors } from '../src/index.ts';
import { loadVectorsDir } from '../tools/load-suite.ts';

const VECTORS_DIR = fileURLToPath(new URL('../vectors/receipt-v1', import.meta.url));
const vectors = loadVectorsDir(VECTORS_DIR);
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

test('committed v1 conformance suite is well-formed and passes the reference implementation', async () => {
  assert.equal(vectors.manifest.suite, 'omni-receipt-conformance');
  assert.equal(vectors.manifest.formatVersion, 1);
  assert.equal(typeof vectors.manifest.suiteVersion, 'string');
  const report = await runConformanceVectors(vectors);
  assert.equal(report.ok, true, JSON.stringify(report.cases.filter((entry) => !entry.passed), null, 2));
  assert.equal(report.failed, 0);
  assert.equal(report.total, report.passed);
  assert.ok(report.total >= 70, `expected a substantial suite, got ${report.total}`);
  assert.deepEqual(
    Object.keys(report.byKind).sort(),
    ['approval', 'bundle', 'canonical', 'chain', 'issue-approval', 'issue-receipt', 'receipt'],
  );
  for (const level of ['L1', 'L2', 'L3', 'L4', 'L5']) {
    assert.equal(report.levels[level as 'L1']?.ok, true, `${level} should pass`);
    assert.ok((report.levels[level as 'L1']?.total ?? 0) > 0, `${level} should cover cases`);
  }
  // One example per feature family is present in the suite.
  const kinds = new Set(vectors.manifest.cases.map((entry) => entry.kind));
  for (const kind of ['canonical', 'receipt', 'approval', 'chain', 'bundle', 'issue-receipt', 'issue-approval']) {
    assert.ok(kinds.has(kind as never), `missing kind ${kind}`);
  }
});

test('every manifest case is fully specified and every fixture it names exists', () => {
  const ids = new Set<string>();
  const keys = new Map((vectors.manifest.keys ?? []).map((entry) => [entry.name, entry]));
  assert.ok(keys.size >= 3);
  for (const entry of vectors.manifest.keys ?? []) {
    assert.equal(entry.testOnly, true);
    assert.match(String(entry.warning), /never use it in production/i);
    assert.match(String(entry.keyFingerprint), /^[0-9a-f]{64}$/);
  }
  for (const testCase of vectors.manifest.cases) {
    assert.equal(ids.has(testCase.id), false, `duplicate id ${testCase.id}`);
    ids.add(testCase.id);
    assert.equal(typeof testCase.description, 'string');
    assert.ok(Array.isArray(testCase.levels) && testCase.levels.length > 0, `case ${testCase.id} has no levels`);
    assert.equal(typeof testCase.expect?.ok, 'boolean', `case ${testCase.id} needs expect.ok`);
    assert.ok(Array.isArray(testCase.expect?.errorCodes), `case ${testCase.id} needs expect.errorCodes`);
    if (testCase.expect?.ok === false) {
      assert.ok((testCase.expect.errorCodes ?? []).length > 0, `negative case ${testCase.id} has no expected errorCodes`);
    }
    if (testCase.kind === 'canonical') continue;
    const refs: unknown[] = testCase.kind === 'chain'
      ? (testCase.input as unknown[])
      : (testCase.kind === 'issue-receipt' || testCase.kind === 'issue-approval') ? [] : [testCase.input];
    for (const ref of refs) {
      if (typeof ref === 'string') {
        assert.ok(Object.prototype.hasOwnProperty.call(vectors.files, ref), `case ${testCase.id} references missing fixture ${ref}`);
      }
    }
    if (testCase.kind === 'issue-receipt' && typeof (testCase.input as { approval?: unknown }).approval === 'string') {
      const ref = (testCase.input as { approval: string }).approval;
      assert.ok(Object.prototype.hasOwnProperty.call(vectors.files, ref), `case ${testCase.id} references missing approval fixture ${ref}`);
    }
    for (const field of ['issuerKey', 'approverKey']) {
      const value = testCase.options?.[field];
      if (typeof value === 'string') assert.ok(keys.has(value), `case ${testCase.id} uses unknown key ${value}`);
    }
    for (const field of ['trustedIssuerKeys', 'trustedApproverKeys']) {
      const list = testCase.options?.[field];
      if (Array.isArray(list)) {
        for (const pin of list) {
          if (typeof pin === 'string' && pin.startsWith('@')) assert.ok(keys.has(pin.slice(1)), `case ${testCase.id} pins unknown key ${pin}`);
        }
      }
    }
  }
});

test('schemaExpectations covers every receipt, approval, chain and bundle fixture', () => {
  const expectations = vectors.manifest.schemaExpectations as Record<string, boolean>;
  const expected = Object.keys(vectors.files)
    .filter((path) => /^cases\/(receipt|approval|chain|bundle)\//.test(path))
    .sort();
  assert.deepEqual(Object.keys(expectations).sort(), expected);
  for (const path of expected) assert.equal(typeof expectations[path], 'boolean', path);
});

test('failure cases are not accidentally passing: flipping every non-canonical expectation makes the runner fail', async () => {
  const flipped: ConformanceVectors = {
    manifest: clone(vectors.manifest) as ConformanceManifest,
    files: vectors.files,
  };
  const flippedIds = new Set<string>();
  for (const testCase of flipped.manifest.cases as ConformanceCase[]) {
    if (testCase.kind === 'canonical') continue;
    const expect = testCase.expect;
    if (expect?.ok === false) {
      testCase.expect = { ok: true, errorCodes: [] };
    } else {
      testCase.expect = { ok: false, errorCodes: ['signature-invalid'] };
    }
    flippedIds.add(testCase.id);
  }
  const report = await runConformanceVectors(flipped);
  assert.equal(report.ok, false);
  assert.equal(report.failed, flippedIds.size);
  for (const entry of report.cases) {
    if (flippedIds.has(entry.id)) assert.equal(entry.passed, false, `${entry.id} should fail with a flipped expectation`);
    else assert.equal(entry.passed, true, `${entry.id} (canonical) should still pass`);
  }
});

test('every negative vector really fails on the reference verifier with the recorded code set', async () => {
  // The runner already checks this; this test re-runs the negative cases against the implementation
  // adapter directly and asserts they are not silently accepted.
  const report = await runConformanceVectors(vectors);
  const negative = vectors.manifest.cases.filter((entry) => entry.expect?.ok === false);
  assert.ok(negative.length >= 20);
  for (const testCase of negative) {
    const entry = report.cases.find((candidate) => candidate.id === testCase.id);
    assert.ok(entry, testCase.id);
    assert.equal(entry.passed, true, `${testCase.id}: ${entry.problems.join('; ')}`);
    assert.equal(testCase.expect?.ok, false);
  }
  // Direct spot check independent of the manifest: a tampered fixture must fail plain verifyReceipt.
  const tampered = vectors.files['cases/receipt/tampered-outcome.json'];
  const issuerKey = vectors.files['keys/test-issuer-key.public.json'] as { publicKeyJwk: never };
  const approverKey = vectors.files['keys/test-approver-key.public.json'] as { publicKeyJwk: never };
  const result = await referenceConformanceImplementation.verifyReceipt(tampered, {
    issuerPublicKeyJwk: issuerKey.publicKeyJwk,
    approverPublicKeyJwk: approverKey.publicKeyJwk,
    now: '2026-12-16T10:01:00.000Z',
    requireApproval: true,
  });
  assert.equal(result.ok, false);
  assert.deepEqual([...new Set(result.errors.map((issue) => issue.code))], ['signature-invalid']);
});

test('runner respects an alternative implementation adapter and reports missing operations as failed cases', async () => {
  const broken = await runConformanceVectors(vectors, {
    implementation: {
      verifyReceipt: async () => ({ ok: true, errors: [] }),
    },
  });
  assert.equal(broken.ok, false);
  assert.equal(broken.cases.find((entry) => entry.id === 'receipt-wrong-issuer-key')?.passed, false);
  // Positive receipt cases whose manifest records a digest still fail: the stub returns none.
  assert.equal(broken.cases.find((entry) => entry.id === 'receipt-valid-with-approval')?.passed, false);
  // A positive receipt case without a recorded digest passes with the stub, proving only verifyReceipt was replaced.
  assert.equal(broken.cases.find((entry) => entry.id === 'receipt-expected-ids-and-params-match')?.passed, true);
  // Approval and chain/bundle cases still use the reference operations.
  assert.equal(broken.cases.find((entry) => entry.id === 'approval-valid')?.passed, true);
  assert.equal(broken.cases.find((entry) => entry.id === 'chain-valid')?.passed, true);

  const noIssuing = await runConformanceVectors(vectors, {
    implementation: { issueReceipt: undefined, issueApprovalAttestation: undefined },
  });
  assert.equal(noIssuing.ok, false);
  for (const id of ['issue-receipt-with-approval', 'issue-receipt-without-approval', 'issue-approval']) {
    const entry = noIssuing.cases.find((candidate) => candidate.id === id);
    assert.equal(entry?.passed, false, id);
    assert.match(entry?.problems.join(' '), /does not provide/);
  }
});

test('runner throws for a malformed suite but reports case-level problems as failures', async () => {
  const duplicate = clone(vectors.manifest) as ConformanceManifest;
  (duplicate.cases as ConformanceCase[]).push(clone(duplicate.cases[0] as ConformanceCase));
  await assert.rejects(() => runConformanceVectors({ manifest: duplicate, files: vectors.files }), /duplicate case id/);

  const badFormat = clone(vectors.manifest) as ConformanceManifest;
  (badFormat as unknown as Record<string, unknown>).formatVersion = 2;
  await assert.rejects(() => runConformanceVectors({ manifest: badFormat, files: vectors.files }), /formatVersion/);

  const missingFile: ConformanceVectors = {
    manifest: clone(vectors.manifest) as ConformanceManifest,
    files: { ...vectors.files },
  };
  const target = missingFile.manifest.cases.find((entry) => entry.id === 'receipt-valid-without-approval') as ConformanceCase;
  target.input = 'cases/receipt/does-not-exist.json';
  const report = await runConformanceVectors(missingFile);
  assert.equal(report.ok, false);
  const failed = report.cases.find((entry) => entry.id === 'receipt-valid-without-approval');
  assert.equal(failed?.passed, false);
  assert.match(failed?.problems.join(' '), /missing fixture/);

  // A negative case without expected error codes is a suite defect, reported as a failed case.
  const emptyExpectation: ConformanceVectors = {
    manifest: clone(vectors.manifest) as ConformanceManifest,
    files: vectors.files,
  };
  const negative = emptyExpectation.manifest.cases.find((entry) => entry.expect?.ok === false) as ConformanceCase;
  negative.expect = { ok: false, errorCodes: [] };
  const report2 = await runConformanceVectors(emptyExpectation);
  assert.equal(report2.cases.find((entry) => entry.id === negative.id)?.passed, false);
  assert.match(report2.cases.find((entry) => entry.id === negative.id)?.problems.join(' ') ?? '', /suite defect/);
});
