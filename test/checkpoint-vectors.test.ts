import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import {
  referenceCheckpointConformanceImplementation,
  runCheckpointConformanceVectors,
} from '../src/index.ts';
import type {
  CheckpointConformanceVectors, ConformanceCase, ConformanceManifest,
} from '../src/index.ts';
import { loadVectorsDir } from '../tools/load-suite.ts';

const VECTORS_DIR = fileURLToPath(new URL('../vectors/checkpoint-v1', import.meta.url));
const vectors = loadVectorsDir(VECTORS_DIR);
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

test('committed checkpoint-v1 suite is well-formed and passes the reference implementation', async () => {
  assert.equal(vectors.manifest.suite, 'omni-receipt-checkpoint-conformance');
  assert.equal(vectors.manifest.suiteVersion, '1.0.0');
  assert.equal(vectors.manifest.formatVersion, 1);
  assert.equal(vectors.manifest['checkpointVersion'], 1);
  const report = await runCheckpointConformanceVectors(vectors);
  assert.equal(report.ok, true, JSON.stringify(report.cases.filter((entry) => !entry.passed), null, 2));
  assert.equal(report.failed, 0);
  assert.equal(report.total, report.passed);
  assert.ok(report.total >= 45, `expected a substantial checkpoint suite, got ${report.total}`);
  assert.deepEqual(Object.keys(report.byKind).sort(), ['chain-checkpoint', 'checkpoint', 'issue-checkpoint']);
  const kinds = new Set(vectors.manifest.cases.map((entry) => entry.kind));
  for (const kind of ['checkpoint', 'chain-checkpoint', 'issue-checkpoint']) assert.ok(kinds.has(kind as never), `missing kind ${kind}`);
});

test('every checkpoint manifest case is fully specified, keys are marked testOnly, and every fixture it names exists', () => {
  const ids = new Set<string>();
  const keys = new Map((vectors.manifest.keys ?? []).map((entry) => [entry.name, entry]));
  assert.ok(keys.size >= 4);
  for (const entry of vectors.manifest.keys ?? []) {
    assert.equal(entry.testOnly, true, entry.name);
    assert.match(String(entry.warning), /never use it in production/i);
    assert.match(String(entry.keyFingerprint), /^[0-9a-f]{64}$/);
    assert.match(String(entry.publicKey), /^keys\//);
    assert.match(String(entry.privateKey), /^keys\//);
    assert.equal(Object.prototype.hasOwnProperty.call(vectors.files, entry.publicKey as string), true, entry.name);
  }
  const allCases = vectors.manifest.cases as ConformanceCase[];
  for (const testCase of allCases) {
    assert.equal(ids.has(testCase.id), false, `duplicate id ${testCase.id}`);
    ids.add(testCase.id);
    assert.equal(typeof testCase.description, 'string');
    assert.equal(typeof testCase.expect?.ok, 'boolean', `case ${testCase.id} needs expect.ok`);
    assert.ok(Array.isArray(testCase.expect?.errorCodes), `case ${testCase.id} needs expect.errorCodes`);
    if (testCase.expect?.ok === false) {
      assert.ok((testCase.expect.errorCodes ?? []).length > 0, `negative case ${testCase.id} has no expected errorCodes`);
    } else {
      assert.equal((testCase.expect?.errorCodes ?? []).length, 0, `positive case ${testCase.id} lists error codes`);
    }
    const refs: string[] = [];
    if (testCase.kind === 'checkpoint') refs.push(testCase.input as string);
    if (testCase.kind === 'issue-checkpoint') refs.push(...(testCase.input as string[]));
    if (testCase.kind === 'chain-checkpoint') {
      const input = testCase.input as { receipts: unknown; checkpoint: string };
      refs.push(input.checkpoint);
      if (Array.isArray(input.receipts)) refs.push(...(input.receipts as string[]));
    }
    for (const ref of refs) {
      assert.equal(typeof ref, 'string', `case ${testCase.id} has a non-string fixture ref`);
      assert.equal(Object.prototype.hasOwnProperty.call(vectors.files, ref), true, `case ${testCase.id} references missing fixture ${ref}`);
    }
    for (const field of ['signerKey', 'issuerKey']) {
      const value = testCase.options?.[field];
      if (typeof value === 'string') assert.ok(keys.has(value), `case ${testCase.id} uses unknown key ${value}`);
      if (value === null) assert.equal(field === 'issuerKey', false, `case ${testCase.id} cannot omit issuerKey`);
    }
  }
});

test('every negative checkpoint vector fails on the reference verifier with the recorded code set', async () => {
  const report = await runCheckpointConformanceVectors(vectors);
  const negative = vectors.manifest.cases.filter((entry) => entry.expect?.ok === false);
  assert.ok(negative.length >= 20, `expected many negative cases, got ${negative.length}`);
  for (const testCase of negative) {
    const entry = report.cases.find((candidate) => candidate.id === testCase.id);
    assert.ok(entry, testCase.id);
    assert.equal(entry.passed, true, `${testCase.id}: ${entry.problems.join('; ')}`);
  }
});

test('flipping every checkpoint expectation makes the runner fail', async () => {
  const flipped: CheckpointConformanceVectors = {
    manifest: clone(vectors.manifest) as ConformanceManifest,
    files: vectors.files,
  };
  const flippedIds = new Set<string>();
  for (const testCase of flipped.manifest.cases as ConformanceCase[]) {
    if (testCase.expect?.ok === false) {
      testCase.expect = { ok: true, errorCodes: [] };
    } else {
      testCase.expect = { ok: false, errorCodes: ['signature-invalid'] };
    }
    delete testCase.expect.trusted;
    delete testCase.expect.digest;
    delete testCase.expect.receiptsChecked;
    delete testCase.expect.checkpointSeq;
    delete testCase.expect.firstErrorIndex;
    delete testCase.expect.firstErrorSeq;
    flippedIds.add(testCase.id);
  }
  const report = await runCheckpointConformanceVectors(flipped);
  assert.equal(report.ok, false);
  assert.equal(report.failed, flippedIds.size);
  for (const entry of report.cases) {
    assert.equal(entry.passed, false, `${entry.id} should fail with a flipped expectation`);
  }
});

test('runner reports missing operations as failed cases and honours an alternative adapter', async () => {
  const noIssuing = await runCheckpointConformanceVectors(vectors, {
    implementation: { createChainCheckpoint: undefined },
  });
  assert.equal(noIssuing.ok, false);
  for (const id of ['issue-checkpoint-valid', 'issue-checkpoint-seq2', 'issue-checkpoint-other-label']) {
    const entry = noIssuing.cases.find((candidate) => candidate.id === id);
    assert.equal(entry?.passed, false, id);
    assert.match(entry?.problems.join(' '), /does not provide createChainCheckpoint/);
  }
  // Verification cases still pass with only createChainCheckpoint removed.
  assert.equal(noIssuing.cases.find((entry) => entry.id === 'checkpoint-valid')?.passed, true);

  // A stub that always accepts must fail every negative verification case (and positive digest expectations).
  const alwaysOk = await runCheckpointConformanceVectors(vectors, {
    implementation: {
      verifyChainCheckpoint: async () => ({ ok: true, trusted: true, errors: [] }),
    },
  });
  assert.equal(alwaysOk.ok, false);
  for (const id of ['checkpoint-wrong-signer-key', 'checkpoint-missing-pin', 'checkpoint-tamper-seq', 'checkpoint-expired']) {
    assert.equal(alwaysOk.cases.find((entry) => entry.id === id)?.passed, false, id);
  }
  // A positive case without a recorded digest/trusted passes with the stub, proving only verifyChainCheckpoint was replaced.
  assert.equal(alwaysOk.cases.find((entry) => entry.id === 'checkpoint-valid-no-age-policy')?.passed, true);
  assert.equal(alwaysOk.cases.find((entry) => entry.id === 'chain-checkpoint-valid')?.passed, true);
});

test('runner throws for a malformed checkpoint suite but reports case-level problems as failures', async () => {
  const duplicate = clone(vectors.manifest) as ConformanceManifest;
  (duplicate.cases as ConformanceCase[]).push(clone(duplicate.cases[0] as ConformanceCase));
  await assert.rejects(() => runCheckpointConformanceVectors({ manifest: duplicate, files: vectors.files }), /duplicate case id/);

  const wrongCheckpointVersion = clone(vectors.manifest) as ConformanceManifest;
  (wrongCheckpointVersion as unknown as Record<string, unknown>).checkpointVersion = 2;
  await assert.rejects(
    () => runCheckpointConformanceVectors({ manifest: wrongCheckpointVersion, files: vectors.files }),
    /checkpointVersion/,
  );

  const noCheckpointVersion = clone(vectors.manifest) as ConformanceManifest;
  delete (noCheckpointVersion as unknown as Record<string, unknown>).checkpointVersion;
  await assert.rejects(
    () => runCheckpointConformanceVectors({ manifest: noCheckpointVersion, files: vectors.files }),
    /checkpointVersion/,
  );

  const badFormat = clone(vectors.manifest) as ConformanceManifest;
  (badFormat as unknown as Record<string, unknown>).formatVersion = 2;
  await assert.rejects(() => runCheckpointConformanceVectors({ manifest: badFormat, files: vectors.files }), /formatVersion/);

  const missingFixture: CheckpointConformanceVectors = {
    manifest: clone(vectors.manifest) as ConformanceManifest,
    files: { ...vectors.files },
  };
  const target = missingFixture.manifest.cases.find((entry) => entry.id === 'checkpoint-valid') as ConformanceCase;
  target.input = 'cases/checkpoint/does-not-exist.json';
  const report = await runCheckpointConformanceVectors(missingFixture);
  assert.equal(report.ok, false);
  const failed = report.cases.find((entry) => entry.id === 'checkpoint-valid');
  assert.equal(failed?.passed, false);
  assert.match(failed?.problems.join(' '), /missing fixture/);

  // A negative case without expected error codes is a suite defect, reported as a failed case.
  const emptyExpectation: CheckpointConformanceVectors = {
    manifest: clone(vectors.manifest) as ConformanceManifest,
    files: vectors.files,
  };
  const negative = emptyExpectation.manifest.cases.find((entry) => entry.expect?.ok === false) as ConformanceCase;
  negative.expect = { ok: false, errorCodes: [] };
  const report2 = await runCheckpointConformanceVectors(emptyExpectation);
  assert.equal(report2.cases.find((entry) => entry.id === negative.id)?.passed, false);
  assert.match(report2.cases.find((entry) => entry.id === negative.id)?.problems.join(' ') ?? '', /suite defect/);
});

test('the reference checkpoint adapter never throws on malformed inputs and fails closed without a pinned signer', async () => {
  const impl = referenceCheckpointConformanceImplementation;
  for (const input of [null, undefined, 42, 'checkpoint', [], {}, { signature: null }]) {
    const result = await impl.verifyChainCheckpoint(input, { signerPublicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' } } as never);
    assert.equal(result.ok, false);
    assert.equal(result.trusted, false);
    assert.ok(result.errors.length > 0);
  }
  const validCheckpoint = vectors.files['cases/checkpoint/valid.json'];
  const noPin = await impl.verifyChainCheckpoint(validCheckpoint, {});
  assert.equal(noPin.ok, false);
  assert.deepEqual([...new Set(noPin.errors.map((issue) => issue.code))], ['checkpoint-signer-key-missing']);
  // Even a "pin" that is only an id label is not trust: there is no id option without a key.
  const keyEntry = (vectors.manifest.keys ?? []).find((entry) => entry.name === 'test-checkpoint-key');
  const keyFile = vectors.files[keyEntry?.publicKey as string] as { publicKeyJwk: never };
  const wrongKeyEntry = (vectors.manifest.keys ?? []).find((entry) => entry.name === 'test-checkpoint-other-key');
  const wrongKeyFile = vectors.files[wrongKeyEntry?.publicKey as string] as { publicKeyJwk: never };
  const ok = await impl.verifyChainCheckpoint(validCheckpoint, { signerPublicKeyJwk: keyFile.publicKeyJwk });
  assert.equal(ok.ok, true);
  const wrong = await impl.verifyChainCheckpoint(validCheckpoint, { signerPublicKeyJwk: wrongKeyFile.publicKeyJwk });
  assert.equal(wrong.ok, false);
  assert.equal(wrong.trusted, false);
});
