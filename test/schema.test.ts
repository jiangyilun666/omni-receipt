import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { loadSchemas, loadVectorsDir } from '../tools/load-suite.ts';
import { validateSchema } from '../tools/schema-validator.ts';

const SCHEMA_DIR = fileURLToPath(new URL('../schema', import.meta.url));
const VECTORS_DIR = fileURLToPath(new URL('../vectors/receipt-v1', import.meta.url));
const schemas = loadSchemas(SCHEMA_DIR);
const vectors = loadVectorsDir(VECTORS_DIR);
const expectations = vectors.manifest.schemaExpectations as Record<string, boolean>;
const context = { schemas };
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

function schemaForFixture(path: string): string {
  if (path.startsWith('cases/receipt/')) return 'receipt.schema.json';
  if (path.startsWith('cases/chain/')) return 'receipt.schema.json';
  if (path.startsWith('cases/approval/')) return 'approval-attestation.schema.json';
  if (path.startsWith('cases/bundle/')) return 'receipt-bundle.schema.json';
  throw new Error(`no schema mapping for ${path}`);
}

test('schema files are valid draft 2020-12 JSON and cover the wire objects and the checkpoint artefact', () => {
  assert.deepEqual(Object.keys(schemas).sort(), [
    'approval-attestation.schema.json', 'chain-checkpoint.schema.json', 'receipt-bundle.schema.json', 'receipt.schema.json',
  ]);
  for (const [name, schema] of Object.entries(schemas)) {
    assert.equal(typeof schema, 'object', name);
    const record = schema as Record<string, unknown>;
    assert.equal(record.$schema, 'https://json-schema.org/draft/2020-12/schema', name);
    assert.equal(typeof record.title, 'string', name);
    assert.equal(typeof record.description, 'string', name);
    // draft 2020-12 uses $defs (not definitions).
    assert.equal(typeof record.$defs, 'object', name);
    assert.equal(record.definitions, undefined, name);
  }
  // Round-trip: the files are parseable JSON text.
  for (const name of Object.keys(schemas)) {
    assert.doesNotThrow(() => JSON.parse(JSON.stringify(schemas[name])), name);
  }
});

test('structural schema validation agrees with the vector fixtures (valid fixtures pass, invalid fixtures fail)', () => {
  const failures: string[] = [];
  let checked = 0;
  for (const [path, expectedValid] of Object.entries(expectations)) {
    assert.ok(Object.prototype.hasOwnProperty.call(vectors.files, path), `missing fixture ${path}`);
    const schemaName = schemaForFixture(path);
    const errors = validateSchema(vectors.files[path], schemaName, context);
    checked += 1;
    if ((errors.length === 0) !== expectedValid) {
      failures.push(`${path}: expected ${expectedValid ? 'schema-valid' : 'schema-invalid'}, got ${errors.length === 0 ? 'valid' : `invalid (${errors[0]})`}`);
    }
  }
  assert.equal(failures.length, 0, failures.join('\n'));
  assert.ok(checked >= 35, `expected fixtures to be checked, got ${checked}`);
  assert.ok(Object.values(expectations).some(Boolean));
  assert.ok(Object.values(expectations).some((value) => !value));
});

test('schema-valid vectors include tampered receipts: the schema is structural and does not verify signatures', () => {
  // A tampered outcome still fits the schema (the signature is what is wrong); the normative
  // verifier, not the schema, rejects it. This documents the schema's honesty boundary.
  const tampered = vectors.files['cases/receipt/tampered-outcome.json'];
  assert.equal(expectations['cases/receipt/tampered-outcome.json'], true);
  assert.deepEqual(validateSchema(tampered, 'receipt.schema.json', context), []);
});

test('receipt and approval schemas reject missing required fields, bad enums, bad patterns and bad versions (spot rules)', () => {
  const validReceipt = clone(vectors.files['cases/receipt/valid-without-approval.json']) as Record<string, any>;
  assert.deepEqual(validateSchema(validReceipt, 'receipt.schema.json', context), []);

  const missingOutcome = clone(validReceipt);
  delete missingOutcome.body.outcome;
  assert.ok(validateSchema(missingOutcome, 'receipt.schema.json', context).some((error) => /missing required property "outcome"/.test(error)));

  const badDecision = clone(validReceipt);
  badDecision.body.decision.decision = 'maybe';
  assert.ok(validateSchema(badDecision, 'receipt.schema.json', context).some((error) => /not one of/.test(error)));

  const badVersion = clone(validReceipt);
  badVersion.body.version = 2;
  assert.ok(validateSchema(badVersion, 'receipt.schema.json', context).some((error) => /expected const 1/.test(error)));

  const badSignature = clone(validReceipt);
  badSignature.signature.alg = 'ES384';
  assert.ok(validateSchema(badSignature, 'receipt.schema.json', context).length > 0);

  const badTimestamp = clone(validReceipt);
  badTimestamp.body.issuedAt = '2026-12-16 10:00:32';
  assert.ok(validateSchema(badTimestamp, 'receipt.schema.json', context).some((error) => /does not match pattern/.test(error)));

  const badChain = clone(validReceipt);
  badChain.body.chain = { chainId: 'c', seq: 1, prevReceipt: 'a'.repeat(64) };
  assert.ok(validateSchema(badChain, 'receipt.schema.json', context).length > 0, 'seq 1 must have a null prevReceipt');

  const validChain = clone(validReceipt);
  validChain.body.chain = { chainId: 'c', seq: 2, prevReceipt: 'a'.repeat(64) };
  assert.deepEqual(validateSchema(validChain, 'receipt.schema.json', context), []);

  const validApproval = clone(vectors.files['cases/approval/valid.json']) as Record<string, any>;
  assert.deepEqual(validateSchema(validApproval, 'approval-attestation.schema.json', context), []);
  const missingApprover = clone(validApproval);
  delete missingApprover.payload.approver.keyId;
  assert.ok(validateSchema(missingApprover, 'approval-attestation.schema.json', context).some((error) => /missing required property "keyId"/.test(error)));
  const badExpires = clone(validApproval);
  badExpires.payload.expiresAt = '2026-12-16T10:15:00+00:00';
  assert.ok(validateSchema(badExpires, 'approval-attestation.schema.json', context).some((error) => /does not match pattern/.test(error)));
});

test('bundle schema requires a non-empty receipt list, rejects empty receipts arrays and private key material', () => {
  const validBundle = clone(vectors.files['cases/bundle/valid.bundle.json']) as Record<string, any>;
  assert.deepEqual(validateSchema(validBundle, 'receipt-bundle.schema.json', context), []);

  const empty = clone(validBundle);
  empty.receipts = [];
  assert.ok(validateSchema(empty, 'receipt-bundle.schema.json', context).some((error) => /fewer than minItems/.test(error)));

  const privateKey = clone(validBundle);
  privateKey.keys.issuers[0].publicKeyJwk.d = 'c2VjcmV0';
  assert.ok(validateSchema(privateKey, 'receipt-bundle.schema.json', context).some((error) => /must not match the "not" schema|"d"/.test(error)));

  const wrongCurve = clone(validBundle);
  wrongCurve.keys.issuers[0].publicKeyJwk.crv = 'P-384';
  assert.ok(validateSchema(wrongCurve, 'receipt-bundle.schema.json', context).length > 0);

  const badVersion = clone(validBundle);
  badVersion.bundleVersion = 2;
  assert.ok(validateSchema(badVersion, 'receipt-bundle.schema.json', context).some((error) => /expected const 1/.test(error)));

  const missingKeys = clone(validBundle);
  delete missingKeys.keys;
  assert.ok(validateSchema(missingKeys, 'receipt-bundle.schema.json', context).some((error) => /missing required property "keys"/.test(error)));
});

test('schemas allow extra members for forward compatibility (SPEC §2), inside and outside the signed body', () => {
  const receipt = clone(vectors.files['cases/receipt/valid-without-approval.json']) as Record<string, any>;
  receipt.envelopeExtra = { anything: [1, 2, 3] };
  receipt.body.futureField = { nested: true };
  receipt.body.action.futureField = 'x';
  receipt.signature.futureField = 'y';
  assert.deepEqual(validateSchema(receipt, 'receipt.schema.json', context), []);

  const approval = clone(vectors.files['cases/approval/valid.json']) as Record<string, any>;
  approval.payload.futureField = null;
  approval.futureField = 1;
  assert.deepEqual(validateSchema(approval, 'approval-attestation.schema.json', context), []);

  const bundle = clone(vectors.files['cases/bundle/valid.bundle.json']) as Record<string, any>;
  bundle.futureField = 'ok';
  bundle.keys.futureField = 'ok';
  assert.deepEqual(validateSchema(bundle, 'receipt-bundle.schema.json', context), []);
});

test('chain-checkpoint schema describes checkpointVersion 1 and rejects bad shape/version/pattern (structural only)', () => {
  const valid = {
    checkpointVersion: 1,
    chainId: 'chain-a',
    seq: 3,
    headDigest: 'a'.repeat(64),
    headReceiptId: 'rcpt-3',
    issuedAt: '2026-12-16T10:01:00.000Z',
    signer: { keyId: 'checkpoint-signer', id: 'checkpoint-service', name: 'Checkpoint service' },
    signature: { alg: 'ES256', value: 'A'.repeat(86) },
  };
  assert.deepEqual(validateSchema(valid, 'chain-checkpoint.schema.json', context), []);

  const missingSigner = clone(valid) as Record<string, any>;
  delete missingSigner.signer;
  assert.ok(validateSchema(missingSigner, 'chain-checkpoint.schema.json', context).some((error) => /missing required property "signer"/.test(error)));

  const badVersion = clone(valid) as Record<string, any>;
  badVersion.checkpointVersion = 2;
  assert.ok(validateSchema(badVersion, 'chain-checkpoint.schema.json', context).some((error) => /expected const 1/.test(error)));

  const badSeq = clone(valid) as Record<string, any>;
  badSeq.seq = 0;
  assert.ok(validateSchema(badSeq, 'chain-checkpoint.schema.json', context).some((error) => /below minimum 1/.test(error)));

  const badDigest = clone(valid) as Record<string, any>;
  badDigest.headDigest = 'not-a-digest';
  assert.ok(validateSchema(badDigest, 'chain-checkpoint.schema.json', context).some((error) => /does not match pattern/.test(error)));

  const badTimestamp = clone(valid) as Record<string, any>;
  badTimestamp.issuedAt = '2026-12-16 10:01:00';
  assert.ok(validateSchema(badTimestamp, 'chain-checkpoint.schema.json', context).some((error) => /does not match pattern/.test(error)));

  const badSigner = clone(valid) as Record<string, any>;
  delete badSigner.signer.keyId;
  assert.ok(validateSchema(badSigner, 'chain-checkpoint.schema.json', context).some((error) => /missing required property "keyId"/.test(error)));

  const badSignature = clone(valid) as Record<string, any>;
  badSignature.signature.alg = 'ES384';
  assert.ok(validateSchema(badSignature, 'chain-checkpoint.schema.json', context).length > 0);

  // Extra members are allowed (forward compatibility, SPEC §2).
  const extra = clone(valid) as Record<string, any>;
  extra.futureField = { anything: [1, 2, 3] };
  extra.signer.futureField = 'x';
  assert.deepEqual(validateSchema(extra, 'chain-checkpoint.schema.json', context), []);

  // The schema is structural: a checkpoint with a plausible shape but an arbitrary signature passes.
  const bogusSignature = clone(valid) as Record<string, any>;
  bogusSignature.signature.value = 'B'.repeat(86);
  assert.deepEqual(validateSchema(bogusSignature, 'chain-checkpoint.schema.json', context), []);
});
