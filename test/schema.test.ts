import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadSchemas, loadVectorsDir } from '../tools/load-suite.ts';
import { validateSchema } from '../tools/schema-validator.ts';

const SCHEMA_DIR = fileURLToPath(new URL('../schema', import.meta.url));
const VECTORS_DIR = fileURLToPath(new URL('../vectors/receipt-v1', import.meta.url));
const CHECKPOINT_VECTORS_DIR = fileURLToPath(new URL('../vectors/checkpoint-v1', import.meta.url));
const schemas = loadSchemas(SCHEMA_DIR);
const vectors = loadVectorsDir(VECTORS_DIR);
const checkpointVectors = loadVectorsDir(CHECKPOINT_VECTORS_DIR);
const expectations = vectors.manifest.schemaExpectations as Record<string, boolean>;
const checkpointExpectations = checkpointVectors.manifest.schemaExpectations as Record<string, boolean>;
const context = { schemas };
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

function schemaForFixture(path: string): string {
  if (path.startsWith('cases/receipt/')) return 'receipt.schema.json';
  if (path.startsWith('cases/chain/')) return 'receipt.schema.json';
  if (path.startsWith('cases/approval/')) return 'approval-attestation.schema.json';
  if (path.startsWith('cases/bundle/')) return 'receipt-bundle.schema.json';
  throw new Error(`no schema mapping for ${path}`);
}

test('schema files are valid draft 2020-12 JSON and cover the wire objects and the checkpoint, rotation, revocation, witness, quorum, timestamp, evidence, guard-anchor and evidence-witness artefacts', () => {
  assert.deepEqual(Object.keys(schemas).sort(), [
    'approval-attestation.schema.json', 'approval-quorum.schema.json', 'chain-checkpoint.schema.json',
    'evidence-pack-v2.schema.json', 'evidence-pack.schema.json', 'evidence-witness.schema.json',
    'guard-audit-anchor.schema.json', 'key-rotation.schema.json', 'receipt-bundle.schema.json', 'receipt.schema.json',
    'revocation-list.schema.json', 'timestamp-evidence.schema.json', 'witness-statement.schema.json',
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

test('checkpoint-v1 fixture schema expectations agree with chain-checkpoint and receipt schemas', () => {
  const failures: string[] = [];
  let checked = 0;
  let valid = 0;
  let invalid = 0;
  for (const [path, expectedValid] of Object.entries(checkpointExpectations)) {
    assert.ok(Object.prototype.hasOwnProperty.call(checkpointVectors.files, path), `missing checkpoint fixture ${path}`);
    const schemaName = path.startsWith('cases/checkpoint/') ? 'chain-checkpoint.schema.json' : 'receipt.schema.json';
    const errors = validateSchema(checkpointVectors.files[path], schemaName, context);
    checked += 1;
    if (expectedValid) valid += 1;
    else invalid += 1;
    if ((errors.length === 0) !== expectedValid) {
      failures.push(`${path}: expected ${expectedValid ? 'schema-valid' : 'schema-invalid'}, got ${errors.length === 0 ? 'valid' : `invalid (${errors[0]})`}`);
    }
  }
  assert.equal(failures.length, 0, failures.join('\n'));
  assert.ok(checked >= 30, `expected checkpoint fixtures to be checked, got ${checked}`);
  assert.ok(valid > 0 && invalid > 0);
});

test('key-rotation schema describes rotationVersion 1 and rejects bad shape/version/private material (structural only)', () => {
  const valid = {
    rotationVersion: 1,
    oldKey: { keyId: 'old-key', publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'abc', y: 'def' } },
    newKey: { keyId: 'new-key', publicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'ghi', y: 'jkl' } },
    issuedAt: '2026-12-16T10:00:00.000Z',
    notBefore: '2026-12-16T10:05:00.000Z',
    reason: 'routine rotation',
    signature: { alg: 'ES256', value: 'A'.repeat(86) },
  };
  assert.deepEqual(validateSchema(valid, 'key-rotation.schema.json', context), []);

  const noNewKey = clone(valid) as Record<string, any>;
  delete noNewKey.newKey;
  assert.ok(validateSchema(noNewKey, 'key-rotation.schema.json', context).some((error) => /missing required property "newKey"/.test(error)));

  const badVersion = clone(valid) as Record<string, any>;
  badVersion.rotationVersion = 2;
  assert.ok(validateSchema(badVersion, 'key-rotation.schema.json', context).some((error) => /expected const 1/.test(error)));

  const sameKeyIds = clone(valid) as Record<string, any>;
  sameKeyIds.newKey.keyId = 'old-key';
  // The schema does not compare key ids across members; the normative verifier rejects this. Documented boundary.
  assert.deepEqual(validateSchema(sameKeyIds, 'key-rotation.schema.json', context), []);

  const privateNew = clone(valid) as Record<string, any>;
  privateNew.newKey.publicKeyJwk.d = 'c2VjcmV0';
  assert.ok(validateSchema(privateNew, 'key-rotation.schema.json', context).length > 0);

  const missingPublic = clone(valid) as Record<string, any>;
  delete missingPublic.newKey.publicKeyJwk;
  assert.ok(validateSchema(missingPublic, 'key-rotation.schema.json', context).some((error) => /missing required property "publicKeyJwk"/.test(error)));

  const badTimestamp = clone(valid) as Record<string, any>;
  badTimestamp.issuedAt = '2026-12-16 10:00:00';
  assert.ok(validateSchema(badTimestamp, 'key-rotation.schema.json', context).some((error) => /does not match pattern/.test(error)));

  const badSignature = clone(valid) as Record<string, any>;
  badSignature.signature.alg = 'ES384';
  assert.ok(validateSchema(badSignature, 'key-rotation.schema.json', context).length > 0);

  // Extra members are allowed (forward compatibility, SPEC §2) and are covered by the signature.
  const extra = clone(valid) as Record<string, any>;
  extra.futureField = { anything: [1, 2, 3] };
  extra.newKey.futureField = 'x';
  assert.deepEqual(validateSchema(extra, 'key-rotation.schema.json', context), []);

  // Structural only: an arbitrary signature value with a plausible shape passes.
  const bogusSignature = clone(valid) as Record<string, any>;
  bogusSignature.signature.value = 'B'.repeat(86);
  assert.deepEqual(validateSchema(bogusSignature, 'key-rotation.schema.json', context), []);
});

test('revocation-list schema describes revocationVersion 1 and rejects bad shape/version/pattern (structural only)', () => {
  const valid = {
    revocationVersion: 1,
    listId: 'revocation-list-1',
    issuer: { keyId: 'revoker-key', id: 'status-authority', name: 'Status authority' },
    issuedAt: '2026-12-16T10:00:00.000Z',
    nextUpdateAt: '2026-12-16T11:00:00.000Z',
    entries: [
      { kind: 'receipt', id: 'rcpt-1', digest: 'a'.repeat(64), revokedAt: '2026-12-16T10:00:00.000Z', reason: 'compromised' },
      { kind: 'approval', id: 'appr-1', revokedAt: '2026-12-16T10:00:00.000Z' },
      { kind: 'key', id: 'key-label', fingerprint: 'b'.repeat(64), revokedAt: '2026-12-16T10:00:00.000Z' },
    ],
    signature: { alg: 'ES256', value: 'A'.repeat(86) },
  };
  assert.deepEqual(validateSchema(valid, 'revocation-list.schema.json', context), []);

  const missingEntries = clone(valid) as Record<string, any>;
  delete missingEntries.entries;
  assert.ok(validateSchema(missingEntries, 'revocation-list.schema.json', context).some((error) => /missing required property "entries"/.test(error)));

  const badVersion = clone(valid) as Record<string, any>;
  badVersion.revocationVersion = 2;
  assert.ok(validateSchema(badVersion, 'revocation-list.schema.json', context).some((error) => /expected const 1/.test(error)));

  const badKind = clone(valid) as Record<string, any>;
  badKind.entries[0].kind = 'organisation';
  assert.ok(validateSchema(badKind, 'revocation-list.schema.json', context).some((error) => /not one of/.test(error)));

  const missingId = clone(valid) as Record<string, any>;
  delete missingId.entries[0].id;
  assert.ok(validateSchema(missingId, 'revocation-list.schema.json', context).some((error) => /missing required property "id"/.test(error)));

  const badDigest = clone(valid) as Record<string, any>;
  badDigest.entries[0].digest = 'not-a-digest';
  assert.ok(validateSchema(badDigest, 'revocation-list.schema.json', context).some((error) => /does not match pattern/.test(error)));

  const badRevokedAt = clone(valid) as Record<string, any>;
  badRevokedAt.entries[0].revokedAt = '2026-12-16T10:00:00+00:00';
  assert.ok(validateSchema(badRevokedAt, 'revocation-list.schema.json', context).some((error) => /does not match pattern/.test(error)));

  const badSignature = clone(valid) as Record<string, any>;
  badSignature.signature.alg = 'ES384';
  assert.ok(validateSchema(badSignature, 'revocation-list.schema.json', context).length > 0);

  // An empty entries array is structurally valid (a signed statement that nothing is revoked).
  const empty = clone(valid) as Record<string, any>;
  empty.entries = [];
  assert.deepEqual(validateSchema(empty, 'revocation-list.schema.json', context), []);

  // Extra members are allowed (forward compatibility, SPEC §2) and are covered by the signature.
  const extra = clone(valid) as Record<string, any>;
  extra.futureField = { anything: [1, 2, 3] };
  extra.entries[0].futureField = 'x';
  assert.deepEqual(validateSchema(extra, 'revocation-list.schema.json', context), []);

  // Structural only: duplicates (kind+id) are rejected by the normative verifier, not by this schema.
  const duplicate = clone(valid) as Record<string, any>;
  duplicate.entries.push(JSON.parse(JSON.stringify(duplicate.entries[0])));
  assert.deepEqual(validateSchema(duplicate, 'revocation-list.schema.json', context), []);
});

test('0.6.0 schemas: guard audit anchor, evidence witness and evidence pack v2 agree with the real fixture and reject bad shape', () => {
  const V2 = join(fileURLToPath(new URL('..', import.meta.url)), 'vectors', 'evidence-v2');
  const pack = JSON.parse(readFileSync(join(V2, 'evidence-pack.json'), 'utf8')) as Record<string, any>;
  const anchor = pack.guard.anchor as Record<string, any>;
  const witness = pack.witnesses[0] as Record<string, any>;

  // Structural agreement with the committed real fixture (which references the anchor/witness/timestamp/receipt schemas).
  assert.deepEqual(validateSchema(pack, 'evidence-pack-v2.schema.json', context), []);
  assert.deepEqual(validateSchema(anchor, 'guard-audit-anchor.schema.json', context), []);
  for (const statement of pack.witnesses as Array<Record<string, any>>) {
    assert.deepEqual(validateSchema(statement, 'evidence-witness.schema.json', context), []);
  }

  // Guard audit anchor spot rules.
  assert.ok(validateSchema({ ...anchor, anchorVersion: 2 }, 'guard-audit-anchor.schema.json', context).some((error) => /expected const 1/.test(error)));
  assert.ok(validateSchema({ ...anchor, auditRoot: 'xyz' }, 'guard-audit-anchor.schema.json', context).some((error) => /does not match pattern/.test(error)));
  assert.ok(validateSchema({ ...anchor, chainLength: -1 }, 'guard-audit-anchor.schema.json', context).some((error) => /below minimum/.test(error)));
  assert.ok(validateSchema({ ...anchor, extra: true }, 'guard-audit-anchor.schema.json', context).some((error) => /unexpected additional property/.test(error)));
  const { signer: _s, ...missingSigner } = anchor;
  assert.ok(validateSchema(missingSigner, 'guard-audit-anchor.schema.json', context).some((error) => /missing required property "signer"/.test(error)));
  const shortSig = clone(anchor) as Record<string, any>;
  shortSig.signature.value = 'AAAA';
  assert.ok(validateSchema(shortSig, 'guard-audit-anchor.schema.json', context).length > 0);
  // Structural only: a flipped signature character still fits the schema (the verifier rejects it).
  const flipped = clone(anchor) as Record<string, any>;
  flipped.signature.value = `${flipped.signature.value.slice(0, 10)}${flipped.signature.value[10] === 'A' ? 'B' : 'A'}${flipped.signature.value.slice(11)}`;
  assert.deepEqual(validateSchema(flipped, 'guard-audit-anchor.schema.json', context), []);

  // Evidence witness statement spot rules.
  assert.ok(validateSchema({ ...witness, evidenceWitnessVersion: 2 }, 'evidence-witness.schema.json', context).some((error) => /expected const 1/.test(error)));
  assert.ok(validateSchema({ ...witness, kind: 'other' }, 'evidence-witness.schema.json', context).some((error) => /expected const/.test(error)));
  assert.ok(validateSchema({ ...witness, supplyDigest: 'AB'.repeat(32) }, 'evidence-witness.schema.json', context).some((error) => /does not match pattern/.test(error)));
  assert.ok(validateSchema({ ...witness, extra: 'x' }, 'evidence-witness.schema.json', context).length > 0);
  assert.ok(validateSchema({ ...witness, witness: { keyId: 'w', extra: 'x' } }, 'evidence-witness.schema.json', context).length > 0);
  const { witness: _w, ...missingWitness } = witness;
  assert.ok(validateSchema(missingWitness, 'evidence-witness.schema.json', context).some((error) => /missing required property "witness"/.test(error)));
  assert.ok(validateSchema({ ...witness, signature: { alg: 'ES256', value: 'short' } }, 'evidence-witness.schema.json', context).length > 0);

  // Evidence Pack v2 spot rules.
  assert.ok(validateSchema({ ...pack, evidenceVersion: 1 }, 'evidence-pack-v2.schema.json', context).some((error) => /expected const 2/.test(error)));
  const noWitnesses = clone(pack) as Record<string, any>;
  delete noWitnesses.witnesses;
  assert.ok(validateSchema(noWitnesses, 'evidence-pack-v2.schema.json', context).some((error) => /missing required property "witnesses"/.test(error)));
  const emptyWitnesses = clone(pack) as Record<string, any>;
  emptyWitnesses.witnesses = [];
  assert.ok(validateSchema(emptyWitnesses, 'evidence-pack-v2.schema.json', context).length > 0);
  const unsignedSupply = clone(pack) as Record<string, any>;
  delete unsignedSupply.supply.signature;
  assert.ok(validateSchema(unsignedSupply, 'evidence-pack-v2.schema.json', context).length > 0);
  const noAnchor = clone(pack) as Record<string, any>;
  delete noAnchor.guard.anchor;
  assert.ok(validateSchema(noAnchor, 'evidence-pack-v2.schema.json', context).some((error) => /missing required property "anchor"/.test(error)));
  const extraTop = clone(pack) as Record<string, any>;
  extraTop.extra = true;
  assert.ok(validateSchema(extraTop, 'evidence-pack-v2.schema.json', context).length > 0);
  const badEventId = clone(pack) as Record<string, any>;
  badEventId.guard.audit[0].id = 'evt-1';
  assert.ok(validateSchema(badEventId, 'evidence-pack-v2.schema.json', context).length > 0);
  // Unknown guard event member is rejected structurally in v2 (the verifier rejects it too).
  const extraEvent = clone(pack) as Record<string, any>;
  extraEvent.guard.audit[0].extra = true;
  assert.ok(validateSchema(extraEvent, 'evidence-pack-v2.schema.json', context).length > 0);
  // Structural only: a flipped supply signature still fits the schema.
  const flipSupply = clone(pack) as Record<string, any>;
  const sig: string = flipSupply.supply.signature.value;
  flipSupply.supply.signature.value = `${sig.slice(0, 10)}${sig[10] === 'A' ? 'B' : 'A'}${sig.slice(11)}`;
  assert.deepEqual(validateSchema(flipSupply, 'evidence-pack-v2.schema.json', context), []);
  // A v1 pack does not fit the v2 schema and a v2 pack does not fit the v1 schema.
  const v1Pack = JSON.parse(readFileSync(join(fileURLToPath(new URL('..', import.meta.url)), 'vectors', 'evidence-v1', 'evidence-pack.json'), 'utf8')) as Record<string, any>;
  assert.ok(validateSchema(v1Pack, 'evidence-pack-v2.schema.json', context).length > 0);
  assert.ok(validateSchema(pack, 'evidence-pack.schema.json', context).length > 0);
});
