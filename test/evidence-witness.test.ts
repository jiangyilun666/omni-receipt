import test from 'node:test';
import assert from 'node:assert/strict';
import {
  EVIDENCE_WITNESS_KIND, EVIDENCE_WITNESS_SIGNATURE_PREFIX, EVIDENCE_WITNESS_VERSION, createEvidenceWitnessStatement,
  evidenceWitnessDigest, evidenceWitnessSigningMessage, findWitnessEquivocations, generateKeyPair,
  validateEvidenceWitnessStatement, verifyEvidenceWitnessQuorum, verifyEvidenceWitnessStatement, verifyMessage,
  verifyWitnessStatement,
} from '../src/index.ts';
import type { EvidenceWitnessErrorCode, EvidenceWitnessStatement } from '../src/index.ts';

const wA = await generateKeyPair();
const wB = await generateKeyPair();
const wC = await generateKeyPair();
const otherKey = await generateKeyPair();
const HEAD = {
  evidenceId: '11'.repeat(32), supplyDigest: '22'.repeat(32), guardRoot: '33'.repeat(32), receiptDigest: '44'.repeat(32),
} as const;
const ISSUED_AT = '2026-12-17T10:00:00.000Z';
const NOW = Date.parse('2026-12-17T10:01:00.000Z');
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;
const codes = (result: { errors: { code: EvidenceWitnessErrorCode }[] }): EvidenceWitnessErrorCode[] => result.errors.map((issue) => issue.code);
const infoA = { keyId: 'witness-1', id: 'org-a', name: 'Witness One' };
const infoB = { keyId: 'witness-2', id: 'org-b' };
const infoC = { keyId: 'witness-3' };

const stmtA = await createEvidenceWitnessStatement({ ...HEAD, witnessKeyId: 'witness-1', witness: { id: 'org-a', name: 'Witness One' }, privateKeyJwk: wA.privateKeyJwk, issuedAt: ISSUED_AT });
const stmtB = await createEvidenceWitnessStatement({ ...HEAD, witnessKeyId: 'witness-2', witness: { id: 'org-b' }, privateKeyJwk: wB.privateKeyJwk, issuedAt: ISSUED_AT });
const stmtC = await createEvidenceWitnessStatement({ ...HEAD, witnessKeyId: 'witness-3', privateKeyJwk: wC.privateKeyJwk, issuedAt: ISSUED_AT });
const witnessKeys = { 'witness-1': wA.publicKeyJwk, 'witness-2': wB.publicKeyJwk, 'witness-3': wC.publicKeyJwk };
const quorumOptions = {
  witnessKeys, threshold: 2,
  expectedEvidenceId: HEAD.evidenceId, expectedSupplyDigest: HEAD.supplyDigest, expectedGuardRoot: HEAD.guardRoot, expectedReceiptDigest: HEAD.receiptDigest,
  now: NOW,
};
const singleOptions = { witnessPublicKeyJwk: wA.publicKeyJwk, now: NOW };

test('createEvidenceWitnessStatement signs the evidence head with the evidence-witness prefix', async () => {
  assert.equal(EVIDENCE_WITNESS_VERSION, 1);
  assert.equal(EVIDENCE_WITNESS_SIGNATURE_PREFIX, 'omni-receipt-v1:evidence-witness:');
  assert.equal(EVIDENCE_WITNESS_KIND, 'evidence-pack');
  assert.equal(stmtA.evidenceWitnessVersion, 1);
  assert.equal(stmtA.kind, 'evidence-pack');
  assert.equal(stmtA.evidenceId, HEAD.evidenceId);
  assert.equal(stmtA.supplyDigest, HEAD.supplyDigest);
  assert.equal(stmtA.guardRoot, HEAD.guardRoot);
  assert.equal(stmtA.receiptDigest, HEAD.receiptDigest);
  assert.equal(stmtA.issuedAt, ISSUED_AT);
  assert.deepEqual(stmtA.witness, infoA);
  assert.equal(stmtA.signature.alg, 'ES256');
  assert.equal(validateEvidenceWitnessStatement(stmtA).length, 0);
  const digest = evidenceWitnessDigest(stmtA);
  assert.equal(evidenceWitnessSigningMessage(digest), `omni-receipt-v1:evidence-witness:${digest}`);
  assert.deepEqual(await verifyMessage(evidenceWitnessSigningMessage(digest), stmtA.signature.value, wA.publicKeyJwk), { ok: true });
  assert.equal((await verifyMessage(evidenceWitnessSigningMessage(digest), stmtA.signature.value, wB.publicKeyJwk)).ok, false);
  // Digest matches canonical JSON of the body without signature.
  assert.notEqual(evidenceWitnessDigest(stmtA), evidenceWitnessDigest(stmtB));
  // Optional labels omitted stay absent; default issuedAt uses now/current clock.
  assert.deepEqual(stmtC.witness, { keyId: 'witness-3' });
  const withNow = await createEvidenceWitnessStatement({ ...HEAD, witnessKeyId: 'witness-1', privateKeyJwk: wA.privateKeyJwk, now: '2026-12-17T01:02:03.456+08:00' });
  assert.equal(withNow.issuedAt, '2026-12-16T17:02:03.456Z');

  // Bad input is rejected.
  await assert.rejects(() => createEvidenceWitnessStatement({ ...HEAD, evidenceId: 'xyz', witnessKeyId: 'w', privateKeyJwk: wA.privateKeyJwk }), /evidenceId/);
  await assert.rejects(() => createEvidenceWitnessStatement({ ...HEAD, supplyDigest: 'AB'.repeat(32), witnessKeyId: 'w', privateKeyJwk: wA.privateKeyJwk }), /supplyDigest/);
  await assert.rejects(() => createEvidenceWitnessStatement({ ...HEAD, witnessKeyId: '', privateKeyJwk: wA.privateKeyJwk }), /witnessKeyId/);
  await assert.rejects(() => createEvidenceWitnessStatement({ ...HEAD, witnessKeyId: 'w', privateKeyJwk: wA.publicKeyJwk as never }), /private JWK/);
  await assert.rejects(() => createEvidenceWitnessStatement({ ...HEAD, witnessKeyId: 'w', witness: { id: 'x', extra: 'y' } as never, privateKeyJwk: wA.privateKeyJwk }), /unknown witness member/);
  await assert.rejects(() => createEvidenceWitnessStatement(null as never), /input/);
});

test('verifyEvidenceWitnessStatement: pinned key, expected head values, freshness and tamper cases', async () => {
  const result = await verifyEvidenceWitnessStatement(stmtA, singleOptions);
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  assert.equal(result.trusted, true);
  assert.deepEqual(result.errors, []);
  assert.deepEqual(result.checks, { structure: true, signature: true, freshness: true });
  assert.equal(result.digest, evidenceWitnessDigest(stmtA));

  const expectations = {
    witnessPublicKeyJwk: wA.publicKeyJwk, expectedKeyId: 'witness-1', ...Object.fromEntries(
      Object.entries(HEAD).map(([key, value]) => [`expected${key[0]!.toUpperCase()}${key.slice(1)}`, value]),
    ), maxAgeMs: 10 * 60 * 1000, now: NOW,
  };
  const expectedOk = await verifyEvidenceWitnessStatement(stmtA, expectations);
  assert.equal(expectedOk.ok, true, JSON.stringify(expectedOk.errors));
  assert.deepEqual(expectedOk.checks, {
    structure: true, signature: true, keyId: true, evidenceId: true, supplyDigest: true, guardRoot: true, receiptDigest: true, freshness: true,
  });

  for (const [override, code] of [
    [{ expectedKeyId: 'witness-2' }, 'evidence-witness-key-id-mismatch'],
    [{ expectedEvidenceId: 'aa'.repeat(32) }, 'evidence-witness-evidence-id-mismatch'],
    [{ expectedSupplyDigest: 'aa'.repeat(32) }, 'evidence-witness-supply-digest-mismatch'],
    [{ expectedGuardRoot: 'aa'.repeat(32) }, 'evidence-witness-guard-root-mismatch'],
    [{ expectedReceiptDigest: 'aa'.repeat(32) }, 'evidence-witness-receipt-digest-mismatch'],
    [{ maxAgeMs: 30_000 }, 'evidence-witness-stale'],
    [{ now: '2026-12-17T09:59:59.000Z' }, 'evidence-witness-issued-in-future'],
    [{ witnessPublicKeyJwk: wB.publicKeyJwk }, 'evidence-witness-signature-invalid'],
    [{ witnessPublicKeyJwk: wA.privateKeyJwk }, 'evidence-witness-key-invalid'],
  ] as const) {
    const bad = await verifyEvidenceWitnessStatement(stmtA, { ...expectations, ...override });
    assert.equal(bad.ok, false, JSON.stringify(override));
    assert.ok(codes(bad).includes(code), `expected ${code}, got ${codes(bad).join(',')}`);
  }
  // Age boundary: exactly maxAgeMs old is accepted; one ms older is stale.
  assert.equal((await verifyEvidenceWitnessStatement(stmtA, { witnessPublicKeyJwk: wA.publicKeyJwk, now: NOW, maxAgeMs: 60_000 })).ok, true);
  assert.equal((await verifyEvidenceWitnessStatement(stmtA, { witnessPublicKeyJwk: wA.publicKeyJwk, now: NOW + 1, maxAgeMs: 60_000 })).ok, false);
  // Missing pinned key; bad option values; unknown option names (fail closed).
  assert.ok(codes(await verifyEvidenceWitnessStatement(stmtA, { now: NOW } as never)).includes('evidence-witness-key-missing'));
  assert.equal((await verifyEvidenceWitnessStatement(stmtA, null as never)).ok, false);
  for (const [typo, value] of [
    ['expectedRoot', HEAD.guardRoot], ['expectedHead', HEAD.evidenceId], ['maxAge', 1000], ['nowMs', NOW],
  ] as const) {
    const typoResult = await verifyEvidenceWitnessStatement(stmtA, { ...singleOptions, [typo]: value } as never);
    assert.equal(typoResult.ok, false, `unknown option ${typo}`);
    assert.ok(typoResult.errors.some((issue) => issue.code === 'evidence-witness-invalid-options' && issue.path === typo));
    assert.deepEqual(typoResult.checks, { structure: false, signature: false, freshness: false });
  }

  // Every body member and the signature are signed: tampering breaks verification.
  for (const [label, mutate] of [
    ['evidenceId', (c: Record<string, any>) => { c.evidenceId = 'ff'.repeat(32); }],
    ['supplyDigest', (c: Record<string, any>) => { c.supplyDigest = 'ff'.repeat(32); }],
    ['guardRoot', (c: Record<string, any>) => { c.guardRoot = 'ff'.repeat(32); }],
    ['receiptDigest', (c: Record<string, any>) => { c.receiptDigest = 'ff'.repeat(32); }],
    ['issuedAt', (c: Record<string, any>) => { c.issuedAt = '2026-12-17T10:00:01.000Z'; }],
    ['witness.keyId', (c: Record<string, any>) => { c.witness.keyId = 'witness-2'; }],
    ['witness.id', (c: Record<string, any>) => { c.witness.id = 'someone-else'; }],
    ['kind', (c: Record<string, any>) => { c.kind = 'other'; }],
    ['evidenceWitnessVersion', (c: Record<string, any>) => { c.evidenceWitnessVersion = 2; }],
    ['extra member', (c: Record<string, any>) => { c.extra = true; }],
    ['signature', (c: Record<string, any>) => { c.signature.value = stmtB.signature.value; }],
  ] as const) {
    const copy = clone(stmtA) as unknown as Record<string, any>;
    mutate(copy);
    const bad = await verifyEvidenceWitnessStatement(copy, singleOptions);
    assert.equal(bad.ok, false, `${label} must not verify`);
  }
  // Unknown members are rejected even when re-signed with the witness key; known-member edits re-sign to valid.
  const extra = clone(stmtA) as unknown as Record<string, any>;
  extra.extra = true;
  const { signMessage } = await import('../src/index.ts');
  const unsigExtra = { ...extra };
  delete unsigExtra.signature;
  const extraSig = await signMessage(evidenceWitnessSigningMessage(evidenceWitnessDigest(unsigExtra as never)), wA.privateKeyJwk);
  assert.ok(codes(await verifyEvidenceWitnessStatement({ ...unsigExtra, signature: { alg: 'ES256', value: extraSig } }, singleOptions)).includes('evidence-witness-malformed'));
  const edited = clone(stmtA) as unknown as Record<string, any>;
  edited.guardRoot = 'ee'.repeat(32);
  const unsigEdited = { ...edited };
  delete unsigEdited.signature;
  const editedSig = await signMessage(evidenceWitnessSigningMessage(evidenceWitnessDigest(unsigEdited as never)), wA.privateKeyJwk);
  assert.equal((await verifyEvidenceWitnessStatement({ ...unsigEdited, signature: { alg: 'ES256', value: editedSig } }, { witnessPublicKeyJwk: wA.publicKeyJwk, now: NOW })).ok, true);

  // Malformed statements never throw.
  for (const bad of [
    null, undefined, 42, 'statement', [], {},
    { ...stmtA, evidenceWitnessVersion: 2 }, { ...stmtA, kind: 'x' }, { ...stmtA, evidenceId: 'xyz' },
    { ...stmtA, supplyDigest: 'AB'.repeat(32) }, { ...stmtA, issuedAt: 'not-a-time' },
    { ...stmtA, witness: null }, { ...stmtA, witness: { keyId: '' } }, { ...stmtA, witness: { keyId: 'witness-1', id: 5 } },
    { ...stmtA, signature: null }, { ...stmtA, signature: { alg: 'ES256', value: 'short' } },
  ]) {
    const result = await verifyEvidenceWitnessStatement(bad as never, singleOptions);
    assert.equal(result.ok, false, JSON.stringify(bad));
    assert.equal(result.checks.structure, false);
  }
});

test('verifyEvidenceWitnessQuorum requires threshold distinct pinned witnesses on the exact head', async () => {
  const ok = await verifyEvidenceWitnessQuorum([stmtA, stmtB, stmtC], quorumOptions);
  assert.equal(ok.ok, true, JSON.stringify(ok.errors));
  assert.equal(ok.trusted, true);
  assert.deepEqual(ok.errors, []);
  assert.deepEqual(ok.checks, { structure: true, signatures: true, distinct: true, head: true });
  assert.deepEqual(ok.quorum, { threshold: 2, distinct: 3, keyIds: ['witness-1', 'witness-2', 'witness-3'] });
  assert.equal(ok.threshold, 2);
  // Threshold semantics: 3-of-3 ok, 4-of-3 fails; Map form of witnessKeys works; 2-of-2 with exactly two keys is ok.
  assert.equal((await verifyEvidenceWitnessQuorum([stmtA, stmtB, stmtC], { ...quorumOptions, threshold: 3 })).ok, true);
  const notMet = await verifyEvidenceWitnessQuorum([stmtA, stmtB, stmtC], { ...quorumOptions, threshold: 4 });
  assert.equal(notMet.ok, false);
  assert.equal(notMet.checks.distinct, true);
  assert.ok(codes(notMet).includes('evidence-witness-quorum-threshold-not-met'));
  assert.equal(notMet.quorum.distinct, 3);
  const asMap = await verifyEvidenceWitnessQuorum([stmtA, stmtB], { ...quorumOptions, threshold: 2, witnessKeys: new Map(Object.entries(witnessKeys)) });
  assert.equal(asMap.ok, true, JSON.stringify(asMap.errors));
  assert.equal(asMap.quorum.distinct, 2);
  // Empty / non-array statements fail closed.
  for (const bad of [[], null, 'x', {}, [null]]) {
    const result = await verifyEvidenceWitnessQuorum(bad as never, quorumOptions);
    assert.equal(result.ok, false, JSON.stringify(bad));
    assert.equal(result.trusted, false);
    assert.equal(result.checks.signatures, false);
  }
  assert.ok(codes(await verifyEvidenceWitnessQuorum([], quorumOptions)).includes('evidence-witness-malformed'));
});

test('verifyEvidenceWitnessQuorum rejects mismatched heads, missing/invalid/duplicate signers and bad options', async () => {
  // A statement signed by witness C for a different evidenceId: head mismatch.
  const otherHead = await createEvidenceWitnessStatement({ ...HEAD, evidenceId: 'aa'.repeat(32), witnessKeyId: 'witness-3', privateKeyJwk: wC.privateKeyJwk, issuedAt: ISSUED_AT });
  const mismatch = await verifyEvidenceWitnessQuorum([stmtA, stmtB, otherHead], quorumOptions);
  assert.equal(mismatch.ok, false);
  assert.ok(codes(mismatch).includes('evidence-witness-evidence-id-mismatch'));
  assert.equal(mismatch.checks.head, false);
  assert.equal(mismatch.quorum.distinct, 2, 'the mismatched statement is not counted');
  // A different supplyDigest / guardRoot / receiptDigest is the same: every supplied statement must agree.
  for (const [field, value] of [['supplyDigest', 'aa'.repeat(32)], ['guardRoot', 'aa'.repeat(32)], ['receiptDigest', 'aa'.repeat(32)]] as const) {
    const odd = await createEvidenceWitnessStatement({ ...HEAD, [field]: value, witnessKeyId: 'witness-3', privateKeyJwk: wC.privateKeyJwk, issuedAt: ISSUED_AT });
    const result = await verifyEvidenceWitnessQuorum([stmtA, stmtB, odd], quorumOptions);
    assert.equal(result.ok, false, field);
    assert.equal(result.checks.head, false, field);
    assert.ok(codes(result).some((code) => code.startsWith('evidence-witness-') && code.endsWith('-mismatch')), field);
  }
  // Unknown witness keyId in the pinned map.
  const unpinned = await verifyEvidenceWitnessQuorum([stmtA, stmtB], { ...quorumOptions, witnessKeys: { 'witness-1': wA.publicKeyJwk } });
  assert.equal(unpinned.ok, false);
  assert.ok(codes(unpinned).includes('evidence-witness-key-missing'));
  // Invalid pinned key entry.
  const invalidKey = await verifyEvidenceWitnessQuorum([stmtA, stmtB], { ...quorumOptions, witnessKeys: { ...witnessKeys, 'witness-2': wB.privateKeyJwk as never } });
  assert.equal(invalidKey.ok, false);
  assert.ok(codes(invalidKey).includes('evidence-witness-key-invalid'));
  // Duplicate signer: same statement twice (same keyId + key material), not counted twice.
  const dup = await verifyEvidenceWitnessQuorum([stmtA, stmtA, stmtB], quorumOptions);
  assert.equal(dup.ok, false);
  assert.ok(codes(dup).includes('evidence-witness-quorum-duplicate-signer'));
  assert.equal(dup.quorum.distinct, 2);
  assert.equal(dup.checks.distinct, false);
  // Same key material pinned under two keyIds counts once and is rejected as a duplicate.
  const alias = await createEvidenceWitnessStatement({ ...HEAD, witnessKeyId: 'witness-alias', witness: { id: 'org-alias' }, privateKeyJwk: wA.privateKeyJwk, issuedAt: ISSUED_AT });
  const aliasKeys = { ...witnessKeys, 'witness-alias': wA.publicKeyJwk };
  const sameKey = await verifyEvidenceWitnessQuorum([stmtA, alias], { ...quorumOptions, witnessKeys: aliasKeys, threshold: 2 });
  assert.equal(sameKey.ok, false);
  assert.equal(sameKey.quorum.distinct, 1);
  assert.equal(sameKey.checks.distinct, false);
  assert.ok(codes(sameKey).includes('evidence-witness-quorum-duplicate-signer'));
  assert.ok(codes(sameKey).includes('evidence-witness-quorum-threshold-not-met'));
  const sameKeyWithB = await verifyEvidenceWitnessQuorum([stmtA, alias, stmtB], { ...quorumOptions, witnessKeys: aliasKeys, threshold: 2 });
  assert.equal(sameKeyWithB.ok, false);
  assert.equal(sameKeyWithB.quorum.distinct, 2, 'alias not counted; A and B are');
  assert.ok(codes(sameKeyWithB).includes('evidence-witness-quorum-duplicate-signer'));
  // Same witness.id from two different keys is one witness.
  const sameOrg = await createEvidenceWitnessStatement({ ...HEAD, witnessKeyId: 'witness-2', witness: { id: 'org-a' }, privateKeyJwk: wB.privateKeyJwk, issuedAt: ISSUED_AT });
  const dupId = await verifyEvidenceWitnessQuorum([stmtA, sameOrg], { ...quorumOptions, threshold: 2 });
  assert.equal(dupId.ok, false);
  assert.equal(dupId.checks.distinct, false);
  assert.ok(codes(dupId).includes('evidence-witness-quorum-duplicate-signer'));
  // Stale / future statements do not count.
  const future = await createEvidenceWitnessStatement({ ...HEAD, witnessKeyId: 'witness-3', privateKeyJwk: wC.privateKeyJwk, now: '2026-12-17T11:00:00.000Z' });
  const futureResult = await verifyEvidenceWitnessQuorum([stmtA, stmtB, future], quorumOptions);
  assert.equal(futureResult.ok, false);
  assert.ok(codes(futureResult).includes('evidence-witness-issued-in-future'));
  const stale = await verifyEvidenceWitnessQuorum([stmtA, stmtB], { ...quorumOptions, maxAgeMs: 30_000, now: NOW });
  assert.equal(stale.ok, false);
  assert.ok(codes(stale).includes('evidence-witness-stale'));
  // Bad options / unknown option names.
  for (const [badOptions, code, path] of [
    [{ ...quorumOptions, threshold: 0 }, 'evidence-witness-quorum-invalid-options', 'threshold'],
    [{ ...quorumOptions, threshold: 1.5 }, 'evidence-witness-quorum-invalid-options', 'threshold'],
    [{ ...quorumOptions, witnessKeys: null }, 'evidence-witness-quorum-invalid-options', 'witnessKeys'],
    [{ ...quorumOptions, witnessKeys: [] }, 'evidence-witness-quorum-invalid-options', 'witnessKeys'],
    [{ ...quorumOptions, expectedEvidenceId: 'xyz' }, 'evidence-witness-quorum-invalid-options', 'expectedEvidenceId'],
    [{ ...quorumOptions, expectedSupplyDigest: undefined }, 'evidence-witness-quorum-invalid-options', 'expectedSupplyDigest'],
    [{ ...quorumOptions, now: 'garbage' }, 'evidence-witness-quorum-invalid-options', 'now'],
    [{ ...quorumOptions, maxAgeMs: -1 }, 'evidence-witness-quorum-invalid-options', 'maxAgeMs'],
    [{ ...quorumOptions, expectedHead: HEAD.evidenceId }, 'evidence-witness-quorum-invalid-options', 'expectedHead'],
    [{ ...quorumOptions, witnessKeyIds: ['witness-1'] }, 'evidence-witness-quorum-invalid-options', 'witnessKeyIds'],
  ] as const) {
    const result = await verifyEvidenceWitnessQuorum([stmtA, stmtB], badOptions as never);
    assert.equal(result.ok, false, JSON.stringify(badOptions));
    assert.ok(result.errors.some((issue) => issue.code === code && issue.path === path), `${code}@${path} got ${JSON.stringify(result.errors)}`);
    assert.equal(result.quorum.distinct, 0);
  }
  assert.equal((await verifyEvidenceWitnessQuorum([stmtA, stmtB], null as never)).ok, false);
});

test('evidence witness statements are separate from chain witness statements', async () => {
  // Distinct prefixes and shapes: chain-witness helpers do not treat an evidence witness statement as a chain witness.
  assert.equal(findWitnessEquivocations([stmtA, stmtB]).length, 0);
  assert.equal(validateEvidenceWitnessStatement(stmtA).length, 0);
  assert.equal((await verifyWitnessStatement(stmtA, { witnessPublicKeyJwk: wA.publicKeyJwk } as never)).ok, false);
  // The corresponding chain-witness statement is not an evidence witness statement.
  assert.equal((await verifyEvidenceWitnessStatement({ witnessVersion: 1, chainId: 'c', treeSize: 1, rootHash: 'ab'.repeat(32), issuedAt: ISSUED_AT, witness: { keyId: 'w' }, signature: stmtA.signature }, singleOptions)).ok, false);
});
