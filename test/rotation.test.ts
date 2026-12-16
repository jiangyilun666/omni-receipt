import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ROTATION_SIGNATURE_PREFIX,
  ROTATION_VERSION,
  createKeyRotation,
  generateKeyPair,
  issueReceipt,
  keyIdFromPublicKeyJwk,
  resolveRotatedKey,
  rotationDigest,
  rotationSigningMessage,
  signMessage,
  validateKeyRotation,
  verifyKeyRotation,
  verifyKeyRotationChain,
  verifyReceipt,
} from '../src/index.ts';
import type {
  KeyRotationBody, KeyRotationStatement, PublicKeyJwk,
} from '../src/index.ts';

const root = await generateKeyPair();
const k2 = await generateKeyPair();
const k3 = await generateKeyPair();
const other = await generateKeyPair();
const other2 = await generateKeyPair();

const ISSUED_AT = '2026-12-16T10:00:00.000Z';
const NOT_BEFORE = '2026-12-16T10:05:00.000Z';

async function rotation(
  oldKey: typeof root,
  newKey: typeof root,
  options: { oldKeyId?: string; newKeyId?: string; issuedAt?: string; notBefore?: string; reason?: string } = {},
): Promise<KeyRotationStatement> {
  return createKeyRotation({
    oldKeyId: options.oldKeyId ?? oldKey.keyId,
    oldPrivateKeyJwk: oldKey.privateKeyJwk,
    newKeyId: options.newKeyId ?? newKey.keyId,
    newPublicKeyJwk: newKey.publicKeyJwk,
    issuedAt: options.issuedAt ?? ISSUED_AT,
    ...(options.notBefore !== undefined ? { notBefore: options.notBefore } : {}),
    ...(options.reason !== undefined ? { reason: options.reason } : {}),
  });
}

/** Sign an arbitrary rotation body with `signer` (for malformed/forged fixtures). */
async function signBody(body: KeyRotationBody, signer: typeof root): Promise<KeyRotationStatement> {
  return {
    ...body,
    signature: { alg: 'ES256', value: await signMessage(rotationSigningMessage(rotationDigest(body)), signer.privateKeyJwk) },
  };
}

const rotation12 = await rotation(root, k2, { reason: 'routine rotation' });
const rotation23 = await rotation(k2, k3, { issuedAt: '2026-12-16T10:01:00.000Z' });
const rootPin = { expectedOldKeyJwk: root.publicKeyJwk } as const;

test('createKeyRotation signs a rotationVersion 1 statement where the old key endorses the new key', async () => {
  assert.equal(ROTATION_VERSION, 1);
  assert.equal(ROTATION_SIGNATURE_PREFIX, 'omni-receipt-v1:rotation:');
  assert.equal(rotation12.rotationVersion, 1);
  assert.equal(rotation12.oldKey.keyId, root.keyId);
  assert.equal(rotation12.newKey.keyId, k2.keyId);
  assert.deepEqual(rotation12.oldKey.publicKeyJwk, { kty: 'EC', crv: 'P-256', x: root.publicKeyJwk.x, y: root.publicKeyJwk.y });
  assert.deepEqual(rotation12.newKey.publicKeyJwk, { kty: 'EC', crv: 'P-256', x: k2.publicKeyJwk.x, y: k2.publicKeyJwk.y });
  assert.equal(rotation12.issuedAt, ISSUED_AT);
  assert.equal(rotation12.reason, 'routine rotation');
  assert.equal(rotation12.notBefore, undefined);
  assert.equal(rotation12.signature.alg, 'ES256');
  assert.equal(rotation12.signature.value.length, 86);
  // No private material ever appears in the statement.
  assert.equal(JSON.stringify(rotation12).includes('"d"'), false);

  // Digest and signing domain: prefix + SHA-256(canonical body without signature).
  const body: Record<string, unknown> = { ...rotation12 } as unknown as Record<string, unknown>;
  delete body.signature;
  assert.equal(rotationDigest(rotation12), rotationDigest(body as unknown as KeyRotationBody));
  assert.equal(rotationDigest(rotation12).length, 64);
  assert.equal(rotationSigningMessage(rotationDigest(rotation12)), `omni-receipt-v1:rotation:${rotationDigest(rotation12)}`);
  assert.notEqual(rotationDigest(rotation12), rotationDigest(rotation23));

  const verified = await verifyKeyRotation(rotation12, {
    expectedOldKeyJwk: root.publicKeyJwk,
    expectedOldKeyId: root.keyId,
    expectedOldKeyFingerprint: keyIdFromPublicKeyJwk(root.publicKeyJwk),
    now: '2026-12-16T10:00:30.000Z',
  });
  assert.deepEqual(verified.errors, []);
  assert.equal(verified.ok, true);
  assert.equal(verified.trusted, true);
  assert.equal(verified.digest, rotationDigest(rotation12));
  assert.equal(verified.oldKeyFingerprint, root.keyId);
  assert.equal(verified.newKeyFingerprint, k2.keyId);
  assert.deepEqual(verified.checks, { structure: true, oldKey: true, signature: true, effective: true });
});

test('verifyKeyRotation requires a pinned old key: labels and embedded keys alone are not trust', async () => {
  // No pin at all: fail closed, even though the statement carries oldKey.publicKeyJwk and a valid signature.
  const noPin = await verifyKeyRotation(rotation12, {});
  assert.equal(noPin.ok, false);
  assert.equal(noPin.trusted, false);
  assert.equal(noPin.checks.oldKey, false);
  assert.deepEqual([...new Set(noPin.errors.map((issue) => issue.code))], ['rotation-old-key-missing']);

  // A keyId label is not a key pin.
  const labelOnly = await verifyKeyRotation(rotation12, { expectedOldKeyId: root.keyId });
  assert.equal(labelOnly.ok, false);
  assert.deepEqual([...new Set(labelOnly.errors.map((issue) => issue.code))], ['rotation-old-key-missing']);

  // Wrong pinned old key: the embedded old key does not match the pin.
  const wrongJwk = await verifyKeyRotation(rotation12, { expectedOldKeyJwk: other.publicKeyJwk });
  assert.equal(wrongJwk.ok, false);
  assert.equal(wrongJwk.trusted, false);
  assert.deepEqual([...new Set(wrongJwk.errors.map((issue) => issue.code))], ['rotation-old-key-mismatch']);

  // Correct key pin but a wrong expected label: label mismatch is reported alongside a good signature.
  const wrongLabel = await verifyKeyRotation(rotation12, { ...rootPin, expectedOldKeyId: 'not-the-old-label' });
  assert.equal(wrongLabel.ok, false);
  assert.equal(wrongLabel.trusted, false);
  assert.deepEqual([...new Set(wrongLabel.errors.map((issue) => issue.code))], ['rotation-old-key-id-mismatch']);

  // Fingerprint pin alone resolves the embedded old public key and is a real pin.
  const byFingerprint = await verifyKeyRotation(rotation12, { expectedOldKeyFingerprint: root.keyId });
  assert.equal(byFingerprint.ok, true);
  assert.equal(byFingerprint.trusted, true);
  const wrongFingerprint = await verifyKeyRotation(rotation12, { expectedOldKeyFingerprint: other.keyId });
  assert.equal(wrongFingerprint.ok, false);
  assert.deepEqual([...new Set(wrongFingerprint.errors.map((issue) => issue.code))], ['rotation-old-key-mismatch']);

  // JWK pin and fingerprint pin that disagree are rejected.
  const inconsistentPins = await verifyKeyRotation(rotation12, { ...rootPin, expectedOldKeyFingerprint: other.keyId });
  assert.equal(inconsistentPins.ok, false);
  assert.deepEqual([...new Set(inconsistentPins.errors.map((issue) => issue.code))], ['rotation-old-key-mismatch']);
  // A private key in a public-key position is rejected.
  const privatePin = await verifyKeyRotation(rotation12, { expectedOldKeyJwk: root.privateKeyJwk as unknown as PublicKeyJwk });
  assert.equal(privatePin.ok, false);
  assert.deepEqual([...new Set(privatePin.errors.map((issue) => issue.code))], ['rotation-old-key-invalid']);
});

test('tampering with any signed rotation field, the signature or the envelope is rejected', async () => {
  const mutations: Array<[string, (copy: Record<string, any>) => void]> = [
    ['oldKey.keyId', (copy) => { copy.oldKey.keyId = 'another-old-label'; }],
    ['newKey.keyId', (copy) => { copy.newKey.keyId = 'another-new-label'; }],
    ['newKey.publicKeyJwk', (copy) => { copy.newKey.publicKeyJwk = { ...k3.publicKeyJwk }; }],
    ['issuedAt', (copy) => { copy.issuedAt = '2026-12-16T10:00:01.000Z'; }],
    ['reason', (copy) => { copy.reason = 'changed reason'; }],
    ['added notBefore', (copy) => { copy.notBefore = '2026-12-16T11:00:00.000Z'; }],
    ['added extra member', (copy) => { copy.note = 'extra'; }],
  ];
  for (const [label, mutate] of mutations) {
    const copy = JSON.parse(JSON.stringify(rotation12)) as Record<string, any>;
    mutate(copy);
    const result = await verifyKeyRotation(copy, rootPin);
    assert.equal(result.ok, false, `${label} tamper should fail`);
    assert.equal(result.trusted, false, label);
    const codes = [...new Set(result.errors.map((issue) => issue.code))];
    assert.ok(
      codes.includes('rotation-signature-invalid') || codes.includes('invalid-rotation'),
      `${label} tamper should fail signature or structure: ${JSON.stringify(codes)}`,
    );
  }

  // Flip a signature byte (still a decodable 64-byte r||s).
  const badSig = JSON.parse(JSON.stringify(rotation12)) as KeyRotationStatement;
  const bytes = Buffer.from(badSig.signature.value, 'base64url');
  bytes[0] = ((bytes[0] as number) ^ 0x01) & 0xff;
  badSig.signature.value = bytes.toString('base64url');
  const sigResult = await verifyKeyRotation(badSig, rootPin);
  assert.equal(sigResult.ok, false);
  assert.equal(sigResult.checks.signature, false);
  assert.deepEqual([...new Set(sigResult.errors.map((issue) => issue.code))], ['rotation-signature-invalid']);

  // Sign the same body with the wrong key: the pinned old key does not verify it.
  const forgedBody: KeyRotationBody = {
    rotationVersion: 1,
    oldKey: { keyId: root.keyId, publicKeyJwk: root.publicKeyJwk },
    newKey: { keyId: k2.keyId, publicKeyJwk: k2.publicKeyJwk },
    issuedAt: ISSUED_AT,
  };
  const forged = await signBody(forgedBody, other);
  const forgedResult = await verifyKeyRotation(forged, rootPin);
  assert.equal(forgedResult.ok, false);
  assert.deepEqual([...new Set(forgedResult.errors.map((issue) => issue.code))], ['rotation-signature-invalid']);

  // Malformed envelope / version are structure-level failures.
  const badAlg = JSON.parse(JSON.stringify(rotation12)) as KeyRotationStatement;
  (badAlg.signature as { alg: string }).alg = 'ES384';
  const algResult = await verifyKeyRotation(badAlg, rootPin);
  assert.equal(algResult.ok, false);
  assert.equal(algResult.checks.structure, false);
  assert.deepEqual([...new Set(algResult.errors.map((issue) => issue.code))], ['rotation-invalid-signature']);

  const badVersion = JSON.parse(JSON.stringify(rotation12)) as Record<string, any>;
  badVersion.rotationVersion = 2;
  const versionResult = await verifyKeyRotation(badVersion, rootPin);
  assert.equal(versionResult.ok, false);
  assert.deepEqual([...new Set(versionResult.errors.map((issue) => issue.code))], ['rotation-unsupported-version']);
});

test('createKeyRotation validates keys and key ids, and rejects notBefore before issuedAt', async () => {
  const base = {
    oldKeyId: 'old',
    oldPrivateKeyJwk: root.privateKeyJwk,
    newKeyId: 'new',
    newPublicKeyJwk: k2.publicKeyJwk,
    issuedAt: ISSUED_AT,
  };
  await assert.rejects(() => createKeyRotation({ ...base, oldKeyId: '' }), /oldKeyId/);
  await assert.rejects(() => createKeyRotation({ ...base, newKeyId: '' }), /newKeyId/);
  await assert.rejects(() => createKeyRotation({ ...base, newKeyId: 'old' }), /must differ/);
  // Same key under two labels is not a rotation.
  await assert.rejects(() => createKeyRotation({ ...base, newKeyId: 'new-label', newPublicKeyJwk: root.publicKeyJwk }), /different key/);
  // Non-P-256 / malformed keys.
  await assert.rejects(() => createKeyRotation({ ...base, newPublicKeyJwk: { kty: 'EC', crv: 'P-384', x: 'x', y: 'y' } as never }), /P-256/);
  await assert.rejects(() => createKeyRotation({ ...base, oldPrivateKeyJwk: { kty: 'EC', crv: 'P-384', x: 'x', y: 'y', d: 'z' } as never }), /P-256/);
  await assert.rejects(() => createKeyRotation({ ...base, oldPrivateKeyJwk: root.publicKeyJwk as never }), /P-256/);
  // Private material is rejected in the new public key position and never copied into a statement.
  await assert.rejects(() => createKeyRotation({ ...base, newPublicKeyJwk: k2.privateKeyJwk as never }), /without private material/);
  await assert.rejects(() => createKeyRotation({ ...base, issuedAt: 'not-a-time' }), /issuedAt|Invalid|time/i);
  await assert.rejects(() => createKeyRotation({ ...base, notBefore: '2026-12-16T09:59:59.000Z' }), /notBefore/);
  await assert.rejects(() => createKeyRotation({ ...base, reason: '' }), /reason/);
  await assert.rejects(() => createKeyRotation(null as never), /input is required/);

  // notBefore equal to issuedAt is allowed and is part of the signed body.
  const immediate = await createKeyRotation({ ...base, notBefore: ISSUED_AT });
  assert.equal(immediate.notBefore, ISSUED_AT);
  const verified = await verifyKeyRotation(immediate, { expectedOldKeyJwk: root.publicKeyJwk, now: ISSUED_AT });
  assert.equal(verified.ok, true);

  // validateKeyRotation is structural, never throws, and flags self-rotation / bad keys / bad timestamps.
  for (const input of [null, undefined, 42, 'rotation', [], {}]) {
    const shape = validateKeyRotation(input);
    assert.ok(shape.issues.length > 0);
  }
  const selfByIds = JSON.parse(JSON.stringify(rotation12)) as Record<string, any>;
  selfByIds.newKey.keyId = selfByIds.oldKey.keyId;
  assert.ok(validateKeyRotation(selfByIds).issues.some((issue) => issue.code === 'invalid-rotation'));
  const sameKey = JSON.parse(JSON.stringify(rotation12)) as Record<string, any>;
  sameKey.newKey.publicKeyJwk = { ...root.publicKeyJwk };
  assert.ok(validateKeyRotation(sameKey).issues.some((issue) => issue.code === 'invalid-rotation'));
  const privateOld = JSON.parse(JSON.stringify(rotation12)) as Record<string, any>;
  privateOld.oldKey.publicKeyJwk.d = root.privateKeyJwk.d;
  assert.ok(validateKeyRotation(privateOld).issues.some((issue) => issue.code === 'invalid-rotation'));
  const badNotBefore = JSON.parse(JSON.stringify(rotation12)) as Record<string, any>;
  badNotBefore.notBefore = '2026-12-16T09:00:00.000Z';
  assert.ok(validateKeyRotation(badNotBefore).issues.some((issue) => issue.code === 'invalid-rotation'));
});

test('notBefore is verifier policy: before it the rotation is not yet effective, at/after it verifies', async () => {
  const delayed = await createKeyRotation({
    oldKeyId: root.keyId,
    oldPrivateKeyJwk: root.privateKeyJwk,
    newKeyId: k2.keyId,
    newPublicKeyJwk: k2.publicKeyJwk,
    issuedAt: ISSUED_AT,
    notBefore: NOT_BEFORE,
  });
  const early = await verifyKeyRotation(delayed, { ...rootPin, now: '2026-12-16T10:04:59.999Z' });
  assert.equal(early.ok, false);
  assert.equal(early.trusted, false);
  assert.equal(early.checks.signature, true);
  assert.equal(early.checks.effective, false);
  assert.deepEqual([...new Set(early.errors.map((issue) => issue.code))], ['rotation-not-yet-effective']);

  const atBoundary = await verifyKeyRotation(delayed, { ...rootPin, now: NOT_BEFORE });
  assert.equal(atBoundary.ok, true);
  assert.equal(atBoundary.checks.effective, true);
  const later = await verifyKeyRotation(delayed, { ...rootPin, now: '2027-01-01T00:00:00.000Z' });
  assert.equal(later.ok, true);

  const badNow = await verifyKeyRotation(delayed, { ...rootPin, now: 'not-a-time' });
  assert.equal(badNow.ok, false);
  assert.deepEqual([...new Set(badNow.errors.map((issue) => issue.code))], ['rotation-invalid-options']);
});

test('verifyKeyRotation never throws on malformed input or options', async () => {
  for (const input of [null, undefined, 0, 42, 'rotation', true, [], {}, { signature: null }, { rotationVersion: 1 }]) {
    const withPin = await verifyKeyRotation(input, rootPin);
    assert.equal(withPin.ok, false);
    assert.equal(withPin.trusted, false);
    assert.ok(withPin.errors.length > 0);
    const noOptions = await verifyKeyRotation(input, undefined as never);
    assert.equal(noOptions.ok, false);
    const nullOptions = await verifyKeyRotation(input, null as never);
    assert.equal(nullOptions.ok, false);
  }
  // A valid statement with a null/non-object options value fails closed (no pin) rather than throwing.
  const nullOptions = await verifyKeyRotation(rotation12, null as never);
  assert.equal(nullOptions.ok, false);
  assert.deepEqual([...new Set(nullOptions.errors.map((issue) => issue.code))], ['rotation-old-key-missing']);
  const badPinShape = await verifyKeyRotation(rotation12, { expectedOldKeyJwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' } as never });
  assert.equal(badPinShape.ok, false);
  assert.ok(badPinShape.errors.some((issue) => issue.code === 'rotation-old-key-invalid'));
  const badFingerprintOption = await verifyKeyRotation(rotation12, { expectedOldKeyFingerprint: 'not-hex' });
  assert.equal(badFingerprintOption.ok, false);
  assert.deepEqual([...new Set(badFingerprintOption.errors.map((issue) => issue.code))], ['rotation-invalid-options']);
});

test('resolveRotatedKey / verifyKeyRotationChain walk a chain from a pinned root, regardless of statement order', async () => {
  const resolved = await resolveRotatedKey({
    rootPublicKeyJwk: root.publicKeyJwk,
    rootKeyId: root.keyId,
    statements: [rotation23, rotation12],
    now: '2026-12-16T10:10:00.000Z',
  });
  assert.equal(resolved.ok, true);
  assert.equal(resolved.trusted, true);
  assert.deepEqual(resolved.errors, []);
  assert.equal(resolved.chain.length, 2);
  assert.equal(resolved.chain[0]?.newKey.keyId, k2.keyId);
  assert.equal(resolved.chain[1]?.newKey.keyId, k3.keyId);
  assert.equal(resolved.currentKey?.keyId, k3.keyId);
  assert.equal(resolved.currentKey?.fingerprint, k3.keyId);
  assert.deepEqual(resolved.currentKey?.publicKeyJwk, { kty: 'EC', crv: 'P-256', x: k3.publicKeyJwk.x, y: k3.publicKeyJwk.y });

  // Alias behaves identically.
  const alias = await verifyKeyRotationChain({
    rootPublicKeyJwk: root.publicKeyJwk,
    rootKeyId: root.keyId,
    statements: [rotation12, rotation23],
    now: '2026-12-16T10:10:00.000Z',
  });
  assert.equal(alias.ok, true);
  assert.equal(alias.currentKey?.keyId, k3.keyId);
  assert.deepEqual(alias.chain.map((entry) => entry.newKey.keyId), [k2.keyId, k3.keyId]);

  // No statements: the current key is the pinned root.
  const rootOnly = await resolveRotatedKey({ rootPublicKeyJwk: root.publicKeyJwk, rootKeyId: root.keyId, statements: [] });
  assert.equal(rootOnly.ok, true);
  assert.equal(rootOnly.chain.length, 0);
  assert.equal(rootOnly.currentKey?.fingerprint, root.keyId);

  // Unrelated statements are ignored.
  const unrelated = await rotation(other, other2);
  const withUnrelated = await resolveRotatedKey({
    rootPublicKeyJwk: root.publicKeyJwk,
    statements: [unrelated, rotation23, rotation12],
    now: '2026-12-16T10:10:00.000Z',
  });
  assert.equal(withUnrelated.ok, true);
  assert.equal(withUnrelated.currentKey?.keyId, k3.keyId);
  assert.equal(withUnrelated.chain.length, 2);

  // Expected-final-key options make a missing link detectable (rotation23 omitted -> current is k2).
  const expectedK3 = await resolveRotatedKey({
    rootPublicKeyJwk: root.publicKeyJwk,
    rootKeyId: root.keyId,
    statements: [rotation12],
    expectedKeyId: k3.keyId,
  });
  assert.equal(expectedK3.ok, false);
  assert.deepEqual([...new Set(expectedK3.errors.map((issue) => issue.code))], ['rotation-unexpected-key']);
  assert.equal(expectedK3.currentKey?.keyId, k2.keyId);
  const expectedK3Fingerprint = await resolveRotatedKey({
    rootPublicKeyJwk: root.publicKeyJwk,
    statements: [rotation12],
    expectedKeyFingerprint: k3.keyId,
  });
  assert.equal(expectedK3Fingerprint.ok, false);
  assert.deepEqual([...new Set(expectedK3Fingerprint.errors.map((issue) => issue.code))], ['rotation-unexpected-key']);
  const expectedK3Jwk = await resolveRotatedKey({
    rootPublicKeyJwk: root.publicKeyJwk,
    statements: [rotation12],
    expectedPublicKeyJwk: k3.publicKeyJwk,
  });
  assert.equal(expectedK3Jwk.ok, false);
  assert.deepEqual([...new Set(expectedK3Jwk.errors.map((issue) => issue.code))], ['rotation-unexpected-key']);
});

test('chain walking rejects branching, duplicates, cycles and invalid/short-circuited links', async () => {
  // Branching: the same old key endorses two different new keys.
  const branchA = await rotation(root, k2);
  const branchB = await rotation(root, k3);
  const branching = await resolveRotatedKey({ rootPublicKeyJwk: root.publicKeyJwk, statements: [branchA, branchB] });
  assert.equal(branching.ok, false);
  assert.equal(branching.chain.length, 0);
  assert.deepEqual([...new Set(branching.errors.map((issue) => issue.code))], ['rotation-branching']);

  // Duplicates: the same rotation re-issued (same old/new fingerprints, different signatures).
  const duplicateA = await rotation(root, k2);
  const duplicateB = await rotation(root, k2);
  const duplicate = await resolveRotatedKey({ rootPublicKeyJwk: root.publicKeyJwk, statements: [duplicateA, duplicateB] });
  assert.equal(duplicate.ok, false);
  assert.equal(duplicate.chain.length, 0);
  assert.deepEqual([...new Set(duplicate.errors.map((issue) => issue.code))], ['rotation-duplicate']);

  // Cycle: root -> k2 -> root.
  const backToRoot = await rotation(k2, root);
  const cycle = await resolveRotatedKey({
    rootPublicKeyJwk: root.publicKeyJwk,
    rootKeyId: root.keyId,
    statements: [rotation12, backToRoot],
  });
  assert.equal(cycle.ok, false);
  assert.deepEqual(cycle.chain.map((entry) => entry.newKey.keyId), [k2.keyId]);
  assert.equal(cycle.currentKey?.keyId, k2.keyId);
  assert.deepEqual([...new Set(cycle.errors.map((issue) => issue.code))], ['rotation-cycle']);

  // A structurally invalid statement anywhere in the pool invalidates the resolution.
  const malformed = JSON.parse(JSON.stringify(rotation12)) as Record<string, any>;
  malformed.rotationVersion = 2;
  const withMalformed = await resolveRotatedKey({ rootPublicKeyJwk: root.publicKeyJwk, statements: [rotation23, malformed] });
  assert.equal(withMalformed.ok, false);
  assert.ok(withMalformed.errors.some((issue) => issue.code === 'rotation-unsupported-version'));

  // A statement whose signature was made by a different key stops the walk with a signature error.
  const forged = await signBody(
    { rotationVersion: 1, oldKey: { keyId: root.keyId, publicKeyJwk: root.publicKeyJwk }, newKey: { keyId: k2.keyId, publicKeyJwk: k2.publicKeyJwk }, issuedAt: ISSUED_AT },
    other,
  );
  const forgedResult = await resolveRotatedKey({ rootPublicKeyJwk: root.publicKeyJwk, statements: [forged] });
  assert.equal(forgedResult.ok, false);
  assert.deepEqual([...new Set(forgedResult.errors.map((issue) => issue.code))], ['rotation-signature-invalid']);
  assert.equal(forgedResult.chain.length, 0);
});

test('chain walking enforces old keyId matches, link material and not-yet-effective transitions', async () => {
  // oldKey.keyId differs from the pinned root keyId: the fingerprint matches but the label does not.
  const wrongLabel = await rotation(root, k2, { oldKeyId: 'some-other-old-label' });
  const labelResult = await resolveRotatedKey({
    rootPublicKeyJwk: root.publicKeyJwk,
    rootKeyId: root.keyId,
    statements: [wrongLabel],
  });
  assert.equal(labelResult.ok, false);
  assert.equal(labelResult.chain.length, 0);
  assert.deepEqual([...new Set(labelResult.errors.map((issue) => issue.code))], ['rotation-key-id-mismatch']);

  // A statement with no oldKey.publicKeyJwk cannot be linked by fingerprint: gap.
  const noOldPublicBody: KeyRotationBody = {
    rotationVersion: 1,
    oldKey: { keyId: root.keyId },
    newKey: { keyId: k2.keyId, publicKeyJwk: k2.publicKeyJwk },
    issuedAt: ISSUED_AT,
  };
  const noOldPublic: KeyRotationStatement = {
    ...noOldPublicBody,
    signature: { alg: 'ES256', value: await signMessage(rotationSigningMessage(rotationDigest(noOldPublicBody)), root.privateKeyJwk) },
  };
  const gapResult = await resolveRotatedKey({ rootPublicKeyJwk: root.publicKeyJwk, rootKeyId: root.keyId, statements: [noOldPublic] });
  assert.equal(gapResult.ok, false);
  assert.deepEqual([...new Set(gapResult.errors.map((issue) => issue.code))], ['rotation-gap']);

  // A statement that claims the current keyId but carries a different key: gap / broken link.
  const labelClaimBody: KeyRotationBody = {
    rotationVersion: 1,
    oldKey: { keyId: root.keyId, publicKeyJwk: other.publicKeyJwk },
    newKey: { keyId: k2.keyId, publicKeyJwk: k2.publicKeyJwk },
    issuedAt: ISSUED_AT,
  };
  const labelClaim = await signBody(labelClaimBody, other);
  const claimResult = await resolveRotatedKey({ rootPublicKeyJwk: root.publicKeyJwk, rootKeyId: root.keyId, statements: [labelClaim] });
  assert.equal(claimResult.ok, false);
  assert.deepEqual([...new Set(claimResult.errors.map((issue) => issue.code))], ['rotation-gap']);

  // not-yet-effective link stops the walk at the previous key.
  const delayed23 = await rotation(k2, k3, { issuedAt: '2026-12-16T10:01:00.000Z', notBefore: '2026-12-16T11:00:00.000Z' });
  const early = await resolveRotatedKey({
    rootPublicKeyJwk: root.publicKeyJwk,
    rootKeyId: root.keyId,
    statements: [rotation12, delayed23],
    now: '2026-12-16T10:30:00.000Z',
  });
  assert.equal(early.ok, false);
  assert.deepEqual(early.chain.map((entry) => entry.newKey.keyId), [k2.keyId]);
  assert.equal(early.currentKey?.keyId, k2.keyId);
  assert.deepEqual([...new Set(early.errors.map((issue) => issue.code))], ['rotation-not-yet-effective']);
  const effective = await resolveRotatedKey({
    rootPublicKeyJwk: root.publicKeyJwk,
    rootKeyId: root.keyId,
    statements: [rotation12, delayed23],
    now: '2026-12-16T11:00:00.000Z',
  });
  assert.equal(effective.ok, true);
  assert.equal(effective.currentKey?.keyId, k3.keyId);

  // resolveRotatedKey never throws on malformed input.
  for (const input of [null, undefined, {}, { rootPublicKeyJwk: root.publicKeyJwk, statements: 'nope' }, { rootPublicKeyJwk: null, statements: [] }]) {
    const result = await resolveRotatedKey(input as never);
    assert.equal(result.ok, false);
    assert.equal(result.trusted, false);
    assert.ok(result.errors.length > 0);
    assert.deepEqual(result.chain, []);
  }
  // Bad root key material (private JWK) is rejected.
  const privateRoot = await resolveRotatedKey({ rootPublicKeyJwk: root.privateKeyJwk as never, statements: [] });
  assert.equal(privateRoot.ok, false);
  assert.deepEqual([...new Set(privateRoot.errors.map((issue) => issue.code))], ['rotation-old-key-invalid']);
});

test('rotation does not rewrite existing receipts and does not revoke the old key', async () => {
  const receipt = await issueReceipt({
    issuerKeyId: root.keyId,
    privateKeyJwk: root.privateKeyJwk,
    actor: { type: 'agent', id: 'agent-rotation' },
    action: { service: 'github', action: 'issue.comment', resource: 'acme/web#1' },
    params: { label: 'before rotation' },
    decision: { decision: 'auto-approved', risk: 'low', reversibility: 'reversible' },
    outcome: { status: 'succeeded', startedAt: '2026-12-16T09:59:50.000Z', finishedAt: '2026-12-16T09:59:51.000Z' },
    issuedAt: ISSUED_AT,
    id: 'rcpt-before-rotation',
  });
  const before = await verifyReceipt(receipt, { issuerPublicKeyJwk: root.publicKeyJwk, now: ISSUED_AT });
  assert.equal(before.ok, true);

  const statement = await rotation(root, k2, { reason: 'rotation after receipt' });

  // The receipt is untouched: same issuer keyId, still verifies with the OLD pinned key.
  assert.equal(receipt.body.issuer.keyId, root.keyId);
  const afterOldKey = await verifyReceipt(receipt, { issuerPublicKeyJwk: root.publicKeyJwk, now: ISSUED_AT });
  assert.equal(afterOldKey.ok, true);
  // The new key does not verify the old receipt (it is not rewritten to the new key).
  const afterNewKey = await verifyReceipt(receipt, { issuerPublicKeyJwk: k2.publicKeyJwk, now: ISSUED_AT });
  assert.equal(afterNewKey.ok, false);
  assert.ok(afterNewKey.errors.some((issue) => issue.code === 'signature-invalid'));

  // The old key still signs after the rotation: a rotation statement is not a revocation.
  const verifiedStatement = await verifyKeyRotation(statement, rootPin);
  assert.equal(verifiedStatement.ok, true);
  const later = await issueReceipt({
    issuerKeyId: root.keyId,
    privateKeyJwk: root.privateKeyJwk,
    actor: { type: 'agent', id: 'agent-rotation' },
    action: { service: 'github', action: 'issue.comment', resource: 'acme/web#2' },
    params: { label: 'after rotation, old key' },
    decision: { decision: 'auto-approved', risk: 'low', reversibility: 'reversible' },
    outcome: { status: 'succeeded', startedAt: '2026-12-16T10:00:10.000Z', finishedAt: '2026-12-16T10:00:11.000Z' },
    issuedAt: '2026-12-16T10:00:12.000Z',
    id: 'rcpt-after-rotation-old-key',
  });
  assert.equal((await verifyReceipt(later, { issuerPublicKeyJwk: root.publicKeyJwk, now: '2026-12-16T10:00:20.000Z' })).ok, true);
});

test('arbitrary keyId labels work for rotation chains when the root keyId is pinned', async () => {
  const labelled12 = await rotation(root, k2, { oldKeyId: 'issuer-key-1', newKeyId: 'issuer-key-2' });
  const labelled23 = await rotation(k2, k3, { oldKeyId: 'issuer-key-2', newKeyId: 'issuer-key-3', issuedAt: '2026-12-16T10:01:00.000Z' });
  const resolved = await resolveRotatedKey({
    rootPublicKeyJwk: root.publicKeyJwk,
    rootKeyId: 'issuer-key-1',
    statements: [labelled12, labelled23],
  });
  assert.equal(resolved.ok, true);
  assert.equal(resolved.currentKey?.keyId, 'issuer-key-3');
  assert.equal(resolved.currentKey?.fingerprint, k3.keyId);
  assert.deepEqual(resolved.chain.map((entry) => entry.newKey.keyId), ['issuer-key-2', 'issuer-key-3']);

  // If the pinned root keyId does not match the first statement's oldKey.keyId, the walk stops.
  const wrongRootId = await resolveRotatedKey({
    rootPublicKeyJwk: root.publicKeyJwk,
    rootKeyId: 'some-other-root-label',
    statements: [labelled12],
  });
  assert.equal(wrongRootId.ok, false);
  assert.deepEqual([...new Set(wrongRootId.errors.map((issue) => issue.code))], ['rotation-key-id-mismatch']);

  // Standalone verification with the pinned old key works with labels too.
  const verified = await verifyKeyRotation(labelled12, { expectedOldKeyJwk: root.publicKeyJwk, expectedOldKeyId: 'issuer-key-1' });
  assert.equal(verified.ok, true);
  assert.equal(verified.trusted, true);
});
