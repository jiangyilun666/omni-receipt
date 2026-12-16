import test from 'node:test';
import assert from 'node:assert/strict';
import {
  REVOCATION_SIGNATURE_PREFIX,
  REVOCATION_VERSION,
  approvalDigest,
  checkRevocation,
  createRevocationList,
  generateKeyPair,
  isRevoked,
  issueApprovalAttestation,
  issueReceipt,
  keyIdFromPublicKeyJwk,
  receiptBodyDigest,
  revocationListDigest,
  revocationSigningMessage,
  validateRevocationList,
  verifyRevocationList,
} from '../src/index.ts';
import type { RevocationEntry, RevocationList } from '../src/index.ts';

const revoker = await generateKeyPair();
const issuer = await generateKeyPair();
const approver = await generateKeyPair();
const other = await generateKeyPair();
const bystander = await generateKeyPair();

const ISSUED_AT = '2026-12-16T10:00:00.000Z';
const NEXT_UPDATE = '2026-12-16T11:00:00.000Z';
const NOW = '2026-12-16T10:01:00.000Z';
const REVOKED_AT = '2026-12-16T09:59:00.000Z';

const params = { repo: 'acme/web', pullNumber: 7, mergeMethod: 'squash' };
const approval = await issueApprovalAttestation({
  approver: 'human-maya',
  approverKeyId: approver.keyId,
  privateKeyJwk: approver.privateKeyJwk,
  actor: 'agent-revocation',
  service: 'github',
  action: 'pr.merge',
  resource: 'acme/web#7',
  params,
  approvalId: 'appr-revocation-1',
  approvedAt: '2026-12-16T09:58:00.000Z',
  expiresAt: '2026-12-16T10:15:00.000Z',
});
const receipt = await issueReceipt({
  issuerKeyId: issuer.keyId,
  privateKeyJwk: issuer.privateKeyJwk,
  actor: { type: 'agent', id: 'agent-revocation' },
  action: { service: 'github', action: 'pr.merge', resource: 'acme/web#7' },
  params,
  decision: { decision: 'approved', risk: 'high', reversibility: 'compensable' },
  outcome: { status: 'succeeded', startedAt: '2026-12-16T10:00:00.000Z', finishedAt: '2026-12-16T10:00:00.500Z' },
  approval,
  issuedAt: '2026-12-16T10:00:01.000Z',
  id: 'rcpt-revocation-1',
  chain: { chainId: 'chain-revocation', seq: 1, prevReceipt: null },
});
// Same receipt id and body, but without the embedded approval (used to show approval/key matching).
const plainReceipt = {
  body: { ...receipt.body, approval: undefined as never },
  signature: receipt.signature,
};
delete (plainReceipt.body as Record<string, unknown>).approval;

async function makeList(
  entries: RevocationEntry[],
  options: { listId?: string; issuedAt?: string; nextUpdateAt?: string; key?: typeof revoker; issuerKeyId?: string; issuer?: { id?: string; name?: string } } = {},
): Promise<RevocationList> {
  return createRevocationList({
    issuerKeyId: options.issuerKeyId ?? 'status-authority-key',
    ...(options.issuer !== undefined ? { issuer: options.issuer } : {}),
    privateKeyJwk: (options.key ?? revoker).privateKeyJwk,
    entries,
    listId: options.listId ?? 'revocation-list-1',
    issuedAt: options.issuedAt ?? ISSUED_AT,
    ...(options.nextUpdateAt !== undefined ? { nextUpdateAt: options.nextUpdateAt } : {}),
  });
}

const receiptEntry: RevocationEntry = { kind: 'receipt', id: 'rcpt-revocation-1', revokedAt: REVOKED_AT, reason: 'requested by issuer' };
const approvalEntry: RevocationEntry = { kind: 'approval', id: 'appr-revocation-1', revokedAt: REVOKED_AT };
const issuerKeyEntry: RevocationEntry = { kind: 'key', id: issuer.keyId, revokedAt: REVOKED_AT, reason: 'key compromised' };
const list = await makeList([receiptEntry, approvalEntry, issuerKeyEntry], { nextUpdateAt: NEXT_UPDATE });
const revokerPin = { signerPublicKeyJwk: revoker.publicKeyJwk } as const;

test('createRevocationList signs a revocationVersion 1 list; verifyRevocationList accepts it with the pinned revoker key', async () => {
  assert.equal(REVOCATION_VERSION, 1);
  assert.equal(REVOCATION_SIGNATURE_PREFIX, 'omni-receipt-v1:revocation:');
  assert.equal(list.revocationVersion, 1);
  assert.equal(list.listId, 'revocation-list-1');
  assert.equal(list.issuer.keyId, 'status-authority-key');
  assert.equal(list.issuedAt, ISSUED_AT);
  assert.equal(list.nextUpdateAt, NEXT_UPDATE);
  assert.equal(list.entries.length, 3);
  assert.deepEqual(list.entries[0], receiptEntry);
  assert.equal(list.entries[1]?.revokedAt, REVOKED_AT);
  assert.equal(list.entries[1]?.digest, undefined);
  // Issuer labels are optional; keyId is a label and the signed body covers it.
  assert.equal(list.signature.alg, 'ES256');
  assert.equal(list.signature.value.length, 86);
  assert.equal(JSON.stringify(list).includes('"d"'), false);

  // revokedAt defaults to issuedAt when omitted; listId gets a random default when omitted.
  const minimal = await createRevocationList({
    issuerKeyId: 'status-authority-key',
    privateKeyJwk: revoker.privateKeyJwk,
    entries: [{ kind: 'receipt', id: 'rcpt-x' } as unknown as RevocationEntry],
    issuedAt: ISSUED_AT,
  });
  assert.equal(minimal.entries[0]?.revokedAt, ISSUED_AT);
  assert.match(String(minimal.listId), /^revocation-[0-9a-f]{32}$/);
  assert.equal(minimal.issuer.keyId, 'status-authority-key');
  assert.equal((await verifyRevocationList(minimal, { signerPublicKeyJwk: revoker.publicKeyJwk, now: NOW })).ok, true);

  // Digest / signing domain.
  const body: Record<string, unknown> = { ...list } as unknown as Record<string, unknown>;
  delete body.signature;
  assert.equal(revocationListDigest(list), revocationListDigest(body as unknown as RevocationList));
  assert.equal(revocationSigningMessage(revocationListDigest(list)), `omni-receipt-v1:revocation:${revocationListDigest(list)}`);

  const verified = await verifyRevocationList(list, { ...revokerPin, now: NOW, maxAgeMs: 10 * 60 * 1000, requireFresh: true });
  assert.deepEqual(verified.errors, []);
  assert.equal(verified.ok, true);
  assert.equal(verified.trusted, true);
  assert.equal(verified.listId, 'revocation-list-1');
  assert.equal(verified.digest, revocationListDigest(list));
  assert.deepEqual(verified.checks, { structure: true, signature: true, freshness: true });

  // An empty list is a valid signed statement that nothing is revoked.
  const empty = await makeList([], { listId: 'empty-list', nextUpdateAt: NEXT_UPDATE });
  const emptyVerified = await verifyRevocationList(empty, { ...revokerPin, now: NOW });
  assert.equal(emptyVerified.ok, true);
  assert.equal(emptyVerified.trusted, true);
  assert.equal(checkRevocation({ receipt }, [empty]).revoked, false);
});

test('a pinned revoker key is required; labels are not trust; private material and invalid keys are rejected', async () => {
  const missing = await verifyRevocationList(list, { now: NOW });
  assert.equal(missing.ok, false);
  assert.equal(missing.trusted, false);
  assert.equal(missing.checks.signature, false);
  assert.deepEqual([...new Set(missing.errors.map((issue) => issue.code))], ['revocation-signer-key-missing']);

  // issuer.keyId ('status-authority-key') is a label: pinning the key, not the label, verifies.
  const verified = await verifyRevocationList(list, { ...revokerPin, now: NOW });
  assert.equal(verified.ok, true);
  assert.equal(verified.trusted, true);

  const wrongKey = await verifyRevocationList(list, { signerPublicKeyJwk: other.publicKeyJwk, now: NOW });
  assert.equal(wrongKey.ok, false);
  assert.equal(wrongKey.trusted, false);
  assert.deepEqual([...new Set(wrongKey.errors.map((issue) => issue.code))], ['revocation-signature-invalid']);

  // A list signed by the "other" key is still valid when the verifier pins that key: the label does not decide.
  const otherList = await makeList([receiptEntry], { listId: 'other-list', nextUpdateAt: NEXT_UPDATE, key: other });
  const otherVerified = await verifyRevocationList(otherList, { signerPublicKeyJwk: other.publicKeyJwk, now: NOW });
  assert.equal(otherVerified.ok, true);
  assert.equal((await verifyRevocationList(otherList, { ...revokerPin, now: NOW })).ok, false);

  // Invalid / private key material in the signer-key position is rejected.
  const privatePin = await verifyRevocationList(list, { signerPublicKeyJwk: revoker.privateKeyJwk as never, now: NOW });
  assert.equal(privatePin.ok, false);
  assert.deepEqual([...new Set(privatePin.errors.map((issue) => issue.code))], ['revocation-signer-key-invalid']);
  const p384Pin = await verifyRevocationList(list, { signerPublicKeyJwk: { kty: 'EC', crv: 'P-384', x: 'x', y: 'y' } as never, now: NOW });
  assert.equal(p384Pin.ok, false);
  assert.deepEqual([...new Set(p384Pin.errors.map((issue) => issue.code))], ['revocation-signer-key-invalid']);
});

test('tampering with any signed revocation-list field, the signature or the envelope is rejected', async () => {
  const mutations: Array<[string, (copy: Record<string, any>) => void]> = [
    ['listId', (copy) => { copy.listId = 'another-list'; }],
    ['issuer.keyId', (copy) => { copy.issuer.keyId = 'another-revoker'; }],
    ['issuer.name', (copy) => { copy.issuer.name = 'Renamed authority'; }],
    ['issuedAt', (copy) => { copy.issuedAt = '2026-12-16T10:00:01.000Z'; }],
    ['nextUpdateAt', (copy) => { copy.nextUpdateAt = '2026-12-16T12:00:00.000Z'; }],
    ['entry id', (copy) => { copy.entries[0].id = 'rcpt-other'; }],
    ['entry reason', (copy) => { copy.entries[0].reason = 'changed'; }],
    ['entry revokedAt', (copy) => { copy.entries[0].revokedAt = '2026-12-16T10:00:00.000Z'; }],
    ['removed entry', (copy) => { copy.entries.pop(); }],
    ['added entry', (copy) => { copy.entries.push({ kind: 'receipt', id: 'rcpt-late', revokedAt: REVOKED_AT }); }],
    ['added extra member', (copy) => { copy.note = 'extra'; }],
  ];
  for (const [label, mutate] of mutations) {
    const copy = JSON.parse(JSON.stringify(list)) as Record<string, any>;
    mutate(copy);
    const result = await verifyRevocationList(copy, { ...revokerPin, now: NOW });
    assert.equal(result.ok, false, `${label} tamper should fail`);
    assert.equal(result.trusted, false, label);
    const codes = [...new Set(result.errors.map((issue) => issue.code))];
    assert.ok(
      codes.includes('revocation-signature-invalid') || codes.includes('invalid-revocation-list'),
      `${label} tamper should fail signature or structure: ${JSON.stringify(codes)}`,
    );
  }

  // Flip a signature byte (still 64 decodable bytes).
  const badSig = JSON.parse(JSON.stringify(list)) as RevocationList;
  const bytes = Buffer.from(badSig.signature.value, 'base64url');
  bytes[0] = ((bytes[0] as number) ^ 0x01) & 0xff;
  badSig.signature.value = bytes.toString('base64url');
  const sigResult = await verifyRevocationList(badSig, { ...revokerPin, now: NOW });
  assert.equal(sigResult.ok, false);
  assert.deepEqual([...new Set(sigResult.errors.map((issue) => issue.code))], ['revocation-signature-invalid']);

  // Malformed envelope / version are structure-level failures.
  for (const [label, mutate, code] of [
    ['alg', (copy: Record<string, any>) => { copy.signature.alg = 'ES384'; }, 'revocation-invalid-signature'],
    ['encoding', (copy: Record<string, any>) => { copy.signature.value = 'not-a-signature'; }, 'revocation-invalid-signature'],
    ['version', (copy: Record<string, any>) => { copy.revocationVersion = 2; }, 'revocation-unsupported-version'],
    ['missing entries', (copy: Record<string, any>) => { delete copy.entries; }, 'invalid-revocation-list'],
    ['missing issuer', (copy: Record<string, any>) => { delete copy.issuer; }, 'invalid-revocation-list'],
    ['bad kind', (copy: Record<string, any>) => { copy.entries[0].kind = 'organisation'; }, 'invalid-revocation-list'],
    ['bad digest', (copy: Record<string, any>) => { copy.entries[0].digest = 'not-hex'; }, 'invalid-revocation-list'],
    ['bad revokedAt', (copy: Record<string, any>) => { copy.entries[0].revokedAt = 'yesterday'; }, 'invalid-revocation-list'],
    ['nextUpdateAt not after issuedAt', (copy: Record<string, any>) => { copy.nextUpdateAt = copy.issuedAt; }, 'invalid-revocation-list'],
  ] as Array<[string, (copy: Record<string, any>) => void, string]>) {
    const copy = JSON.parse(JSON.stringify(list)) as Record<string, any>;
    mutate(copy);
    const result = await verifyRevocationList(copy, { ...revokerPin, now: NOW });
    assert.equal(result.ok, false, label);
    assert.ok(result.errors.some((issue) => issue.code === code), `${label}: expected ${code}, got ${JSON.stringify(result.errors.map((issue) => issue.code))}`);
  }
});

test('createRevocationList validates keys, entries, timestamps and duplicates', async () => {
  const base = {
    issuerKeyId: 'status-authority-key',
    privateKeyJwk: revoker.privateKeyJwk,
    entries: [receiptEntry],
    issuedAt: ISSUED_AT,
  };
  await assert.rejects(() => createRevocationList(null as never), /input is required/);
  await assert.rejects(() => createRevocationList({ ...base, issuerKeyId: '' }), /issuerKeyId/);
  await assert.rejects(() => createRevocationList({ ...base, privateKeyJwk: revoker.publicKeyJwk as never }), /P-256/);
  await assert.rejects(() => createRevocationList({ ...base, privateKeyJwk: { ...revoker.privateKeyJwk, crv: 'P-384' } as never }), /P-256/);
  await assert.rejects(() => createRevocationList({ ...base, entries: 'nope' as never }), /entries must be an array/);
  await assert.rejects(() => createRevocationList({ ...base, entries: [{ kind: 'organisation', id: 'x' }] as never }), /kind/);
  await assert.rejects(() => createRevocationList({ ...base, entries: [{ kind: 'receipt', id: '' }] as never }), /id/);
  await assert.rejects(() => createRevocationList({ ...base, entries: [{ kind: 'receipt', id: 'x', digest: 'bad' }] as never }), /digest/);
  await assert.rejects(() => createRevocationList({ ...base, entries: [{ kind: 'key', id: 'x', fingerprint: 'bad' }] as never }), /fingerprint/);
  await assert.rejects(() => createRevocationList({ ...base, entries: [{ kind: 'receipt', id: 'x', reason: 5 }] as never }), /reason/);
  await assert.rejects(() => createRevocationList({ ...base, entries: [{ kind: 'receipt', id: 'x', revokedAt: 'not-a-time' }] as never }), /revokedAt|Invalid|time/i);
  // Duplicate (kind + id) entries are rejected even when the timestamps differ.
  await assert.rejects(
    () => createRevocationList({ ...base, entries: [{ kind: 'receipt', id: 'dup', revokedAt: ISSUED_AT }, { kind: 'receipt', id: 'dup', revokedAt: REVOKED_AT }] }),
    /duplicate entry/,
  );
  // Same id under a different kind is a different entry.
  const differentKinds = await createRevocationList({ ...base, entries: [{ kind: 'receipt', id: 'same' }, { kind: 'approval', id: 'same' }], listId: 'different-kinds' });
  assert.equal(differentKinds.entries.length, 2);
  await assert.rejects(() => createRevocationList({ ...base, nextUpdateAt: ISSUED_AT }), /nextUpdateAt must be after issuedAt/);
  await assert.rejects(() => createRevocationList({ ...base, nextUpdateAt: '2026-12-16T09:00:00.000Z' }), /nextUpdateAt must be after issuedAt/);
  await assert.rejects(() => createRevocationList({ ...base, listId: '' }), /listId/);
  await assert.rejects(() => createRevocationList({ ...base, issuer: 'nope' as never }), /issuer must be an object/);

  // validateRevocationList is structural, never throws, and detects duplicates in an existing list.
  for (const input of [null, undefined, 42, 'list', [], {}]) {
    assert.ok(validateRevocationList(input).length > 0);
  }
  const duplicated = JSON.parse(JSON.stringify(list)) as Record<string, any>;
  duplicated.entries.push(JSON.parse(JSON.stringify(duplicated.entries[0])));
  assert.deepEqual([...new Set(validateRevocationList(duplicated).map((issue) => issue.code))], ['revocation-duplicate-entry']);
  const duplicateResult = await verifyRevocationList(duplicated, { ...revokerPin, now: NOW });
  assert.equal(duplicateResult.ok, false);
  assert.deepEqual([...new Set(duplicateResult.errors.map((issue) => issue.code))], ['revocation-duplicate-entry']);
  assert.equal(duplicateResult.checks.signature, false);
});

test('freshness policy: nextUpdateAt, maxAgeMs and requireFresh', async () => {
  // nextUpdateAt boundary: at/after it the list is expired; just before it is fresh.
  const before = await verifyRevocationList(list, { ...revokerPin, now: '2026-12-16T10:59:59.999Z' });
  assert.equal(before.ok, true);
  const atBoundary = await verifyRevocationList(list, { ...revokerPin, now: NEXT_UPDATE });
  assert.equal(atBoundary.ok, false);
  assert.equal(atBoundary.checks.freshness, false);
  assert.equal(atBoundary.checks.signature, true);
  assert.deepEqual([...new Set(atBoundary.errors.map((issue) => issue.code))], ['revocation-list-expired']);

  // issuedAt in the future -> not yet valid.
  const future = await verifyRevocationList(list, { ...revokerPin, now: '2026-12-16T09:59:59.999Z' });
  assert.equal(future.ok, false);
  assert.deepEqual([...new Set(future.errors.map((issue) => issue.code))], ['revocation-list-not-yet-valid']);

  // maxAgeMs (list has nextUpdateAt an hour away, so only maxAgeMs triggers here).
  const fresh = await verifyRevocationList(list, { ...revokerPin, now: '2026-12-16T10:01:00.000Z', maxAgeMs: 60_000 });
  assert.equal(fresh.ok, true);
  const ageBoundary = await verifyRevocationList(list, { ...revokerPin, now: '2026-12-16T10:01:00.000Z', maxAgeMs: 60_000 });
  assert.equal(ageBoundary.ok, true);
  const tooOld = await verifyRevocationList(list, { ...revokerPin, now: '2026-12-16T10:01:00.001Z', maxAgeMs: 60_000 });
  assert.equal(tooOld.ok, false);
  assert.equal(tooOld.checks.freshness, false);
  assert.deepEqual([...new Set(tooOld.errors.map((issue) => issue.code))], ['revocation-list-expired']);

  // Without nextUpdateAt/maxAgeMs there is no age limit unless requireFresh is set.
  const unbounded = await makeList([receiptEntry], { listId: 'unbounded' });
  const noPolicy = await verifyRevocationList(unbounded, { ...revokerPin, now: '2030-01-01T00:00:00.000Z' });
  assert.equal(noPolicy.ok, true);
  assert.equal(noPolicy.checks.freshness, true);
  const requireFresh = await verifyRevocationList(unbounded, { ...revokerPin, now: NOW, requireFresh: true });
  assert.equal(requireFresh.ok, false);
  assert.equal(requireFresh.checks.freshness, false);
  assert.deepEqual([...new Set(requireFresh.errors.map((issue) => issue.code))], ['revocation-list-stale']);
  const requireFreshWithBound = await verifyRevocationList(list, { ...revokerPin, now: NOW, requireFresh: true });
  assert.equal(requireFreshWithBound.ok, true);
  const requireFreshWithMaxAge = await verifyRevocationList(unbounded, { ...revokerPin, now: NOW, requireFresh: true, maxAgeMs: 60_000 });
  assert.equal(requireFreshWithMaxAge.ok, true);

  // Invalid option values.
  for (const options of [
    { ...revokerPin, now: NOW, maxAgeMs: -1 },
    { ...revokerPin, now: NOW, maxAgeMs: Number.NaN },
    { ...revokerPin, now: 'not-a-time' },
    { ...revokerPin, now: NOW, requireFresh: 'yes' as never },
  ]) {
    const result = await verifyRevocationList(list, options as never);
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((issue) => issue.code === 'revocation-invalid-options'), JSON.stringify(result.errors));
  }
});

test('checkRevocation matches receipt ids and optional digests against verified lists', async () => {
  const idList = await makeList([{ kind: 'receipt', id: 'rcpt-revocation-1', revokedAt: REVOKED_AT }], { listId: 'id-only', nextUpdateAt: NEXT_UPDATE });
  const noDigest = checkRevocation({ receipt }, [idList]);
  assert.equal(noDigest.revoked, true);
  assert.equal(noDigest.matches.length, 1);
  assert.deepEqual(
    { listId: noDigest.matches[0]?.listId, kind: noDigest.matches[0]?.kind, id: noDigest.matches[0]?.id },
    { listId: 'id-only', kind: 'receipt', id: 'rcpt-revocation-1' },
  );
  assert.equal(noDigest.matches[0]?.digestMatch, undefined);
  assert.equal(isRevoked({ receipt }, [idList]), true);
  assert.equal(checkRevocation({ receipt: plainReceipt }, [idList]).revoked, true);

  // A different receipt id does not match.
  const otherReceipt = JSON.parse(JSON.stringify(receipt)) as typeof receipt;
  otherReceipt.body.id = 'rcpt-someone-else';
  assert.equal(checkRevocation({ receipt: otherReceipt }, [idList]).revoked, false);

  // Entry digest: matches only when it equals receiptBodyDigest(body); digestMatch is reported.
  const goodDigestList = await makeList(
    [{ kind: 'receipt', id: 'rcpt-revocation-1', digest: receiptBodyDigest(receipt.body), revokedAt: REVOKED_AT }],
    { listId: 'with-digest', nextUpdateAt: NEXT_UPDATE },
  );
  const digestMatch = checkRevocation({ receipt }, [goodDigestList]);
  assert.equal(digestMatch.revoked, true);
  assert.equal(digestMatch.matches[0]?.digestMatch, true);

  const wrongDigestList = await makeList(
    [{ kind: 'receipt', id: 'rcpt-revocation-1', digest: 'f'.repeat(64), revokedAt: REVOKED_AT }],
    { listId: 'wrong-digest', nextUpdateAt: NEXT_UPDATE },
  );
  const digestMismatch = checkRevocation({ receipt }, [wrongDigestList]);
  assert.equal(digestMismatch.revoked, false, 'a digest that does not match the receipt body must not revoke a different receipt with the same id');
  assert.deepEqual(digestMismatch.matches, []);
});

test('checkRevocation matches approval ids, approval digests and embedded approvals', async () => {
  const approvalIdList = await makeList([{ kind: 'approval', id: 'appr-revocation-1', revokedAt: REVOKED_AT }], { listId: 'approval-id', nextUpdateAt: NEXT_UPDATE });
  const byApproval = checkRevocation({ approval }, [approvalIdList]);
  assert.equal(byApproval.revoked, true);
  assert.deepEqual(
    { listId: byApproval.matches[0]?.listId, kind: byApproval.matches[0]?.kind, id: byApproval.matches[0]?.id },
    { listId: 'approval-id', kind: 'approval', id: 'appr-revocation-1' },
  );
  // A receipt that embeds the approval is also matched through that approval entry.
  const viaReceipt = checkRevocation({ receipt }, [approvalIdList]);
  assert.equal(viaReceipt.revoked, true);
  assert.equal(viaReceipt.matches[0]?.kind, 'approval');

  // Approval digest must match approvalDigest(payload) when present.
  const digestList = await makeList(
    [{ kind: 'approval', id: 'appr-revocation-1', digest: approvalDigest(approval.payload), revokedAt: REVOKED_AT }],
    { listId: 'approval-digest', nextUpdateAt: NEXT_UPDATE },
  );
  assert.equal(checkRevocation({ approval }, [digestList]).matches[0]?.digestMatch, true);
  assert.equal(checkRevocation({ receipt }, [digestList]).revoked, true);
  const wrongDigest = await makeList(
    [{ kind: 'approval', id: 'appr-revocation-1', digest: 'f'.repeat(64), revokedAt: REVOKED_AT }],
    { listId: 'approval-wrong-digest', nextUpdateAt: NEXT_UPDATE },
  );
  assert.equal(checkRevocation({ approval }, [wrongDigest]).revoked, false);

  // A plain receipt without an approval does not match an approval entry.
  assert.equal(checkRevocation({ receipt: plainReceipt }, [approvalIdList]).revoked, false);
});

test('checkRevocation matches key entries by keyId and fingerprint', async () => {
  // Entry id is the issuer keyId (the fingerprint from generateKeyPair).
  const keyList = await makeList([issuerKeyEntry], { listId: 'key-id', nextUpdateAt: NEXT_UPDATE });
  assert.equal(checkRevocation({ receipt }, [keyList]).revoked, true);
  assert.equal(checkRevocation({ issuerKeyId: issuer.keyId }, [keyList]).revoked, true);
  assert.equal(checkRevocation({ receipt: plainReceipt }, [keyList]).revoked, true);
  assert.equal(checkRevocation({ issuerKeyId: approver.keyId }, [keyList]).revoked, false);
  assert.equal(checkRevocation({ issuerKeyId: bystander.keyId }, [keyList]).revoked, false);

  // Entry id is an arbitrary label; the fingerprint is matched via the fingerprint field.
  const labelEntry: RevocationEntry = { kind: 'key', id: 'issuer-key-label', fingerprint: issuer.keyId, revokedAt: REVOKED_AT };
  const labelList = await makeList([labelEntry], { listId: 'key-label', nextUpdateAt: NEXT_UPDATE });
  assert.equal(checkRevocation({ issuerKeyId: 'issuer-key-label' }, [labelList]).revoked, true);
  assert.equal(checkRevocation({ issuerKeyId: 'issuer-key-label', issuerKeyFingerprint: issuer.keyId }, [labelList]).revoked, true);
  assert.equal(checkRevocation({ issuerKeyFingerprint: issuer.keyId }, [labelList]).revoked, true);
  assert.equal(checkRevocation({ issuerKeyFingerprint: approver.keyId }, [labelList]).revoked, false);

  // Approver key entries match the receipt's embedded approval approverKeyId.
  const approverKeyList = await makeList([{ kind: 'key', id: approver.keyId, revokedAt: REVOKED_AT }], { listId: 'approver-key', nextUpdateAt: NEXT_UPDATE });
  assert.equal(checkRevocation({ receipt }, [approverKeyList]).revoked, true);
  assert.equal(checkRevocation({ approverKeyId: approver.keyId }, [approverKeyList]).revoked, true);
  assert.equal(checkRevocation({ receipt: plainReceipt }, [approverKeyList]).revoked, false);

  // An entry fingerprint that does not match the given fingerprint does not match.
  const wrongFingerprintList = await makeList([{ kind: 'key', id: 'issuer-key-label', fingerprint: other.keyId, revokedAt: REVOKED_AT }], { listId: 'wrong-key', nextUpdateAt: NEXT_UPDATE });
  assert.equal(checkRevocation({ issuerKeyFingerprint: issuer.keyId }, [wrongFingerprintList]).revoked, false);
  // An entry id that matches the keyId label still matches even when its extra fingerprint field differs;
  // the caller chooses which identity it asks about (keyId here, fingerprint there).
  assert.equal(checkRevocation({ issuerKeyId: 'issuer-key-label' }, [wrongFingerprintList]).revoked, true);

  // A fingerprint-shaped keyId matches an entry whose fingerprint equals that keyId.
  const fingerprintEqualsKeyId = await makeList([{ kind: 'key', id: 'unused-label', fingerprint: issuer.keyId, revokedAt: REVOKED_AT }], { listId: 'fp-keyid', nextUpdateAt: NEXT_UPDATE });
  assert.equal(checkRevocation({ issuerKeyId: issuer.keyId }, [fingerprintEqualsKeyId]).revoked, true);
});

test('checkRevocation does NOT verify signatures or freshness: callers must verify lists first', async () => {
  // A tampered/expired list still matches: checkRevocation is only an entry matcher.
  const tampered = JSON.parse(JSON.stringify(list)) as RevocationList;
  tampered.signature.value = 'A'.repeat(86);
  const result = checkRevocation({ receipt }, [tampered]);
  assert.equal(result.revoked, true);
  assert.equal(result.matches[0]?.id, 'rcpt-revocation-1');

  // verifyRevocationList rejects the same tampered list before it could be used.
  assert.equal((await verifyRevocationList(tampered, { ...revokerPin, now: NOW })).ok, false);

  // Matching never throws on malformed subjects / lists; structure problems are reported in errors.
  for (const subject of [null, undefined, 42, 'receipt', {}, { receipt: 'nope' }, { approval: null }]) {
    const checked = checkRevocation(subject as never, [list]);
    assert.equal(checked.revoked, false);
    assert.ok(Array.isArray(checked.matches));
    assert.ok(Array.isArray(checked.errors));
  }
  for (const lists of [null, undefined, 'lists', {}, 42]) {
    const checked = checkRevocation({ receipt }, lists);
    assert.equal(checked.revoked, false);
    assert.ok(checked.errors.length > 0);
  }
  const malformedLists = checkRevocation({ receipt }, [null, {}, { listId: 'x' }, { listId: 'y', entries: 'nope' }, list]);
  assert.equal(malformedLists.errors.length, 4);
  assert.equal(malformedLists.revoked, true, 'the one well-formed list still matches');
  assert.equal(isRevoked({ receipt }, malformedLists.errors.length > 0 ? [list] : []), true);
});

test('verifyRevocationList never throws on malformed input or options', async () => {
  for (const input of [null, undefined, 0, 42, 'list', true, [], {}, { signature: null }, { revocationVersion: 1 }]) {
    const withPin = await verifyRevocationList(input, revokerPin);
    assert.equal(withPin.ok, false);
    assert.equal(withPin.trusted, false);
    assert.ok(withPin.errors.length > 0);
    const noOptions = await verifyRevocationList(input, undefined as never);
    assert.equal(noOptions.ok, false);
    const nullOptions = await verifyRevocationList(input, null as never);
    assert.equal(nullOptions.ok, false);
  }
  // A valid list with null/non-object options fails closed (missing pin) rather than throwing.
  const nullOptions = await verifyRevocationList(list, null as never);
  assert.equal(nullOptions.ok, false);
  assert.deepEqual([...new Set(nullOptions.errors.map((issue) => issue.code))], ['revocation-signer-key-missing']);
});

test('revocation entries are not retroactive proof of safety: a revocation after signing still matches, and matching is only entry lookup', async () => {
  // revokedAt is an entry field, not a validity window: a revocation recorded after the receipt was issued still matches.
  const lateList = await makeList(
    [{ kind: 'receipt', id: receipt.body.id, revokedAt: '2026-12-17T00:00:00.000Z', reason: 'reported later' }],
    { listId: 'late-revocation', issuedAt: '2026-12-17T00:00:00.000Z', nextUpdateAt: '2026-12-17T01:00:00.000Z' },
  );
  const verified = await verifyRevocationList(lateList, { ...revokerPin, now: '2026-12-17T00:30:00.000Z' });
  assert.equal(verified.ok, true);
  const match = checkRevocation({ receipt }, [lateList]);
  assert.equal(match.revoked, true);
  assert.equal(match.matches[0]?.revokedAt, '2026-12-17T00:00:00.000Z');
  // The match says nothing about receipt signature validity or whether the action was safe: verify receipts separately.
  assert.equal(checkRevocation({ receipt: { body: { id: receipt.body.id } } }, [lateList]).revoked, true);
});
