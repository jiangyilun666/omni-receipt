import test from 'node:test';
import assert from 'node:assert/strict';
import {
  APPROVAL_QUORUM_VERSION, approvalDigest, createApprovalQuorum, generateKeyPair, issueApprovalAttestation, issueReceipt,
  paramsFingerprint, validateApprovalQuorum, verifyApproval, verifyApprovalQuorum, verifyReceiptWithApprovalQuorum,
} from '../src/index.ts';
import { signApproval } from '../src/approval.ts';
import type {
  ApprovalAttestation, ApprovalQuorum, ApprovalQuorumErrorCode, IssueReceiptInput, Receipt, VerifyApprovalQuorumOptions,
} from '../src/index.ts';

const issuer = await generateKeyPair();
const keyA = await generateKeyPair();
const keyB = await generateKeyPair();
const keyC = await generateKeyPair();
const keyD = await generateKeyPair();
const keyZ = await generateKeyPair();

const PARAMS = { repo: 'acme/web', pullNumber: 73, mergeMethod: 'squash' };
const OTHER_PARAMS = { repo: 'acme/web', pullNumber: 74, mergeMethod: 'squash' };
const ACTION = { actor: 'agent-ada', service: 'github', action: 'pr.merge', resource: 'acme/web#73' } as const;
const APPROVED_AT = '2026-12-17T10:00:00.000Z';
const EXPIRES_AT = '2026-12-17T10:05:00.000Z';
const STARTED_AT = '2026-12-17T10:00:30.000Z';
const FINISHED_AT = '2026-12-17T10:00:31.000Z';
const ISSUED_AT = '2026-12-17T10:00:32.000Z';
const NOW = Date.parse('2026-12-17T10:01:00.000Z');
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;
const codes = (result: { errors: Array<{ code: string }> }): string[] => result.errors.map((issue) => issue.code as ApprovalQuorumErrorCode as string);

const approverKeys = {
  'approver-key-a': keyA.publicKeyJwk, 'approver-key-b': keyB.publicKeyJwk, 'approver-key-c': keyC.publicKeyJwk,
  'approver-key-d': keyD.publicKeyJwk, 'approver-key-z': keyZ.publicKeyJwk,
};
const signerA = { approver: 'human-maya', approverKeyId: 'approver-key-a', approverName: 'Maya', privateKeyJwk: keyA.privateKeyJwk, approvalId: 'approval-a' };
const signerB = { approver: 'human-noah', approverKeyId: 'approver-key-b', privateKeyJwk: keyB.privateKeyJwk, approvalId: 'approval-b' };
const signerC = { approver: 'human-omar', approverKeyId: 'approver-key-c', privateKeyJwk: keyC.privateKeyJwk, approvalId: 'approval-c' };
const signerD = { approver: 'human-priya', approverKeyId: 'approver-key-d', privateKeyJwk: keyD.privateKeyJwk, approvalId: 'approval-d' };

function quorumInput(overrides: Record<string, unknown> = {}): Parameters<typeof createApprovalQuorum>[0] {
  return {
    ...ACTION, params: PARAMS, signers: [signerA, signerB, signerC], threshold: 2,
    approvedAt: APPROVED_AT, expiresAt: EXPIRES_AT, ...overrides,
  } as Parameters<typeof createApprovalQuorum>[0];
}

const quorum2 = await createApprovalQuorum(quorumInput());
const quorum3 = await createApprovalQuorum(quorumInput({ threshold: 3 }));
const quorumCD = await createApprovalQuorum(quorumInput({ signers: [signerC, signerD], threshold: 2 }));

const baseOptions: VerifyApprovalQuorumOptions = {
  approverKeys, threshold: 2, expectedActor: ACTION.actor, expectedService: ACTION.service, expectedAction: ACTION.action,
  expectedResource: ACTION.resource, expectedParamsFingerprint: paramsFingerprint(PARAMS), now: NOW, startedAt: STARTED_AT,
};

function receiptInput(overrides: Record<string, unknown> = {}): IssueReceiptInput {
  return {
    privateKeyJwk: issuer.privateKeyJwk, issuerKeyId: issuer.keyId, issuer: { id: 'host-1', name: 'Acme agent host' },
    actor: { type: 'agent', id: ACTION.actor, name: 'Ada' },
    action: { service: ACTION.service, action: ACTION.action, resource: ACTION.resource }, params: PARAMS,
    decision: { decision: 'approved', risk: 'high', reversibility: 'compensable', policyId: 'policy.merge' },
    outcome: { status: 'succeeded', startedAt: STARTED_AT, finishedAt: FINISHED_AT, resultSummary: 'merged' },
    issuedAt: ISSUED_AT, ...overrides,
  } as IssueReceiptInput;
}

test('createApprovalQuorum issues one signed approval per signer over the shared action identity', async () => {
  assert.equal(APPROVAL_QUORUM_VERSION, 1);
  assert.equal(quorum2.approvalQuorumVersion, 1);
  assert.equal(quorum2.threshold, 2);
  assert.deepEqual(quorum2.payload, { ...ACTION, paramsFingerprint: paramsFingerprint(PARAMS) });
  assert.equal(quorum2.approvals.length, 3);
  assert.deepEqual(quorum2.approvals.map((a) => a.payload.approver.id), ['human-maya', 'human-noah', 'human-omar']);
  assert.deepEqual(quorum2.approvals.map((a) => a.payload.approvalId), ['approval-a', 'approval-b', 'approval-c']);
  assert.deepEqual(quorum2.approvals.map((a) => a.payload.approver.keyId), ['approver-key-a', 'approver-key-b', 'approver-key-c']);
  for (const [index, key] of [[0, keyA], [1, keyB], [2, keyC]] as const) {
    const approval = quorum2.approvals[index] as ApprovalAttestation;
    assert.equal(approval.payload.version, 1);
    assert.equal(approval.payload.approver.name, index === 0 ? 'Maya' : undefined);
    assert.equal(approval.payload.actor, ACTION.actor);
    assert.equal(approval.payload.service, ACTION.service);
    assert.equal(approval.payload.action, ACTION.action);
    assert.equal(approval.payload.resource, ACTION.resource);
    assert.equal(approval.payload.paramsFingerprint, paramsFingerprint(PARAMS));
    assert.equal(approval.payload.approvedAt, APPROVED_AT);
    assert.equal(approval.payload.expiresAt, EXPIRES_AT);
    assert.equal(approval.signature.alg, 'ES256');
    const verified = await verifyApproval(approval, { approverPublicKeyJwk: key.publicKeyJwk, now: NOW });
    assert.equal(verified.ok, true, JSON.stringify(verified.errors));
  }
  assert.equal(validateApprovalQuorum(quorum2).issues.length, 0);

  // The parameter value is not stored, only its fingerprint; a fingerprint-only call gives the same payload.
  assert.equal(JSON.stringify(quorum2).includes('mergeMethod'), false, 'params must not be embedded');
  const byFingerprint = await createApprovalQuorum(quorumInput({ params: undefined, paramsFingerprint: paramsFingerprint(PARAMS) }));
  assert.deepEqual(byFingerprint.payload, quorum2.payload);
  // Per-signer windows override the shared window; omitted defaults use now + 15 minutes.
  const perSigner = await createApprovalQuorum(quorumInput({
    approvedAt: undefined, expiresAt: undefined, now: '2026-12-17T09:00:00.000Z',
    signers: [{ ...signerA, approvedAt: '2026-12-17T09:01:00.000Z' }, { ...signerB, expiresAt: '2026-12-17T09:30:00.000Z' }],
  }));
  assert.equal(perSigner.approvals[0]!.payload.approvedAt, '2026-12-17T09:01:00.000Z');
  assert.equal(perSigner.approvals[0]!.payload.expiresAt, '2026-12-17T09:16:00.000Z');
  assert.equal(perSigner.approvals[1]!.payload.approvedAt, '2026-12-17T09:00:00.000Z');
  assert.equal(perSigner.approvals[1]!.payload.expiresAt, '2026-12-17T09:30:00.000Z');
  // Random approval ids when omitted (UUID shape).
  const randomIds = await createApprovalQuorum(quorumInput({ signers: [{ ...signerA, approvalId: undefined }, { ...signerB, approvalId: undefined }] }));
  for (const approval of randomIds.approvals) assert.match(approval.payload.approvalId, /^[0-9a-f-]{36}$/);
  assert.notEqual(randomIds.approvals[0]!.payload.approvalId, randomIds.approvals[1]!.payload.approvalId);
});

test('createApprovalQuorum rejects duplicate signers, bad thresholds and invalid input', async () => {
  const throws = async (overrides: Record<string, unknown>, pattern: RegExp): Promise<void> => {
    await assert.rejects(() => createApprovalQuorum(quorumInput(overrides)), pattern);
  };
  await throws({ threshold: 0 }, /threshold/);
  await throws({ threshold: 4 }, /threshold/);
  await throws({ threshold: 1.5 }, /threshold/);
  await throws({ signers: [] , threshold: 1 }, /non-empty array/);
  await throws({ signers: [signerA, { ...signerB, approver: 'human-maya' }] }, /duplicate approver id/);
  await throws({ signers: [signerA, { ...signerB, approverKeyId: 'approver-key-a' }] }, /duplicate approverKeyId/);
  await throws({ signers: [signerA, { ...signerB, approvalId: 'approval-a' }] }, /duplicate approvalId/);
  await throws({ threshold: 1, signers: [{ ...signerA, privateKeyJwk: keyA.publicKeyJwk }] }, /private JWK/);
  await throws({ threshold: 1, signers: [{ ...signerA, approver: '' }] }, /approver/);
  await throws({ threshold: 1, signers: [{ ...signerA, approverKeyId: '' }] }, /approverKeyId/);
  await throws({ actor: '' }, /actor/);
  await throws({ service: '' }, /service/);
  await throws({ action: '' }, /action/);
  await throws({ resource: '' }, /resource/);
  await throws({ params: undefined, paramsFingerprint: undefined }, /params/);
  await throws({ paramsFingerprint: paramsFingerprint(PARAMS) }, /not both/);
  await throws({ paramsFingerprint: 'not-hex' }, /params/);
  await throws({ approvedAt: 'whenever' }, /approvedAt/);
  await throws({ expiresAt: '2026-12-17T09:00:00.000Z' }, /expiresAt/);
  await assert.rejects(() => createApprovalQuorum(null as never), /input/);
});

test('verifyApprovalQuorum: valid quorum, threshold semantics and naming of the certificate kind', async () => {
  const result = await verifyApprovalQuorum(quorum2, baseOptions);
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  assert.equal(result.count, 3);
  assert.equal(result.threshold, 2);
  assert.equal(result.quorumThreshold, 2);
  assert.deepEqual(result.approverIds, ['human-maya', 'human-noah', 'human-omar']);
  assert.deepEqual(result.approverKeyIds, ['approver-key-a', 'approver-key-b', 'approver-key-c']);
  assert.deepEqual(result.approvalIds, ['approval-a', 'approval-b', 'approval-c']);
  assert.deepEqual(result.checks, { structure: true, approvals: true, timestamps: true, distinct: true, threshold: true, expected: true });

  // A 3-of-3 quorum requires three distinct approvals.
  assert.equal((await verifyApprovalQuorum(quorum3, { ...baseOptions, threshold: 3 })).ok, true);
  // Verifier requires 3 but the artefact only declares 2: refuse, even though three signatures happen to be attached.
  const tooLow = await verifyApprovalQuorum(quorum2, { ...baseOptions, threshold: 3 });
  assert.equal(tooLow.ok, false);
  assert.ok(codes(tooLow).includes('quorum-threshold-too-low'));
  assert.equal(tooLow.checks.threshold, false);
  // Only two approvals present in a 3-of-3 quorum: threshold not met.
  const short = clone(quorum3) as ApprovalQuorum;
  short.approvals = short.approvals.slice(0, 2);
  const notMet = await verifyApprovalQuorum(short, { ...baseOptions, threshold: 3 });
  assert.equal(notMet.ok, false);
  assert.ok(codes(notMet).includes('quorum-threshold-not-met'));
  assert.equal(notMet.count, 2);
  // All fields are optional: without startedAt only the window/freshness at now is checked, and no expected fields are required.
  const minimal = await verifyApprovalQuorum(quorum3, { approverKeys, threshold: 3, now: NOW });
  assert.equal(minimal.ok, true, JSON.stringify(minimal.errors));
  assert.deepEqual(minimal.checks, { structure: true, approvals: true, timestamps: true, distinct: true, threshold: true, expected: true });
  // The quorum is a multi-signature certificate: all signatures travel in the artefact.
  assert.equal(quorum3.approvals.length, 3);

  // Unknown option names are rejected (fail closed): a typo cannot silently disable a check.
  for (const [typo, value] of [
    ['started', STARTED_AT], ['expectedParams', paramsFingerprint(PARAMS)], ['expectedRole', 'x'], ['maxAge', 1000],
  ] as const) {
    const typoResult = await verifyApprovalQuorum(quorum2, { ...baseOptions, [typo]: value } as never);
    assert.equal(typoResult.ok, false, `unknown option ${typo} must be rejected`);
    assert.ok(codes(typoResult).includes('quorum-invalid-options'), `expected quorum-invalid-options for ${typo}`);
    assert.ok(typoResult.errors.some((issue) => issue.path === typo), `path names the unknown option ${typo}`);
    assert.equal(typoResult.count, 0);
    assert.equal(typoResult.checks.structure, false, 'unknown options fail before any check runs');
  }
  // Documented options are still accepted.
  assert.equal((await verifyApprovalQuorum(quorum2, baseOptions)).ok, true);
});

test('verifyApprovalQuorum rejects wrong action identity, window problems and wrong timestamps', async () => {
  for (const [override, code] of [
    [{ expectedActor: 'agent-eve' }, 'quorum-actor-mismatch'],
    [{ expectedService: 'slack' }, 'quorum-service-mismatch'],
    [{ expectedAction: 'pr.close' }, 'quorum-action-mismatch'],
    [{ expectedResource: 'acme/web#74' }, 'quorum-resource-mismatch'],
    [{ expectedParamsFingerprint: paramsFingerprint(OTHER_PARAMS) }, 'quorum-params-mismatch'],
  ] as const) {
    const bad = await verifyApprovalQuorum(quorum2, { ...baseOptions, ...override });
    assert.equal(bad.ok, false);
    assert.ok(codes(bad).includes(code), `expected ${code}, got ${codes(bad).join(',')}`);
    assert.equal(bad.checks.expected, false);
  }
  // Freshness at now: expired (now >= expiresAt); not yet valid (now < approvedAt). Boundaries are strict.
  const expired = await verifyApprovalQuorum(quorum2, { ...baseOptions, now: Date.parse(EXPIRES_AT) });
  assert.equal(expired.ok, false);
  assert.ok(codes(expired).includes('quorum-approval-expired'));
  assert.equal((await verifyApprovalQuorum(quorum2, { ...baseOptions, now: Date.parse(EXPIRES_AT) - 1 })).ok, true);
  const early = await verifyApprovalQuorum(quorum2, { ...baseOptions, now: Date.parse(APPROVED_AT) - 1 });
  assert.equal(early.ok, false);
  assert.ok(codes(early).includes('quorum-approval-not-yet-valid'));
  // Execution start window: approvedAt <= startedAt < expiresAt.
  const tooEarlyStart = await verifyApprovalQuorum(quorum2, { ...baseOptions, startedAt: Date.parse(APPROVED_AT) - 1 });
  assert.equal(tooEarlyStart.ok, false);
  assert.ok(codes(tooEarlyStart).includes('quorum-approval-after-start'));
  assert.equal((await verifyApprovalQuorum(quorum2, { ...baseOptions, startedAt: Date.parse(APPROVED_AT) })).ok, true);
  const lateStart = await verifyApprovalQuorum(quorum2, { ...baseOptions, startedAt: Date.parse(EXPIRES_AT) });
  assert.equal(lateStart.ok, false);
  assert.ok(codes(lateStart).includes('quorum-approval-expired-at-start'));
  assert.equal((await verifyApprovalQuorum(quorum2, { ...baseOptions, startedAt: Date.parse(EXPIRES_AT) - 1 })).ok, true);
  // Per-approval windows: one approval expired before execution start does not count; the other two still meet threshold 2.
  const perSigner = await createApprovalQuorum(quorumInput({
    signers: [
      { ...signerA, approvedAt: APPROVED_AT, expiresAt: STARTED_AT },
      { ...signerB, approvedAt: APPROVED_AT, expiresAt: EXPIRES_AT },
      { ...signerC, approvedAt: APPROVED_AT, expiresAt: EXPIRES_AT },
    ],
  }));
  const oneExpired = await verifyApprovalQuorum(perSigner, baseOptions);
  assert.equal(oneExpired.ok, false, 'an expired approval is an error even when the threshold is still met');
  assert.ok(codes(oneExpired).includes('quorum-approval-expired'));
  assert.equal(oneExpired.count, 2);
  // An approval that is still fresh at `now` but had already expired when execution started (startedAt >= expiresAt).
  const expiredAtStart = await verifyApprovalQuorum(quorum2, {
    ...baseOptions, now: Date.parse('2026-12-17T10:00:15.000Z'), startedAt: Date.parse(EXPIRES_AT),
  });
  assert.equal(expiredAtStart.ok, false);
  assert.ok(codes(expiredAtStart).includes('quorum-approval-expired-at-start'));
  assert.equal(expiredAtStart.count, 0);
  // An approval whose own window is invalid (expiresAt <= approvedAt) is rejected even with a valid signature.
  const brokenWindow = clone(quorum2) as ApprovalQuorum;
  const invalidPayload = { ...brokenWindow.approvals[0]!.payload, expiresAt: APPROVED_AT };
  brokenWindow.approvals[0] = await signApproval(invalidPayload, keyA.privateKeyJwk);
  const invalid = await verifyApprovalQuorum(brokenWindow, baseOptions);
  assert.equal(invalid.ok, false);
  assert.ok(codes(invalid).includes('quorum-approval-window-invalid'));
});

test('verifyApprovalQuorum binds approvals to the shared payload, pins keys and verifies signatures', async () => {
  // Approvals signed for a different resource (valid signature, wrong binding) are not counted.
  const different = await issueApprovalAttestation({
    approver: 'human-maya', approverKeyId: 'approver-key-a', privateKeyJwk: keyA.privateKeyJwk, actor: ACTION.actor,
    service: ACTION.service, action: ACTION.action, resource: 'acme/web#999', params: PARAMS,
    approvedAt: APPROVED_AT, expiresAt: EXPIRES_AT, approvalId: 'approval-a', now: APPROVED_AT,
  });
  const misbound = clone(quorum2) as ApprovalQuorum;
  misbound.approvals[0] = different;
  const binding = await verifyApprovalQuorum(misbound, baseOptions);
  assert.equal(binding.ok, false);
  assert.ok(codes(binding).includes('quorum-approval-binding-mismatch'));
  assert.equal(binding.checks.approvals, false);
  // A different params fingerprint, actor, service or action has the same effect.
  for (const field of ['actor', 'service', 'action', 'paramsFingerprint'] as const) {
    const copy = clone(quorum2) as ApprovalQuorum;
    const payload = { ...copy.approvals[0]!.payload, [field]: field === 'paramsFingerprint' ? paramsFingerprint(OTHER_PARAMS) : 'something-else' };
    copy.approvals[0] = await signApproval(payload, keyA.privateKeyJwk);
    const bad = await verifyApprovalQuorum(copy, baseOptions);
    assert.equal(bad.ok, false, `binding mismatch on ${field}`);
    assert.ok(codes(bad).includes('quorum-approval-binding-mismatch'), `codes for ${field}: ${codes(bad).join(',')}`);
  }
  // Tampered approval payload after signing: the signature no longer verifies.
  const tampered = clone(quorum2) as ApprovalQuorum;
  tampered.approvals[1]!.payload.note = 'added after signing';
  const tamperedResult = await verifyApprovalQuorum(tampered, baseOptions);
  assert.equal(tamperedResult.ok, false);
  assert.ok(codes(tamperedResult).includes('quorum-approval-signature-invalid'));
  // Tampered shared payload: the required expected fields catch it; without expectations the binding does.
  const sharedTampered = clone(quorum2) as ApprovalQuorum;
  sharedTampered.payload.action = 'pr.close';
  const sharedResult = await verifyApprovalQuorum(sharedTampered, baseOptions);
  assert.ok(codes(sharedResult).includes('quorum-action-mismatch'));
  assert.ok(codes(sharedResult).includes('quorum-approval-binding-mismatch'));
  // Wrong pinned key for a keyId: signature invalid. Missing pin: key missing. Private material: key invalid.
  const wrongKey = await verifyApprovalQuorum(quorum2, { ...baseOptions, approverKeys: { ...approverKeys, 'approver-key-a': keyZ.publicKeyJwk } });
  assert.equal(wrongKey.ok, false);
  assert.ok(codes(wrongKey).includes('quorum-approval-signature-invalid'));
  const missingKey = await verifyApprovalQuorum(quorum2, { ...baseOptions, approverKeys: { 'approver-key-b': keyB.publicKeyJwk, 'approver-key-c': keyC.publicKeyJwk } });
  assert.equal(missingKey.ok, false);
  assert.ok(codes(missingKey).includes('quorum-approval-key-missing'));
  assert.equal(missingKey.count, 2, 'the valid approvals still count for reporting, but ok is false');
  const privatePin = await verifyApprovalQuorum(quorum2, { ...baseOptions, approverKeys: { ...approverKeys, 'approver-key-a': keyA.privateKeyJwk as never } });
  assert.equal(privatePin.ok, false);
  assert.ok(codes(privatePin).includes('quorum-approval-key-invalid'));
  // A signature value that is not canonical base64url for 64 bytes.
  const badEnvelope = clone(quorum2) as ApprovalQuorum;
  badEnvelope.approvals[0]!.signature = { alg: 'ES256', value: 'not-a-signature' };
  assert.ok(codes(await verifyApprovalQuorum(badEnvelope, baseOptions)).includes('quorum-approval-malformed'));
});

test('verifyApprovalQuorum rejects duplicate signers by approver id, keyId or approvalId', async () => {
  const add = async (base: ApprovalQuorum, attestation: ApprovalAttestation): Promise<ApprovalQuorum> => {
    const copy = clone(base) as ApprovalQuorum;
    copy.approvals.push(attestation);
    return copy;
  };
  const make = async (overrides: Record<string, unknown>): Promise<ApprovalAttestation> => issueApprovalAttestation({
    approver: 'human-x', approverKeyId: 'approver-key-z', privateKeyJwk: keyZ.privateKeyJwk, actor: ACTION.actor,
    service: ACTION.service, action: ACTION.action, resource: ACTION.resource, params: PARAMS,
    approvedAt: APPROVED_AT, expiresAt: EXPIRES_AT, approvalId: 'approval-x', now: APPROVED_AT, ...overrides,
  } as never);

  // Exact duplicate of an existing approval.
  const exact = await add(quorum2, clone(quorum2.approvals[0]!));
  const exactResult = await verifyApprovalQuorum(exact, baseOptions);
  assert.equal(exactResult.ok, false);
  assert.ok(codes(exactResult).includes('quorum-duplicate-approver'));
  assert.ok(codes(exactResult).includes('quorum-duplicate-key'));
  assert.ok(codes(exactResult).includes('quorum-duplicate-approval-id'));
  assert.equal(exactResult.count, 3);

  // Same approver id, different key and approval id.
  const sameApprover = await add(quorum2, await make({ approver: 'human-maya', approverKeyId: 'approver-key-z', approvalId: 'approval-x' }));
  const sameApproverResult = await verifyApprovalQuorum(sameApprover, baseOptions);
  assert.equal(sameApproverResult.ok, false);
  assert.ok(codes(sameApproverResult).includes('quorum-duplicate-approver'));
  assert.equal(sameApproverResult.count, 3);

  // Same keyId, different approver id.
  const sameKey = await add(quorum2, await make({ approver: 'human-x', approverKeyId: 'approver-key-a', privateKeyJwk: keyA.privateKeyJwk, approvalId: 'approval-x' }));
  const sameKeyResult = await verifyApprovalQuorum(sameKey, baseOptions);
  assert.equal(sameKeyResult.ok, false);
  assert.ok(codes(sameKeyResult).includes('quorum-duplicate-key'));

  // Same approvalId, different approver and key.
  const sameApproval = await add(quorum2, await make({ approver: 'human-x', approverKeyId: 'approver-key-z', approvalId: 'approval-a' }));
  const sameApprovalResult = await verifyApprovalQuorum(sameApproval, baseOptions);
  assert.equal(sameApprovalResult.ok, false);
  assert.ok(codes(sameApprovalResult).includes('quorum-duplicate-approval-id'));
  // A deduplicated quorum of two distinct approvals still meets threshold 2, but the duplicate is an error => ok false.
  const twoDistinct = await add(quorum2, await make({}));
  const twoDistinctResult = await verifyApprovalQuorum(twoDistinct, baseOptions);
  assert.equal(twoDistinctResult.ok, true, `four distinct approvals should be valid: ${JSON.stringify(twoDistinctResult.errors)}`);
  assert.equal(twoDistinctResult.count, 4);
});

test('approval quorum counts distinct signers by pinned key material, not just by approver/keyId labels', async () => {
  // A second approver id + keyId label that signs with the SAME private key as approver A.
  const alias = await issueApprovalAttestation({
    approver: 'human-alias', approverKeyId: 'approver-key-a2', privateKeyJwk: keyA.privateKeyJwk, actor: ACTION.actor,
    service: ACTION.service, action: ACTION.action, resource: ACTION.resource, params: PARAMS,
    approvedAt: APPROVED_AT, expiresAt: EXPIRES_AT, approvalId: 'approval-alias', now: APPROVED_AT,
  } as never);
  const aliasKeys = { ...approverKeys, 'approver-key-a2': keyA.publicKeyJwk };

  // Same key material pinned under two keyIds: one signer, not two.
  const onlySameKey = clone(quorum2) as ApprovalQuorum;
  onlySameKey.approvals = [clone(quorum2.approvals[0]!), alias];
  onlySameKey.threshold = 2;
  const sameKeyResult = await verifyApprovalQuorum(onlySameKey, { ...baseOptions, approverKeys: aliasKeys });
  assert.equal(sameKeyResult.ok, false);
  assert.equal(sameKeyResult.count, 1);
  assert.equal(sameKeyResult.checks.distinct, false);
  assert.equal(sameKeyResult.checks.threshold, false);
  assert.ok(codes(sameKeyResult).includes('quorum-duplicate-key'));
  assert.ok(codes(sameKeyResult).includes('quorum-threshold-not-met'));
  assert.deepEqual(sameKeyResult.approverKeyIds, ['approver-key-a']);

  // Approver A, the same key under a second label, and a genuinely distinct approver B: threshold 2 is reached by
  // A + B (count 2), but the duplicate key material is still an error (fail closed).
  const three = clone(quorum2) as ApprovalQuorum;
  three.approvals = [clone(quorum2.approvals[0]!), alias, clone(quorum2.approvals[1]!)];
  three.threshold = 2;
  const withB = await verifyApprovalQuorum(three, { ...baseOptions, approverKeys: aliasKeys });
  assert.equal(withB.ok, false);
  assert.equal(withB.count, 2);
  assert.ok(codes(withB).includes('quorum-duplicate-key'));
  assert.deepEqual(withB.approverKeyIds, ['approver-key-a', 'approver-key-b']);
  assert.deepEqual(withB.approverIds, ['human-maya', 'human-noah']);

  // Distinct key material under distinct labels is still a valid quorum (no regression).
  const distinct = await verifyApprovalQuorum(quorum2, baseOptions);
  assert.equal(distinct.ok, true);
  assert.equal(distinct.count, 3);

  // The issuing helper refuses the same key material under two different keyId labels up front.
  await assert.rejects(() => createApprovalQuorum(quorumInput({
    signers: [signerA, { ...signerB, approver: 'human-clone', approverKeyId: 'approver-key-a2', approvalId: 'approval-clone', privateKeyJwk: keyA.privateKeyJwk }],
  })), /same P-256 key material/);
});

test('verifyApprovalQuorum never throws for malformed quorums or options', async () => {
  const malformed: unknown[] = [
    null, undefined, 42, 'quorum', [], {}, { ...quorum2, approvalQuorumVersion: 2 }, { ...quorum2, threshold: 0 },
    { ...quorum2, threshold: '2' }, { ...quorum2, threshold: 1.5 }, { ...quorum2, payload: null },
    { ...quorum2, payload: { ...quorum2.payload, actor: '' } }, { ...quorum2, payload: { ...quorum2.payload, paramsFingerprint: 'xyz' } },
    { ...quorum2, approvals: null }, { ...quorum2, approvals: 'nope' }, { ...quorum2, approvals: [null] },
    { ...quorum2, approvals: [{}] }, { ...quorum2, approvals: [{ payload: {}, signature: {} }] },
  ];
  for (const bad of malformed) {
    const result = await verifyApprovalQuorum(bad, baseOptions);
    assert.equal(result.ok, false, JSON.stringify(bad));
    assert.ok(result.errors.length > 0);
    assert.equal(result.checks.threshold, false);
  }
  const badOptions: unknown[] = [
    null, undefined, 42, {}, { approverKeys, threshold: 0 }, { approverKeys, threshold: -1 }, { approverKeys, threshold: 1.5 },
    { approverKeys: null, threshold: 2 }, { approverKeys: [], threshold: 2 }, { approverKeys, threshold: 2, now: 'nope' },
    { approverKeys, threshold: 2, now: NOW, startedAt: 'nope' },
  ];
  for (const bad of badOptions) {
    const result = await verifyApprovalQuorum(quorum2, bad as never);
    assert.equal(result.ok, false, JSON.stringify(bad));
    assert.ok(result.errors.length > 0);
  }
});

test('verifyReceiptWithApprovalQuorum verifies the receipt, the quorum and their linkage', async () => {
  const receipt = await issueReceipt(receiptInput());
  const options = { issuerPublicKeyJwk: issuer.publicKeyJwk, approverKeys, threshold: 2, now: NOW };
  const ok = await verifyReceiptWithApprovalQuorum(receipt, quorum2, options);
  assert.equal(ok.ok, true, JSON.stringify(ok.errors));
  assert.deepEqual(ok.errors, []);
  assert.equal(ok.receipt.ok, true);
  assert.equal(ok.receipt.checks.approval, true);
  assert.equal(ok.quorum?.ok, true);
  assert.equal(ok.quorum?.count, 3);
  assert.deepEqual(ok.checks, { receipt: true, quorum: true, linkage: true });

  // Receipt embedding one of the quorum's approvals: the embedded approval must verify and be in the quorum.
  const embedded = await issueReceipt(receiptInput({ approval: quorum2.approvals[0] }));
  const withEmbedded = await verifyReceiptWithApprovalQuorum(embedded, quorum2, options);
  assert.equal(withEmbedded.ok, true, JSON.stringify(withEmbedded.errors));
  assert.equal(withEmbedded.receipt.checks.approval, true);
  assert.equal(withEmbedded.checks.linkage, true);

  // Embedded approval that is NOT in the quorum: receipt and quorum verify, linkage fails.
  const notInQuorum = await verifyReceiptWithApprovalQuorum(embedded, quorumCD, options);
  assert.equal(notInQuorum.receipt.ok, true);
  assert.equal(notInQuorum.quorum?.ok, true);
  assert.equal(notInQuorum.checks.linkage, false);
  assert.equal(notInQuorum.ok, false);
  assert.ok(notInQuorum.errors.some((e) => e.code === 'quorum-receipt-approval-mismatch' && e.source === 'linkage'));

  // Quorum for different params: quorum fails binding, receipt still verifies.
  const otherQuorum = await createApprovalQuorum(quorumInput({ params: OTHER_PARAMS }));
  const otherParams = await verifyReceiptWithApprovalQuorum(receipt, otherQuorum, options);
  assert.equal(otherParams.receipt.ok, true);
  assert.equal(otherParams.checks.quorum, false);
  assert.equal(otherParams.ok, false);
  assert.ok(otherParams.errors.some((e) => e.code === 'quorum-params-mismatch' && e.source === 'quorum'));

  // Wrong issuer key: receipt fails, quorum can still verify; overall false.
  const wrongIssuer = await verifyReceiptWithApprovalQuorum(receipt, quorum2, { ...options, issuerPublicKeyJwk: keyZ.publicKeyJwk });
  assert.equal(wrongIssuer.ok, false);
  assert.equal(wrongIssuer.checks.receipt, false);
  assert.equal(wrongIssuer.receipt.errors.some((e) => e.code === 'signature-invalid'), true);
  assert.ok(wrongIssuer.errors.some((e) => e.source === 'receipt'));

  // expectedIssuerKeyId mismatch.
  const wrongIssuerId = await verifyReceiptWithApprovalQuorum(receipt, quorum2, { ...options, expectedIssuerKeyId: 'not-this-key' });
  assert.equal(wrongIssuerId.ok, false);
  assert.ok(wrongIssuerId.receipt.errors.some((e) => e.code === 'issuer-key-id-mismatch'));

  // Approval expired at verification time: quorum fails freshness.
  const expired = await verifyReceiptWithApprovalQuorum(receipt, quorum2, { ...options, now: Date.parse(EXPIRES_AT) });
  assert.equal(expired.ok, false);
  assert.ok(expired.errors.some((e) => e.code === 'quorum-approval-expired' && e.source === 'quorum'));

  // Execution started before the approvals were given: quorum fails the startedAt window.
  const earlyReceipt = await issueReceipt(receiptInput({ outcome: { status: 'succeeded', startedAt: '2026-12-17T09:59:00.000Z', finishedAt: FINISHED_AT } }));
  const early = await verifyReceiptWithApprovalQuorum(earlyReceipt, quorum2, options);
  assert.equal(early.receipt.ok, true);
  assert.equal(early.ok, false);
  assert.ok(early.errors.some((e) => e.code === 'quorum-approval-after-start' && e.source === 'quorum'));

  // Requested threshold above the quorum's declared threshold is refused.
  const higher = await verifyReceiptWithApprovalQuorum(receipt, quorum2, { ...options, threshold: 3 });
  assert.equal(higher.ok, false);
  assert.ok(higher.errors.some((e) => e.code === 'quorum-threshold-too-low' && e.source === 'quorum'));

  // Receipt embedding an approval whose approver key is not pinned: receipt fails closed.
  const unpinnedKeys = { ...approverKeys };
  delete (unpinnedKeys as Record<string, unknown>)['approver-key-a'];
  const unpinned = await verifyReceiptWithApprovalQuorum(embedded, quorum2, { ...options, approverKeys: unpinnedKeys });
  assert.equal(unpinned.ok, false);
  assert.equal(unpinned.receipt.ok, false);
  assert.ok(unpinned.receipt.errors.some((e) => e.code === 'approver-key-missing'));

  // Tampered receipt body after issuance: receipt signature fails.
  const tamperedReceipt = clone(receipt) as Receipt;
  tamperedReceipt.body.action.resource = 'acme/web#999';
  const tampered = await verifyReceiptWithApprovalQuorum(tamperedReceipt, quorum2, options);
  assert.equal(tampered.ok, false);
  assert.equal(tampered.checks.receipt, false);

  // Malformed inputs never throw.
  for (const badReceipt of [null, 42, {}, { body: null }, { ...receipt, body: { ...receipt.body, version: 9 } }]) {
    const result = await verifyReceiptWithApprovalQuorum(badReceipt, quorum2, options);
    assert.equal(result.ok, false, JSON.stringify(badReceipt));
    assert.equal(result.checks.receipt, false);
  }
  for (const badQuorum of [null, {}, { ...quorum2, approvals: null }]) {
    const result = await verifyReceiptWithApprovalQuorum(receipt, badQuorum, options);
    assert.equal(result.ok, false, JSON.stringify(badQuorum));
    assert.equal(result.checks.quorum, false);
  }
  const noOptions = await verifyReceiptWithApprovalQuorum(receipt, quorum2, null as never);
  assert.equal(noOptions.ok, false);
  const badNow = await verifyReceiptWithApprovalQuorum(receipt, quorum2, { ...options, now: 'garbage' });
  assert.equal(badNow.ok, false);
  // Unknown option names are rejected (fail closed): the wrapper has no startedAt/maxAge-style option of its own,
  // so passing one is an invalid option rather than a silently ignored field.
  for (const typo of ['startedAt', 'expectedRoot', 'started', 'maxAgeMs']) {
    const typoResult = await verifyReceiptWithApprovalQuorum(receipt, quorum2, { ...options, [typo]: NOW } as never);
    assert.equal(typoResult.ok, false, `unknown option ${typo}`);
    assert.ok(typoResult.errors.some((issue) => issue.code === 'quorum-invalid-options' && issue.path === typo && issue.source === 'quorum'));
    assert.equal(typoResult.quorum, null, 'the quorum is not run when the options are invalid');
    assert.equal(typoResult.checks.quorum, false);
    assert.equal(typoResult.checks.linkage, false);
    assert.equal(typoResult.receipt.ok, true, 'the receipt step is still reported for context');
  }
  // Sanity: the embedded approval digest matches what the quorum holds (linkage compares approvalId + payload digest).
  assert.equal(approvalDigest(quorum2.approvals[0]!.payload), approvalDigest(embedded.body.approval!.payload));
});
