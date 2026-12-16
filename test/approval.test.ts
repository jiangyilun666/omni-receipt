import test from 'node:test';
import assert from 'node:assert/strict';
import {
  APPROVAL_SIGNATURE_PREFIX,
  DEFAULT_APPROVAL_TTL_MS,
  RECEIPT_SIGNATURE_PREFIX,
  approvalDigest,
  approvalSigningMessage,
  createApprovalPayload,
  generateKeyPair,
  issueApprovalAttestation,
  paramsFingerprint,
  signApproval,
  verifyApproval,
  verifyMessage,
} from '../src/index.ts';
import type { IssueApprovalInput, VerificationErrorCode } from '../src/index.ts';
import { base64UrlDecode } from '../src/encoding.ts';

const approver = await generateKeyPair();
const other = await generateKeyPair();
const NOW = Date.parse('2026-12-16T10:00:00.000Z');
const params = { repo: 'acme/web', pullNumber: 73, mergeMethod: 'squash' };

function approvalInput(overrides: Record<string, unknown> = {}): IssueApprovalInput {
  return {
    approver: 'human-maya',
    approverKeyId: approver.keyId,
    approverName: 'Maya',
    privateKeyJwk: approver.privateKeyJwk,
    actor: 'agent-ada',
    service: 'github',
    action: 'pr.merge',
    resource: 'acme/web#73',
    params,
    approvedAt: NOW,
    now: NOW,
    ...overrides,
  } as IssueApprovalInput;
}

test('issueApprovalAttestation produces a verifiable, fully bound attestation', async () => {
  const attestation = await issueApprovalAttestation(approvalInput());
  const { payload, signature } = attestation;
  assert.equal(payload.version, 1);
  assert.match(payload.approvalId, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.equal(payload.approver.id, 'human-maya');
  assert.equal(payload.approver.name, 'Maya');
  assert.equal(payload.approver.keyId, approver.keyId);
  assert.equal(payload.actor, 'agent-ada');
  assert.equal(payload.service, 'github');
  assert.equal(payload.action, 'pr.merge');
  assert.equal(payload.resource, 'acme/web#73');
  assert.equal(payload.paramsFingerprint, paramsFingerprint(params));
  assert.equal(payload.approvedAt, '2026-12-16T10:00:00.000Z');
  assert.equal(payload.expiresAt, new Date(NOW + DEFAULT_APPROVAL_TTL_MS).toISOString());
  assert.equal(signature.alg, 'ES256');
  assert.equal(base64UrlDecode(signature.value)?.length, 64);
  assert.equal(JSON.stringify(attestation).includes('squash'), false);

  const result = await verifyApproval(attestation, { approverPublicKeyJwk: approver.publicKeyJwk, now: NOW + 60_000 });
  assert.equal(result.ok, true);
  assert.deepEqual(result.checks, { structure: true, signature: true, timestamps: true, expiry: true });
  assert.deepEqual(result.errors, []);
  assert.equal(result.digest, approvalDigest(payload));

  const later = await verifyApproval(attestation, { approverPublicKeyJwk: approver.publicKeyJwk, now: NOW + DEFAULT_APPROVAL_TTL_MS });
  assert.equal(later.ok, false);
  assert.deepEqual(later.errors.map((issue) => issue.code), ['approval-expired']);
  assert.equal(later.checks.expiry, false);
});

test('approval signing message is domain separated and covers the whole payload', async () => {
  const attestation = await issueApprovalAttestation(approvalInput());
  const signingMessage = approvalSigningMessage(attestation.payload);
  assert.equal(signingMessage, `${APPROVAL_SIGNATURE_PREFIX}${approvalDigest(attestation.payload)}`);
  assert.match(signingMessage, /^omni-receipt-v1:approval:[0-9a-f]{64}$/);
  assert.notEqual(APPROVAL_SIGNATURE_PREFIX, RECEIPT_SIGNATURE_PREFIX);
  assert.deepEqual(
    await verifyMessage(signingMessage, attestation.signature.value, approver.publicKeyJwk),
    { ok: true },
  );
  const receiptDomain = await verifyMessage(
    `${RECEIPT_SIGNATURE_PREFIX}${approvalDigest(attestation.payload)}`,
    attestation.signature.value,
    approver.publicKeyJwk,
  );
  assert.equal(receiptDomain.ok, false);
  const changed = { ...attestation.payload, resource: 'acme/web#74' };
  assert.notEqual(approvalDigest(changed), approvalDigest(attestation.payload));
});

test('explicit timestamps, id and note are honored; create + sign splits the API', async () => {
  const approvedAt = '2026-12-16T09:00:00.000Z';
  const expiresAt = '2026-12-16T09:05:00.000Z';
  const payload = createApprovalPayload(
    approvalInput({
      approvedAt: new Date(approvedAt),
      expiresAt: Date.parse(expiresAt),
      approvalId: 'appr-2026-0001',
      note: 'reviewed diff with Maya',
    }),
  );
  assert.equal(payload.approvalId, 'appr-2026-0001');
  assert.equal(payload.note, 'reviewed diff with Maya');
  assert.equal(payload.approvedAt, approvedAt);
  assert.equal(payload.expiresAt, expiresAt);
  assert.equal(payload.paramsFingerprint, paramsFingerprint({ mergeMethod: 'squash', pullNumber: 73, repo: 'acme/web' }));

  const signed = await signApproval(payload, approver.privateKeyJwk);
  const beforeExpiry = await verifyApproval(signed, {
    approverPublicKeyJwk: approver.publicKeyJwk,
    now: '2026-12-16T09:04:59.999Z',
  });
  assert.equal(beforeExpiry.ok, true);
  assert.equal(signed.payload.approvalId, 'appr-2026-0001');
});

test('invalid approval inputs and windows are rejected at creation and verification', async () => {
  assert.throws(() => createApprovalPayload(approvalInput({ approvedAt: NOW, expiresAt: NOW })), /expiresAt must be after approvedAt/);
  assert.throws(() => createApprovalPayload(approvalInput({ approvedAt: '2026-12-16T09:00:00.000Z', expiresAt: '2026-12-16T08:59:59.999Z' })), /expiresAt must be after approvedAt/);
  assert.throws(() => createApprovalPayload(approvalInput({ params: undefined })), /unsupported value/);
  assert.throws(() => createApprovalPayload(approvalInput({ actor: '' })), /actor must be a non-empty string/);
  assert.throws(() => createApprovalPayload(approvalInput({ approver: undefined })), /approver must be a non-empty string/);

  const issued = await issueApprovalAttestation(approvalInput());
  const emptyWindow = await signApproval(
    { ...issued.payload, expiresAt: issued.payload.approvedAt },
    approver.privateKeyJwk,
  );
  let result = await verifyApproval(emptyWindow, { approverPublicKeyJwk: approver.publicKeyJwk, now: NOW - 60_000 });
  assert.equal(result.ok, false);
  assert.deepEqual(result.errors.map((issue) => issue.code), ['approval-window-invalid']);
  assert.equal(result.checks.timestamps, false);
  assert.equal(result.checks.signature, true);

  result = await verifyApproval(issued, { approverPublicKeyJwk: approver.publicKeyJwk, now: 'not a time' });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((issue) => issue.code === 'invalid-options'));
});

test('tampering, wrong keys, missing keys and keyId expectations fail closed', async () => {
  const attestation = await issueApprovalAttestation(approvalInput());
  const tampered = {
    payload: { ...attestation.payload, paramsFingerprint: paramsFingerprint({ ...params, mergeMethod: 'rebase' }) },
    signature: attestation.signature,
  };
  let result = await verifyApproval(tampered, { approverPublicKeyJwk: approver.publicKeyJwk, now: NOW });
  assert.equal(result.ok, false);
  assert.deepEqual(result.errors.map((issue) => issue.code), ['approval-signature-invalid']);
  assert.equal(result.checks.signature, false);

  result = await verifyApproval(attestation, { approverPublicKeyJwk: other.publicKeyJwk, now: NOW });
  assert.deepEqual(result.errors.map((issue) => issue.code), ['approval-signature-invalid']);

  result = await verifyApproval(attestation, { now: NOW });
  assert.deepEqual(result.errors.map((issue) => issue.code), ['approver-key-missing']);
  assert.equal(result.checks.signature, false);

  result = await verifyApproval(attestation, {
    approverPublicKeyJwk: { ...approver.publicKeyJwk, crv: 'P-384' } as never,
    now: NOW,
  });
  assert.deepEqual(result.errors.map((issue) => issue.code), ['approver-key-invalid']);

  result = await verifyApproval(attestation, {
    approverPublicKeyJwk: approver.publicKeyJwk,
    now: NOW,
    expectedApproverKeyId: 'not-this-key',
  });
  assert.equal(result.ok, false);
  assert.deepEqual(result.errors.map((issue) => issue.code), ['approver-key-id-mismatch']);
  assert.equal(result.checks.approverKeyId, false);

  result = await verifyApproval(attestation, {
    approverPublicKeyJwk: approver.publicKeyJwk,
    now: NOW,
    expectedApproverKeyId: approver.keyId,
  });
  assert.equal(result.ok, true);
  assert.equal(result.checks.approverKeyId, true);
});

test('verifyApproval never throws on malformed attestations or missing options', async () => {
  const attestation = await issueApprovalAttestation(approvalInput());
  const malformed: unknown[] = [
    null,
    undefined,
    42,
    'approval',
    [],
    {},
    { payload: null, signature: null },
    { payload: { ...attestation.payload, version: 2 }, signature: attestation.signature },
    { payload: { ...attestation.payload, approvedAt: '2026-12-16 10:00:00' }, signature: attestation.signature },
    { payload: { ...attestation.payload, paramsFingerprint: 'not-a-hash' }, signature: attestation.signature },
    { payload: attestation.payload, signature: { alg: 'ES384', value: attestation.signature.value } },
    { payload: attestation.payload, signature: { alg: 'ES256', value: 'AAAA' } },
    { payload: attestation.payload, signature: null },
  ];
  for (const bad of malformed) {
    const result = await verifyApproval(bad, { approverPublicKeyJwk: approver.publicKeyJwk, now: NOW });
    assert.equal(result.ok, false);
    assert.ok(result.errors.length > 0);
    assert.equal(result.checks.structure, false);
    assert.equal(result.errors[0]?.code as VerificationErrorCode, 'approval-malformed');
  }
  const nullOptions = await verifyApproval(attestation, null as never);
  assert.equal(nullOptions.ok, false);
  assert.equal(nullOptions.errors[0]?.code, 'approver-key-missing');
  assert.equal(nullOptions.checks.structure, true);
});
