import test from 'node:test';
import assert from 'node:assert/strict';
import {
  RECEIPT_SIGNATURE_PREFIX, fingerprint, generateKeyPair, issueApprovalAttestation, issueReceipt, paramsFingerprint,
  receiptDigest, receiptSigningMessage, signMessage, verifyMessage, verifyReceipt,
} from '../src/index.ts';
import type {
  ApprovalAttestation, IssueApprovalInput, IssueReceiptInput, PrivateKeyJwk, Receipt, VerificationErrorCode,
  VerifyReceiptOptions,
} from '../src/index.ts';
import { base64UrlDecode } from '../src/encoding.ts';

const issuer = await generateKeyPair();
const approver = await generateKeyPair();
const other = await generateKeyPair();
const APPROVED_AT = '2026-12-16T10:00:00.000Z';
const STARTED_AT = '2026-12-16T10:00:30.000Z';
const FINISHED_AT = '2026-12-16T10:00:31.000Z';
const ISSUED_AT = '2026-12-16T10:00:32.000Z';
const VERIFY_NOW = Date.parse('2026-12-16T10:01:00.000Z');
const PARAMS = { repo: 'acme/web', pullNumber: 73, mergeMethod: 'squash' };

function input(overrides: Record<string, unknown> = {}): IssueReceiptInput {
  return {
    privateKeyJwk: issuer.privateKeyJwk, issuerKeyId: issuer.keyId, issuer: { id: 'host-1', name: 'Acme agent host' },
    actor: { type: 'agent', id: 'agent-ada', name: 'Ada' },
    action: { service: 'github', action: 'pr.merge', resource: 'acme/web#73' }, params: PARAMS,
    decision: { decision: 'approved', risk: 'high', reversibility: 'compensable', policyId: 'policy.merge' },
    outcome: { status: 'succeeded', startedAt: STARTED_AT, finishedAt: FINISHED_AT, resultSummary: 'merged' },
    issuedAt: ISSUED_AT, ...overrides,
  } as IssueReceiptInput;
}

async function makeApproval(overrides: Record<string, unknown> = {}): Promise<ApprovalAttestation> {
  return issueApprovalAttestation({
    approver: 'human-maya', approverKeyId: approver.keyId, privateKeyJwk: approver.privateKeyJwk, actor: 'agent-ada',
    service: 'github', action: 'pr.merge', resource: 'acme/web#73', params: PARAMS, approvedAt: APPROVED_AT, ...overrides,
  } as IssueApprovalInput);
}

const verifyOptions: VerifyReceiptOptions = {
  issuerPublicKeyJwk: issuer.publicKeyJwk, approverPublicKeyJwk: approver.publicKeyJwk, now: VERIFY_NOW, requireApproval: true,
};
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;
const codes = (result: { errors: { code: VerificationErrorCode }[] }): VerificationErrorCode[] => result.errors.map((issue) => issue.code);

/** Re-sign a body with the issuer key: simulates a malicious or buggy issuer. */
async function forge(receipt: Receipt, mutate: (body: Receipt['body']) => void, privateKeyJwk: PrivateKeyJwk = issuer.privateKeyJwk): Promise<Receipt> {
  const copy = clone(receipt);
  mutate(copy.body);
  const value = await signMessage(receiptSigningMessage(receiptDigest(copy.body)), privateKeyJwk);
  return { body: copy.body, signature: { alg: 'ES256', value } };
}

test('issues and verifies a receipt with a countersigned approval', async () => {
  const approval = await makeApproval();
  const receipt = await issueReceipt(input({ approval }));
  assert.equal(receipt.body.version, 1);
  assert.match(receipt.body.id, /^[0-9a-f-]{36}$/);
  assert.equal(receipt.body.issuedAt, ISSUED_AT);
  assert.equal(receipt.body.issuer.keyId, issuer.keyId);
  assert.equal(receipt.body.issuer.id, 'host-1');
  assert.deepEqual(receipt.body.actor, { type: 'agent', id: 'agent-ada', name: 'Ada' });
  assert.deepEqual(receipt.body.action, { service: 'github', action: 'pr.merge', resource: 'acme/web#73', paramsFingerprint: paramsFingerprint(PARAMS) });
  assert.equal(receipt.body.decision.policyId, 'policy.merge');
  assert.equal(receipt.body.outcome.resultSummary, 'merged');
  assert.deepEqual(receipt.body.approval, approval);
  assert.equal(receipt.signature.alg, 'ES256');
  assert.equal(base64UrlDecode(receipt.signature.value)?.length, 64);

  const result = await verifyReceipt(receipt, verifyOptions);
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  assert.deepEqual(result.checks, { structure: true, digest: true, signature: true, timestamps: true, approval: true, approvalPresent: true });
  assert.equal(result.digest, receiptDigest(receipt.body));
  assert.equal(result.digest, receiptDigest(receipt));
  assert.equal(result.digest, fingerprint(receipt.body));
  assert.match(receiptSigningMessage(result.digest as string), /^omni-receipt-v1:receipt:[0-9a-f]{64}$/);
  assert.deepEqual(await verifyMessage(receiptSigningMessage(result.digest as string), receipt.signature.value, issuer.publicKeyJwk), { ok: true });
  assert.equal(RECEIPT_SIGNATURE_PREFIX, 'omni-receipt-v1:receipt:');
});

test('receipt digest depends on the body, not on JSON key order or signature randomness', async () => {
  const a = await issueReceipt(input({ id: 'receipt-fixed', issuedAt: ISSUED_AT }));
  const b = await issueReceipt(input({ id: 'receipt-fixed', issuedAt: ISSUED_AT, actor: { name: 'Ada', id: 'agent-ada', type: 'agent' } }));
  assert.equal(receiptDigest(a.body), receiptDigest(b.body));
  assert.notEqual(a.signature.value, b.signature.value);
  assert.equal((await verifyReceipt(b, { ...verifyOptions, requireApproval: false })).ok, true);
  const c = await issueReceipt(input({ id: 'receipt-fixed', issuedAt: ISSUED_AT, params: { ...PARAMS, pullNumber: 74 } }));
  assert.notEqual(receiptDigest(a.body), receiptDigest(c.body));
});

test('a wrong issuer key or any tampered signed field is rejected', async () => {
  const receipt = await issueReceipt(input({ approval: await makeApproval() }));
  const wrongIssuer = await verifyReceipt(receipt, { ...verifyOptions, issuerPublicKeyJwk: other.publicKeyJwk });
  assert.equal(wrongIssuer.ok, false);
  assert.deepEqual(codes(wrongIssuer), ['signature-invalid']);
  assert.equal(wrongIssuer.checks.signature, false);
  assert.equal(wrongIssuer.digest, receiptDigest(receipt.body));

  const mutations: Array<[string, (body: Receipt['body']) => void]> = [
    ['outcome.resultSummary', (body) => { body.outcome.resultSummary = 'nothing happened'; }],
    ['outcome.status', (body) => { body.outcome.status = 'failed'; }],
    ['actor.id', (body) => { body.actor.id = 'agent-mallory'; }],
    ['action.resource', (body) => { body.action.resource = 'acme/web#74'; }],
    ['decision.risk', (body) => { body.decision.risk = 'low'; }],
    ['issuedAt', (body) => { body.issuedAt = '2026-12-16T10:00:33.000Z'; }],
    ['display', (body) => { body.display = { summary: 'Merge PR #73 (reviewed)' }; }],
    ['approval payload', (body) => { if (body.approval) body.approval.payload.expiresAt = '2027-01-01T00:00:00.000Z'; }],
  ];
  for (const [label, mutate] of mutations) {
    const tampered = clone(receipt);
    mutate(tampered.body);
    const result = await verifyReceipt(tampered, verifyOptions);
    assert.equal(result.ok, false, label);
    assert.ok(result.errors.some((issue) => issue.code === 'signature-invalid'), label);
  }
  const approvalRemoved = clone(receipt);
  delete approvalRemoved.body.approval;
  assert.ok((await verifyReceipt(approvalRemoved, verifyOptions)).errors.some((issue) => issue.code === 'signature-invalid'));
});

test('verifyReceipt never throws on malformed receipts, bodies and options', async () => {
  const receipt = await issueReceipt(input({ approval: await makeApproval() }));
  for (const candidate of [null, undefined, 42, 'receipt', [], {}, { body: null, signature: receipt.signature }]) {
    const result = await verifyReceipt(candidate, verifyOptions);
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((issue) => issue.code === 'invalid-receipt'));
    assert.equal(result.checks.structure, false);
  }
  let result = await verifyReceipt({ body: { ...receipt.body, version: 2 }, signature: receipt.signature }, verifyOptions);
  assert.deepEqual(codes(result), ['unsupported-version']);
  assert.equal(result.checks.signature, false);

  result = await verifyReceipt({ body: { ...receipt.body, outcome: { ...receipt.body.outcome, status: 'maybe' } }, signature: receipt.signature }, verifyOptions);
  assert.equal(result.errors[0]?.code, 'invalid-body');
  assert.equal(result.errors[0]?.path, 'outcome.status');

  result = await verifyReceipt({ body: receipt.body, signature: { ...receipt.signature, alg: 'ES384' } }, verifyOptions);
  assert.deepEqual(codes(result), ['invalid-signature']);
  assert.equal(result.errors[0]?.path, 'signature');

  result = await verifyReceipt({ body: receipt.body, signature: { alg: 'ES256', value: 'AAAA' } }, verifyOptions);
  assert.deepEqual(codes(result), ['invalid-signature']);

  result = await verifyReceipt({ body: { ...receipt.body, issuer: { ...receipt.body.issuer, keyId: '' } }, signature: receipt.signature }, verifyOptions);
  assert.equal(result.errors[0]?.code, 'invalid-body');
  assert.equal(result.errors[0]?.path, 'issuer.keyId');

  const cyclic: Record<string, unknown> = {};
  cyclic.self = cyclic;
  const cyclicResult = await verifyReceipt({ body: { ...receipt.body, display: { redactedParams: cyclic } }, signature: receipt.signature }, verifyOptions);
  assert.equal(cyclicResult.ok, false);

  for (const options of [undefined, null, {}, { issuerPublicKeyJwk: null }, { issuerPublicKeyJwk: {} }]) {
    const r = await verifyReceipt(receipt, options as never);
    assert.equal(r.ok, false);
    assert.ok(r.errors.length > 0);
  }
});

test('expectedParams and keyId expectations are enforced without weakening signature checks', async () => {
  const receipt = await issueReceipt(input({ approval: await makeApproval() }));
  let result = await verifyReceipt(receipt, { ...verifyOptions, expectedParams: { mergeMethod: 'squash', pullNumber: 73, repo: 'acme/web' } });
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  assert.equal(result.checks.params, true);

  result = await verifyReceipt(receipt, { ...verifyOptions, expectedParams: { ...PARAMS, mergeMethod: 'rebase' } });
  assert.equal(result.ok, false);
  assert.equal(result.checks.params, false);
  assert.deepEqual(codes(result), ['params-mismatch']);

  result = await verifyReceipt(receipt, { ...verifyOptions, expectedParams: { ...PARAMS, extra: undefined } });
  assert.equal(result.checks.params, false);
  assert.deepEqual(codes(result), ['invalid-options']);

  result = await verifyReceipt(receipt, { ...verifyOptions, expectedIssuerKeyId: issuer.keyId });
  assert.equal(result.ok, true);
  assert.equal(result.checks.issuerKeyId, true);

  result = await verifyReceipt(receipt, { ...verifyOptions, expectedIssuerKeyId: approver.keyId });
  assert.equal(result.ok, false);
  assert.equal(result.checks.issuerKeyId, false);
  assert.deepEqual(codes(result), ['issuer-key-id-mismatch']);

  result = await verifyReceipt(receipt, { ...verifyOptions, expectedApproverKeyId: 'some-other-label' });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((issue) => issue.code === 'approver-key-id-mismatch'));
});

test('approval binding rejects changed params, actor, service, action or resource', async () => {
  const receipt = await issueReceipt(input({ approval: await makeApproval() }));
  const mismatches: Array<[string, Record<string, unknown>, VerificationErrorCode]> = [
    ['params', { params: { ...PARAMS, mergeMethod: 'rebase' } }, 'approval-params-mismatch'],
    ['actor', { actor: 'agent-mallory' }, 'approval-actor-mismatch'],
    ['service', { service: 'gitlab' }, 'approval-service-mismatch'],
    ['action', { action: 'pr.close' }, 'approval-action-mismatch'],
    ['resource', { resource: 'acme/web#74' }, 'approval-resource-mismatch'],
  ];
  for (const [label, approvalOverrides, expectedCode] of mismatches) {
    const approval = await makeApproval(approvalOverrides);
    await assert.rejects(issueReceipt(input({ approval })), /approval does not bind this receipt/, `issueReceipt must reject a mismatched ${label} approval`);
    const forged = await forge(receipt, (body) => { body.approval = approval; });
    const result = await verifyReceipt(forged, verifyOptions);
    assert.equal(result.ok, false, label);
    assert.ok(result.errors.some((issue) => issue.code === expectedCode), `${label}: ${JSON.stringify(result.errors)}`);
    assert.equal(result.checks.approval, false);
  }
});

test('an approval is required only when requireApproval is set', async () => {
  const receipt = await issueReceipt(input());
  let result = await verifyReceipt(receipt, verifyOptions);
  assert.equal(result.ok, false);
  assert.deepEqual(codes(result), ['approval-missing']);
  assert.equal(result.checks.approvalPresent, false);
  assert.equal(result.checks.approval, false);

  result = await verifyReceipt(receipt, { ...verifyOptions, requireApproval: false });
  assert.equal(result.ok, true);
  assert.equal(result.checks.approval, true);
  assert.equal(result.checks.approvalPresent, false);
});

test('approval signature, approver key and freshness are checked', async () => {
  const approval = await makeApproval();
  const receipt = await issueReceipt(input({ approval }));
  let result = await verifyReceipt(receipt, { ...verifyOptions, approverPublicKeyJwk: other.publicKeyJwk });
  assert.equal(result.ok, false);
  assert.deepEqual(codes(result), ['approval-signature-invalid']);
  assert.equal(result.checks.approval, false);

  result = await verifyReceipt(receipt, { issuerPublicKeyJwk: issuer.publicKeyJwk, now: VERIFY_NOW });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((issue) => issue.code === 'approver-key-missing'));

  const expanded = { payload: { ...approval.payload, expiresAt: new Date(VERIFY_NOW + 3_600_000).toISOString() }, signature: approval.signature };
  const forged = await forge(receipt, (body) => { body.approval = expanded; });
  result = await verifyReceipt(forged, verifyOptions);
  assert.ok(result.errors.some((issue) => issue.code === 'approval-signature-invalid'));

  result = await verifyReceipt(receipt, { ...verifyOptions, now: Date.parse('2026-12-16T10:15:00.000Z') });
  assert.equal(result.ok, false);
  assert.deepEqual(codes(result), ['approval-expired']);
});

test('approval must be given before execution and still be valid when execution starts', async () => {
  const receipt = await issueReceipt(input({ approval: await makeApproval() }));

  const lateApproval = await makeApproval({ approvedAt: '2026-12-16T10:00:40.000Z', expiresAt: '2026-12-16T10:10:00.000Z' });
  await assert.rejects(issueReceipt(input({ approval: lateApproval })), /approvedAt is after outcome.startedAt/);
  const late = await forge(receipt, (body) => { body.approval = lateApproval; });
  let result = await verifyReceipt(late, { ...verifyOptions, now: Date.parse('2026-12-16T10:00:45.000Z') });
  assert.equal(result.ok, false);
  assert.deepEqual(codes(result), ['approval-after-execution']);
  assert.equal(result.checks.approval, false);

  const earlyExpiry = await makeApproval({ approvedAt: '2026-12-16T09:59:00.000Z', expiresAt: '2026-12-16T10:00:20.000Z' });
  await assert.rejects(issueReceipt(input({ approval: earlyExpiry })), /expired before outcome.startedAt/);
  const expired = await forge(receipt, (body) => { body.approval = earlyExpiry; });
  result = await verifyReceipt(expired, { ...verifyOptions, now: Date.parse('2026-12-16T10:00:10.000Z') });
  assert.equal(result.ok, false);
  assert.deepEqual(codes(result), ['approval-expired-at-execution']);
  assert.equal(result.checks.approval, false);
});

test('raw parameters stay out; display data is signed but not fingerprint-bound', async () => {
  const secretParams = { ...PARAMS, apiToken: 'sk-live-DO-NOT-LEAK' };
  const approval = await issueApprovalAttestation({
    approver: 'human-maya', approverKeyId: approver.keyId, privateKeyJwk: approver.privateKeyJwk, actor: 'agent-ada',
    service: 'github', action: 'pr.merge', resource: 'acme/web#73', params: secretParams, approvedAt: APPROVED_AT,
  });
  const receipt = await issueReceipt(input({
    params: secretParams, approval, display: { summary: 'Merge PR #73', redactedParams: { repo: 'acme/web', apiToken: '[redacted]' } },
  }));
  const serialized = JSON.stringify(receipt);
  assert.equal(serialized.includes('sk-live-DO-NOT-LEAK'), false);
  assert.equal(serialized.includes('"pullNumber"'), false);
  assert.equal(receipt.body.action.paramsFingerprint, paramsFingerprint(secretParams));
  assert.equal(receipt.body.approval?.payload.paramsFingerprint, receipt.body.action.paramsFingerprint);
  let result = await verifyReceipt(receipt, { ...verifyOptions, expectedParams: secretParams });
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  assert.equal(result.checks.params, true);

  const otherDisplay = await issueReceipt(input({ params: secretParams, id: receipt.body.id, issuedAt: receipt.body.issuedAt, display: { summary: 'Something else entirely' } }));
  assert.equal(otherDisplay.body.action.paramsFingerprint, receipt.body.action.paramsFingerprint);
  assert.notEqual(receiptDigest(otherDisplay.body), receiptDigest(receipt.body));

  const tamperedDisplay = clone(receipt);
  tamperedDisplay.body.display = { summary: 'A different story' };
  result = await verifyReceipt(tamperedDisplay, verifyOptions);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((issue) => issue.code === 'signature-invalid'));
});

test('Unicode and byte-valued parameters bind exactly through fingerprints', async () => {
  const unicodeParams = { text: 'héllo 🔐 中文', bytes: [0, 1, 254, 255], nested: { 'é': 'e\u0301' } };
  const receipt = await issueReceipt(input({ params: unicodeParams, approval: await makeApproval({ params: unicodeParams }) }));
  let result = await verifyReceipt(receipt, {
    ...verifyOptions, expectedParams: { nested: { 'é': 'e\u0301' }, bytes: [0, 1, 254, 255], text: 'héllo 🔐 中文' },
  });
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  assert.equal(result.checks.params, true);
  assert.equal(receipt.body.action.paramsFingerprint, paramsFingerprint(unicodeParams));

  result = await verifyReceipt(receipt, { ...verifyOptions, expectedParams: { ...unicodeParams, text: 'he\u0301llo 🔐 中文' } });
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((issue) => issue.code === 'params-mismatch'));
});

test('blocked actions with a denied decision verify without an approval', async () => {
  const receipt = await issueReceipt(input({
    decision: { decision: 'denied', risk: 'high', reversibility: 'irreversible' },
    outcome: { status: 'blocked', startedAt: STARTED_AT, finishedAt: STARTED_AT, errorCode: 'POLICY_BLOCKED' },
  }));
  assert.equal(receipt.body.decision.decision, 'denied');
  assert.equal(receipt.body.outcome.status, 'blocked');
  assert.equal(receipt.body.outcome.errorCode, 'POLICY_BLOCKED');
  let result = await verifyReceipt(receipt, { ...verifyOptions, requireApproval: false });
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  result = await verifyReceipt(receipt, verifyOptions);
  assert.deepEqual(codes(result), ['approval-missing']);
});

test('issueReceipt refuses to sign malformed or inconsistent input', async () => {
  const cases: Array<[string, Record<string, unknown>, RegExp]> = [
    ['reversed outcome times', { outcome: { status: 'succeeded', startedAt: FINISHED_AT, finishedAt: STARTED_AT } }, /finishedAt must not be before/],
    ['unknown outcome status', { outcome: { status: 'maybe', startedAt: STARTED_AT, finishedAt: FINISHED_AT } }, /outcome.status/],
    ['unknown risk', { decision: { decision: 'approved', risk: 'extreme', reversibility: 'compensable' } }, /decision.risk/],
    ['bad audit anchor', { auditAnchor: 'not-a-hash' }, /auditAnchor/],
    ['empty id', { id: '' }, /id/],
    ['chain seq 2 with null prevReceipt', { chain: { chainId: 'c', seq: 2, prevReceipt: null } }, /chain\.prevReceipt/],
    ['missing params', { params: undefined }, /undefined/],
    ['non-JSON params', { params: { amount: Number.NaN } }, /non-finite/],
    ['approval after execution', { approval: await makeApproval({ approvedAt: '2026-12-16T10:00:40.000Z' }) }, /approvedAt is after/],
  ];
  for (const [label, overrides, pattern] of cases) await assert.rejects(issueReceipt(input(overrides)), pattern, label);
});

test('receipt signatures cannot be swapped with approval or other-key signatures', async () => {
  const approval = await makeApproval();
  const receipt = await issueReceipt(input({ approval }));
  let result = await verifyReceipt({ body: receipt.body, signature: { alg: 'ES256', value: approval.signature.value } }, verifyOptions);
  assert.equal(result.ok, false);
  assert.deepEqual(codes(result), ['signature-invalid']);

  const byApproverKey = await signMessage(receiptSigningMessage(receiptDigest(receipt.body)), approver.privateKeyJwk);
  result = await verifyReceipt({ body: receipt.body, signature: { alg: 'ES256', value: byApproverKey } }, verifyOptions);
  assert.deepEqual(codes(result), ['signature-invalid']);
});
