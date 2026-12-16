import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createReceiptBundle,
  generateKeyPair,
  issueApprovalAttestation,
  issueReceipt,
  nextChainLink,
  receiptDigest,
  verifyReceiptBundle,
} from '../src/index.ts';
import type {
  ApprovalAttestation, IssueReceiptInput, Receipt, ReceiptBundle, VerifyReceiptBundleOptions,
} from '../src/index.ts';

const issuer = await generateKeyPair();
const approver = await generateKeyPair();
const other = await generateKeyPair();
const NOW = Date.parse('2026-12-16T10:01:00.000Z');
const PARAMS = { repo: 'acme/web', pullNumber: 73, mergeMethod: 'squash' };
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

async function makeApproval(approvalId = 'appr-bundle-0001', overrides: Record<string, unknown> = {}): Promise<ApprovalAttestation> {
  return issueApprovalAttestation({
    approver: 'human-maya', approverKeyId: approver.keyId, privateKeyJwk: approver.privateKeyJwk, actor: 'agent-ada',
    service: 'github', action: 'pr.merge', resource: 'acme/web#73', params: PARAMS,
    approvedAt: '2026-12-16T10:00:00.000Z', expiresAt: '2026-12-16T10:15:00.000Z', approvalId,
    ...overrides,
  } as never);
}

async function makeReceipt(options: { approval?: boolean; id?: string; chain?: IssueReceiptInput['chain'] } = {}): Promise<Receipt> {
  const approval = options.approval === false ? undefined : await makeApproval();
  return issueReceipt({
    privateKeyJwk: issuer.privateKeyJwk, issuerKeyId: issuer.keyId, issuer: { id: 'host-1', name: 'Acme host' },
    actor: { type: 'agent', id: 'agent-ada' },
    action: { service: 'github', action: 'pr.merge', resource: 'acme/web#73' },
    params: PARAMS,
    decision: { decision: 'approved', risk: 'high', reversibility: 'compensable' },
    outcome: { status: 'succeeded', startedAt: '2026-12-16T10:00:30.000Z', finishedAt: '2026-12-16T10:00:31.000Z' },
    issuedAt: '2026-12-16T10:00:32.000Z',
    ...(approval !== undefined ? { approval } : {}),
    ...(options.id !== undefined ? { id: options.id } : {}),
    ...(options.chain !== undefined ? { chain: options.chain } : {}),
  } as IssueReceiptInput);
}

function bundleOf(receipts: Receipt[], overrides: Record<string, unknown> = {}): ReceiptBundle {
  return createReceiptBundle({
    receipts,
    issuerPublicKeyJwk: issuer.publicKeyJwk,
    approverPublicKeyJwk: approver.publicKeyJwk,
    ...overrides,
  } as never);
}

const pinned: VerifyReceiptBundleOptions = {
  trustedIssuerKeys: [issuer.publicKeyJwk],
  trustedApproverKeys: [approver.publicKeyJwk],
  now: NOW,
  requireApproval: true,
};

test('a bundle verifies against embedded keys but is NOT trusted until the caller pins the keys', async () => {
  const receipt = await makeReceipt();
  const bundle = createReceiptBundle({
    receipts: [receipt],
    issuerPublicKeyJwk: issuer.publicKeyJwk,
    approverPublicKeyJwk: approver.publicKeyJwk,
    createdAt: '2026-12-16T10:05:00.000Z',
    note: 'demo bundle',
  });
  assert.equal(bundle.bundleVersion, 1);
  assert.equal(bundle.keys.issuers.length, 1);
  assert.equal(bundle.keys.issuers[0]?.keyId, issuer.keyId);
  assert.deepEqual(bundle.keys.issuers[0]?.publicKeyJwk, { kty: 'EC', crv: 'P-256', x: issuer.publicKeyJwk.x, y: issuer.publicKeyJwk.y });
  assert.equal(bundle.keys.approvers?.[0]?.keyId, approver.keyId);
  assert.equal(bundle.createdAt, '2026-12-16T10:05:00.000Z');
  assert.equal(bundle.note, 'demo bundle');

  // Unpinned: internally consistent only. Never "trusted" by default.
  const unpinned = await verifyReceiptBundle(bundle, { now: NOW, requireApproval: true });
  assert.equal(unpinned.ok, true, JSON.stringify(unpinned));
  assert.equal(unpinned.trusted, false);
  assert.equal(unpinned.trust.trusted, false);
  assert.equal(unpinned.trust.reason, 'no-pinned-keys');
  assert.equal(unpinned.trust.issuerKeysPinned, false);
  assert.equal(unpinned.trust.approverKeysPinned, false);
  assert.equal(unpinned.bundleVersion, 1);
  assert.equal(unpinned.receipts.length, 1);
  assert.equal(unpinned.receipts[0]?.ok, true);
  assert.equal(unpinned.receipts[0]?.trusted, false);
  assert.equal(unpinned.receipts[0]?.issuerKeyPinned, false);
  assert.equal(unpinned.receipts[0]?.approverKeyPinned, false);
  assert.equal(unpinned.receipts[0]?.checks.approval, true);
  assert.equal(unpinned.receipts[0]?.digest, receiptDigest(receipt.body));
  assert.deepEqual(unpinned.errors, []);

  // Pinned by JWK.
  const pinnedResult = await verifyReceiptBundle(bundle, pinned);
  assert.equal(pinnedResult.ok, true);
  assert.equal(pinnedResult.trusted, true);
  assert.equal(pinnedResult.trust.reason, 'all-signing-keys-pinned');
  assert.equal(pinnedResult.trust.issuerKeysPinned, true);
  assert.equal(pinnedResult.trust.approverKeysPinned, true);
  assert.equal(pinnedResult.receipts[0]?.trusted, true);

  // Pinned by key fingerprint (= default keyId).
  const byFingerprint = await verifyReceiptBundle(bundle, {
    trustedIssuerKeys: [issuer.keyId],
    trustedApproverKeys: [approver.keyId],
    now: NOW,
    requireApproval: true,
  });
  assert.equal(byFingerprint.ok, true);
  assert.equal(byFingerprint.trusted, true);

  // Bundle survives a JSON round-trip unchanged in meaning.
  const roundTripped = JSON.parse(JSON.stringify(bundle)) as ReceiptBundle;
  assert.equal((await verifyReceiptBundle(roundTripped, pinned)).trusted, true);

  // A receipt with no approval needs no approver pin.
  const plain = await makeReceipt({ approval: false, id: 'rcpt-plain' });
  const plainBundle = createReceiptBundle({ receipts: [plain], issuerPublicKeyJwk: issuer.publicKeyJwk });
  assert.equal(plainBundle.keys.approvers, undefined);
  const plainUnpinned = await verifyReceiptBundle(plainBundle, { now: NOW });
  assert.equal(plainUnpinned.ok, true);
  assert.equal(plainUnpinned.trusted, false);
  assert.equal(plainUnpinned.trust.reason, 'no-pinned-keys');
  assert.equal(plainUnpinned.receipts[0]?.approverKeyPinned, null);
  const plainPinned = await verifyReceiptBundle(plainBundle, { trustedIssuerKeys: [issuer.publicKeyJwk], now: NOW });
  assert.equal(plainPinned.ok, true);
  assert.equal(plainPinned.trusted, true);
  assert.equal(plainPinned.trust.reason, 'all-signing-keys-pinned');
});

test('wrong or partial pins never mark a bundle trusted; invalid pin options fail closed', async () => {
  const bundle = bundleOf([await makeReceipt()]);

  const wrongIssuer = await verifyReceiptBundle(bundle, {
    trustedIssuerKeys: [other.publicKeyJwk],
    trustedApproverKeys: [approver.publicKeyJwk],
    now: NOW,
    requireApproval: true,
  });
  assert.equal(wrongIssuer.ok, true);
  assert.equal(wrongIssuer.trusted, false);
  assert.equal(wrongIssuer.trust.reason, 'issuer-key-unpinned');
  assert.equal(wrongIssuer.receipts[0]?.trusted, false);
  assert.equal(wrongIssuer.receipts[0]?.issuerKeyPinned, false);
  assert.equal(wrongIssuer.receipts[0]?.approverKeyPinned, true);

  const onlyIssuer = await verifyReceiptBundle(bundle, { trustedIssuerKeys: [issuer.publicKeyJwk], now: NOW, requireApproval: true });
  assert.equal(onlyIssuer.ok, true);
  assert.equal(onlyIssuer.trusted, false);
  assert.equal(onlyIssuer.trust.reason, 'approver-key-unpinned');
  assert.equal(onlyIssuer.trust.approverKeysPinned, false);

  const onlyApprover = await verifyReceiptBundle(bundle, { trustedApproverKeys: [approver.publicKeyJwk], now: NOW, requireApproval: true });
  assert.equal(onlyApprover.ok, true);
  assert.equal(onlyApprover.trusted, false);
  assert.equal(onlyApprover.trust.reason, 'issuer-key-unpinned');

  const neitherPinned = await verifyReceiptBundle(bundle, { trustedIssuerKeys: [other.publicKeyJwk], trustedApproverKeys: [other.publicKeyJwk], now: NOW, requireApproval: true });
  assert.equal(neitherPinned.ok, true);
  assert.equal(neitherPinned.trusted, false);
  assert.equal(neitherPinned.trust.reason, 'keys-unpinned');

  // A non-fingerprint label is not a trust anchor (bundle keys are addressed by keyId labels,
  // so a string pin must be the key fingerprint, not an arbitrary label).
  const byLabel = await verifyReceiptBundle(bundle, { trustedIssuerKeys: ['not-a-key-fingerprint'], trustedApproverKeys: [approver.keyId], now: NOW, requireApproval: true });
  assert.equal(byLabel.ok, true);
  assert.equal(byLabel.trusted, false);
  assert.equal(byLabel.trust.reason, 'issuer-key-unpinned');

  // Empty pin arrays mean "nothing pinned", not "trust everything".
  const emptyPins = await verifyReceiptBundle(bundle, { trustedIssuerKeys: [], trustedApproverKeys: [], now: NOW, requireApproval: true });
  assert.equal(emptyPins.ok, true);
  assert.equal(emptyPins.trusted, false);
  assert.equal(emptyPins.trust.reason, 'no-pinned-keys');

  // Invalid pin options and invalid now are option errors, not trust.
  for (const badOptions of [
    { trustedIssuerKeys: [42] as never },
    { trustedIssuerKeys: 'not-an-array' as never },
    { trustedApproverKeys: [{ ...issuer.publicKeyJwk, crv: 'P-384' }] as never },
    { trustedIssuerKeys: ['' as never] },
    { now: 'not-a-time' },
  ]) {
    const result = await verifyReceiptBundle(bundle, badOptions as never);
    assert.equal(result.ok, false, JSON.stringify(badOptions));
    assert.equal(result.trusted, false);
    assert.equal(result.trust.reason, 'verification-failed');
    assert.ok(result.errors.some((issue) => issue.code === 'invalid-options'), JSON.stringify(badOptions));
  }
});

test('a tampered receipt in a bundle fails verification; keyId lookup failures are explicit', async () => {
  const bundle = bundleOf([await makeReceipt()]);
  const tampered = clone(bundle);
  tampered.receipts[0]!.body.outcome.resultSummary = 'nothing happened';
  const result = await verifyReceiptBundle(tampered, pinned);
  assert.equal(result.ok, false);
  assert.equal(result.trusted, false);
  assert.equal(result.trust.reason, 'verification-failed');
  assert.deepEqual(result.errors, []);
  assert.equal(result.receipts[0]?.ok, false);
  assert.equal(result.receipts[0]?.trusted, false);
  assert.ok(result.receipts[0]?.errors.some((issue) => issue.code === 'signature-invalid'));

  // No embedded issuer key carries the receipt's issuer.keyId.
  const unknownIssuer = clone(bundle);
  unknownIssuer.keys.issuers[0]!.keyId = 'some-other-label';
  const unknownIssuerResult = await verifyReceiptBundle(unknownIssuer, { now: NOW, requireApproval: true });
  assert.equal(unknownIssuerResult.ok, false);
  assert.equal(unknownIssuerResult.trusted, false);
  assert.equal(unknownIssuerResult.trust.reason, 'verification-failed');
  assert.deepEqual(unknownIssuerResult.receipts[0]?.errors.map((issue) => issue.code), ['issuer-key-unknown']);
  assert.equal(unknownIssuerResult.receipts[0]?.trusted, false);

  // No embedded approver key carries the approval's approver.keyId.
  const unknownApprover = clone(bundle);
  unknownApprover.keys.approvers![0]!.keyId = 'some-other-approver-label';
  const unknownApproverResult = await verifyReceiptBundle(unknownApprover, { now: NOW, requireApproval: true });
  assert.equal(unknownApproverResult.ok, false);
  assert.equal(unknownApproverResult.trusted, false);
  assert.deepEqual(unknownApproverResult.receipts[0]?.errors.map((issue) => issue.code), ['approver-key-unknown']);

  // Several embedded keys may share a label; the first combination that verifies wins.
  const collision = clone(bundle);
  collision.keys.issuers = [
    { keyId: issuer.keyId, publicKeyJwk: { kty: 'EC', crv: 'P-256', x: other.publicKeyJwk.x, y: other.publicKeyJwk.y } },
    { keyId: issuer.keyId, publicKeyJwk: { kty: 'EC', crv: 'P-256', x: issuer.publicKeyJwk.x, y: issuer.publicKeyJwk.y } },
  ];
  const collisionResult = await verifyReceiptBundle(collision, pinned);
  assert.equal(collisionResult.ok, true, JSON.stringify(collisionResult.receipts[0]?.errors));
  assert.equal(collisionResult.trusted, true);
  assert.equal(collisionResult.receipts[0]?.issuerKeyPinned, true);
});

test('malformed bundles, empty bundles and private key material fail closed and never throw', async () => {
  const bundle = bundleOf([await makeReceipt()]);
  const validIssuerKey = { keyId: issuer.keyId, publicKeyJwk: issuer.publicKeyJwk };
  const candidates: Array<[string, unknown, string]> = [
    ['null', null, 'invalid-bundle'],
    ['number', 42, 'invalid-bundle'],
    ['array', [], 'invalid-bundle'],
    ['wrong version', { ...bundle, bundleVersion: 2 }, 'invalid-bundle'],
    ['missing receipts', { bundleVersion: 1, keys: bundle.keys }, 'invalid-bundle'],
    ['receipts not array', { ...bundle, receipts: 'nope' }, 'invalid-bundle'],
    ['missing keys', { bundleVersion: 1, receipts: bundle.receipts }, 'invalid-bundle'],
    ['issuers not array', { ...bundle, keys: { issuers: 'nope' } }, 'invalid-bundle'],
    ['approvers not array', { ...bundle, keys: { issuers: bundle.keys.issuers, approvers: {} } }, 'invalid-bundle'],
    ['key entry not object', { ...bundle, keys: { issuers: ['nope'] } }, 'invalid-bundle'],
    ['key entry missing keyId', { ...bundle, keys: { issuers: [{ publicKeyJwk: issuer.publicKeyJwk }] } }, 'invalid-bundle'],
    ['publicKeyJwk not object', { ...bundle, keys: { issuers: [{ keyId: issuer.keyId, publicKeyJwk: 'nope' }] } }, 'invalid-bundle'],
    ['private key material', { ...bundle, keys: { issuers: [{ ...validIssuerKey, publicKeyJwk: { ...issuer.publicKeyJwk, d: 'secret' } }] } }, 'invalid-bundle'],
    ['bad createdAt', { ...bundle, createdAt: '2026-12-16 10:05:00' }, 'invalid-bundle'],
    ['bad note', { ...bundle, note: 42 }, 'invalid-bundle'],
    ['empty receipts', { bundleVersion: 1, receipts: [], keys: { issuers: [validIssuerKey] } }, 'bundle-empty'],
  ];
  for (const [label, candidate, expectedCode] of candidates) {
    const result = await verifyReceiptBundle(candidate, { now: NOW });
    assert.equal(result.ok, false, label);
    assert.equal(result.trusted, false, label);
    assert.equal(result.trust.reason, 'verification-failed', label);
    assert.ok(result.errors.some((issue) => issue.code === expectedCode), `${label}: ${JSON.stringify(result.errors)}`);
  }
  // Hostile options never throw.
  for (const options of [null, 42, 'options', [], { trustedIssuerKeys: null }, { now: {} as never }]) {
    const result = await verifyReceiptBundle(bundle, options as never);
    assert.equal(typeof result.ok, 'boolean');
    assert.equal(result.trusted, false);
  }
});

test('createReceiptBundle validates its inputs instead of packaging unusable bundles', async () => {
  const receipt = await makeReceipt();
  const plain = await makeReceipt({ approval: false, id: 'rcpt-plain-2' });
  const issue = (overrides: Record<string, unknown>) => createReceiptBundle({
    receipts: [receipt],
    issuerKeys: [{ keyId: issuer.keyId, publicKeyJwk: issuer.publicKeyJwk }],
    approverKeys: [{ keyId: approver.keyId, publicKeyJwk: approver.publicKeyJwk }],
    ...overrides,
  } as never);

  assert.throws(() => issue({ receipts: [] }), /non-empty array/);
  assert.throws(() => issue({ issuerKeys: [], issuerPublicKeyJwk: undefined }), /at least one issuer key/);
  assert.throws(() => issue({ receipts: [plain], issuerKeys: [{ keyId: 'unrelated-label', publicKeyJwk: issuer.publicKeyJwk }] }), /needs an issuer key with keyId/);
  assert.throws(() => issue({ approverKeys: [] }), /needs an approver key with keyId/);
  assert.throws(() => issue({ issuerPublicKeyJwk: { ...issuer.publicKeyJwk, d: 'secret' } }), /without private material/);
  assert.throws(() => issue({ receipts: [null] }), /must be a receipt/);
  assert.throws(() => issue({ receipts: [{ body: {}, signature: { alg: 'ES256', value: 'AAAA' } }] }), /signature is malformed/);
  assert.throws(() => issue({ receipts: [{ ...receipt, body: { ...receipt.body, extra: undefined } }] }), /canonicalizable|cannot be canonicalized|undefined value/);
  assert.throws(() => issue({ note: 42 }), /note must be a string/);
  assert.throws(() => issue({ createdAt: 'not-a-time' }), /createdAt|invalid time/i);
  assert.throws(() => issue({ issuerKeys: 'nope' }), /must be an array/);
  assert.throws(() => issue({ issuerKeys: [{ keyId: '', publicKeyJwk: issuer.publicKeyJwk }] }), /non-empty string/);
  assert.throws(() => createReceiptBundle(null as never), /input is required/);

  // Duplicate keys are de-duplicated; createdAt accepts Date/epoch ms and is normalised.
  const deduped = createReceiptBundle({
    receipts: [plain],
    issuerKeys: [
      { keyId: issuer.keyId, publicKeyJwk: issuer.publicKeyJwk },
      { keyId: issuer.keyId, publicKeyJwk: issuer.publicKeyJwk },
    ],
    createdAt: new Date('2026-12-16T10:05:00.000Z'),
  });
  assert.equal(deduped.keys.issuers.length, 1);
  assert.equal(deduped.keys.approvers, undefined);
  assert.equal(deduped.createdAt, '2026-12-16T10:05:00.000Z');
  // A single key supplied via issuerPublicKeyJwk defaults its keyId to the fingerprint.
  const single = createReceiptBundle({ receipts: [plain], issuerPublicKeyJwk: issuer.publicKeyJwk });
  assert.equal(single.keys.issuers[0]?.keyId, issuer.keyId);
});

test('chain links inside a bundle are verified, and chain slices require explicit anchoring', async () => {
  const r1 = await makeReceipt({ approval: false, id: 'bundle-chain-1', chain: nextChainLink(null, 'bundle-chain') });
  const r2 = await makeReceipt({ approval: false, id: 'bundle-chain-2', chain: nextChainLink(r1, 'bundle-chain') });
  const bundle = createReceiptBundle({ receipts: [r1, r2], issuerPublicKeyJwk: issuer.publicKeyJwk });
  const options: VerifyReceiptBundleOptions = { trustedIssuerKeys: [issuer.publicKeyJwk], now: NOW };

  const ok = await verifyReceiptBundle(bundle, options);
  assert.equal(ok.ok, true, JSON.stringify(ok));
  assert.equal(ok.trusted, true);
  assert.equal(ok.trust.reason, 'all-signing-keys-pinned');
  assert.equal(ok.receipts.every((entry) => entry.ok && entry.trusted), true);

  // A correctly signed second receipt with a wrong prevReceipt passes standalone verification but fails chain continuity.
  const badSecond = await issueReceipt({
    privateKeyJwk: issuer.privateKeyJwk, issuerKeyId: issuer.keyId, actor: { type: 'agent', id: 'agent-ada' },
    action: { service: 'github', action: 'pr.merge', resource: 'acme/web#73' }, params: PARAMS,
    decision: { decision: 'auto-approved', risk: 'low', reversibility: 'reversible' },
    outcome: { status: 'succeeded', startedAt: '2026-12-16T10:00:30.000Z', finishedAt: '2026-12-16T10:00:31.000Z' },
    issuedAt: '2026-12-16T10:00:32.000Z', id: 'bundle-chain-bad',
    chain: { chainId: 'bundle-chain', seq: 2, prevReceipt: '0'.repeat(64) },
  });
  const brokenBundle = createReceiptBundle({ receipts: [r1, badSecond], issuerPublicKeyJwk: issuer.publicKeyJwk });
  const broken = await verifyReceiptBundle(brokenBundle, options);
  assert.equal(broken.ok, false);
  assert.equal(broken.trusted, false);
  assert.equal(broken.trust.reason, 'verification-failed');
  assert.equal(broken.receipts[0]?.ok, true);
  assert.equal(broken.receipts[1]?.ok, false);
  assert.ok(broken.receipts[1]?.errors.some((issue) => issue.code === 'chain-prev-mismatch'));
  assert.equal(broken.receipts[1]?.trusted, false);

  // Unknown chainId on the second receipt.
  const otherChainId = await issueReceipt({
    privateKeyJwk: issuer.privateKeyJwk, issuerKeyId: issuer.keyId, actor: { type: 'agent', id: 'agent-ada' },
    action: { service: 'github', action: 'pr.merge', resource: 'acme/web#73' }, params: PARAMS,
    decision: { decision: 'auto-approved', risk: 'low', reversibility: 'reversible' },
    outcome: { status: 'succeeded', startedAt: '2026-12-16T10:00:30.000Z', finishedAt: '2026-12-16T10:00:31.000Z' },
    issuedAt: '2026-12-16T10:00:32.000Z', id: 'bundle-chain-other',
    chain: { chainId: 'other-chain', seq: 2, prevReceipt: receiptDigest(r1.body) },
  });
  const wrongChainBundle = createReceiptBundle({ receipts: [r1, otherChainId], issuerPublicKeyJwk: issuer.publicKeyJwk });
  const wrongChain = await verifyReceiptBundle(wrongChainBundle, options);
  assert.equal(wrongChain.ok, false);
  assert.ok(wrongChain.receipts[1]?.errors.some((issue) => issue.code === 'chain-id-mismatch'));

  // A one-receipt slice of the chain needs chainStart and chainPrevDigest.
  const sliceBundle = createReceiptBundle({ receipts: [r2], issuerPublicKeyJwk: issuer.publicKeyJwk });
  const unanchored = await verifyReceiptBundle(sliceBundle, { ...options, chainStart: 2 });
  assert.equal(unanchored.ok, false);
  assert.ok(unanchored.errors.some((issue) => issue.code === 'chain-start-unanchored'));
  assert.equal(unanchored.trusted, false);
  const anchored = await verifyReceiptBundle(sliceBundle, { ...options, chainStart: 2, chainPrevDigest: receiptDigest(r1.body) });
  assert.equal(anchored.ok, true, JSON.stringify(anchored.receipts[0]?.errors));
  assert.equal(anchored.trusted, true);
  const badStart = await verifyReceiptBundle(sliceBundle, { ...options, chainStart: 0 });
  assert.equal(badStart.ok, false);
  assert.ok(badStart.errors.some((issue) => issue.code === 'chain-start-invalid'));
  const prevAtOne = await verifyReceiptBundle(createReceiptBundle({ receipts: [r1], issuerPublicKeyJwk: issuer.publicKeyJwk }), {
    ...options, chainPrevDigest: '0'.repeat(64),
  });
  assert.equal(prevAtOne.ok, false);
  assert.ok(prevAtOne.errors.some((issue) => issue.code === 'chain-start-invalid'));

  // If any receipt carries a chain link, a receipt without one is a chain-missing error.
  const mixed = createReceiptBundle({ receipts: [r1, await makeReceipt({ approval: false, id: 'unchained' })], issuerPublicKeyJwk: issuer.publicKeyJwk });
  const mixedResult = await verifyReceiptBundle(mixed, options);
  assert.equal(mixedResult.ok, false);
  assert.ok(mixedResult.receipts[1]?.errors.some((issue) => issue.code === 'chain-missing'));
});

test('verifyReceiptBundle applies approval options to every receipt', async () => {
  const plain = await makeReceipt({ approval: false, id: 'rcpt-no-approval-for-bundle' });
  const bundle = createReceiptBundle({ receipts: [plain], issuerPublicKeyJwk: issuer.publicKeyJwk });
  const requireApproval = await verifyReceiptBundle(bundle, {
    trustedIssuerKeys: [issuer.publicKeyJwk], now: NOW, requireApproval: true,
  });
  assert.equal(requireApproval.ok, false);
  assert.equal(requireApproval.trusted, false);
  assert.ok(requireApproval.receipts[0]?.errors.some((issue) => issue.code === 'approval-missing'));

  const bundleWithApproval = bundleOf([await makeReceipt()]);
  const wrongExpected = await verifyReceiptBundle(bundleWithApproval, {
    ...pinned, expectedIssuerKeyId: 'not-the-issuer-label', expectedApproverKeyId: 'not-the-approver-label',
  });
  assert.equal(wrongExpected.ok, false);
  const codes = wrongExpected.receipts[0]?.errors.map((issue) => issue.code) ?? [];
  assert.ok(codes.includes('issuer-key-id-mismatch'));
  assert.ok(codes.includes('approver-key-id-mismatch'));

  const stale = await verifyReceiptBundle(bundleWithApproval, { ...pinned, now: '2026-12-16T10:15:00.000Z' });
  assert.equal(stale.ok, false);
  assert.ok(stale.receipts[0]?.errors.some((issue) => issue.code === 'approval-expired'));
});
