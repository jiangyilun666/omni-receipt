import test from 'node:test';
import assert from 'node:assert/strict';
import {
  generateKeyPair,
  issueReceipt,
  nextChainLink,
  receiptBodyDigest,
  receiptDigest,
  receiptSigningMessage,
  signMessage,
  verifyReceipt,
  verifyReceiptChain,
} from '../src/index.ts';
import type { IssueReceiptInput, Receipt, ReceiptBody, Signature } from '../src/index.ts';

const issuer = await generateKeyPair();
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

function input(overrides: Record<string, unknown> = {}): IssueReceiptInput {
  return {
    privateKeyJwk: issuer.privateKeyJwk, issuerKeyId: issuer.keyId, actor: { type: 'agent', id: 'agent-ada' },
    action: { service: 'github', action: 'pr.merge', resource: 'acme/web#73' }, params: { repo: 'acme/web' },
    decision: { decision: 'auto-approved', risk: 'low', reversibility: 'reversible' },
    outcome: { status: 'succeeded', startedAt: '2026-12-16T10:00:30.000Z', finishedAt: '2026-12-16T10:00:31.000Z' },
    issuedAt: '2026-12-16T10:00:32.000Z', ...overrides,
  } as IssueReceiptInput;
}

test('extra signed members named body/signature do not confuse receipt hashing, verification or chain linking', async () => {
  const base = await issueReceipt(input({ id: 'rcpt-extra-1' }));
  const body = clone(base.body) as unknown as Record<string, unknown>;
  // Legal extra members (SPEC §2) that happen to look like an envelope.
  body.body = { note: 'decoy nested body — not the signed body' };
  body.signature = { alg: 'ES256', value: 'A'.repeat(86) };
  body.chain = { chainId: 'extra-chain', seq: 1, prevReceipt: null };
  // Sign the complete body, as SPEC §2.2 requires.
  const digest = receiptBodyDigest(body as unknown as ReceiptBody);
  const signature: Signature = { alg: 'ES256', value: await signMessage(receiptSigningMessage(digest), issuer.privateKeyJwk) };
  const first: Receipt = { body: body as unknown as ReceiptBody, signature };

  // The convenience helper misreads this legitimate body as an envelope ...
  assert.notEqual(receiptDigest(body as unknown as ReceiptBody), digest);
  // ... while the envelope form and the body form agree for a whole receipt.
  assert.equal(receiptDigest(first as unknown as Receipt), digest);

  const verified = await verifyReceipt(first, { issuerPublicKeyJwk: issuer.publicKeyJwk });
  assert.equal(verified.ok, true, JSON.stringify(verified.errors));
  assert.equal(verified.digest, digest);
  assert.equal(verified.checks.signature, true);

  // Chain linking must commit to the complete body, not to the decoy nested member.
  const second = await issueReceipt(input({ id: 'rcpt-extra-2', chain: nextChainLink(first, 'extra-chain') }));
  assert.equal(second.body.chain?.prevReceipt, digest);
  assert.notEqual(second.body.chain?.prevReceipt, receiptDigest(body as unknown as ReceiptBody));

  const chain = await verifyReceiptChain([first, second], { issuerPublicKeyJwk: issuer.publicKeyJwk });
  assert.deepEqual(chain, { ok: true, checked: 2, errors: [] });
});
