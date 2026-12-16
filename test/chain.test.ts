import test from 'node:test';
import assert from 'node:assert/strict';
import {
  generateKeyPair,
  issueApprovalAttestation,
  issueReceipt,
  nextChainLink,
  receiptDigest,
  verifyReceipt,
  verifyReceiptChain,
} from '../src/index.ts';
import type { IssueReceiptInput, Receipt, VerifyReceiptChainOptions } from '../src/index.ts';

const issuer = await generateKeyPair();
const otherIssuer = await generateKeyPair();
const CHAIN_ID = 'chain-acme-2026-12';

function input(step: number): IssueReceiptInput {
  const stamp = new Date(Date.parse('2026-12-16T10:00:00.000Z') + step * 1000).toISOString();
  return {
    privateKeyJwk: issuer.privateKeyJwk,
    issuerKeyId: issuer.keyId,
    actor: { type: 'agent', id: 'agent-ada' },
    action: { service: 'github', action: 'issue.comment', resource: 'acme/web#73' },
    params: { body: `comment ${step}` },
    decision: { decision: 'auto-approved', risk: 'low', reversibility: 'reversible' },
    outcome: { status: 'succeeded', startedAt: stamp, finishedAt: stamp },
    issuedAt: stamp,
  } as IssueReceiptInput;
}

async function buildChain(count: number): Promise<Receipt[]> {
  const receipts: Receipt[] = [];
  let previous: Receipt | null = null;
  for (let step = 1; step <= count; step += 1) {
    const receipt = await issueReceipt({ ...input(step), chain: nextChainLink(previous, CHAIN_ID) });
    receipts.push(receipt);
    previous = receipt;
  }
  return receipts;
}

const chainOptions: VerifyReceiptChainOptions = { issuerPublicKeyJwk: issuer.publicKeyJwk };

test('verifies a complete hash-linked chain with sequential links', async () => {
  const [r1, r2, r3] = (await buildChain(3)) as [Receipt, Receipt, Receipt];
  assert.deepEqual([r1.body.chain?.seq, r2.body.chain?.seq, r3.body.chain?.seq], [1, 2, 3]);
  assert.equal(r1.body.chain?.prevReceipt, null);
  assert.equal(r2.body.chain?.prevReceipt, receiptDigest(r1.body));
  assert.equal(r3.body.chain?.prevReceipt, receiptDigest(r2.body));
  assert.equal(r1.body.chain?.chainId, CHAIN_ID);
  assert.equal(r2.body.chain?.chainId, CHAIN_ID);
  assert.equal(r3.body.chain?.chainId, CHAIN_ID);

  assert.deepEqual(await verifyReceiptChain([r1, r2, r3], chainOptions), { ok: true, checked: 3, errors: [] });
  assert.equal((await verifyReceipt(r2, chainOptions)).ok, true);
  assert.deepEqual(await verifyReceiptChain([], chainOptions), { ok: true, checked: 0, errors: [] });
});

test('detects a tampered receipt anywhere in the chain', async () => {
  const [r1, r2, r3] = (await buildChain(3)) as [Receipt, Receipt, Receipt];
  const tampered = JSON.parse(JSON.stringify(r2)) as Receipt;
  tampered.body.outcome.resultSummary = 'nothing to see here';
  const result = await verifyReceiptChain([r1, tampered, r3], chainOptions);
  assert.equal(result.ok, false);
  assert.equal(result.checked, 1);
  assert.equal(result.errors.length, 1);
  assert.equal(result.errors[0]?.index, 1);
  assert.equal(result.errors[0]?.seq, 2);
  assert.equal(result.errors[0]?.code, 'signature-invalid');
});

test('detects removal, reordering and sequence gaps', async () => {
  const [r1, r2, r3] = (await buildChain(3)) as [Receipt, Receipt, Receipt];
  let result = await verifyReceiptChain([r1, r3], chainOptions);
  assert.equal(result.ok, false);
  assert.equal(result.checked, 1);
  assert.equal(result.errors[0]?.index, 1);
  assert.equal(result.errors[0]?.seq, 3);
  assert.equal(result.errors[0]?.code, 'chain-seq-mismatch');

  result = await verifyReceiptChain([r2, r3], chainOptions);
  assert.equal(result.ok, false);
  assert.equal(result.checked, 0);
  assert.equal(result.errors[0]?.index, 0);
  assert.equal(result.errors[0]?.code, 'chain-seq-mismatch');

  result = await verifyReceiptChain([r2, r1, r3], chainOptions);
  assert.equal(result.ok, false);
  assert.equal(result.checked, 0);
  assert.equal(result.errors[0]?.index, 0);
  assert.equal(result.errors[0]?.code, 'chain-seq-mismatch');
});

test('detects chainId changes, broken prev links and missing chain links', async () => {
  const [r1, r2, r3] = (await buildChain(3)) as [Receipt, Receipt, Receipt];
  const otherChain = await issueReceipt({
    ...input(2),
    chain: { chainId: 'another-chain', seq: 2, prevReceipt: receiptDigest(r1.body) },
  });
  let result = await verifyReceiptChain([r1, otherChain, r3], chainOptions);
  assert.equal(result.ok, false);
  assert.equal(result.checked, 1);
  assert.equal(result.errors[0]?.index, 1);
  assert.equal(result.errors[0]?.code, 'chain-id-mismatch');

  const brokenPrev = await issueReceipt({
    ...input(2),
    chain: { chainId: CHAIN_ID, seq: 2, prevReceipt: receiptDigest(r3.body) },
  });
  result = await verifyReceiptChain([r1, brokenPrev], chainOptions);
  assert.equal(result.ok, false);
  assert.equal(result.checked, 1);
  assert.equal(result.errors[0]?.index, 1);
  assert.equal(result.errors[0]?.code, 'chain-prev-mismatch');

  const unchained = await issueReceipt(input(1));
  result = await verifyReceiptChain([unchained], chainOptions);
  assert.equal(result.ok, false);
  assert.equal(result.checked, 0);
  assert.equal(result.errors[0]?.index, 0);
  assert.equal(result.errors[0]?.code, 'chain-missing');

  assert.throws(() => nextChainLink(r1, 'wrong-chain'), /chainId/);
  assert.throws(() => nextChainLink(unchained, CHAIN_ID), /no chain link/);
  assert.throws(() => nextChainLink(null, ''), /chainId/);
});

test('a slice is verified only with start and an anchoring prevDigest', async () => {
  const [r1, r2, r3] = (await buildChain(3)) as [Receipt, Receipt, Receipt];
  let result = await verifyReceiptChain([r2, r3], { ...chainOptions, start: 2, prevDigest: receiptDigest(r1.body) });
  assert.deepEqual(result, { ok: true, checked: 2, errors: [] });

  result = await verifyReceiptChain([r2, r3], { ...chainOptions, start: 2 });
  assert.equal(result.ok, false);
  assert.equal(result.checked, 0);
  assert.equal(result.errors[0]?.code, 'chain-start-unanchored');

  result = await verifyReceiptChain([r2, r3], { ...chainOptions, start: 2, prevDigest: '0'.repeat(64) });
  assert.equal(result.ok, false);
  assert.equal(result.checked, 0);
  assert.equal(result.errors[0]?.index, 0);
  assert.equal(result.errors[0]?.code, 'chain-prev-mismatch');

  result = await verifyReceiptChain([r1, r2], { ...chainOptions, start: 0 });
  assert.equal(result.ok, false);
  assert.equal(result.errors[0]?.code, 'chain-start-invalid');
  assert.equal(result.errors[0]?.index, -1);

  result = await verifyReceiptChain([r1], { ...chainOptions, prevDigest: receiptDigest(r1.body) });
  assert.equal(result.ok, false);
  assert.equal(result.errors[0]?.code, 'chain-start-invalid');

  result = await verifyReceiptChain([r2, r3], { ...chainOptions, start: 1.5 });
  assert.equal(result.errors[0]?.code, 'chain-start-invalid');
});

test('every receipt must verify against the same pinned issuer key', async () => {
  const [r1, r2, r3] = (await buildChain(3)) as [Receipt, Receipt, Receipt];
  const foreign = await issueReceipt({
    ...input(2),
    privateKeyJwk: otherIssuer.privateKeyJwk,
    issuerKeyId: otherIssuer.keyId,
    chain: nextChainLink(r1, CHAIN_ID),
  });
  let result = await verifyReceiptChain([r1, foreign, r3], chainOptions);
  assert.equal(result.ok, false);
  assert.equal(result.checked, 1);
  assert.equal(result.errors[0]?.index, 1);
  assert.equal(result.errors[0]?.code, 'signature-invalid');

  result = await verifyReceiptChain([r1, r2, r3], { issuerPublicKeyJwk: otherIssuer.publicKeyJwk });
  assert.equal(result.ok, false);
  assert.equal(result.checked, 0);
  assert.equal(result.errors[0]?.index, 0);
  assert.equal(result.errors[0]?.code, 'signature-invalid');
});

test('chain verification applies approval and expected-key options to every receipt', async () => {
  const approver = await generateKeyPair();
  const receipts: Receipt[] = [];
  let previous: Receipt | null = null;
  for (let step = 1; step <= 2; step += 1) {
    const approval = await issueApprovalAttestation({
      approver: 'human-maya', approverKeyId: approver.keyId, privateKeyJwk: approver.privateKeyJwk, actor: 'agent-ada',
      service: 'github', action: 'issue.comment', resource: 'acme/web#73', params: { body: `comment ${step}` },
      approvedAt: '2026-12-16T09:59:00.000Z', expiresAt: '2026-12-16T10:30:00.000Z',
    });
    const receipt = await issueReceipt({ ...input(step), approval, chain: nextChainLink(previous, CHAIN_ID) });
    receipts.push(receipt);
    previous = receipt;
  }
  const base = {
    issuerPublicKeyJwk: issuer.publicKeyJwk, approverPublicKeyJwk: approver.publicKeyJwk,
    requireApproval: true, now: Date.parse('2026-12-16T10:01:00.000Z'), expectedApproverKeyId: approver.keyId,
  };
  assert.deepEqual(await verifyReceiptChain(receipts, base), { ok: true, checked: 2, errors: [] });

  let result = await verifyReceiptChain(receipts, { ...base, approverPublicKeyJwk: undefined });
  assert.equal(result.ok, false);
  assert.equal(result.checked, 0);
  assert.equal(result.errors[0]?.code, 'approver-key-missing');

  result = await verifyReceiptChain(receipts, { ...base, expectedApproverKeyId: 'another-approver-label' });
  assert.equal(result.ok, false);
  assert.equal(result.errors[0]?.code, 'approver-key-id-mismatch');
  assert.equal(result.errors[0]?.index, 0);
});

test('verifyReceiptChain never throws on hostile input', async () => {
  for (const candidate of ['not-an-array', null, 42, {}]) {
    const result = await verifyReceiptChain(candidate as never, chainOptions);
    assert.equal(result.ok, false);
    assert.equal(result.checked, 0);
    assert.equal(result.errors[0]?.index, -1);
    assert.equal(result.errors[0]?.code, 'invalid-chain');
  }
  for (const candidate of [undefined, 42, {}, [], [null], [{ body: null }]]) {
    const result = await verifyReceiptChain([candidate] as never, chainOptions);
    assert.equal(result.ok, false);
    assert.ok(result.errors.length > 0);
  }
  const [r1] = (await buildChain(1)) as [Receipt];
  const noOptions = await verifyReceiptChain([r1], null as never);
  assert.equal(noOptions.ok, false);
  assert.equal(noOptions.checked, 0);
  assert.equal(noOptions.errors[0]?.index, 0);
  assert.equal(noOptions.errors[0]?.code, 'issuer-key-invalid');
});
