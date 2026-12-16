import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CHECKPOINT_SIGNATURE_PREFIX,
  CHECKPOINT_VERSION,
  checkpointDigest,
  checkpointSigningMessage,
  createChainCheckpoint,
  generateKeyPair,
  issueReceipt,
  nextChainLink,
  receiptBodyDigest,
  signMessage,
  verifyChainAgainstCheckpoint,
  verifyChainCheckpoint,
  verifyReceiptChain,
} from '../src/index.ts';
import type { ChainCheckpoint, CheckpointBody, Receipt } from '../src/index.ts';

const issuer = await generateKeyPair();
const approver = await generateKeyPair();
const other = await generateKeyPair();
const checkpointSigner = await generateKeyPair();

const ISSUED_AT = '2026-12-16T10:00:01.000Z';

async function buildChain(options: {
  chainId?: string;
  count: number;
  label?: string;
  prefix?: string;
}): Promise<Receipt[]> {
  const chainId = options.chainId ?? 'chain-checkpoint-test';
  const label = options.label ?? 'a';
  const prefix = options.prefix ?? 'rcpt';
  const receipts: Receipt[] = [];
  for (let index = 1; index <= options.count; index += 1) {
    const chain = nextChainLink(receipts[index - 2] ?? null, chainId);
    const receipt = await issueReceipt({
      issuerKeyId: issuer.keyId,
      issuer: { id: 'test-host', name: 'Test host' },
      privateKeyJwk: issuer.privateKeyJwk,
      actor: { type: 'agent', id: 'agent-test' },
      action: { service: 'github', action: 'issue.comment', resource: `acme/web#${index}` },
      params: { label, index },
      decision: { decision: 'auto-approved', risk: 'low', reversibility: 'reversible' },
      outcome: {
        status: 'succeeded',
        startedAt: '2026-12-16T09:59:50.000Z',
        finishedAt: '2026-12-16T09:59:51.000Z',
      },
      id: `${prefix}-${label}-${index}`,
      issuedAt: ISSUED_AT,
      chain,
    });
    receipts.push(receipt);
  }
  return receipts;
}

const chainA = await buildChain({ chainId: 'chain-a', count: 3, label: 'a' });
const chainB = await buildChain({ chainId: 'chain-a', count: 3, label: 'b' });

async function checkpointFor(
  receipts: Receipt[],
  options: { chainId?: string; signerKeyId?: string; issuedAt?: string; privateKeyJwk?: typeof issuer.privateKeyJwk } = {},
): Promise<ChainCheckpoint> {
  return createChainCheckpoint({
    receipts,
    ...(options.chainId !== undefined ? { chainId: options.chainId } : {}),
    signerKeyId: options.signerKeyId ?? 'test-checkpoint-signer',
    signer: { id: 'test-checkpoint-service', name: 'Test checkpoint service' },
    privateKeyJwk: options.privateKeyJwk ?? checkpointSigner.privateKeyJwk,
    issuedAt: options.issuedAt ?? '2026-12-16T10:01:00.000Z',
  });
}

/** Sign an arbitrary checkpoint body with the checkpoint signer key (for fork/id cases). */
async function signBody(body: CheckpointBody): Promise<ChainCheckpoint> {
  return {
    ...body,
    signature: {
      alg: 'ES256',
      value: await signMessage(checkpointSigningMessage(checkpointDigest(body)), checkpointSigner.privateKeyJwk),
    },
  };
}

test('createChainCheckpoint derives chainId, seq and head from a contiguous chain and verifyChainCheckpoint accepts it', async () => {
  const cp = await checkpointFor(chainA);
  assert.equal(cp.checkpointVersion, CHECKPOINT_VERSION);
  assert.equal(cp.chainId, 'chain-a');
  assert.equal(cp.seq, 3);
  assert.equal(cp.headDigest, receiptBodyDigest(chainA[2]!.body));
  assert.equal(cp.headReceiptId, chainA[2]!.body.id);
  assert.equal(cp.issuedAt, '2026-12-16T10:01:00.000Z');
  assert.equal(cp.signer.keyId, 'test-checkpoint-signer');
  assert.equal(cp.signer.id, 'test-checkpoint-service');
  assert.equal(cp.signature.alg, 'ES256');
  // Domain separation: the signing message uses the checkpoint prefix and the canonical body digest.
  assert.match(CHECKPOINT_SIGNATURE_PREFIX, /^omni-receipt-v1:checkpoint:$/);
  assert.equal(cp.signature.value.length, 86);

  const result = await verifyChainCheckpoint(cp, {
    signerPublicKeyJwk: checkpointSigner.publicKeyJwk,
    expectedSignerKeyId: 'test-checkpoint-signer',
    now: '2026-12-16T10:01:30.000Z',
  });
  assert.deepEqual(result.errors, []);
  assert.equal(result.ok, true);
  assert.equal(result.trusted, true);
  assert.equal(result.digest, checkpointDigest(cp));
  assert.notEqual(result.digest, receiptBodyDigest(chainA[2]!.body));
  assert.deepEqual(result.checks, { structure: true, signature: true, freshness: true, signerKeyId: true });

  // Derived chainId/seq for a shorter chain and an explicit matching chainId.
  const shorter = await checkpointFor(chainA.slice(0, 2), { chainId: 'chain-a' });
  assert.equal(shorter.seq, 2);
  assert.equal(shorter.headDigest, receiptBodyDigest(chainA[1]!.body));
  assert.equal(shorter.headReceiptId, chainA[1]!.body.id);

  // Extra members on the checkpoint are covered by the signature (digest changes when added).
  const withExtra = { ...cp, note: 'extra' } as unknown as ChainCheckpoint;
  assert.notEqual(checkpointDigest(withExtra), result.digest);
  const extraResult = await verifyChainCheckpoint(withExtra, { signerPublicKeyJwk: checkpointSigner.publicKeyJwk });
  assert.equal(extraResult.ok, false);
  assert.deepEqual([...new Set(extraResult.errors.map((issue) => issue.code))], ['checkpoint-signature-invalid']);

  // validate structure does not need the signature.
  assert.equal(cp.checkpointVersion, 1);
});

test('a pinned signer key is required for ok/trusted; without it verification fails closed and is not trusted', async () => {
  const cp = await checkpointFor(chainA);
  const missing = await verifyChainCheckpoint(cp, {});
  assert.equal(missing.ok, false);
  assert.equal(missing.trusted, false);
  assert.equal(missing.checks.signature, false);
  assert.deepEqual([...new Set(missing.errors.map((issue) => issue.code))], ['checkpoint-signer-key-missing']);

  const wrongKey = await verifyChainCheckpoint(cp, { signerPublicKeyJwk: other.publicKeyJwk });
  assert.equal(wrongKey.ok, false);
  assert.equal(wrongKey.trusted, false);
  assert.deepEqual([...new Set(wrongKey.errors.map((issue) => issue.code))], ['checkpoint-signature-invalid']);

  const keyIdMismatch = await verifyChainCheckpoint(cp, {
    signerPublicKeyJwk: checkpointSigner.publicKeyJwk,
    expectedSignerKeyId: 'not-the-label',
  });
  assert.equal(keyIdMismatch.ok, false);
  assert.equal(keyIdMismatch.trusted, false);
  assert.equal(keyIdMismatch.checks.signerKeyId, false);
  assert.deepEqual([...new Set(keyIdMismatch.errors.map((issue) => issue.code))], ['checkpoint-signer-key-id-mismatch']);

  // signer.keyId is a label: a different label signed by the same pinned key verifies (and is trusted by the KEY pin).
  const relabelled = await checkpointFor(chainA, { signerKeyId: 'some-other-label' });
  const relabelledResult = await verifyChainCheckpoint(relabelled, { signerPublicKeyJwk: checkpointSigner.publicKeyJwk });
  assert.equal(relabelledResult.ok, true);
  assert.equal(relabelledResult.trusted, true);

  const invalidKey = await verifyChainCheckpoint(cp, {
    signerPublicKeyJwk: { kty: 'EC', crv: 'P-384', x: 'x', y: 'y' } as never,
  });
  assert.equal(invalidKey.ok, false);
  assert.equal(invalidKey.checks.signature, false);
  assert.ok(invalidKey.errors.some((issue) => issue.code === 'checkpoint-signer-key-invalid'));
});

test('tampering with any signed checkpoint field or the signature is rejected', async () => {
  const cp = await checkpointFor(chainA);
  const options = { signerPublicKeyJwk: checkpointSigner.publicKeyJwk };
  const mutations: Array<[string, (value: ChainCheckpoint) => void]> = [
    ['chainId', (value) => { value.chainId = 'chain-other'; }],
    ['seq', (value) => { value.seq = 2; }],
    ['headDigest', (value) => { value.headDigest = 'f'.repeat(64); }],
    ['headReceiptId', (value) => { value.headReceiptId = 'someone-elses-receipt'; }],
    ['issuedAt', (value) => { value.issuedAt = '2026-12-16T10:00:59.000Z'; }],
    ['signer.keyId', (value) => { value.signer.keyId = 'other-signer-label'; }],
    ['signer.name', (value) => { value.signer.name = 'Renamed'; }],
  ];
  for (const [label, mutate] of mutations) {
    const copy = JSON.parse(JSON.stringify(cp)) as ChainCheckpoint;
    mutate(copy);
    const result = await verifyChainCheckpoint(copy, options);
    assert.equal(result.ok, false, `${label} tamper should fail`);
    assert.ok(result.errors.some((issue) => issue.code === 'checkpoint-signature-invalid'), `${label} tamper should be a signature failure`);
    assert.equal(result.trusted, false, label);
  }

  // Flip a byte in the signature value (still decodable, 64 bytes).
  const badSig = JSON.parse(JSON.stringify(cp)) as ChainCheckpoint;
  const bytes = Buffer.from(badSig.signature.value, 'base64url');
  bytes[0] = (bytes[0]! ^ 0x01) & 0xff;
  badSig.signature.value = bytes.toString('base64url');
  const sigResult = await verifyChainCheckpoint(badSig, options);
  assert.equal(sigResult.ok, false);
  assert.equal(sigResult.checks.structure, true);
  assert.deepEqual([...new Set(sigResult.errors.map((issue) => issue.code))], ['checkpoint-signature-invalid']);

  // Malformed envelope (wrong alg / bad encoding) is a structure-level checkpoint error.
  const badAlg = JSON.parse(JSON.stringify(cp)) as ChainCheckpoint;
  (badAlg.signature as { alg: string }).alg = 'ES384';
  const algResult = await verifyChainCheckpoint(badAlg, options);
  assert.equal(algResult.ok, false);
  assert.deepEqual([...new Set(algResult.errors.map((issue) => issue.code))], ['checkpoint-invalid-signature']);
});

test('freshness policy: maxAgeMs rejects old and future-dated checkpoints, no policy means no age limit', async () => {
  const cp = await checkpointFor(chainA, { issuedAt: '2026-12-16T10:00:00.000Z' });
  const options = { signerPublicKeyJwk: checkpointSigner.publicKeyJwk };

  const noPolicy = await verifyChainCheckpoint(cp, { ...options, now: '2030-01-01T00:00:00.000Z' });
  assert.equal(noPolicy.ok, true);
  assert.equal(noPolicy.checks.freshness, true);

  const fresh = await verifyChainCheckpoint(cp, { ...options, now: '2026-12-16T10:00:30.000Z', maxAgeMs: 60_000 });
  assert.equal(fresh.ok, true);
  assert.equal(fresh.checks.freshness, true);

  const expired = await verifyChainCheckpoint(cp, { ...options, now: '2026-12-16T10:02:00.000Z', maxAgeMs: 60_000 });
  assert.equal(expired.ok, false);
  assert.equal(expired.checks.freshness, false);
  assert.equal(expired.checks.signature, true);
  assert.deepEqual([...new Set(expired.errors.map((issue) => issue.code))], ['checkpoint-expired']);

  const future = await verifyChainCheckpoint(cp, { ...options, now: '2026-12-16T09:59:00.000Z', maxAgeMs: 60_000 });
  assert.equal(future.ok, false);
  assert.equal(future.checks.freshness, false);
  assert.deepEqual([...new Set(future.errors.map((issue) => issue.code))], ['checkpoint-not-yet-valid']);

  const badMaxAge = await verifyChainCheckpoint(cp, { ...options, now: '2026-12-16T10:00:30.000Z', maxAgeMs: -1 });
  assert.equal(badMaxAge.ok, false);
  assert.ok(badMaxAge.errors.some((issue) => issue.code === 'checkpoint-invalid-options'));

  const badNow = await verifyChainCheckpoint(cp, { ...options, now: 'not-a-time', maxAgeMs: 60_000 });
  assert.equal(badNow.ok, false);
  assert.ok(badNow.errors.some((issue) => issue.code === 'checkpoint-invalid-options'));
});

test('createChainCheckpoint rejects empty, non-chain, sliced and inconsistent chains', async () => {
  const input = {
    signerKeyId: 'signer',
    privateKeyJwk: checkpointSigner.privateKeyJwk,
    issuedAt: '2026-12-16T10:01:00.000Z',
  };
  await assert.rejects(() => createChainCheckpoint({ ...input, receipts: [] }), /non-empty array/);
  await assert.rejects(() => createChainCheckpoint({ ...input, receipts: 'nope' }), /non-empty array/);
  await assert.rejects(() => createChainCheckpoint({ ...input, receipts: [{ body: { version: 1 } }] }), /no chain link/);
  // Valid chain but a slice (starts at seq 2).
  await assert.rejects(() => createChainCheckpoint({ ...input, receipts: chainA.slice(1) }), /contiguous/);
  // Mixed chainId.
  const mixed = [chainA[0]!, (await buildChain({ chainId: 'other-chain', count: 1 }))[0]!];
  mixed[1]!.body.chain = { ...mixed[1]!.body.chain!, seq: 2, prevReceipt: receiptBodyDigest(chainA[0]!.body) };
  await assert.rejects(() => createChainCheckpoint({ ...input, receipts: mixed }), /different chainId/);
  // Broken prevReceipt link (seq contiguous but digest does not match the previous body).
  const broken = [chainA[0]!, JSON.parse(JSON.stringify(chainA[1]!)) as Receipt];
  broken[1]!.body.chain = { ...broken[1]!.body.chain!, prevReceipt: '0'.repeat(64) };
  await assert.rejects(() => createChainCheckpoint({ ...input, receipts: broken }), /prevReceipt/);
  // seq gap.
  const gap = [chainA[0]!, JSON.parse(JSON.stringify(chainA[2]!)) as Receipt];
  await assert.rejects(() => createChainCheckpoint({ ...input, receipts: gap }), /not contiguous/);
  // Explicit chainId mismatch.
  await assert.rejects(() => createChainCheckpoint({ ...input, receipts: chainA, chainId: 'chain-other' }), /chainId does not match/);
  // Invalid signer / empty signerKeyId.
  await assert.rejects(() => createChainCheckpoint({ ...input, receipts: chainA, signerKeyId: '' }), /signerKeyId/);
  // A receipt without a body is rejected by the first shape check.
  await assert.rejects(() => createChainCheckpoint({ ...input, receipts: [null] }), /not a receipt/);
});

test('verifyChainAgainstCheckpoint verifies the chain and checkpoint, and allows receipts after checkpoint.seq', async () => {
  const cp = await checkpointFor(chainA);
  const options = {
    issuerPublicKeyJwk: issuer.publicKeyJwk,
    issuerKeyId: issuer.keyId,
    signerPublicKeyJwk: checkpointSigner.publicKeyJwk,
    now: '2026-12-16T10:01:30.000Z',
  };
  const result = await verifyChainAgainstCheckpoint(chainA, cp, options);
  assert.deepEqual(result.errors, []);
  assert.equal(result.ok, true);
  assert.equal(result.trusted, true);
  assert.equal(result.chainId, 'chain-a');
  assert.equal(result.checkpointSeq, 3);
  assert.equal(result.receiptsChecked, 3);
  assert.equal(result.chain.ok, true);
  assert.equal(result.checks.chainOk, true);
  assert.equal(result.checks.checkpoint.signature, true);

  // Checkpoint at seq 2 while the chain has 3 receipts: the extra receipt is allowed.
  const earlier = await checkpointFor(chainA.slice(0, 2));
  assert.equal(earlier.seq, 2);
  const withExtra = await verifyChainAgainstCheckpoint(chainA, earlier, options);
  assert.deepEqual(withExtra.errors, []);
  assert.equal(withExtra.ok, true);
  assert.equal(withExtra.trusted, true);
  assert.equal(withExtra.receiptsChecked, 3);
  assert.equal(withExtra.checkpointSeq, 2);

  // The underlying chain verification result is exposed.
  const direct = await verifyReceiptChain(chainA, { issuerPublicKeyJwk: issuer.publicKeyJwk });
  assert.equal(direct.ok, true);
  assert.equal(withExtra.chain.checked, 3);

  // Without the checkpoint signer pin, the whole check fails closed.
  const unpinned = await verifyChainAgainstCheckpoint(chainA, cp, { issuerPublicKeyJwk: issuer.publicKeyJwk });
  assert.equal(unpinned.ok, false);
  assert.equal(unpinned.trusted, false);
  assert.ok(unpinned.errors.some((issue) => issue.code === 'checkpoint-signer-key-missing'));
});

test('a trusted checkpoint detects truncation of the receipt chain (chain-behind-checkpoint)', async () => {
  const cp = await checkpointFor(chainA); // seq 3
  const result = await verifyChainAgainstCheckpoint(chainA.slice(0, 2), cp, {
    issuerPublicKeyJwk: issuer.publicKeyJwk,
    signerPublicKeyJwk: checkpointSigner.publicKeyJwk,
  });
  assert.equal(result.ok, false);
  assert.equal(result.trusted, false);
  assert.equal(result.chain.ok, true, 'the truncated chain still verifies on its own');
  assert.equal(result.receiptsChecked, 2);
  assert.deepEqual([...new Set(result.errors.map((issue) => issue.code))], ['chain-behind-checkpoint']);
});

test('a trusted checkpoint detects forks and rewritten history at checkpoint.seq (checkpoint-fork)', async () => {
  const cpOverB = await checkpointFor(chainB); // chain-a, seq 3, head from chain B
  const result = await verifyChainAgainstCheckpoint(chainA, cpOverB, {
    issuerPublicKeyJwk: issuer.publicKeyJwk,
    signerPublicKeyJwk: checkpointSigner.publicKeyJwk,
  });
  assert.equal(result.ok, false);
  assert.equal(result.trusted, false);
  assert.equal(result.chain.ok, true);
  assert.deepEqual([...new Set(result.errors.map((issue) => issue.code))], ['checkpoint-fork']);
  const fork = result.errors.find((issue) => issue.code === 'checkpoint-fork')!;
  assert.equal(fork.seq, 3);
  assert.equal(fork.path, 'headDigest');

  // Same digests but a wrong recorded headReceiptId is also a fork signal.
  const cp = await checkpointFor(chainA);
  const body: CheckpointBody = {
    checkpointVersion: cp.checkpointVersion,
    chainId: cp.chainId,
    seq: cp.seq,
    headDigest: cp.headDigest,
    headReceiptId: 'not-the-head-receipt-id',
    issuedAt: cp.issuedAt,
    signer: cp.signer,
  };
  const wrongId = await signBody(body);
  const idResult = await verifyChainAgainstCheckpoint(chainA, wrongId, {
    issuerPublicKeyJwk: issuer.publicKeyJwk,
    signerPublicKeyJwk: checkpointSigner.publicKeyJwk,
  });
  assert.equal(idResult.ok, false);
  assert.deepEqual([...new Set(idResult.errors.map((issue) => issue.code))], ['checkpoint-fork']);
  assert.equal(idResult.errors.find((issue) => issue.code === 'checkpoint-fork')?.path, 'headReceiptId');
});

test('a checkpoint for a different chainId is rejected (checkpoint-chain-mismatch) and invalid receipts still fail the chain step', async () => {
  const otherChain = await buildChain({ chainId: 'chain-other', count: 2, label: 'o' });
  const cpOther = await checkpointFor(otherChain);

  const mismatch = await verifyChainAgainstCheckpoint(chainA, cpOther, {
    issuerPublicKeyJwk: issuer.publicKeyJwk,
    signerPublicKeyJwk: checkpointSigner.publicKeyJwk,
  });
  assert.equal(mismatch.ok, false);
  assert.equal(mismatch.trusted, false);
  assert.equal(mismatch.chain.ok, true);
  assert.deepEqual([...new Set(mismatch.errors.map((issue) => issue.code))], ['checkpoint-chain-mismatch']);

  // A tampered receipt fails the chain step (surfaced with its index), and the checkpoint comparison is skipped.
  const cp = await checkpointFor(chainA);
  const tampered = JSON.parse(JSON.stringify(chainA)) as Receipt[];
  tampered[1]!.body.outcome.status = 'failed';
  const tamperedResult = await verifyChainAgainstCheckpoint(tampered, cp, {
    issuerPublicKeyJwk: issuer.publicKeyJwk,
    signerPublicKeyJwk: checkpointSigner.publicKeyJwk,
  });
  assert.equal(tamperedResult.ok, false);
  assert.equal(tamperedResult.trusted, false);
  assert.equal(tamperedResult.chain.ok, false);
  assert.equal(tamperedResult.receiptsChecked, 1);
  assert.ok(tamperedResult.errors.some((issue) => issue.code === 'signature-invalid' && issue.index === 1));

  // Wrong issuer key: chain fails, no checkpoint comparison.
  const wrongIssuer = await verifyChainAgainstCheckpoint(chainA, cp, {
    issuerPublicKeyJwk: other.publicKeyJwk,
    signerPublicKeyJwk: checkpointSigner.publicKeyJwk,
  });
  assert.equal(wrongIssuer.ok, false);
  assert.equal(wrongIssuer.chain.checked, 0);
  assert.ok(wrongIssuer.errors.some((issue) => issue.code === 'signature-invalid' && issue.index === 0));
});

test('verifyChainCheckpoint and verifyChainAgainstCheckpoint never throw on malformed input', async () => {
  const inputs: unknown[] = [
    null, undefined, 42, 'checkpoint', [], {}, { signature: null },
    { checkpointVersion: 2, chainId: 'c', seq: 1, headDigest: '0'.repeat(64), issuedAt: '2026-12-16T10:00:00.000Z', signer: { keyId: 'k' }, signature: { alg: 'ES256', value: 'A'.repeat(86) } },
    { checkpointVersion: 1, chainId: '', seq: 0, headDigest: 'zz', issuedAt: 'yesterday', signer: {}, signature: { alg: 'ES256', value: 'bad' } },
  ];
  for (const input of inputs) {
    const result = await verifyChainCheckpoint(input, { signerPublicKeyJwk: checkpointSigner.publicKeyJwk });
    assert.equal(typeof result.ok, 'boolean');
    if (!result.ok) assert.ok(result.errors.length > 0);
    const result2 = await verifyChainCheckpoint(input, null as never);
    assert.equal(result2.ok, false);
    assert.ok(result2.errors.length > 0);
  }

  const cp = await checkpointFor(chainA);
  for (const receipts of [null, undefined, {}, 'not-an-array', [], [null], [{}]]) {
    const result = await verifyChainAgainstCheckpoint(receipts, cp, {
      issuerPublicKeyJwk: issuer.publicKeyJwk,
      signerPublicKeyJwk: checkpointSigner.publicKeyJwk,
    });
    assert.equal(result.ok, false);
    assert.equal(result.trusted, false);
    assert.ok(result.errors.length > 0);
  }
  for (const cpInput of [null, undefined, {}, 'nope']) {
    const result = await verifyChainAgainstCheckpoint(chainA, cpInput, {
      issuerPublicKeyJwk: issuer.publicKeyJwk,
      signerPublicKeyJwk: checkpointSigner.publicKeyJwk,
    });
    assert.equal(result.ok, false);
    assert.equal(result.trusted, false);
    assert.ok(result.errors.length > 0);
  }
  // Missing options object entirely: never throws, structured errors.
  const noOptions = await verifyChainCheckpoint(cp, undefined as never);
  assert.equal(noOptions.ok, false);
  const noChainOptions = await verifyChainAgainstCheckpoint(chainA, cp, undefined as never);
  assert.equal(noChainOptions.ok, false);
  assert.ok(noChainOptions.errors.length > 0);
});
