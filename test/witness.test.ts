import test from 'node:test';
import assert from 'node:assert/strict';
import {
  WITNESS_SIGNATURE_PREFIX, WITNESS_VERSION, chainMerkleRoot, createWitnessStatement, findWitnessEquivocations, generateKeyPair,
  issueReceipt, merkleConsistencyProof, nextChainLink, receiptMerkleLeaves, signMessage, validateWitnessStatement,
  verifyMessage, verifyWitnessConsistency, verifyWitnessQuorum, verifyWitnessStatement, witnessDigest, witnessSigningMessage,
} from '../src/index.ts';
import type {
  IssueReceiptInput, Receipt, VerifyWitnessOptions, WitnessErrorCode, WitnessStatement,
} from '../src/index.ts';

const issuer = await generateKeyPair();
const witnessA = await generateKeyPair();
const witnessB = await generateKeyPair();
const witnessC = await generateKeyPair();
const otherKey = await generateKeyPair();

const ISSUED_AT = '2026-12-17T12:00:00.000Z';
const NOW = Date.parse('2026-12-17T12:05:00.000Z');
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;
const codes = (result: { errors: { code: WitnessErrorCode }[] }): WitnessErrorCode[] => result.errors.map((issue) => issue.code);

const witnessInfoA = { keyId: 'witness-a', id: 'witness-org-a', name: 'Witness A' };
const witnessInfoB = { keyId: 'witness-b', id: 'witness-org-b' };
const witnessInfoC = { keyId: 'witness-c' };

let receiptCounter = 0;
async function makeChain(length: number, chainId: string, paramsTag = 'main'): Promise<Receipt[]> {
  const receipts: Receipt[] = [];
  let previous: Receipt | null = null;
  for (let i = 1; i <= length; i += 1) {
    receiptCounter += 1;
    const base: IssueReceiptInput = {
      privateKeyJwk: issuer.privateKeyJwk, issuerKeyId: issuer.keyId, issuer: { id: 'host-1', name: 'Host' },
      actor: { type: 'agent', id: 'agent-ada' }, action: { service: 'github', action: 'pr.merge', resource: `acme/web#${receiptCounter}` },
      params: { tag: paramsTag, n: receiptCounter }, decision: { decision: 'auto-approved', risk: 'low', reversibility: 'reversible' },
      outcome: { status: 'succeeded', startedAt: '2026-12-17T11:59:00.000Z', finishedAt: '2026-12-17T11:59:30.000Z' },
      issuedAt: '2026-12-17T11:59:40.000Z', chain: nextChainLink(previous, chainId),
    };
    const receipt = await issueReceipt(base);
    receipts.push(receipt);
    previous = receipt;
  }
  return receipts;
}

const chain = await makeChain(5, 'chain-witness-1');
const chain2 = await makeChain(3, 'chain-witness-1', 'fork');

async function signWith(key: typeof witnessA, receipts: Receipt[], info: { keyId: string; id?: string; name?: string }, issuedAt = ISSUED_AT): Promise<WitnessStatement> {
  return createWitnessStatement({ receipts, privateKeyJwk: key.privateKeyJwk, witness: info, issuedAt });
}
const statementA = await signWith(witnessA, chain, witnessInfoA);
const statementB = await signWith(witnessB, chain, witnessInfoB);
const statementC = await signWith(witnessC, chain, witnessInfoC);
const witnessKeys = { 'witness-a': witnessA.publicKeyJwk, 'witness-b': witnessB.publicKeyJwk, 'witness-c': witnessC.publicKeyJwk };

const singleOptions: VerifyWitnessOptions = { witnessPublicKeyJwk: witnessA.publicKeyJwk, now: NOW };
const quorumOptions = { witnessKeys, threshold: 2, now: NOW };

test('createWitnessStatement signs a chain head: fields, digest, prefix and root over receipt body digests', async () => {
  assert.equal(WITNESS_SIGNATURE_PREFIX, 'omni-receipt-v1:witness:');
  assert.equal(WITNESS_VERSION, 1);
  assert.equal(statementA.witnessVersion, 1);
  assert.equal(statementA.chainId, 'chain-witness-1');
  assert.equal(statementA.treeSize, 5);
  assert.equal(statementA.rootHash, chainMerkleRoot(chain));
  assert.equal(statementA.rootHash, chainMerkleRoot(chain.map((r) => r.body)));
  assert.deepEqual(statementA.witness, { keyId: 'witness-a', id: 'witness-org-a', name: 'Witness A' });
  assert.equal(statementA.issuedAt, ISSUED_AT);
  assert.equal(statementA.signature.alg, 'ES256');
  assert.equal(validateWitnessStatement(statementA).length, 0);
  const digest = witnessDigest(statementA);
  assert.equal(digest, witnessDigest({ ...statementA, signature: undefined } as never));
  assert.equal(witnessSigningMessage(digest), `omni-receipt-v1:witness:${digest}`);
  assert.deepEqual(await verifyMessage(witnessSigningMessage(digest), statementA.signature.value, witnessA.publicKeyJwk), { ok: true });
  assert.equal((await verifyMessage(witnessSigningMessage(digest), statementA.signature.value, witnessB.publicKeyJwk)).ok, false);

  // A statement over a shorter prefix commits to that prefix's root, which is a prefix of the full tree.
  const prefix = await signWith(witnessA, chain.slice(0, 3), witnessInfoA);
  assert.equal(prefix.treeSize, 3);
  assert.equal(prefix.rootHash, chainMerkleRoot(chain.slice(0, 3)));
  assert.notEqual(prefix.rootHash, statementA.rootHash);
  // Optional labels: absent id/name stay absent.
  assert.deepEqual((await signWith(witnessC, chain, witnessInfoC)).witness, { keyId: 'witness-c' });
  // Default issuedAt uses the clock override / current time and is canonical.
  const withNow = await createWitnessStatement({ receipts: chain, privateKeyJwk: witnessA.privateKeyJwk, witness: witnessInfoA, now: '2026-12-17T01:02:03.456+08:00' });
  assert.equal(withNow.issuedAt, '2026-12-16T17:02:03.456Z');
  assert.match(withNow.issuedAt, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
});

test('createWitnessStatement rejects non-contiguous chains, wrong chains and bad inputs', async () => {
  await assert.rejects(() => createWitnessStatement({ receipts: [], privateKeyJwk: witnessA.privateKeyJwk, witness: witnessInfoA }), /non-empty array/);
  await assert.rejects(() => createWitnessStatement({ receipts: [chain[0] as Receipt], privateKeyJwk: witnessA.privateKeyJwk, witness: { keyId: '' } }), /witness.keyId/);
  await assert.rejects(() => createWitnessStatement({ receipts: chain, privateKeyJwk: witnessA.publicKeyJwk as never, witness: witnessInfoA }), /private JWK/);
  await assert.rejects(() => createWitnessStatement({ receipts: [chain[1] as Receipt, chain[2] as Receipt], privateKeyJwk: witnessA.privateKeyJwk, witness: witnessInfoA }), /seq 1|contiguous/);
  await assert.rejects(() => createWitnessStatement({ receipts: [chain[0] as Receipt, chain[2] as Receipt], privateKeyJwk: witnessA.privateKeyJwk, witness: witnessInfoA }), /contiguous/);
  const otherChainReceipt = await makeChain(1, 'chain-other');
  await assert.rejects(() => createWitnessStatement({ receipts: [...chain.slice(0, 2), ...otherChainReceipt], privateKeyJwk: witnessA.privateKeyJwk, witness: witnessInfoA }), /chain/);
  // A receipt with no chain link cannot be witnessed as a chain.
  const chainedless = await issueReceipt({
    privateKeyJwk: issuer.privateKeyJwk, issuerKeyId: issuer.keyId, actor: { type: 'agent', id: 'agent-ada' },
    action: { service: 'demo', action: 'demo.run', resource: 'r' }, params: {},
    decision: { decision: 'auto-approved', risk: 'low', reversibility: 'reversible' },
    outcome: { status: 'succeeded', startedAt: '2026-12-17T11:59:00.000Z', finishedAt: '2026-12-17T11:59:30.000Z' },
    issuedAt: '2026-12-17T11:59:40.000Z',
  });
  await assert.rejects(() => createWitnessStatement({ receipts: [chainedless], privateKeyJwk: witnessA.privateKeyJwk, witness: witnessInfoA }), /no chain link/);
  // Broken prevReceipt link: re-sign the body with a mutated chain link by swapping bodies is not possible without the key,
  // so build a receipt whose chain link is replaced before witnessing (the witness checks links, not signatures).
  const broken = clone(chain.slice(0, 2));
  (broken[1] as Receipt).body.chain!.prevReceipt = '00'.repeat(32);
  await assert.rejects(() => createWitnessStatement({ receipts: broken, privateKeyJwk: witnessA.privateKeyJwk, witness: witnessInfoA }), /prevReceipt/);
});

test('verifyWitnessStatement: valid, pinned key, expected fields and all tamper cases', async () => {
  const result = await verifyWitnessStatement(statementA, singleOptions);
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  assert.deepEqual(result.checks, { structure: true, signature: true, freshness: true });
  assert.equal(result.digest, witnessDigest(statementA));

  const expectations: VerifyWitnessOptions = {
    witnessPublicKeyJwk: witnessA.publicKeyJwk, expectedKeyId: 'witness-a', expectedChainId: 'chain-witness-1',
    expectedTreeSize: 5, expectedRootHash: chainMerkleRoot(chain), maxAgeMs: 10 * 60 * 1000, now: NOW,
  };
  const expectedOk = await verifyWitnessStatement(statementA, expectations);
  assert.equal(expectedOk.ok, true, JSON.stringify(expectedOk.errors));
  assert.deepEqual(expectedOk.checks, { structure: true, signature: true, keyId: true, chainId: true, treeSize: true, rootHash: true, freshness: true });

  // Each expectation can fail independently.
  for (const [override, code] of [
    [{ expectedKeyId: 'witness-b' }, 'witness-key-id-mismatch'],
    [{ expectedChainId: 'chain-other' }, 'witness-chain-id-mismatch'],
    [{ expectedTreeSize: 4 }, 'witness-tree-size-mismatch'],
    [{ expectedRootHash: '11'.repeat(32) }, 'witness-root-mismatch'],
    [{ maxAgeMs: 4 * 60 * 1000 }, 'witness-stale'],
    [{ now: '2026-12-17T11:59:59.000Z' }, 'witness-issued-in-future'],
  ] as const) {
    const bad = await verifyWitnessStatement(statementA, { ...expectations, ...override });
    assert.equal(bad.ok, false);
    assert.ok(codes(bad).includes(code), `expected ${code}, got ${codes(bad).join(',')}`);
  }
  // Age boundary: exactly maxAgeMs old is accepted, one ms older is stale.
  assert.equal((await verifyWitnessStatement(statementA, { witnessPublicKeyJwk: witnessA.publicKeyJwk, now: NOW, maxAgeMs: 300000 })).ok, true);
  assert.equal((await verifyWitnessStatement(statementA, { witnessPublicKeyJwk: witnessA.publicKeyJwk, now: NOW + 1, maxAgeMs: 300000 })).ok, false);

  // Tampering with signed fields or the signature breaks verification with the pinned key.
  const tamperings: Array<[string, (copy: Record<string, any>) => void]> = [
    ['chainId', (c) => { c.chainId = 'chain-other'; }],
    ['treeSize', (c) => { c.treeSize = 4; }],
    ['rootHash', (c) => { c.rootHash = 'ff'.repeat(32); }],
    ['issuedAt', (c) => { c.issuedAt = '2026-12-17T12:00:01.000Z'; }],
    ['witness.keyId', (c) => { c.witness.keyId = 'witness-b'; }],
    ['witness.id', (c) => { c.witness.id = 'someone-else'; }],
    ['witness.name', (c) => { c.witness.name = 'Mallory'; }],
    ['extra member', (c) => { c.extra = 'unsigned'; }],
    ['signature', (c) => { c.signature.value = statementB.signature.value; }],
    ['witnessVersion', (c) => { c.witnessVersion = 2; }],
  ];
  for (const [label, mutate] of tamperings) {
    const copy = clone(statementA) as unknown as Record<string, any>;
    mutate(copy);
    const bad = await verifyWitnessStatement(copy, singleOptions);
    assert.equal(bad.ok, false, `${label} must not verify`);
    // Signing the tampered body with the witness key makes it valid again: the signature covers every member.
    if (label !== 'signature' && label !== 'witnessVersion') {
      const reSigned = { ...copy } as Record<string, any>;
      delete reSigned.signature;
      const value = await signMessage(witnessSigningMessage(witnessDigest(reSigned as never)), witnessA.privateKeyJwk);
      const resignedStatement = { ...reSigned, signature: { alg: 'ES256', value } } as unknown as WitnessStatement;
      assert.equal((await verifyWitnessStatement(resignedStatement, { witnessPublicKeyJwk: witnessA.publicKeyJwk, now: NOW })).ok, true, `${label}: re-signed statement verifies`);
    }
  }
  // Wrong pinned key, private key in the public position, missing pin and bad options.
  assert.ok(codes(await verifyWitnessStatement(statementA, { witnessPublicKeyJwk: witnessB.publicKeyJwk, now: NOW })).includes('witness-signature-invalid'));
  assert.ok(codes(await verifyWitnessStatement(statementA, { witnessPublicKeyJwk: witnessA.privateKeyJwk as never, now: NOW })).includes('witness-key-invalid'));
  assert.ok(codes(await verifyWitnessStatement(statementA, { now: NOW } as never)).includes('witness-key-missing'));
  assert.ok(codes(await verifyWitnessStatement(statementA, { witnessPublicKeyJwk: witnessA.publicKeyJwk, now: 'not a time' })).includes('witness-invalid-options'));
  assert.ok(codes(await verifyWitnessStatement(statementA, { witnessPublicKeyJwk: witnessA.publicKeyJwk, now: NOW, maxAgeMs: -1 })).includes('witness-invalid-options'));
  assert.equal((await verifyWitnessStatement(statementA, null as never)).ok, false);

  // Unknown option names are rejected (fail closed), so a typo cannot silently disable a check.
  for (const [typo, value] of [
    ['expectedRoot', chainMerkleRoot(chain)], ['expectedTree', 5], ['maxAge', 600000], ['expectedKey', 'witness-a'],
  ] as const) {
    const typoResult = await verifyWitnessStatement(statementA, { ...singleOptions, [typo]: value } as never);
    assert.equal(typoResult.ok, false, `unknown option ${typo} must be rejected`);
    assert.ok(codes(typoResult).includes('witness-invalid-options'), `expected witness-invalid-options for ${typo}`);
    assert.ok(typoResult.errors.some((issue) => issue.path === typo), `path names the unknown option ${typo}`);
    assert.deepEqual(typoResult.checks, { structure: false, signature: false, freshness: false });
  }
  // Documented options are still accepted.
  assert.equal((await verifyWitnessStatement(statementA, expectations)).ok, true);
});

test('verifyWitnessStatement never throws for malformed statements', async () => {
  const good = statementA;
  const malformed: unknown[] = [
    null, undefined, 42, 'statement', [], {},
    { ...good, witnessVersion: 2 },
    { ...good, chainId: '' },
    { ...good, treeSize: 0 },
    { ...good, treeSize: '5' },
    { ...good, treeSize: 1.5 },
    { ...good, rootHash: 'xyz' },
    { ...good, rootHash: 'AB'.repeat(32) },
    { ...good, issuedAt: '2026-12-17 12:00:00' },
    { ...good, witness: null },
    { ...good, witness: { keyId: '' } },
    { ...good, witness: { keyId: 'witness-a', id: 5 } },
    { ...good, signature: null },
    { ...good, signature: { alg: 'ES256', value: 'short' } },
    { ...good, signature: { alg: 'RS256', value: good.signature.value } },
    { ...good, extra: true },
  ];
  for (const bad of malformed) {
    const result = await verifyWitnessStatement(bad, singleOptions);
    assert.equal(result.ok, false, JSON.stringify(bad));
    assert.ok(result.errors.length > 0);
    assert.equal(result.checks.signature, false);
  }
  // Extra members are covered by the signature: adding one after signing breaks the signature,
  // while a statement the witness actually signed with an extra member still verifies (all members are signed).
  const extraValue = await signMessage(witnessSigningMessage(witnessDigest({ ...statementA, extra: 'signed' } as never)), witnessA.privateKeyJwk);
  const extraSigned = { ...statementA, extra: 'signed', signature: { alg: 'ES256', value: extraValue } };
  assert.equal((await verifyWitnessStatement(extraSigned, singleOptions)).ok, true);
  assert.equal((await verifyWitnessStatement({ ...statementA, extra: 'added-later' }, singleOptions)).ok, false);
});

test('verifyWitnessQuorum requires threshold distinct witnesses on the same head', async () => {
  const two = await verifyWitnessQuorum([statementA, statementB], quorumOptions);
  assert.equal(two.ok, true, JSON.stringify(two.errors));
  assert.equal(two.count, 2);
  assert.equal(two.threshold, 2);
  assert.deepEqual(two.witnessKeyIds, ['witness-a', 'witness-b']);
  assert.deepEqual(two.witnessIds, ['witness-org-a', 'witness-org-b']);
  assert.equal(two.chainId, 'chain-witness-1');
  assert.equal(two.treeSize, 5);
  assert.equal(two.rootHash, chainMerkleRoot(chain));
  assert.deepEqual(two.checks, { statements: true, signatures: true, distinct: true, head: true, threshold: true });

  assert.equal((await verifyWitnessQuorum([statementA, statementB, statementC], { ...quorumOptions, threshold: 3 })).ok, true);
  assert.equal((await verifyWitnessQuorum([statementA, statementB, statementC], { ...quorumOptions, threshold: 4 })).ok, false);
  const notMet = await verifyWitnessQuorum([statementA, statementB, statementC], { ...quorumOptions, threshold: 4 });
  assert.ok(codes(notMet).includes('witness-quorum-threshold-not-met'));
  assert.equal(notMet.checks.threshold, false);

  // Expected head fields must match; a wrong expectation fails.
  assert.equal((await verifyWitnessQuorum([statementA, statementB], {
    ...quorumOptions, expectedChainId: 'chain-witness-1', expectedTreeSize: 5, expectedRootHash: chainMerkleRoot(chain),
  })).ok, true);
  const wrongHead = await verifyWitnessQuorum([statementA, statementB], { ...quorumOptions, expectedRootHash: 'aa'.repeat(32) });
  assert.equal(wrongHead.ok, false);
  assert.ok(codes(wrongHead).includes('witness-root-mismatch'));
  assert.equal(wrongHead.count, 0);

  // Witnesses disagreeing on the head cannot form a quorum.
  const forked = await signWith(witnessC, chain2, witnessInfoC);
  const split = await verifyWitnessQuorum([statementA, statementB, forked], { ...quorumOptions, threshold: 2 });
  assert.equal(split.ok, false);
  assert.ok(codes(split).some((code) => code === 'witness-root-mismatch' || code === 'witness-tree-size-mismatch'));
  // Same-size conflicting roots: witness C signs a fork of the same length.
  const fork5 = await makeChain(5, 'chain-witness-1', 'fork5');
  const forked5 = await signWith(witnessC, fork5, witnessInfoC);
  const split5 = await verifyWitnessQuorum([statementA, statementB, forked5], quorumOptions);
  assert.equal(split5.ok, false);
  assert.ok(codes(split5).includes('witness-root-mismatch'));
});

test('verifyWitnessQuorum rejects duplicate signers, unknown keys, invalid statements and bad options', async () => {
  // Same statement twice: counted once, duplicate error, quorum fails.
  const duplicate = await verifyWitnessQuorum([statementA, statementA, statementB], { ...quorumOptions, threshold: 2 });
  assert.equal(duplicate.ok, false);
  assert.ok(codes(duplicate).includes('witness-quorum-duplicate-signer'));
  assert.equal(duplicate.count, 2, 'the duplicate is not counted twice');
  // Same witness keyId with different witness labels is still the same signer.
  const relabeled = await signWith(witnessA, chain, { keyId: 'witness-a', id: 'another-org' });
  const dupKey = await verifyWitnessQuorum([statementA, relabeled, statementB], { ...quorumOptions, threshold: 2 });
  assert.equal(dupKey.ok, false);
  assert.ok(codes(dupKey).includes('witness-quorum-duplicate-signer'));
  // Two different keys claiming the same witness.id are one witness, not two.
  const sameOrg = await signWith(otherKey, chain, { keyId: 'witness-a-2', id: 'witness-org-a' });
  const dupId = await verifyWitnessQuorum([statementA, sameOrg], {
    witnessKeys: { ...witnessKeys, 'witness-a-2': otherKey.publicKeyJwk }, threshold: 2, now: NOW,
  });
  assert.equal(dupId.ok, false);
  assert.ok(codes(dupId).includes('witness-quorum-duplicate-signer'));
  // Unpinned key: cannot be counted.
  const unpinned = await verifyWitnessQuorum([statementA, await signWith(otherKey, chain, { keyId: 'witness-x' })], quorumOptions);
  assert.equal(unpinned.ok, false);
  assert.ok(codes(unpinned).includes('witness-key-missing'));
  // Invalid statement mixed into an otherwise sufficient quorum fails closed.
  const tampered = clone(statementC);
  tampered.rootHash = 'ab'.repeat(32);
  const withTampered = await verifyWitnessQuorum([statementA, statementB, tampered], quorumOptions);
  assert.equal(withTampered.ok, false);
  assert.ok(codes(withTampered).includes('witness-signature-invalid'));
  // Stale statements do not count.
  const stale = await verifyWitnessQuorum([statementA, statementB], { ...quorumOptions, maxAgeMs: 60_000, now: NOW + 10 * 60 * 1000 });
  assert.equal(stale.ok, false);
  assert.ok(codes(stale).includes('witness-stale'));
  // Malformed statements array / options never throw.
  assert.equal((await verifyWitnessQuorum(null as never, quorumOptions)).ok, false);
  assert.equal((await verifyWitnessQuorum([statementA], { ...quorumOptions, threshold: 0 })).ok, false);
  assert.equal((await verifyWitnessQuorum([statementA], { ...quorumOptions, witnessKeys: null as never })).ok, false);
  assert.equal((await verifyWitnessQuorum([statementA], { ...quorumOptions, expectedTreeSize: 0 })).ok, false);
  assert.equal((await verifyWitnessQuorum([statementA], null as never)).ok, false);
  assert.equal((await verifyWitnessQuorum([statementA], { witnessKeys, threshold: 1, now: 'garbage' })).ok, false);
  assert.equal((await verifyWitnessQuorum([statementA], { witnessKeys, threshold: 1, now: NOW, maxAgeMs: -5 })).ok, false);
  // A single witness at threshold 1 with a fresh valid statement is a (weak) quorum — documented as only as strong as the pin.
  const one = await verifyWitnessQuorum([statementC], { witnessKeys, threshold: 1, now: NOW });
  assert.equal(one.ok, true);
  assert.equal(one.count, 1);
  // Unknown option names are rejected (fail closed); a typo cannot silently disable the expected-head checks.
  for (const typo of ['expectedRoot', 'expectedTree', 'started', 'maxAge', 'keys']) {
    const typoResult = await verifyWitnessQuorum([statementA, statementB], { ...quorumOptions, [typo]: 'x' } as never);
    assert.equal(typoResult.ok, false, `unknown option ${typo}`);
    assert.ok(codes(typoResult).includes('witness-quorum-invalid-options'), `expected witness-quorum-invalid-options for ${typo}`);
    assert.ok(typoResult.errors.some((issue) => issue.path === typo));
    assert.equal(typoResult.count, 0);
  }
  // A typo must not turn a wrong head into success: the real expected names still enforce it.
  assert.equal((await verifyWitnessQuorum([statementA, statementB], { ...quorumOptions, expectedRootHash: 'aa'.repeat(32) })).ok, false);
});

test('witness quorum counts distinct signers by pinned key material, not just by keyId/witness.id labels', async () => {
  // The same witness key signs under a second keyId label with its own witness id.
  const alias = await createWitnessStatement({
    receipts: chain, privateKeyJwk: witnessA.privateKeyJwk, witness: { keyId: 'witness-a-alias', id: 'witness-org-alias' }, issuedAt: ISSUED_AT,
  });
  const aliasKeys = { ...witnessKeys, 'witness-a-alias': witnessA.publicKeyJwk };
  // Each statement is individually valid under its own pinned keyId.
  assert.equal((await verifyWitnessStatement(alias, { witnessPublicKeyJwk: witnessA.publicKeyJwk, expectedKeyId: 'witness-a-alias', now: NOW })).ok, true);
  assert.equal((await verifyWitnessStatement(statementA, { witnessPublicKeyJwk: witnessA.publicKeyJwk, expectedKeyId: 'witness-a', now: NOW })).ok, true);

  // Same key material under two labels is ONE signer: count 1, duplicate error, threshold 2 not met.
  const onlySameKey = await verifyWitnessQuorum([statementA, alias], { witnessKeys: aliasKeys, threshold: 2, now: NOW });
  assert.equal(onlySameKey.ok, false);
  assert.equal(onlySameKey.count, 1);
  assert.equal(onlySameKey.checks.distinct, false);
  assert.equal(onlySameKey.checks.threshold, false);
  assert.ok(codes(onlySameKey).includes('witness-quorum-duplicate-signer'));
  assert.ok(codes(onlySameKey).includes('witness-quorum-threshold-not-met'));
  assert.deepEqual(onlySameKey.witnessKeyIds, ['witness-a']);

  // With a genuinely distinct second key the threshold is met (count 2) but the duplicate alias still fails the quorum.
  const withB = await verifyWitnessQuorum([statementA, alias, statementB], { witnessKeys: aliasKeys, threshold: 2, now: NOW });
  assert.equal(withB.ok, false);
  assert.equal(withB.count, 2);
  assert.ok(codes(withB).includes('witness-quorum-duplicate-signer'));
  assert.deepEqual(withB.witnessKeyIds, ['witness-a', 'witness-b']);

  // Distinct key material under distinct labels is still a valid 2-of-2 quorum.
  const distinct = await verifyWitnessQuorum([statementA, statementB], { witnessKeys, threshold: 2, now: NOW });
  assert.equal(distinct.ok, true, JSON.stringify(distinct.errors));
  assert.equal(distinct.count, 2);
});

test('findWitnessEquivocations detects the same keyId signing different roots for the same chainId+treeSize', async () => {
  const fork5 = await makeChain(5, 'chain-witness-1', 'fork-equivo');
  assert.notEqual(chainMerkleRoot(fork5), chainMerkleRoot(chain));
  const equivocatingB = await signWith(witnessB, fork5, witnessInfoB);
  assert.equal((await verifyWitnessStatement(equivocatingB, { witnessPublicKeyJwk: witnessB.publicKeyJwk, now: NOW })).ok, true);
  const statements = [statementA, statementB, statementC, equivocatingB];
  const found = findWitnessEquivocations(statements);
  assert.equal(found.length, 1);
  assert.equal(found[0]!.witnessKeyId, 'witness-b');
  assert.equal(found[0]!.chainId, 'chain-witness-1');
  assert.equal(found[0]!.treeSize, 5);
  assert.deepEqual(found[0]!.rootHashes, [statementB.rootHash, equivocatingB.rootHash].sort());
  assert.deepEqual(found[0]!.statementIndexes, [1, 3]);
  assert.deepEqual(found[0]!.witnessIds, ['witness-org-b']);

  // A witness signing different tree sizes or different chainIds is NOT equivocation.
  const prefix = await signWith(witnessA, chain.slice(0, 3), witnessInfoA);
  const otherChainReceipts = await makeChain(5, 'chain-witness-2', 'other');
  const otherChain = await signWith(witnessA, otherChainReceipts, witnessInfoA);
  assert.deepEqual(findWitnessEquivocations([statementA, prefix, otherChain]), []);
  // Same root at the same head from the same witness twice is not equivocation.
  assert.deepEqual(findWitnessEquivocations([statementA, clone(statementA)]), []);
  // Malformed entries and non-arrays are ignored.
  assert.deepEqual(findWitnessEquivocations(null), []);
  assert.deepEqual(findWitnessEquivocations({ statements: [statementA] }), []);
  assert.deepEqual(findWitnessEquivocations([null, 42, {}, { ...statementA, rootHash: 'not-hex' }, statementA]), []);
  // The function does NOT verify signatures: an unsigned/forged claim under a pinned keyId is reported,
  // which is why the docs require verifying the listed statements before treating this as evidence.
  const forged = { ...clone(statementB), rootHash: 'cc'.repeat(32), signature: { alg: 'ES256', value: 'A'.repeat(86) } };
  const forgedFound = findWitnessEquivocations([statementB, forged]);
  assert.equal(forgedFound.length, 1);
  assert.equal((await verifyWitnessStatement(forged, { witnessPublicKeyJwk: witnessB.publicKeyJwk, now: NOW })).ok, false);
});

test('verifyWitnessConsistency links an older statement to a newer one with a Merkle consistency proof', async () => {
  const oldSize = 3;
  const oldReceipts = chain.slice(0, oldSize);
  const older = await signWith(witnessA, oldReceipts, witnessInfoA);
  const newer = await signWith(witnessB, chain, witnessInfoB);
  const leaves = receiptMerkleLeaves(chain);
  const proof = merkleConsistencyProof(leaves, oldSize);
  assert.equal(proof.oldRoot, older.rootHash);
  assert.equal(proof.newRoot, newer.rootHash);

  // Signatures verify independently; consistency is a separate check.
  assert.equal((await verifyWitnessStatement(older, { witnessPublicKeyJwk: witnessA.publicKeyJwk, now: NOW })).ok, true);
  assert.equal((await verifyWitnessStatement(newer, { witnessPublicKeyJwk: witnessB.publicKeyJwk, now: NOW })).ok, true);

  const ok = verifyWitnessConsistency(older, newer, proof);
  assert.equal(ok.ok, true, JSON.stringify(ok.errors));
  assert.deepEqual({ chainId: ok.chainId, oldSize: ok.oldSize, newSize: ok.newSize }, { chainId: 'chain-witness-1', oldSize: 3, newSize: 5 });

  // Without a proof, a larger treeSize cannot be checked: fail closed.
  const missing = verifyWitnessConsistency(older, newer);
  assert.equal(missing.ok, false);
  assert.ok(codes(missing).includes('witness-consistency-proof-missing'));
  // Same size and same root needs no proof; same size with a different root is a fork.
  assert.equal(verifyWitnessConsistency(older, older).ok, true);
  const forkSameSize = await makeChain(3, 'chain-witness-1', 'fork-size3');
  const forked = await signWith(witnessB, forkSameSize, witnessInfoB);
  const forkResult = verifyWitnessConsistency(older, forked);
  assert.equal(forkResult.ok, false);
  assert.ok(codes(forkResult).includes('witness-consistency-invalid'));
  // Same-size statements with a supplied proof must supply an empty proof for equal roots.
  assert.equal(verifyWitnessConsistency(older, older, { oldSize: 3, newSize: 3, oldRoot: older.rootHash, newRoot: older.rootHash, proof: [] }).ok, true);

  // Proof mismatches and tampering.
  assert.ok(codes(verifyWitnessConsistency(older, newer, { ...proof, oldRoot: '00'.repeat(32) })).includes('witness-consistency-proof-mismatch'));
  assert.ok(codes(verifyWitnessConsistency(older, newer, { ...proof, newSize: 6 })).includes('witness-consistency-proof-mismatch'));
  const tamperedProof = [...proof.proof];
  const first = Buffer.from(tamperedProof[0] as string, 'hex');
  first[0] = (first[0] as number) ^ 0x01;
  tamperedProof[0] = first.toString('hex');
  const tampered = verifyWitnessConsistency(older, newer, { ...proof, proof: tamperedProof });
  assert.equal(tampered.ok, false);
  assert.ok(codes(tampered).includes('witness-consistency-invalid'));
  // A consistency proof for a different chain does not link these statements.
  const otherChain = await makeChain(5, 'chain-witness-1', 'proof-other');
  const wrongProof = merkleConsistencyProof(receiptMerkleLeaves(otherChain), oldSize);
  // The roots differ, so it is rejected as a proof mismatch (or as invalid if only the hash list is tampered).
  assert.equal(verifyWitnessConsistency(older, newer, wrongProof).ok, false);

  // Chain mismatch and size order.
  const otherChainOlder = await signWith(witnessA, await makeChain(3, 'chain-witness-2'), witnessInfoA);
  const chainMismatch = verifyWitnessConsistency(otherChainOlder, newer, proof);
  assert.ok(codes(chainMismatch).includes('witness-consistency-chain-mismatch'));
  const order = verifyWitnessConsistency(newer, older, proof);
  assert.ok(codes(order).includes('witness-consistency-size-order'));

  // Malformed inputs never throw.
  for (const bad of [null, {}, { ...older, treeSize: 0 }, { ...newer, rootHash: 'bad' }]) {
    const result = verifyWitnessConsistency(bad, newer, proof);
    assert.equal(result.ok, false);
  }
  for (const badProof of [42, 'proof', { oldSize: 3, newSize: 5, oldRoot: older.rootHash, newRoot: newer.rootHash, proof: 'nope' }, { oldSize: 3 }]) {
    assert.equal(verifyWitnessConsistency(older, newer, badProof as never).ok, false);
  }
});
