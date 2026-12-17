/**
 * Merkle tree tests. The expectations are computed with an INDEPENDENT
 * implementation in this file on top of node:crypto (createHash('sha256')),
 * written directly from the RFC 6962 definitions (MTH, PATH, PROOF), plus a
 * few hard-coded roots obtained from that independent implementation. The
 * library modules themselves use only browser-safe SHA-256 from src/hash.ts.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  MERKLE_EMPTY_ROOT, chainMerkleRoot, generateKeyPair, issueReceipt, merkleConsistencyProof, merkleInclusionProof,
  merkleRoot, nextChainLink, receiptBodyDigest, receiptMerkleLeaves, verifyMerkleConsistency, verifyMerkleInclusion,
} from '../src/index.ts';
import type { IssueReceiptInput, Receipt } from '../src/index.ts';

// ---------------------------------------------------------------------------
// Independent RFC 6962 implementation (node:crypto, Buffer, no library helpers)
// ---------------------------------------------------------------------------
const sha = (...parts: Buffer[]): Buffer => createHash('sha256').update(Buffer.concat(parts)).digest();
const hashLeaf = (data: Buffer): Buffer => sha(Buffer.from([0x00]), data);
const hashNode = (left: Buffer, right: Buffer): Buffer => sha(Buffer.from([0x01]), left, right);
const lp2 = (n: number): number => {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
};
function refMth(leaves: Buffer[]): Buffer {
  const n = leaves.length;
  if (n === 0) return sha();
  if (n === 1) return hashLeaf(leaves[0] as Buffer);
  const k = lp2(n);
  return hashNode(refMth(leaves.slice(0, k)), refMth(leaves.slice(k)));
}
function refInclusion(leaves: Buffer[], index: number): Buffer[] {
  const n = leaves.length;
  if (n <= 1) return [];
  const k = lp2(n);
  if (index < k) return [...refInclusion(leaves.slice(0, k), index), refMth(leaves.slice(k))];
  return [...refInclusion(leaves.slice(k), index - k), refMth(leaves.slice(0, k))];
}
/** Independent inclusion verifier: recursive formulation of the RFC 6962 PATH check. */
function verifyInclusionRef(leaf: Buffer, index: number, treeSize: number, path: Buffer[], root: Buffer): boolean {
  const walk = (m: number, n: number, i: number): { hash: Buffer; next: number } | null => {
    if (n === 1) return { hash: hashLeaf(leaf), next: i };
    const k = lp2(n);
    if (m < k) {
      const left = walk(m, k, i);
      if (!left) return null;
      const sibling = path[left.next];
      if (sibling === undefined) return null;
      return { hash: hashNode(left.hash, sibling), next: left.next + 1 };
    }
    const right = walk(m - k, n - k, i);
    if (!right) return null;
    const sibling = path[right.next];
    if (sibling === undefined) return null;
    return { hash: hashNode(sibling, right.hash), next: right.next + 1 };
  };
  const result = walk(index, treeSize, 0);
  return result !== null && result.next === path.length && result.hash.equals(root);
}
function refConsistency(leaves: Buffer[], oldSize: number): Buffer[] {
  const out: Buffer[] = [];
  const sub = (m: number, start: number, end: number, b: boolean): void => {
    const n = end - start;
    if (m === n) {
      if (!b) out.push(refMth(leaves.slice(start, end)));
      return;
    }
    const k = lp2(n);
    if (m <= k) {
      sub(m, start, start + k, b);
      out.push(refMth(leaves.slice(start + k, end)));
    } else {
      out.push(refMth(leaves.slice(start, start + k)));
      sub(m - k, start + k, end, false);
    }
  };
  sub(oldSize, 0, leaves.length, true);
  return out;
}
/** Independent consistency verifier: checks that a proof extends oldRoot to newRoot. */
function verifyConsistencyRef(oldSize: number, newSize: number, oldRoot: Buffer, newRoot: Buffer, proof: Buffer[]): boolean {
  if (oldSize < 0 || newSize < oldSize) return false;
  if (oldSize === 0) return proof.length === 0 && oldRoot.equals(sha());
  if (oldSize === newSize) return proof.length === 0 && oldRoot.equals(newRoot);
  // Recursive SUBPROOF verifier, derived from the RFC 6962 definition:
  // it returns the computed new root and old prefix root for a segment.
  let offset = 0;
  const sub = (m: number, n: number, b: boolean, knownOld: Buffer | undefined): { oldRoot: Buffer; newRoot: Buffer } | null => {
    if (m === n) {
      if (b) return knownOld === undefined ? null : { oldRoot: knownOld, newRoot: knownOld };
      if (offset >= proof.length) return null;
      const value = proof[offset++] as Buffer;
      if (knownOld !== undefined && !value.equals(knownOld)) return null;
      return { oldRoot: value, newRoot: value };
    }
    const k = lp2(n);
    if (m <= k) {
      const left = sub(m, k, b, knownOld);
      if (!left) return null;
      if (offset >= proof.length) return null;
      const sibling = proof[offset++] as Buffer;
      return { oldRoot: left.oldRoot, newRoot: hashNode(left.newRoot, sibling) };
    }
    if (offset >= proof.length) return null;
    const leftHash = proof[offset++] as Buffer;
    const right = sub(m - k, n - k, false, undefined);
    if (!right) return null;
    const oldSub = hashNode(leftHash, right.oldRoot);
    if (knownOld !== undefined && !oldSub.equals(knownOld)) return null;
    return { oldRoot: oldSub, newRoot: hashNode(leftHash, right.newRoot) };
  };
  const result = sub(oldSize, newSize, true, oldRoot);
  return result !== null && offset === proof.length && result.newRoot.equals(newRoot);
}

const hex = (b: Buffer): string => b.toString('hex');
const buf = (h: string): Buffer => Buffer.from(h, 'hex');
const leavesFor = (n: number): Buffer[] => Array.from({ length: n }, (_, i) => createHash('sha256').update(`leaf-${i}`).digest());
const bigLeaves = (n: number): Uint8Array[] => leavesFor(n).map((b) => new Uint8Array(b));

test('known roots match an independent computation (including the empty tree and a 5-leaf tree)', () => {
  const leaves = ['alpha', 'beta', 'gamma', 'delta', 'epsilon'].map((s) => new Uint8Array(Buffer.from(s)));
  assert.equal(MERKLE_EMPTY_ROOT, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(merkleRoot([]), MERKLE_EMPTY_ROOT);
  assert.equal(merkleRoot([]), hex(sha()));
  const expected = [
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    '2a158d8afd48e3f88cb4195dfdb2a9e4817d95fa57fd34440d93f9aae5c4f82b',
    '983cb57c04cddd52634edab38a7bef85708a974f114bbd9aa9ec5d4ce6656b4b',
    '385da30f3917282c8939dff851957e519ab1846b1351a14c0adb3b11632742aa',
    '42fc54eeb6352f90cc81fdd5791292cca3974a168208b395b06a76240b24884d',
    '4fadaf65230be6227c00da655ea088f1038a3b3443350b3e6cf7062f2e03963a',
  ] as const;
  for (let n = 0; n <= 5; n += 1) {
    assert.equal(merkleRoot(leaves.slice(0, n)), expected[n], `root of ${n} leaves`);
    assert.equal(merkleRoot(leaves.slice(0, n)), hex(refMth(leaves.slice(0, n).map((l) => Buffer.from(l)))), `independent root of ${n} leaves`);
  }
  // The same leaf data as 64-hex SHA-256 digests produces the same root as raw 32-byte leaves.
  const digests = leavesFor(7);
  assert.equal(merkleRoot(digests.map(hex)), merkleRoot(bigLeaves(7)));
  assert.equal(merkleRoot(digests.map(hex)), hex(refMth(digests)));
});

test('merkleRoot agrees with the independent implementation for tree sizes 0..33 and is order-sensitive', () => {
  for (let n = 0; n <= 33; n += 1) {
    const leaves = leavesFor(n);
    assert.equal(merkleRoot(leaves.map((b) => new Uint8Array(b))), hex(refMth(leaves)), `n=${n}`);
    assert.equal(merkleRoot(leaves.map(hex)), hex(refMth(leaves)), `n=${n} (hex leaves)`);
  }
  const leaves = leavesFor(5);
  const swapped = [leaves[1] as Buffer, leaves[0] as Buffer, ...leaves.slice(2)];
  assert.notEqual(hex(refMth(leaves)), hex(refMth(swapped)));
  assert.notEqual(merkleRoot(leaves), merkleRoot(swapped));
  // Domain separation: a leaf hash is not the SHA-256 of the bare bytes, and a node
  // prefix differs from the leaf prefix.
  assert.notEqual(hex(hashLeaf(leaves[0] as Buffer)), hex(sha(leaves[0] as Buffer)));
  assert.notEqual(merkleRoot([leaves[0] as Buffer]), hex(sha(leaves[0] as Buffer)));
  assert.throws(() => merkleRoot(['not-a-digest']), /64 lowercase hex/);
  assert.throws(() => merkleRoot('nope' as unknown as Uint8Array[]), /array/);
  assert.throws(() => merkleRoot([123 as unknown as Uint8Array]), /Uint8Array/);
});

test('inclusion proofs verify for every leaf of every tree size 1..20, with an independent verifier', () => {
  for (let n = 1; n <= 20; n += 1) {
    const leaves = leavesFor(n);
    const root = refMth(leaves);
    for (let index = 0; index < n; index += 1) {
      const proof = merkleInclusionProof(leaves.map((b) => new Uint8Array(b)), index);
      assert.equal(proof.leafIndex, index);
      assert.equal(proof.treeSize, n);
      assert.equal(proof.rootHash, hex(root));
      assert.deepEqual(proof.auditPath, refInclusion(leaves, index).map(hex), `audit path n=${n} index=${index}`);
      assert.equal(verifyMerkleInclusion(leaves[index] as Buffer, proof), true, `ours n=${n} index=${index}`);
      assert.equal(verifyMerkleInclusion(hex(leaves[index] as Buffer), proof, hex(root)), true, `ours (hex leaf) n=${n} index=${index}`);
      assert.equal(verifyInclusionRef(leaves[index] as Buffer, index, n, refInclusion(leaves, index), root), true);
      assert.equal(verifyMerkleInclusion(leaves[index] as Buffer, proof, hex(refMth(leavesFor(n + 1)))), false, 'expectedRoot mismatch');
      // Wrong leaf, wrong index, wrong tree size, tampered sibling, truncated and extended paths.
      const otherLeaf = leavesFor(n + 1)[n] as Buffer;
      assert.equal(verifyMerkleInclusion(otherLeaf, proof), false, 'wrong leaf');
      if (n > 1) assert.equal(verifyMerkleInclusion(leaves[index] as Buffer, { ...proof, leafIndex: (index + 1) % n }), false, 'wrong index');
      // Note: RFC 6962 inclusion verification does not cryptographically bind treeSize on its own
      // (the same root can be re-read under a different size for some shapes); that is why witness
      // statements sign treeSize AND rootHash together. The root itself is binding:
      assert.equal(verifyMerkleInclusion(leaves[index] as Buffer, { ...proof, rootHash: 'ff'.repeat(32) }), false, 'tampered rootHash');
      if (proof.auditPath.length > 0) {
        const tampered = [...proof.auditPath];
        const flipped = Buffer.from(tampered[0] as string, 'hex');
        flipped[0] = (flipped[0] as number) ^ 0x01;
        tampered[0] = flipped.toString('hex');
        assert.equal(verifyMerkleInclusion(leaves[index] as Buffer, { ...proof, auditPath: tampered }), false, 'tampered sibling');
        assert.equal(verifyMerkleInclusion(leaves[index] as Buffer, { ...proof, auditPath: proof.auditPath.slice(0, -1) }), false, 'truncated path');
        assert.equal(verifyMerkleInclusion(leaves[index] as Buffer, { ...proof, auditPath: [...proof.auditPath, proof.auditPath[0] as string] }), false, 'extended path');
      }
    }
  }
  assert.throws(() => merkleInclusionProof([], 0), /empty tree/);
  assert.throws(() => merkleInclusionProof(leavesFor(3), 3), /out of range/);
  assert.throws(() => merkleInclusionProof(leavesFor(3), -1), /out of range/);
  assert.throws(() => merkleInclusionProof(leavesFor(3), 1.5), /out of range/);
});

test('verifyMerkleInclusion never throws on malformed proofs or leaves', () => {
  const leaves = leavesFor(4);
  const proof = merkleInclusionProof(leaves, 1);
  for (const bad of [
    null, undefined, 42, 'x', [], {}, { ...proof, leafIndex: '1' }, { ...proof, treeSize: 0 }, { ...proof, rootHash: 'zz' },
    { ...proof, auditPath: 'nope' }, { ...proof, auditPath: ['not-hex'] }, { ...proof, auditPath: [null] },
    { ...proof, leafIndex: -1 }, { ...proof, treeSize: 1.5 },
  ]) {
    assert.equal(verifyMerkleInclusion(leaves[1] as Buffer, bad as never), false);
  }
  assert.equal(verifyMerkleInclusion('bad-leaf', proof), false);
  assert.equal(verifyMerkleInclusion(123 as unknown as Uint8Array, proof), false);
  assert.equal(verifyMerkleInclusion(leaves[1] as Buffer, proof, 'not-hex'), false);
});

test('consistency proofs verify for every pair 1 <= old <= new <= 18 with an independent verifier', () => {
  for (let n = 1; n <= 18; n += 1) {
    const leaves = leavesFor(n);
    for (let m = 1; m <= n; m += 1) {
      const proof = merkleConsistencyProof(leaves.map((b) => new Uint8Array(b)), m);
      const oldRoot = refMth(leaves.slice(0, m));
      const newRoot = refMth(leaves);
      assert.equal(proof.oldSize, m);
      assert.equal(proof.newSize, n);
      assert.equal(proof.oldRoot, hex(oldRoot));
      assert.equal(proof.newRoot, hex(newRoot));
      assert.deepEqual(proof.proof, refConsistency(leaves, m).map(hex), `proof m=${m} n=${n}`);
      assert.equal(verifyMerkleConsistency(m, n, proof.oldRoot, proof.newRoot, proof.proof), true, `ours m=${m} n=${n}`);
      assert.equal(verifyConsistencyRef(m, n, oldRoot, newRoot, refConsistency(leaves, m)), true, `ref m=${m} n=${n}`);
      // Wrong old root, wrong new root (different trees of the same sizes), tampered path, truncation, extension.
      const otherLeaves = leavesFor(n + 3).slice(2);
      assert.equal(verifyMerkleConsistency(m, n, hex(refMth(otherLeaves.slice(0, m))), proof.newRoot, proof.proof), false, 'wrong old root');
      assert.equal(verifyMerkleConsistency(m, n, proof.oldRoot, hex(refMth(otherLeaves.slice(0, n))), proof.proof), false, 'wrong new root');
      if (proof.proof.length > 0) {
        const tampered = [...proof.proof];
        const flipped = Buffer.from(tampered[0] as string, 'hex');
        flipped[0] = (flipped[0] as number) ^ 0x01;
        tampered[0] = flipped.toString('hex');
        assert.equal(verifyMerkleConsistency(m, n, proof.oldRoot, proof.newRoot, tampered), false, 'tampered proof');
        assert.equal(verifyMerkleConsistency(m, n, proof.oldRoot, proof.newRoot, proof.proof.slice(0, -1)), false, 'truncated proof');
        assert.equal(verifyMerkleConsistency(m, n, proof.oldRoot, proof.newRoot, [...proof.proof, proof.proof[0] as string]), false, 'extended proof');
      }
    }
  }
  // A fork: two different trees of the same new size cannot both extend the same old tree.
  const a = leavesFor(6);
  const b = leavesFor(8).slice(2, 8);
  const proof = merkleConsistencyProof(a, 3);
  assert.equal(verifyMerkleConsistency(3, 6, proof.oldRoot, hex(refMth(b)), proof.proof), false, 'forked newer tree');
  assert.throws(() => merkleConsistencyProof(a, 0), /oldSize/);
  assert.throws(() => merkleConsistencyProof(a, 7), /oldSize/);
  assert.throws(() => merkleConsistencyProof(a, 1.5), /oldSize/);
  assert.throws(() => merkleConsistencyProof([], 1), /oldSize/);
});

test('verifyMerkleConsistency handles equal sizes, the empty tree and malformed input without throwing', () => {
  const leaves = leavesFor(5);
  const root = merkleRoot(leaves);
  assert.equal(verifyMerkleConsistency(5, 5, root, root, []), true);
  assert.equal(verifyMerkleConsistency(5, 5, root, root, ['00'.repeat(32)]), false);
  assert.equal(verifyMerkleConsistency(5, 5, root, '11'.repeat(32), []), false);
  // Empty old tree: only the empty root with an empty proof is consistent.
  assert.equal(verifyMerkleConsistency(0, 5, MERKLE_EMPTY_ROOT, root, []), true);
  assert.equal(verifyMerkleConsistency(0, 5, '11'.repeat(32), root, []), false);
  assert.equal(verifyMerkleConsistency(0, 5, MERKLE_EMPTY_ROOT, root, ['00'.repeat(32)]), false);
  assert.equal(verifyMerkleConsistency(0, 0, MERKLE_EMPTY_ROOT, MERKLE_EMPTY_ROOT, []), true);
  // Decreasing or non-integer sizes.
  assert.equal(verifyMerkleConsistency(5, 4, root, root, []), false);
  assert.equal(verifyMerkleConsistency(-1, 4, root, root, []), false);
  assert.equal(verifyMerkleConsistency(1.5, 4, root, root, []), false);
  for (const bad of [
    ['bad-root', root, []], [root, 'bad-root', []], [root, root, 'nope'], [root, root, [null]], [root, root, ['xyz']],
  ] as const) {
    assert.equal(verifyMerkleConsistency(2, 5, bad[0] as string, bad[1] as string, bad[2] as never), false);
  }
  assert.equal(verifyMerkleConsistency(2, 5, root, root, null as never), false);
});

test('receiptMerkleLeaves and chainMerkleRoot commit to receipt body digests in seq order', async () => {
  const key = await generateKeyPair();
  const base: Omit<IssueReceiptInput, 'outcome' | 'chain'> = {
    privateKeyJwk: key.privateKeyJwk, issuerKeyId: 'test-key', issuer: { id: 'host-1' },
    actor: { type: 'agent', id: 'agent-1' }, action: { service: 'demo', action: 'demo.run', resource: 'r-1' }, params: { n: 1 },
    decision: { decision: 'auto-approved', risk: 'low', reversibility: 'reversible' },
    issuedAt: '2026-12-17T10:00:00.000Z',
  };
  const receipts: Receipt[] = [];
  let previous: Receipt | null = null;
  for (let i = 1; i <= 4; i += 1) {
    const receipt = await issueReceipt({
      ...base,
      params: { n: i },
      outcome: { status: 'succeeded', startedAt: '2026-12-17T09:59:00.000Z', finishedAt: '2026-12-17T09:59:30.000Z' },
      chain: nextChainLink(previous, 'chain-merkle-1'),
    } as IssueReceiptInput);
    receipts.push(receipt);
    previous = receipt;
  }
  const leaves = receiptMerkleLeaves(receipts);
  assert.deepEqual(leaves, receipts.map((r) => receiptBodyDigest(r.body)));
  assert.deepEqual(receiptMerkleLeaves(receipts.map((r) => r.body)), leaves, 'bodies and receipts yield the same leaves');
  const root = chainMerkleRoot(receipts);
  const expected = hex(refMth(leaves.map(buf)));
  assert.equal(root, expected);
  assert.equal(root, merkleRoot(leaves));
  // Reordering the chain changes the root (order matters).
  assert.notEqual(chainMerkleRoot([receipts[1] as Receipt, receipts[0] as Receipt, receipts[2] as Receipt, receipts[3] as Receipt]), root);
  // Inclusion proof for the digest of receipt 3 verifies against the chain root.
  const leafDigest = receiptBodyDigest(receipts[2]!.body);
  const proof = merkleInclusionProof(receipts.map((r) => receiptBodyDigest(r.body)), 2);
  assert.equal(proof.rootHash, root);
  assert.equal(verifyMerkleInclusion(leafDigest, proof, root), true);
  assert.equal(verifyMerkleInclusion(receiptBodyDigest(receipts[3]!.body), proof, root), false);
  // Chain consistency: the tree over the first 2 receipts extends to the 4-receipt root.
  const consistency = merkleConsistencyProof(receipts.map((r) => receiptBodyDigest(r.body)), 2);
  assert.equal(consistency.oldRoot, chainMerkleRoot(receipts.slice(0, 2)));
  assert.equal(consistency.newRoot, root);
  assert.equal(verifyMerkleConsistency(2, 4, consistency.oldRoot, consistency.newRoot, consistency.proof), true);
  // Bodies only (no receipt wrapper) are accepted too.
  const onlyBodies = receipts.map((r) => r.body);
  assert.equal(chainMerkleRoot(onlyBodies), root);
});
