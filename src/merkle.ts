/**
 * RFC 6962-style SHA-256 Merkle tree over receipt body digests, in seq order.
 *
 * This is the Certificate Transparency tree construction (RFC 6962 §2.1), with
 * the same domain separation:
 *
 *   MTH([])      = SHA-256("")
 *   MTH([d])     = SHA-256(0x00 || d)
 *   MTH(D[0:n])  = SHA-256(0x01 || MTH(D[0:k]) || MTH(D[k:n]))   (n > 1)
 *
 * where k is the largest power of two strictly smaller than n. Inclusion
 * proofs and consistency proofs are the RFC 6962 PATH / PROOF / SUBPROOF
 * constructions and are verified with the matching recursive verifier. The
 * tree is NOT a CT log: this module computes and checks proofs only. There is
 * no log server, no gossip, no signed tree head here — see `src/witness.ts`.
 *
 * A "leaf" input to `merkleRoot` is the leaf DATA (for receipts, the 64-hex
 * body digest, or its 32 bytes). The leaf hash is SHA-256(0x00 || leafData).
 * A leaf may be a `Uint8Array` (hashed as-is) or a 64-char lowercase hex
 * string (decoded to 32 bytes first) so callers cannot accidentally hash the
 * ASCII of a hex digest instead of the digest.
 *
 * Browser-safe: WebCrypto-free synchronous SHA-256 from `hash.ts`; no node:*
 * imports, no Buffer. Zero runtime dependencies.
 */
import { isSha256Hex, sha256Bytes, toHex } from './hash.ts';
import { receiptBodyDigest } from './receipt.ts';
import type { Receipt, ReceiptBody } from './types.ts';

const LEAF_PREFIX = new Uint8Array([0x00]);
const NODE_PREFIX = new Uint8Array([0x01]);

/** Root of the empty tree: SHA-256 of the empty byte string. */
export const MERKLE_EMPTY_ROOT = toHex(sha256Bytes(new Uint8Array(0)));

/** Leaf data accepted by the Merkle helpers: raw bytes, or a 64-char lowercase hex digest. */
export type MerkleLeaf = Uint8Array | string;

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Decode a 64-char lowercase hex digest to its 32 bytes, or null when not one. */
export function merkleHexToBytes(value: unknown): Uint8Array | null {
  if (!isSha256Hex(value)) return null;
  return hexToBytes(value);
}

/** Normalize a leaf input to bytes; throws TypeError for anything that is not bytes or 64-hex. */
export function merkleLeafBytes(leaf: MerkleLeaf): Uint8Array {
  if (leaf instanceof Uint8Array) return leaf;
  if (typeof leaf === 'string') {
    if (!isSha256Hex(leaf)) {
      throw new TypeError('merkle: a string leaf must be exactly 64 lowercase hex characters (SHA-256 digest)');
    }
    return hexToBytes(leaf);
  }
  throw new TypeError('merkle: a leaf must be a Uint8Array or a 64-character lowercase hex string');
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let length = 0;
  for (const part of parts) length += part.length;
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function hashLeaf(bytes: Uint8Array): Uint8Array {
  return sha256Bytes(concatBytes(LEAF_PREFIX, bytes));
}

function hashNode(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256Bytes(concatBytes(NODE_PREFIX, left, right));
}

function hexToBytesFixed(value: string): Uint8Array {
  // Proof hashes are attacker-supplied in verify paths; reject anything not 64-hex.
  if (!isSha256Hex(value)) throw new TypeError('merkle: proof hashes must be 64 lowercase hex characters');
  return hexToBytes(value);
}

function largestPowerOfTwoBelow(n: number): number {
  // Largest power of two strictly smaller than n (n > 1). `k` is the highest power of two < n.
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

interface Tree {
  /** raw leaf bytes in order */
  leaves: Uint8Array[];
  /** leaf hashes (hex) */
  leafHashes: string[];
  /** subtree root cache keyed by `start:end` */
  cache: Map<string, Uint8Array>;
}

function makeTree(leaves: ReadonlyArray<MerkleLeaf>): Tree {
  if (!Array.isArray(leaves)) throw new TypeError('merkle: leaves must be an array');
  const bytes = leaves.map((leaf) => merkleLeafBytes(leaf));
  const hashes = bytes.map((leaf) => hashLeaf(leaf));
  const cache = new Map<string, Uint8Array>();
  for (let i = 0; i < hashes.length; i += 1) cache.set(`${i}:${i + 1}`, hashes[i] as Uint8Array);
  return { leaves: bytes, leafHashes: hashes.map((h) => toHex(h)), cache };
}

/** MTH(D[start:end]) as bytes. */
function mth(tree: Tree, start: number, end: number): Uint8Array {
  const key = `${start}:${end}`;
  const cached = tree.cache.get(key);
  if (cached) return cached;
  const n = end - start;
  let value: Uint8Array;
  if (n === 0) value = sha256Bytes(new Uint8Array(0));
  else if (n === 1) value = hashLeaf(tree.leaves[start] as Uint8Array);
  else {
    const k = largestPowerOfTwoBelow(n);
    value = hashNode(mth(tree, start, start + k), mth(tree, start + k, end));
  }
  tree.cache.set(key, value);
  return value;
}

/** Root of the tree over `leaves` as 64-char lowercase hex. Empty input yields SHA-256(""). */
export function merkleRoot(leaves: ReadonlyArray<MerkleLeaf>): string {
  if (!Array.isArray(leaves)) throw new TypeError('merkle: leaves must be an array');
  if (leaves.length === 0) return MERKLE_EMPTY_ROOT;
  const tree = makeTree(leaves);
  return toHex(mth(tree, 0, leaves.length));
}

export interface MerkleInclusionProof {
  /** 0-based position of the leaf in seq order. */
  leafIndex: number;
  /** Number of leaves in the tree at the time of the proof. */
  treeSize: number;
  /** Root the proof was generated for (64-char lowercase hex). */
  rootHash: string;
  /** RFC 6962 audit path: sibling subtree hashes from the leaf level upward (64-hex each). */
  auditPath: string[];
}

/** PATH(leafIndex, D[n]) for a non-empty tree. Throws RangeError/TypeError on invalid input. */
export function merkleInclusionProof(leaves: ReadonlyArray<MerkleLeaf>, leafIndex: number): MerkleInclusionProof {
  if (!Array.isArray(leaves)) throw new TypeError('merkle: leaves must be an array');
  const treeSize = leaves.length;
  if (treeSize === 0) throw new RangeError('merkleInclusionProof: cannot build an inclusion proof for an empty tree');
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= treeSize) {
    throw new RangeError(`merkleInclusionProof: leafIndex ${String(leafIndex)} is out of range for treeSize ${treeSize}`);
  }
  const tree = makeTree(leaves);
  const auditPath: string[] = [];
  const build = (index: number, start: number, end: number): void => {
    const n = end - start;
    if (n <= 1) return;
    const k = largestPowerOfTwoBelow(n);
    const split = start + k;
    if (index < split) {
      build(index, start, split);
      auditPath.push(toHex(mth(tree, split, end)));
    } else {
      build(index, split, end);
      auditPath.push(toHex(mth(tree, start, split)));
    }
  };
  build(leafIndex, 0, treeSize);
  return { leafIndex, treeSize, rootHash: toHex(mth(tree, 0, treeSize)), auditPath };
}

/**
 * Verify an inclusion proof for `leaf` (leaf data, same encoding as merkleRoot).
 * Checks the proof shape, the RFC 6962 audit-path walk and, when supplied,
 * `expectedRoot`. Never throws: malformed input returns false.
 */
export function verifyMerkleInclusion(leaf: MerkleLeaf, proof: MerkleInclusionProof, expectedRoot?: string): boolean {
  try {
    if (typeof proof !== 'object' || proof === null || Array.isArray(proof)) return false;
    const { leafIndex, treeSize, rootHash, auditPath } = proof as Partial<MerkleInclusionProof>;
    if (!Number.isInteger(leafIndex) || !Number.isInteger(treeSize)) return false;
    if ((treeSize as number) <= 0 || (leafIndex as number) < 0 || (leafIndex as number) >= (treeSize as number)) return false;
    if (!isSha256Hex(rootHash) || !Array.isArray(auditPath)) return false;
    if (expectedRoot !== undefined && (!isSha256Hex(expectedRoot) || expectedRoot !== rootHash)) return false;
    let bytes: Uint8Array;
    if (leaf instanceof Uint8Array) bytes = leaf;
    else if (typeof leaf === 'string' && isSha256Hex(leaf)) bytes = hexToBytes(leaf);
    else return false;
    let fn = leafIndex as number;
    let sn = (treeSize as number) - 1;
    let hash = hashLeaf(bytes);
    for (const sibling of auditPath) {
      if (!isSha256Hex(sibling)) return false;
      const siblingBytes = hexToBytes(sibling);
      if (sn === 0) return false; // proof longer than the tree allows
      if (fn % 2 === 1 || fn === sn) {
        hash = hashNode(siblingBytes, hash);
        while (fn !== 0 && fn % 2 === 0) {
          fn >>= 1;
          sn >>= 1;
        }
      } else {
        hash = hashNode(hash, siblingBytes);
      }
      fn >>= 1;
      sn >>= 1;
    }
    if (sn !== 0) return false; // proof too short
    return toHex(hash) === rootHash;
  } catch {
    return false;
  }
}

export interface MerkleConsistencyProof {
  /** Older tree size (1 <= oldSize <= newSize). */
  oldSize: number;
  /** Newer tree size. */
  newSize: number;
  /** Root of the tree of size oldSize (64-hex). */
  oldRoot: string;
  /** Root of the tree of size newSize (64-hex). */
  newRoot: string;
  /** RFC 6962 consistency proof hashes (64-hex each, bottom-up). */
  proof: string[];
}

/**
 * PROOF(oldSize, D[newSize]) over the full leaf array (which must contain at
 * least `newSize` leaves; only the first `newSize` are used). `oldSize` must be
 * between 1 and `newSize`. For oldSize === newSize the proof is empty.
 */
export function merkleConsistencyProof(leaves: ReadonlyArray<MerkleLeaf>, oldSize: number): MerkleConsistencyProof {
  if (!Array.isArray(leaves)) throw new TypeError('merkle: leaves must be an array');
  const newSize = leaves.length;
  if (!Number.isInteger(oldSize) || oldSize < 1 || oldSize > newSize) {
    throw new RangeError(`merkleConsistencyProof: oldSize must be an integer in [1, ${newSize}]`);
  }
  if (newSize === 0) throw new RangeError('merkleConsistencyProof: the tree must not be empty');
  const tree = makeTree(leaves);
  const proof: string[] = [];
  const subproof = (m: number, start: number, end: number, b: boolean): void => {
    const n = end - start;
    if (m === n) {
      if (!b) proof.push(toHex(mth(tree, start, end)));
      return;
    }
    const k = largestPowerOfTwoBelow(n);
    const split = start + k;
    if (m <= k) {
      subproof(m, start, split, b);
      proof.push(toHex(mth(tree, split, end)));
    } else {
      proof.push(toHex(mth(tree, start, split)));
      subproof(m - k, split, end, false);
    }
  };
  subproof(oldSize, 0, newSize, true);
  return {
    oldSize,
    newSize,
    oldRoot: toHex(mth(tree, 0, oldSize)),
    newRoot: toHex(mth(tree, 0, newSize)),
    proof,
  };
}

/**
 * Verify that the tree of size `newSize` with root `newRoot` is an append-only
 * extension of the tree of size `oldSize` with root `oldRoot`, given a proof
 * from `merkleConsistencyProof`. Never throws; malformed input returns false.
 *
 * oldSize === 0: only the empty tree (root SHA-256("")) is consistent, with an
 * empty proof; consistency of any newer tree with the empty tree is vacuous.
 * oldSize === newSize: requires an empty proof and equal roots.
 */
export function verifyMerkleConsistency(
  oldSize: number,
  newSize: number,
  oldRoot: string,
  newRoot: string,
  proof: ReadonlyArray<string>,
): boolean {
  try {
    if (!Number.isInteger(oldSize) || !Number.isInteger(newSize)) return false;
    if (oldSize < 0 || newSize < 0 || oldSize > newSize) return false;
    if (!isSha256Hex(oldRoot) || !isSha256Hex(newRoot) || !Array.isArray(proof)) return false;
    let remaining: Uint8Array[];
    try {
      remaining = proof.map((p) => hexToBytesFixed(p));
    } catch {
      return false;
    }
    if (oldSize === 0) {
      return remaining.length === 0 && oldRoot === MERKLE_EMPTY_ROOT;
    }
    if (oldSize === newSize) return remaining.length === 0 && oldRoot === newRoot;

    let offset = 0;
    interface SubResult { oldRoot: string; newRoot: string; next: number }
    // Mirrors the SUBPROOF recursion that generated the proof:
    //  SUBPROOF(m, D[m], true)  = {}
    //  SUBPROOF(m, D[m], false) = { MTH(D[m]) }
    //  m <= k: SUBPROOF(m, D[0:k], b) : MTH(D[k:n])
    //  m >  k: MTH(D[0:k]) : SUBPROOF(m-k, D[k:n], false)
    // `knownOldRoot` is the old prefix root for this segment when b is true (or
    // when the parent passed one down); when unknown it is derived from the
    // proof at a `false` base and checked by the parent.
    const sub = (m: number, n: number, b: boolean, knownOldRoot: string | undefined): SubResult | null => {
      if (m === n) {
        if (b) {
          if (knownOldRoot === undefined) return null;
          return { oldRoot: knownOldRoot, newRoot: knownOldRoot, next: offset };
        }
        if (offset >= remaining.length) return null;
        const value = toHex(remaining[offset] as Uint8Array);
        if (knownOldRoot !== undefined && value !== knownOldRoot) return null;
        offset += 1;
        return { oldRoot: value, newRoot: value, next: offset };
      }
      const k = largestPowerOfTwoBelow(n);
      if (m <= k) {
        const left = sub(m, k, b, knownOldRoot);
        if (!left) return null;
        if (offset >= remaining.length) return null;
        const sibling = remaining[offset] as Uint8Array;
        offset += 1;
        return {
          oldRoot: left.oldRoot,
          newRoot: toHex(hashNode(hexToBytes(left.newRoot), sibling)),
          next: offset,
        };
      }
      if (offset >= remaining.length) return null;
      const leftHash = remaining[offset] as Uint8Array;
      offset += 1;
      const right = sub(m - k, n - k, false, undefined);
      if (!right) return null;
      const computedOldRoot = toHex(hashNode(leftHash, hexToBytes(right.oldRoot)));
      if (knownOldRoot !== undefined && computedOldRoot !== knownOldRoot) return null;
      return {
        oldRoot: computedOldRoot,
        newRoot: toHex(hashNode(leftHash, hexToBytes(right.newRoot))),
        next: offset,
      };
    };

    const result = sub(oldSize, newSize, true, oldRoot);
    if (!result || result.next !== remaining.length) return false;
    return result.newRoot === newRoot;
  } catch {
    return false;
  }
}

/**
 * Body digests of receipts (or receipt bodies) in the order given: the leaf
 * data for the receipt chain Merkle tree. No chain-contiguity or signature
 * check is performed here; `createWitnessStatement` checks contiguity.
 */
export function receiptMerkleLeaves(receipts: ReadonlyArray<Receipt | ReceiptBody>): string[] {
  if (!Array.isArray(receipts)) throw new TypeError('receiptMerkleLeaves: receipts must be an array');
  return receipts.map((item) => {
    const value: unknown = item;
    if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
      const record = value as Record<string, unknown>;
      if (typeof record.body === 'object' && record.body !== null && !Array.isArray(record.body)
        && typeof record.signature === 'object' && record.signature !== null && !Array.isArray(record.signature)) {
        return receiptBodyDigest(record.body as ReceiptBody);
      }
      return receiptBodyDigest(record as unknown as ReceiptBody);
    }
    throw new TypeError('receiptMerkleLeaves: each element must be a receipt or receipt body object');
  });
}

/** Merkle root over the receipt body digests in the order given (64-char lowercase hex). */
export function chainMerkleRoot(receipts: ReadonlyArray<Receipt | ReceiptBody>): string {
  return merkleRoot(receiptMerkleLeaves(receipts));
}
