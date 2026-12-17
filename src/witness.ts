/**
 * Signed witness statements (witnessVersion 1) and witness quorums over receipt
 * chain Merkle roots — optional, separate artefacts. Receipts, approvals,
 * chains, bundles, checkpoints, rotations and revocations are unchanged.
 *
 * Statement shape (witnessVersion 1):
 *
 *   {
 *     witnessVersion: 1,
 *     chainId,                 // receipt chain id
 *     treeSize,                // number of receipts in the chain prefix (>= 1)
 *     rootHash,                // chainMerkleRoot of the first treeSize receipts (64-hex)
 *     issuedAt,                // canonical UTC timestamp
 *     witness: { keyId, id?, name? },
 *     signature: { alg: 'ES256', value }
 *   }
 *
 * Signed message: UTF-8 of `"omni-receipt-v1:witness:" + witnessDigest(statement)`
 * where witnessDigest = SHA-256 hex of canonicalJson(statement without its
 * `signature` member); ES256 (ECDSA P-256 + SHA-256, IEEE-P1363 r||s in
 * unpadded base64url). The distinct `witness:` prefix prevents replay of this
 * signature as a receipt, approval, checkpoint, rotation or revocation
 * signature (and vice versa).
 *
 * Threat model, stated plainly:
 * - A verified statement proves ONLY: the holder of the pinned witness key
 *   signed the claim "for chain `chainId` at `treeSize` receipts, the Merkle
 *   root is `rootHash`, at `issuedAt`". It does NOT prove the witness checked
 *   receipt signatures, nor that the receipts exist, nor that the witness is
 *   honest, independent or still online.
 * - Trust comes from the verifier pinning the witness public key (or a map of
 *   keyId -> public key for a quorum). `witness.keyId`, `.id` and `.name` are
 *   labels, not trust anchors. Quorum strength is exactly the strength and
 *   independence of the keys you pinned: a quorum of colluding keys can sign a
 *   fork, and a single compromised pinned key contributes a valid signature.
 * - There is NO gossip transport, NO public transparency log, NO publication
 *   channel and NO key discovery in this module. Delivering statements to the
 *   verifier (and detecting that a witness signed a different root for the
 *   same chainId+treeSize) is the host's job. `findWitnessEquivocations` finds
 *   conflicting claims by `witness.keyId` in statements you already hold; it
 *   does NOT verify signatures — verify each statement with the pinned key
 *   first, or a forged statement can manufacture a fake "equivocation".
 * - A witness statement is not a trusted timestamp (see `src/timestamp.ts`)
 *   and does not make a receipt valid. It attests to the root of a chain the
 *   verifier should still verify (receipt signatures, chain links, approval
 *   policy) against that root.
 * - `createWitnessStatement` checks that the receipts form a contiguous chain
 *   from seq 1 and computes the root; it does NOT verify receipt signatures.
 *   Run `verifyReceiptChain` first if the witness is expected to check them.
 * - A statement can be withheld, or a newer statement suppressed; freshness is
 *   verifier policy (`maxAgeMs`, `now`). A statement dated in the future
 *   (relative to `now`) is rejected.
 *
 * Browser-safe: WebCrypto, no node:* imports, no Buffer. Zero runtime
 * dependencies.
 */
import { fingerprint, isSha256Hex } from './hash.ts';
import { keyIdFromPublicKeyJwk, signatureEnvelopeProblem, signMessage, verifyMessage } from './keys.ts';
import { merkleRoot, verifyMerkleConsistency } from './merkle.ts';
import type { MerkleConsistencyProof } from './merkle.ts';
import { receiptBodyDigest } from './receipt.ts';
import { isCanonicalTimestamp, resolveNow, toCanonicalTimestamp } from './time.ts';
import { SIGNATURE_ALG } from './types.ts';
import type {
  PrivateKeyJwk, PublicKeyJwk, Receipt, ReceiptBody, Signature, TimeInput,
} from './types.ts';

export const WITNESS_VERSION = 1 as const;
export const WITNESS_SIGNATURE_PREFIX = 'omni-receipt-v1:witness:';

export type WitnessErrorCode =
  | 'invalid-witness'
  | 'witness-unsupported-version'
  | 'witness-malformed'
  | 'witness-invalid-signature'
  | 'witness-invalid-options'
  | 'witness-key-missing'
  | 'witness-key-invalid'
  | 'witness-key-id-mismatch'
  | 'witness-signature-invalid'
  | 'witness-chain-id-mismatch'
  | 'witness-tree-size-mismatch'
  | 'witness-root-mismatch'
  | 'witness-issued-in-future'
  | 'witness-stale'
  | 'witness-quorum-invalid-options'
  | 'witness-quorum-duplicate-signer'
  | 'witness-quorum-threshold-not-met'
  | 'witness-consistency-chain-mismatch'
  | 'witness-consistency-size-order'
  | 'witness-consistency-proof-missing'
  | 'witness-consistency-proof-mismatch'
  | 'witness-consistency-invalid'
  | 'witness-internal-error';

export interface WitnessIssue {
  code: WitnessErrorCode;
  message: string;
  /** Dotted path inside the statement, e.g. `witness.keyId`. */
  path?: string;
  /** Index into a statements array, for quorum and equivocation-related errors. */
  statementIndex?: number;
}

export interface WitnessInfo {
  /** Label of the witness's signing key. A label, not a trust anchor. */
  keyId: string;
  /** Optional witness/operator identity label. Labels sharing an id are treated as one witness by quorum logic. */
  id?: string;
  name?: string;
}

/** The signed part of a witness statement: every member except `signature`. */
export interface WitnessStatementBody {
  witnessVersion: typeof WITNESS_VERSION;
  chainId: string;
  /** Number of receipts in the chain prefix this statement covers (>= 1). */
  treeSize: number;
  /** Merkle root over the first `treeSize` receipt body digests (64-char lowercase hex). */
  rootHash: string;
  issuedAt: string;
  witness: WitnessInfo;
}

/** A signed witness statement: a witness key attests to a chain head. */
export interface WitnessStatement extends WitnessStatementBody {
  signature: Signature;
}

export interface WitnessChecks {
  structure: boolean;
  signature: boolean;
  keyId?: boolean;
  chainId?: boolean;
  treeSize?: boolean;
  rootHash?: boolean;
  /** True when issuedAt is not in the future and, if maxAgeMs was supplied, within the age bound. */
  freshness: boolean;
}

export interface VerifyWitnessOptions {
  /** Pinned witness public key. Trust comes from this key, never from witness.keyId. */
  witnessPublicKeyJwk: PublicKeyJwk;
  /** If supplied, statement.witness.keyId must equal it. A label check, not a key pin. */
  expectedKeyId?: string;
  expectedChainId?: string;
  expectedTreeSize?: number;
  expectedRootHash?: string;
  /** Evaluation time for freshness. Defaults to the current clock. */
  now?: TimeInput;
  /** Maximum allowed age (now - issuedAt) in milliseconds. */
  maxAgeMs?: number;
}

export interface VerifyWitnessResult {
  ok: boolean;
  /** Lowercase hex SHA-256 of the canonical statement body without `signature`, when computable. */
  digest?: string;
  checks: WitnessChecks;
  errors: WitnessIssue[];
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0;
const hasOwn = (v: object, key: string): boolean => Object.prototype.hasOwnProperty.call(v, key);

/**
 * Keys accepted by each options object. Unknown option names are rejected
 * (invalid-options) so a typo such as `expectedRoot` instead of
 * `expectedRootHash` cannot silently disable a check.
 */
const VERIFY_WITNESS_OPTION_KEYS = [
  'witnessPublicKeyJwk', 'expectedKeyId', 'expectedChainId', 'expectedTreeSize', 'expectedRootHash', 'now', 'maxAgeMs',
] as const;
const WITNESS_QUORUM_OPTION_KEYS = [
  'witnessKeys', 'threshold', 'expectedChainId', 'expectedTreeSize', 'expectedRootHash', 'now', 'maxAgeMs',
] as const;

/** A usable P-256 public JWK in a public-key position: no private `d`. */
function isPublicP256Jwk(value: unknown): value is PublicKeyJwk {
  return isRecord(value) && value.kty === 'EC' && value.crv === 'P-256'
    && nonEmpty(value.x) && nonEmpty(value.y) && !hasOwn(value, 'd');
}

/** A usable P-256 private JWK. */
function isPrivateP256Jwk(value: unknown): value is PrivateKeyJwk {
  return isRecord(value) && value.kty === 'EC' && value.crv === 'P-256'
    && nonEmpty(value.x) && nonEmpty(value.y) && nonEmpty(value.d);
}

/** The unsigned statement body: a shallow copy of every member except `signature`. */
function unsignedBody(statement: Record<string, unknown>): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  for (const key of Object.keys(statement)) {
    if (key === 'signature') continue;
    body[key] = statement[key];
  }
  return body;
}

/** SHA-256 hex of canonicalJson(statement body without its signature). */
export function witnessDigest(statement: WitnessStatement | WitnessStatementBody): string {
  const candidate: unknown = statement;
  if (!isRecord(candidate)) throw new TypeError('witnessDigest: expected a witness statement object');
  return fingerprint(hasOwn(candidate, 'signature') ? unsignedBody(candidate) : candidate);
}

/** The exact UTF-8 string a witness signs: prefix + witnessDigest(body). */
export function witnessSigningMessage(digest: string): string {
  return `${WITNESS_SIGNATURE_PREFIX}${digest}`;
}

/** Shape validation for an untrusted witness statement. Never throws. */
export function validateWitnessStatement(statement: unknown): WitnessIssue[] {
  const issues: WitnessIssue[] = [];
  const bad = (code: WitnessErrorCode, path: string | undefined, message: string): void => {
    issues.push({ code, ...(path !== undefined ? { path } : {}), message });
  };
  if (!isRecord(statement)) {
    bad('invalid-witness', undefined, 'witness statement must be an object');
    return issues;
  }
  if (statement.witnessVersion !== WITNESS_VERSION) {
    bad('witness-unsupported-version', 'witnessVersion', `unsupported witness version (this verifier implements ${WITNESS_VERSION})`);
  }
  if (!nonEmpty(statement.chainId)) bad('witness-malformed', 'chainId', 'must be a non-empty string');
  if (!Number.isInteger(statement.treeSize) || (statement.treeSize as number) < 1) {
    bad('witness-malformed', 'treeSize', 'must be a positive integer (number of receipts covered)');
  }
  if (!isSha256Hex(statement.rootHash)) {
    bad('witness-malformed', 'rootHash', 'must be 64 lowercase hex characters (Merkle root of receipt body digests)');
  }
  if (!isCanonicalTimestamp(statement.issuedAt)) {
    bad('witness-malformed', 'issuedAt', 'must be a canonical UTC timestamp (Date#toISOString)');
  }
  const witness = statement.witness;
  if (!isRecord(witness)) {
    bad('witness-malformed', 'witness', 'must be an object');
  } else {
    if (!nonEmpty(witness.keyId)) bad('witness-malformed', 'witness.keyId', 'must be a non-empty string');
    if (witness.id !== undefined && typeof witness.id !== 'string') bad('witness-malformed', 'witness.id', 'must be a string');
    if (witness.name !== undefined && typeof witness.name !== 'string') bad('witness-malformed', 'witness.name', 'must be a string');
  }
  const signatureProblem = signatureEnvelopeProblem(statement.signature);
  if (signatureProblem) bad('witness-invalid-signature', 'signature', signatureProblem);
  return issues;
}

/** Receipt body of a chain item: a receipt `{ body, signature }` or a bare body. */
function chainBodyOf(item: unknown): ReceiptBody | null {
  if (!isRecord(item)) return null;
  if (isRecord(item.body) && isRecord(item.signature)) return item.body as unknown as ReceiptBody;
  if (isRecord(item.chain)) return item as unknown as ReceiptBody;
  return null;
}

export interface CreateWitnessStatementInput {
  /** A contiguous receipt chain starting at seq 1 (receipts or receipt bodies, in seq order). */
  receipts: ReadonlyArray<Receipt | ReceiptBody>;
  /** The witness's private P-256 JWK. Used only to sign; never stored in the statement. */
  privateKeyJwk: PrivateKeyJwk;
  /** Labels for the witness. `keyId` is required; pin the matching public key in verifiers. */
  witness: WitnessInfo;
  /** Defaults to `now` (clock override) or the current time. */
  issuedAt?: TimeInput;
  /** Clock override for the default issuedAt. */
  now?: TimeInput;
}

/**
 * Build and sign a witness statement over a contiguous receipt chain starting
 * at seq 1. Checks chain contiguity (`chainId`, `seq` 1..n and `prevReceipt`
 * links) and computes the Merkle root; it does NOT verify receipt signatures.
 * Throws TypeError/RangeError on invalid input (issuing helper).
 */
export async function createWitnessStatement(input: CreateWitnessStatementInput): Promise<WitnessStatement> {
  if (!isRecord(input)) throw new TypeError('createWitnessStatement: input is required');
  const { receipts } = input;
  if (!Array.isArray(receipts) || receipts.length === 0) {
    throw new TypeError('createWitnessStatement: receipts must be a non-empty array');
  }
  if (!isPrivateP256Jwk(input.privateKeyJwk)) {
    throw new TypeError('createWitnessStatement: privateKeyJwk must be a P-256 private JWK');
  }
  if (!isRecord(input.witness) || !nonEmpty(input.witness.keyId)) {
    throw new TypeError('createWitnessStatement: witness.keyId must be a non-empty string');
  }
  for (const field of ['id', 'name'] as const) {
    if (input.witness[field] !== undefined && typeof input.witness[field] !== 'string') {
      throw new TypeError(`createWitnessStatement: witness.${field} must be a string`);
    }
  }
  let chainId: string | undefined;
  let previousDigest: string | null = null;
  const leaves: string[] = [];
  for (let i = 0; i < receipts.length; i += 1) {
    const body = chainBodyOf(receipts[i]);
    if (!body) throw new TypeError(`createWitnessStatement: receipts[${i}] is not a receipt or receipt body`);
    const chain = body.chain;
    if (!isRecord(chain) || !nonEmpty(chain.chainId) || !Number.isInteger(chain.seq)) {
      throw new RangeError(`createWitnessStatement: receipts[${i}] has no chain link (chainId, seq); a witness statement covers a receipt chain`);
    }
    if (chainId === undefined) chainId = chain.chainId;
    if (chain.chainId !== chainId) {
      throw new RangeError(`createWitnessStatement: receipts[${i}] belongs to chain "${String(chain.chainId)}", expected "${chainId}"`);
    }
    if (chain.seq !== i + 1) {
      throw new RangeError(`createWitnessStatement: receipts[${i}] has seq ${String(chain.seq)}; the chain must be contiguous from seq 1`);
    }
    const expectedPrev = i === 0 ? null : previousDigest;
    if (chain.prevReceipt !== expectedPrev) {
      throw new RangeError(`createWitnessStatement: receipts[${i}] prevReceipt does not match the previous receipt body digest`);
    }
    const digest = receiptBodyDigest(body);
    leaves.push(digest);
    previousDigest = digest;
  }
  const chainIdValue = chainId as string;
  const treeSize = leaves.length;
  const rootHash = merkleRoot(leaves);
  const body: WitnessStatementBody = {
    witnessVersion: WITNESS_VERSION,
    chainId: chainIdValue,
    treeSize,
    rootHash,
    issuedAt: toCanonicalTimestamp(input.issuedAt ?? input.now ?? Date.now(), 'issuedAt'),
    witness: {
      keyId: input.witness.keyId,
      ...(input.witness.id !== undefined ? { id: input.witness.id } : {}),
      ...(input.witness.name !== undefined ? { name: input.witness.name } : {}),
    },
  };
  const value = await signMessage(witnessSigningMessage(witnessDigest(body)), input.privateKeyJwk);
  return { ...body, signature: { alg: SIGNATURE_ALG, value } };
}

/**
 * Verify one witness statement against a pinned witness key. Checks structure,
 * optional key-id label, the ES256 signature, optional expected chainId /
 * treeSize / rootHash, and freshness (issuedAt not in the future; within
 * maxAgeMs when supplied). Never throws for malformed input. Does NOT check
 * that the root corresponds to any receipts you hold — compare `rootHash`
 * against `chainMerkleRoot(receipts)` yourself or use `verifyWitnessConsistency`.
 */
export async function verifyWitnessStatement(statement: unknown, options: VerifyWitnessOptions): Promise<VerifyWitnessResult> {
  const checks: WitnessChecks = { structure: false, signature: false, freshness: false };
  const errors: WitnessIssue[] = [];
  let digest: string | undefined;
  const result = (): VerifyWitnessResult => ({
    ok: errors.length === 0,
    ...(digest !== undefined ? { digest } : {}),
    checks,
    errors,
  });
  try {
    const opts: Partial<VerifyWitnessOptions> = isRecord(options) ? (options as Partial<VerifyWitnessOptions>) : {};
    if (isRecord(options)) {
      for (const key of Object.keys(options)) {
        if (!(VERIFY_WITNESS_OPTION_KEYS as readonly string[]).includes(key)) {
          errors.push({ code: 'witness-invalid-options', path: key, message: `unknown option "${key}"` });
        }
      }
      if (errors.length > 0) return result();
    }
    const shapeIssues = validateWitnessStatement(statement);
    if (shapeIssues.length > 0) {
      errors.push(...shapeIssues);
      return result();
    }
    checks.structure = true;
    const statementValue = statement as WitnessStatement;
    const { signature } = statementValue;
    digest = witnessDigest(statementValue);

    if (opts.expectedKeyId !== undefined) {
      checks.keyId = statementValue.witness.keyId === opts.expectedKeyId;
      if (!checks.keyId) {
        errors.push({ code: 'witness-key-id-mismatch', path: 'witness.keyId', message: 'witness.keyId does not match expectedKeyId' });
      }
    }
    if (opts.witnessPublicKeyJwk === undefined) {
      errors.push({ code: 'witness-key-missing', path: 'witnessPublicKeyJwk', message: 'a pinned witness public key is required to verify a witness statement' });
      return result();
    }
    if (!isPublicP256Jwk(opts.witnessPublicKeyJwk)) {
      errors.push({ code: 'witness-key-invalid', path: 'witnessPublicKeyJwk', message: 'witness public key is not a usable P-256 public JWK (private material is rejected)' });
      return result();
    }
    const verified = await verifyMessage(witnessSigningMessage(digest), signature.value, opts.witnessPublicKeyJwk);
    if (!verified.ok) {
      errors.push(
        verified.reason === 'key-invalid'
          ? { code: 'witness-key-invalid', path: 'witnessPublicKeyJwk', message: 'witness public key is not a usable P-256 public JWK' }
          : { code: 'witness-signature-invalid', path: 'signature.value', message: 'witness signature did not verify with the pinned witness key' },
      );
      return result();
    }
    checks.signature = true;

    if (opts.expectedChainId !== undefined) {
      checks.chainId = statementValue.chainId === opts.expectedChainId;
      if (!checks.chainId) {
        errors.push({ code: 'witness-chain-id-mismatch', path: 'chainId', message: 'witness chainId does not match expectedChainId' });
      }
    }
    if (opts.expectedTreeSize !== undefined) {
      checks.treeSize = statementValue.treeSize === opts.expectedTreeSize;
      if (!checks.treeSize) {
        errors.push({ code: 'witness-tree-size-mismatch', path: 'treeSize', message: 'witness treeSize does not match expectedTreeSize' });
      }
    }
    if (opts.expectedRootHash !== undefined) {
      checks.rootHash = statementValue.rootHash === opts.expectedRootHash;
      if (!checks.rootHash) {
        errors.push({ code: 'witness-root-mismatch', path: 'rootHash', message: 'witness rootHash does not match expectedRootHash' });
      }
    }

    let nowMs: number;
    try {
      nowMs = resolveNow(opts.now);
    } catch {
      errors.push({ code: 'witness-invalid-options', path: 'now', message: 'now must be a valid time' });
      return result();
    }
    if (opts.maxAgeMs !== undefined && (typeof opts.maxAgeMs !== 'number' || !Number.isFinite(opts.maxAgeMs) || opts.maxAgeMs < 0)) {
      errors.push({ code: 'witness-invalid-options', path: 'maxAgeMs', message: 'maxAgeMs must be a non-negative finite number' });
      return result();
    }
    const issuedMs = Date.parse(statementValue.issuedAt);
    if (issuedMs > nowMs) {
      checks.freshness = false;
      errors.push({ code: 'witness-issued-in-future', path: 'issuedAt', message: 'witness issuedAt is in the future relative to the evaluation time' });
    } else if (opts.maxAgeMs !== undefined && nowMs - issuedMs > opts.maxAgeMs) {
      checks.freshness = false;
      errors.push({ code: 'witness-stale', path: 'issuedAt', message: 'witness statement is older than maxAgeMs at the evaluation time' });
    } else {
      checks.freshness = true;
    }
    return result();
  } catch {
    errors.push({ code: 'witness-internal-error', message: 'witness verification failed unexpectedly' });
    return result();
  }
}

export interface WitnessQuorumOptions {
  /** Pinned witness public keys keyed by the keyId their statements carry. */
  witnessKeys: Record<string, PublicKeyJwk>;
  /** Minimum number of DISTINCT verified witnesses required (>= 1). */
  threshold: number;
  /** If supplied, the agreed head must have this chainId. */
  expectedChainId?: string;
  /** If supplied, the agreed head must have this treeSize. */
  expectedTreeSize?: number;
  /** If supplied, the agreed head must have this rootHash. */
  expectedRootHash?: string;
  /** Evaluation time for freshness. Defaults to the current clock. */
  now?: TimeInput;
  /** Maximum allowed age (now - issuedAt) in milliseconds for each statement. */
  maxAgeMs?: number;
}

export interface WitnessQuorumChecks {
  /** Every entry was a structurally valid witness statement. */
  statements: boolean;
  /** Every structurally valid statement verified with a pinned key. */
  signatures: boolean;
  /** No duplicate signer (same keyId, or same witness.id) was counted; all counted witnesses are distinct. */
  distinct: boolean;
  /** Every verified statement agreed on one chainId/treeSize/rootHash (and matched any expected values). */
  head: boolean;
  /** Distinct counted witnesses reached the requested threshold. */
  threshold: boolean;
}

export interface WitnessQuorumResult {
  ok: boolean;
  /** Requested threshold. */
  threshold: number;
  /** Number of distinct verified witnesses counted for the agreed head. */
  count: number;
  /** keyIds of the counted witnesses, in input order. */
  witnessKeyIds: string[];
  /** Distinct witness.id labels of counted witnesses that carry one, in input order. */
  witnessIds: string[];
  /** The agreed head, present only when all verified statements agreed on it. */
  chainId?: string;
  treeSize?: number;
  rootHash?: string;
  checks: WitnessQuorumChecks;
  errors: WitnessIssue[];
}

/**
 * Verify a witness quorum: at least `threshold` DISTINCT witnesses must each
 * have a valid signature on statements that agree on the same
 * chainId/treeSize/rootHash (and on any expected values supplied). Distinct
 * means distinct pinned key MATERIAL (key fingerprint), distinct keyId labels
 * and distinct witness.id labels: the same public key pinned under two keyIds
 * is one signer, not two. Duplicate signers are rejected (the quorum fails)
 * rather than silently dropped. Unknown option names are rejected
 * (`witness-quorum-invalid-options`). Never throws for malformed input.
 *
 * A quorum proves only that the pinned keys signed the same claim. It does not
 * prove honesty, independence, receipt validity or that the receipts exist,
 * and a colluding quorum can sign a fork.
 */
export async function verifyWitnessQuorum(statements: unknown, options: WitnessQuorumOptions): Promise<WitnessQuorumResult> {
  const checks: WitnessQuorumChecks = { statements: false, signatures: false, distinct: false, head: false, threshold: false };
  const errors: WitnessIssue[] = [];
  const opts: Partial<WitnessQuorumOptions> = isRecord(options) ? (options as Partial<WitnessQuorumOptions>) : {};
  const threshold = typeof opts.threshold === 'number' && Number.isInteger(opts.threshold) && opts.threshold >= 1 ? opts.threshold : 0;
  const witnessKeys = isRecord(opts.witnessKeys) ? opts.witnessKeys : null;
  const result = (extra: Partial<WitnessQuorumResult> = {}): WitnessQuorumResult => ({
    ok: errors.length === 0,
    threshold: threshold || 0,
    count: 0,
    witnessKeyIds: [],
    witnessIds: [],
    ...extra,
    checks,
    errors,
  });
  try {
    if (isRecord(options)) {
      for (const key of Object.keys(options)) {
        if (!(WITNESS_QUORUM_OPTION_KEYS as readonly string[]).includes(key)) {
          errors.push({ code: 'witness-quorum-invalid-options', path: key, message: `unknown option "${key}"` });
        }
      }
      if (errors.length > 0) return result();
    }
    if (!Array.isArray(statements)) {
      errors.push({ code: 'invalid-witness', message: 'statements must be an array of witness statements' });
      return result();
    }
    if (threshold < 1) {
      errors.push({ code: 'witness-quorum-invalid-options', path: 'threshold', message: 'threshold must be a positive integer' });
      return result();
    }
    if (witnessKeys === null) {
      errors.push({ code: 'witness-quorum-invalid-options', path: 'witnessKeys', message: 'witnessKeys must be an object mapping keyId to a pinned P-256 public JWK' });
      return result();
    }
    for (const field of ['expectedChainId', 'expectedRootHash'] as const) {
      if (opts[field] !== undefined && typeof opts[field] !== 'string') {
        errors.push({ code: 'witness-quorum-invalid-options', path: field, message: `${field} must be a string` });
        return result();
      }
    }
    if (opts.expectedTreeSize !== undefined && (!Number.isInteger(opts.expectedTreeSize) || opts.expectedTreeSize < 1)) {
      errors.push({ code: 'witness-quorum-invalid-options', path: 'expectedTreeSize', message: 'expectedTreeSize must be a positive integer' });
      return result();
    }

    let allShapeValid = true;
    let allSignaturesValid = true;
    interface Verified {
      index: number; keyId: string; witnessId?: string;
      /** Fingerprint of the pinned key MATERIAL (not the label); two keyIds pinning the same key share it. */
      keyFingerprint: string;
      chainId: string; treeSize: number; rootHash: string;
    }
    const verified: Verified[] = [];
    for (let i = 0; i < statements.length; i += 1) {
      const shapeIssues = validateWitnessStatement(statements[i]);
      if (shapeIssues.length > 0) {
        allShapeValid = false;
        allSignaturesValid = false;
        for (const issue of shapeIssues) errors.push({ ...issue, statementIndex: i });
        continue;
      }
      const statement = statements[i] as WitnessStatement;
      const keyId = statement.witness.keyId;
      const pinned = hasOwn(witnessKeys, keyId) ? witnessKeys[keyId] : undefined;
      if (pinned === undefined) {
        allSignaturesValid = false;
        errors.push({ code: 'witness-key-missing', statementIndex: i, path: 'witness.keyId', message: `no pinned witness key for keyId "${keyId}"; the statement cannot be counted` });
        continue;
      }
      if (!isPublicP256Jwk(pinned)) {
        allSignaturesValid = false;
        errors.push({ code: 'witness-key-invalid', statementIndex: i, path: `witnessKeys.${keyId}`, message: 'pinned witness key is not a usable P-256 public JWK' });
        continue;
      }
      const single = await verifyWitnessStatement(statement, {
        witnessPublicKeyJwk: pinned,
        ...(opts.now !== undefined ? { now: opts.now } : {}),
        ...(opts.maxAgeMs !== undefined ? { maxAgeMs: opts.maxAgeMs } : {}),
      });
      if (!single.ok) {
        allSignaturesValid = false;
        for (const issue of single.errors) errors.push({ ...issue, statementIndex: i });
        continue;
      }
      verified.push({
        index: i, keyId, keyFingerprint: keyIdFromPublicKeyJwk(pinned),
        ...(statement.witness.id !== undefined && statement.witness.id.length > 0 ? { witnessId: statement.witness.id } : {}),
        chainId: statement.chainId, treeSize: statement.treeSize, rootHash: statement.rootHash,
      });
    }
    checks.statements = allShapeValid;
    checks.signatures = allShapeValid && allSignaturesValid && verified.length === statements.length;

    if (verified.length === 0) {
      errors.push({ code: 'witness-quorum-threshold-not-met', message: `no verified witness statements; threshold is ${threshold}` });
      return result();
    }

    // Target head: expected values when supplied, otherwise the first verified statement's head.
    const first = verified[0] as Verified;
    const target = {
      chainId: opts.expectedChainId ?? first.chainId,
      treeSize: opts.expectedTreeSize ?? first.treeSize,
      rootHash: opts.expectedRootHash ?? first.rootHash,
    };
    const matching: Verified[] = [];
    for (const item of verified) {
      let matches = true;
      if (item.chainId !== target.chainId) {
        matches = false;
        errors.push({ code: 'witness-chain-id-mismatch', statementIndex: item.index, path: 'chainId', message: `witness chainId "${item.chainId}" does not match the quorum head "${target.chainId}"` });
      }
      if (item.treeSize !== target.treeSize) {
        matches = false;
        errors.push({ code: 'witness-tree-size-mismatch', statementIndex: item.index, path: 'treeSize', message: `witness treeSize ${item.treeSize} does not match the quorum head ${target.treeSize}` });
      }
      if (item.rootHash !== target.rootHash) {
        matches = false;
        errors.push({ code: 'witness-root-mismatch', statementIndex: item.index, path: 'rootHash', message: 'witness rootHash does not match the quorum head' });
      }
      if (matches) matching.push(item);
    }
    checks.head = matching.length === verified.length && verified.length > 0;

    // Distinct witnesses: dedupe by keyId, by witness.id AND by the pinned key MATERIAL
    // (the same key pinned under two keyIds is one signer); a duplicate is rejected, not counted.
    const seenKeyIds = new Set<string>();
    const seenWitnessIds = new Set<string>();
    const seenKeyMaterials = new Set<string>();
    const counted: Verified[] = [];
    let distinct = true;
    for (const item of matching) {
      let duplicate = false;
      if (seenKeyIds.has(item.keyId)) {
        duplicate = true;
        errors.push({ code: 'witness-quorum-duplicate-signer', statementIndex: item.index, message: `duplicate signer: witness keyId "${item.keyId}" appears more than once in the quorum` });
      }
      if (item.witnessId !== undefined && seenWitnessIds.has(item.witnessId)) {
        duplicate = true;
        errors.push({ code: 'witness-quorum-duplicate-signer', statementIndex: item.index, message: `duplicate signer: witness id "${item.witnessId}" appears on statements from more than one keyId` });
      }
      if (seenKeyMaterials.has(item.keyFingerprint)) {
        duplicate = true;
        errors.push({ code: 'witness-quorum-duplicate-signer', statementIndex: item.index, message: `duplicate signer: the same pinned witness key material (fingerprint ${item.keyFingerprint}) is counted under more than one keyId` });
      }
      if (duplicate) {
        distinct = false;
        continue;
      }
      seenKeyIds.add(item.keyId);
      if (item.witnessId !== undefined) seenWitnessIds.add(item.witnessId);
      seenKeyMaterials.add(item.keyFingerprint);
      counted.push(item);
    }
    checks.distinct = distinct;
    checks.threshold = counted.length >= threshold;
    if (!checks.threshold) {
      errors.push({ code: 'witness-quorum-threshold-not-met', message: `need ${threshold} distinct verified witnesses for the agreed head, got ${counted.length}` });
    }
    return result({
      count: counted.length,
      witnessKeyIds: counted.map((item) => item.keyId),
      witnessIds: [...new Set(counted.map((item) => item.witnessId).filter((v): v is string => v !== undefined))],
      ...(checks.head ? { chainId: target.chainId, treeSize: target.treeSize, rootHash: target.rootHash } : {}),
    });
  } catch {
    errors.push({ code: 'witness-internal-error', message: 'witness quorum verification failed unexpectedly' });
    return result();
  }
}

export interface WitnessEquivocation {
  /** The witness key label that signed conflicting roots. */
  witnessKeyId: string;
  /** Distinct witness.id labels carried by those statements (sorted). */
  witnessIds: string[];
  chainId: string;
  treeSize: number;
  /** Distinct root hashes claimed by this keyId for this chainId+treeSize (sorted). */
  rootHashes: string[];
  /** Indexes in the input statements array of the conflicting statements. */
  statementIndexes: number[];
}

/**
 * Find equivocation: the same `witness.keyId` carrying valid-looking
 * statements that claim DIFFERENT roots for the SAME chainId and treeSize.
 * Same keyId signing different chainIds or different treeSizes is normal
 * (witnesses observe many heads) and is not reported.
 *
 * IMPORTANT: this function is synchronous and does NOT verify signatures. A
 * forged statement can claim any keyId. Only treat a result as evidence after
 * verifying the listed statements with `verifyWitnessStatement` against the
 * pinned witness key (and checking `witness.keyId`), or verify the whole set
 * with `verifyWitnessQuorum`. Malformed statements are ignored; never throws.
 */
export function findWitnessEquivocations(statements: unknown): WitnessEquivocation[] {
  if (!Array.isArray(statements)) return [];
  interface Entry { index: number; keyId: string; witnessId?: string; rootHash: string }
  const groups = new Map<string, Entry[]>();
  for (let i = 0; i < statements.length; i += 1) {
    const statement = statements[i];
    if (!isRecord(statement)) continue;
    if (statement.witnessVersion !== WITNESS_VERSION) continue;
    if (!nonEmpty(statement.chainId) || !Number.isInteger(statement.treeSize) || (statement.treeSize as number) < 1) continue;
    if (!isSha256Hex(statement.rootHash)) continue;
    const witness = statement.witness;
    if (!isRecord(witness) || !nonEmpty(witness.keyId)) continue;
    const key = `${statement.chainId as string}\u0000${String(statement.treeSize)}\u0000${witness.keyId}`;
    const entry: Entry = {
      index: i, keyId: witness.keyId, rootHash: statement.rootHash,
      ...(typeof witness.id === 'string' && witness.id.length > 0 ? { witnessId: witness.id } : {}),
    };
    const list = groups.get(key);
    if (list) list.push(entry);
    else groups.set(key, [entry]);
  }
  const output: WitnessEquivocation[] = [];
  for (const list of groups.values()) {
    const roots = [...new Set(list.map((item) => item.rootHash))].sort();
    if (roots.length < 2) continue;
    const first = list[0] as Entry;
    output.push({
      witnessKeyId: first.keyId,
      witnessIds: [...new Set(list.map((item) => item.witnessId).filter((v): v is string => v !== undefined))].sort(),
      chainId: (statements[first.index] as { chainId: string }).chainId,
      treeSize: (statements[first.index] as { treeSize: number }).treeSize,
      rootHashes: roots,
      statementIndexes: list.map((item) => item.index),
    });
  }
  output.sort((a, b) => (a.chainId < b.chainId ? -1 : a.chainId > b.chainId ? 1 : a.treeSize - b.treeSize || (a.witnessKeyId < b.witnessKeyId ? -1 : a.witnessKeyId > b.witnessKeyId ? 1 : 0)));
  return output;
}

export interface WitnessConsistencyResult {
  ok: boolean;
  chainId?: string;
  oldSize?: number;
  newSize?: number;
  errors: WitnessIssue[];
}

/**
 * Verify that two witness statements for the same chain describe consistent
 * chain heads, given an optional Merkle consistency proof produced with
 * `merkleConsistencyProof(receiptMerkleLeaves(receipts), older.treeSize)`
 * (the host must fetch the newer chain; there is no transport here).
 *
 * - chainIds must match; older.treeSize must be <= newer.treeSize.
 * - Same tree size: consistent iff rootHash is equal (no proof needed).
 * - Larger tree size: a consistency proof is REQUIRED; without one this
 *   returns ok: false (`witness-consistency-proof-missing`) rather than
 *   guessing. The proof must be for exactly these sizes and roots.
 * - Does NOT verify the statements' signatures: verify each statement with
 *   `verifyWitnessStatement` and pinned keys first. Never throws.
 */
export function verifyWitnessConsistency(
  olderStatement: unknown,
  newerStatement: unknown,
  proof?: MerkleConsistencyProof | null,
): WitnessConsistencyResult {
  const errors: WitnessIssue[] = [];
  const result = (extra: Partial<WitnessConsistencyResult> = {}): WitnessConsistencyResult => ({
    ok: errors.length === 0,
    ...extra,
    errors,
  });
  try {
    for (const [label, statement] of [['older', olderStatement], ['newer', newerStatement]] as const) {
      const shapeIssues = validateWitnessStatement(statement);
      if (shapeIssues.length > 0) {
        for (const issue of shapeIssues) errors.push({ ...issue, path: issue.path !== undefined ? `${label}.${issue.path}` : label });
      }
    }
    if (errors.length > 0) return result();
    const older = olderStatement as WitnessStatement;
    const newer = newerStatement as WitnessStatement;
    const base = { chainId: older.chainId, oldSize: older.treeSize, newSize: newer.treeSize };
    if (older.chainId !== newer.chainId) {
      errors.push({ code: 'witness-consistency-chain-mismatch', message: 'witness statements are for different chains' });
      return result(base);
    }
    if (older.treeSize > newer.treeSize) {
      errors.push({ code: 'witness-consistency-size-order', message: 'older statement treeSize is larger than newer statement treeSize' });
      return result(base);
    }
    if (proof !== undefined && proof !== null) {
      if (!isRecord(proof)) {
        errors.push({ code: 'witness-consistency-proof-mismatch', message: 'consistency proof must be an object' });
        return result(base);
      }
      const p = proof as Partial<MerkleConsistencyProof>;
      if (p.oldSize !== older.treeSize || p.newSize !== newer.treeSize || p.oldRoot !== older.rootHash || p.newRoot !== newer.rootHash) {
        errors.push({ code: 'witness-consistency-proof-mismatch', message: 'consistency proof sizes or roots do not match the witness statements' });
        return result(base);
      }
      if (!Array.isArray(p.proof)) {
        errors.push({ code: 'witness-consistency-proof-mismatch', message: 'consistency proof hashes must be an array' });
        return result(base);
      }
      if (!verifyMerkleConsistency(older.treeSize, newer.treeSize, older.rootHash, newer.rootHash, p.proof)) {
        errors.push({ code: 'witness-consistency-invalid', message: 'Merkle consistency proof does not link the older root to the newer root' });
        return result(base);
      }
      return result(base);
    }
    if (older.treeSize === newer.treeSize) {
      if (older.rootHash !== newer.rootHash) {
        errors.push({ code: 'witness-consistency-invalid', message: 'witness statements at the same treeSize claim different roots (equivocation)' });
      }
      return result(base);
    }
    errors.push({ code: 'witness-consistency-proof-missing', message: 'a Merkle consistency proof is required when the newer statement has a larger treeSize' });
    return result(base);
  } catch {
    errors.push({ code: 'witness-internal-error', message: 'witness consistency verification failed unexpectedly' });
    return result();
  }
}
