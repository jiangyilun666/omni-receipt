/**
 * Signed chain checkpoints (anchoring) — an optional, separate artefact.
 *
 * A checkpoint is a signer's signed statement of "at this moment, chain `chainId`
 * had head digest `headDigest` at seq `seq`". It does not change the receipt wire
 * format (format version 1 is unchanged) and is not embedded in receipts.
 *
 * Signed message: UTF-8 of `"omni-receipt-v1:checkpoint:" + checkpointDigest(body)`
 * where checkpointDigest = SHA-256 hex of canonicalJson(checkpoint without its
 * `signature` member); ES256 then hashes that message with SHA-256. The distinct
 * `checkpoint:` prefix prevents a checkpoint signature from being replayed as a
 * receipt or approval signature (and vice versa).
 *
 * Threat model, stated plainly:
 * - A TRUSTED checkpoint (one whose signer public key the verifier pins and which
 *   the verifier obtained through a trusted channel) lets the verifier detect
 *   truncation of the receipt chain before `seq`, and forks/different histories
 *   that disagree at `seq`. Extra receipts after `seq` are allowed as long as the
 *   prefix up to `seq` matches.
 * - Nothing here is a transparency log, a trusted timestamp authority, a
 *   publication/witness mechanism or a proof that the signer will keep signing.
 *   A signer who holds the private key can sign a checkpoint over a fork.
 * - A checkpoint for an OLDER seq is allowed (it simply anchors less history).
 * - Pinning the checkpoint signer public key is the verifier's job. `signer.keyId`
 *   is a self-declared label, not a trust anchor. There is no embedded key in a
 *   checkpoint, so unlike a bundle there is no "self-consistent but untrusted"
 *   mode: `verifyChainCheckpoint` fails closed without a pinned signer key.
 * - The checkpoint signature proves the signer signed the head digest; it does
 *   not prove any receipt's issuer key or approval was valid. Chain verification
 *   still runs against pinned issuer/approver keys.
 *
 * Browser-safe: WebCrypto, no node:* imports, zero runtime dependencies.
 */
import { fingerprint, isSha256Hex } from './hash.ts';
import { signatureEnvelopeProblem, signMessage, verifyMessage } from './keys.ts';
import { receiptBodyDigest, verifyReceiptChain } from './receipt.ts';
import { isCanonicalTimestamp, resolveNow, toCanonicalTimestamp } from './time.ts';
import { RECEIPT_VERSION, SIGNATURE_ALG } from './types.ts';
import type {
  PrivateKeyJwk, PublicKeyJwk, ReceiptBody, Signature, TimeInput, VerificationErrorCode, VerificationIssue,
  VerifyReceiptChainOptions, VerifyReceiptChainResult,
} from './types.ts';

export const CHECKPOINT_VERSION = 1 as const;
export const CHECKPOINT_SIGNATURE_PREFIX = 'omni-receipt-v1:checkpoint:';

/** Checkpoint-specific error codes. Chain/receipt codes from VerificationErrorCode may also appear. */
export type CheckpointErrorCode =
  | 'invalid-checkpoint'
  | 'checkpoint-unsupported-version'
  | 'checkpoint-invalid-signature'
  | 'checkpoint-invalid-options'
  | 'checkpoint-signer-key-missing'
  | 'checkpoint-signer-key-invalid'
  | 'checkpoint-signer-key-id-mismatch'
  | 'checkpoint-signature-invalid'
  | 'checkpoint-not-yet-valid'
  | 'checkpoint-expired'
  | 'checkpoint-chain-mismatch'
  | 'chain-behind-checkpoint'
  | 'checkpoint-fork';

export interface CheckpointSigner {
  /** Label for the signer's key. A label, not a trust anchor. */
  keyId: string;
  id?: string;
  name?: string;
}

/** The signed part of a checkpoint: every member except `signature`. */
export interface CheckpointBody {
  checkpointVersion: typeof CHECKPOINT_VERSION;
  chainId: string;
  /** Last covered receipt seq (>= 1). */
  seq: number;
  /** Digest of the receipt body at `seq` (the head at checkpoint time). */
  headDigest: string;
  /** body.id of the receipt at `seq`, when the creator recorded it. */
  headReceiptId?: string;
  issuedAt: string;
  signer: CheckpointSigner;
}

/** A signed chain checkpoint. */
export interface ChainCheckpoint extends CheckpointBody {
  signature: Signature;
}

export interface CheckpointIssue extends Omit<VerificationIssue, 'code'> {
  code: CheckpointErrorCode | VerificationErrorCode;
  /** Index into the receipts array for chain-related issues. */
  index?: number;
  /** Chain seq the failing receipt / checkpoint refers to, when readable. */
  seq?: number;
}

export interface CheckpointChecks {
  structure: boolean;
  signature: boolean;
  /** True when no `maxAgeMs` policy was supplied, or the age check passed. */
  freshness: boolean;
  /** Present only when `expectedSignerKeyId` was supplied. */
  signerKeyId?: boolean;
}

export interface VerifyCheckpointOptions {
  /**
   * Pinned signer public key. REQUIRED: a checkpoint has no embedded key, so
   * without it verification fails closed (`checkpoint-signer-key-missing`).
   */
  signerPublicKeyJwk?: PublicKeyJwk;
  /** Evaluation time for the `maxAgeMs` policy. Defaults to the current clock. */
  now?: TimeInput;
  /**
   * Optional freshness policy: reject when `issuedAt` is in the future
   * (`checkpoint-not-yet-valid`) or older than this many milliseconds
   * (`checkpoint-expired`, i.e. now - issuedAt > maxAgeMs). This is verifier
   * policy, not a timestamp authority.
   */
  maxAgeMs?: number;
  /** If supplied, checkpoint.signer.keyId must equal it. */
  expectedSignerKeyId?: string;
}

export interface VerifyCheckpointResult {
  ok: boolean;
  /**
   * True only when `ok` and the caller supplied the pinned signer key. A
   * checkpoint carries no self-declared key, so `ok` already requires the pin;
   * the flag exists for symmetry with bundle results.
   */
  trusted: boolean;
  /** Lowercase hex SHA-256 of canonical checkpoint body, when computable. */
  digest?: string;
  checks: CheckpointChecks;
  errors: CheckpointIssue[];
}

export interface CreateChainCheckpointInput {
  /** A contiguous chain of receipts starting at seq 1 (not a slice). */
  receipts: unknown;
  /** Optional expected chainId; when supplied it must match the receipts. */
  chainId?: string;
  /** Label for the signer's key; copied into signer.keyId. */
  signerKeyId: string;
  signer?: { id?: string; name?: string };
  /** Signer's private P-256 JWK. Never stored in the checkpoint. */
  privateKeyJwk: PrivateKeyJwk;
  /** Defaults to `now` (clock override) or the current time. */
  issuedAt?: TimeInput;
  /** Clock override for the default issuedAt. */
  now?: TimeInput;
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0;
const hasOwn = (v: object, key: string): boolean => Object.prototype.hasOwnProperty.call(v, key);

/** Copy the listed own members that are !== undefined. */
function defined(source: object | undefined, keys: readonly string[]): Record<string, unknown> {
  const record = source as Record<string, unknown> | undefined;
  const out: Record<string, unknown> = {};
  if (record) for (const key of keys) if (record[key] !== undefined) out[key] = record[key];
  return out;
}

/** The unsigned checkpoint body: a shallow copy of every member except `signature`. */
function unsignedBody(checkpoint: Record<string, unknown>): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  for (const key of Object.keys(checkpoint)) {
    if (key === 'signature') continue;
    body[key] = checkpoint[key];
  }
  return body;
}

/** SHA-256 hex of canonicalJson(checkpoint body without its signature). */
export function checkpointDigest(checkpoint: ChainCheckpoint | CheckpointBody): string {
  const candidate: unknown = checkpoint;
  if (!isRecord(candidate)) throw new TypeError('checkpointDigest: expected a checkpoint object');
  const record = candidate as Record<string, unknown>;
  return fingerprint(hasOwn(record, 'signature') ? unsignedBody(record) : record);
}

/** The exact UTF-8 string the signer signs: prefix + checkpointDigest. */
export function checkpointSigningMessage(digest: string): string {
  return `${CHECKPOINT_SIGNATURE_PREFIX}${digest}`;
}

/**
 * Build and sign a checkpoint over a contiguous receipt chain starting at seq 1.
 * Throws on an empty, non-chain or inconsistent chain or invalid input. Does NOT
 * verify receipt signatures (the caller should verify the chain separately);
 * it checks the chain links are contiguous and consistent so the checkpoint
 * commits to one coherent head. Extra fields on receipts are digest-covered by
 * receiptBodyDigest as usual.
 */
export async function createChainCheckpoint(input: CreateChainCheckpointInput): Promise<ChainCheckpoint> {
  if (!isRecord(input)) throw new TypeError('createChainCheckpoint: input is required');
  if (!nonEmpty(input.signerKeyId)) throw new TypeError('createChainCheckpoint: signerKeyId must be a non-empty string');
  if (input.signer !== undefined) {
    if (!isRecord(input.signer)) throw new TypeError('createChainCheckpoint: signer must be an object when provided');
    for (const field of ['id', 'name'] as const) {
      if (input.signer[field] !== undefined && typeof input.signer[field] !== 'string') {
        throw new TypeError(`createChainCheckpoint: signer.${field} must be a string`);
      }
    }
  }
  if (input.chainId !== undefined && !nonEmpty(input.chainId)) {
    throw new TypeError('createChainCheckpoint: chainId must be a non-empty string when provided');
  }
  if (!Array.isArray(input.receipts) || input.receipts.length === 0) {
    throw new TypeError('createChainCheckpoint: receipts must be a non-empty array');
  }
  const receipts = input.receipts;
  let derivedChainId: string | undefined;
  let previousDigest: string | null = null;
  let headDigest: string | null = null;
  let headReceiptId: string | undefined;

  for (let index = 0; index < receipts.length; index += 1) {
    const receipt: unknown = receipts[index];
    const body = isRecord(receipt) && isRecord(receipt.body) ? receipt.body : undefined;
    if (body === undefined) {
      throw new TypeError(`createChainCheckpoint: receipts[${index}] is not a receipt with a body object`);
    }
    if (body.version !== RECEIPT_VERSION) {
      throw new TypeError(`createChainCheckpoint: receipts[${index}].body.version must be ${RECEIPT_VERSION}`);
    }
    const chain = isRecord(body.chain) ? body.chain : undefined;
    if (chain === undefined) {
      throw new TypeError(`createChainCheckpoint: receipts[${index}] has no chain link (expected a contiguous chain starting at seq 1)`);
    }
    const expectedSeq = index + 1;
    if (chain.seq !== expectedSeq) {
      throw new RangeError(`createChainCheckpoint: chain is not contiguous at receipts[${index}]: expected seq ${expectedSeq}, found ${String(chain.seq)}`);
    }
    if (!nonEmpty(chain.chainId)) throw new TypeError(`createChainCheckpoint: receipts[${index}].body.chain.chainId must be a non-empty string`);
    if (index === 0) {
      derivedChainId = chain.chainId;
      if (chain.prevReceipt !== null) {
        throw new RangeError('createChainCheckpoint: receipts[0].body.chain.prevReceipt must be null for seq 1 (a chain slice is not a checkpointable chain)');
      }
    } else {
      if (chain.chainId !== derivedChainId) {
        throw new Error(`createChainCheckpoint: receipts[${index}] has a different chainId (${String(chain.chainId)}) than the first receipt (${String(derivedChainId)})`);
      }
      if (chain.prevReceipt !== previousDigest) {
        throw new Error(`createChainCheckpoint: receipts[${index}].body.chain.prevReceipt does not equal the digest of the previous receipt`);
      }
    }
    let digest: string;
    try {
      digest = receiptBodyDigest(body as unknown as ReceiptBody);
    } catch {
      throw new TypeError(`createChainCheckpoint: receipts[${index}].body is not canonicalizable JSON data`);
    }
    previousDigest = digest;
    headDigest = digest;
    if (index === receipts.length - 1) {
      headReceiptId = nonEmpty(body.id) ? body.id : undefined;
    }
  }
  if (derivedChainId === undefined || headDigest === null) {
    throw new TypeError('createChainCheckpoint: receipts must be a non-empty contiguous chain');
  }
  if (input.chainId !== undefined && input.chainId !== derivedChainId) {
    throw new Error('createChainCheckpoint: chainId does not match the receipts');
  }
  const issuedAt = input.issuedAt !== undefined
    ? toCanonicalTimestamp(input.issuedAt, 'issuedAt')
    : toCanonicalTimestamp(input.now ?? Date.now(), 'issuedAt');
  const body: CheckpointBody = {
    checkpointVersion: CHECKPOINT_VERSION,
    chainId: derivedChainId,
    seq: receipts.length,
    headDigest,
    ...(headReceiptId !== undefined ? { headReceiptId } : {}),
    issuedAt,
    signer: { keyId: input.signerKeyId, ...defined(input.signer, ['id', 'name']) } as CheckpointSigner,
  };
  const digest = fingerprint(body);
  return {
    ...body,
    signature: { alg: SIGNATURE_ALG, value: await signMessage(checkpointSigningMessage(digest), input.privateKeyJwk) },
  };
}

/** Shape validation for an untrusted checkpoint. Never throws. */
export function validateChainCheckpoint(checkpoint: unknown): CheckpointIssue[] {
  const issues: CheckpointIssue[] = [];
  const bad = (code: CheckpointErrorCode, path: string | undefined, message: string): void => {
    issues.push({ code, ...(path !== undefined ? { path } : {}), message });
  };
  if (!isRecord(checkpoint)) {
    bad('invalid-checkpoint', undefined, 'checkpoint must be an object');
    return issues;
  }
  if (checkpoint.checkpointVersion !== CHECKPOINT_VERSION) {
    bad('checkpoint-unsupported-version', 'checkpointVersion', `unsupported checkpointVersion; this verifier implements ${CHECKPOINT_VERSION}`);
  }
  if (!nonEmpty(checkpoint.chainId)) bad('invalid-checkpoint', 'chainId', 'must be a non-empty string');
  if (!Number.isInteger(checkpoint.seq) || (checkpoint.seq as number) < 1) bad('invalid-checkpoint', 'seq', 'must be an integer >= 1');
  if (!isSha256Hex(checkpoint.headDigest)) bad('invalid-checkpoint', 'headDigest', 'must be 64 lowercase hex characters (SHA-256 of the head receipt body)');
  if (checkpoint.headReceiptId !== undefined && !nonEmpty(checkpoint.headReceiptId)) bad('invalid-checkpoint', 'headReceiptId', 'must be a non-empty string when present');
  if (!isCanonicalTimestamp(checkpoint.issuedAt)) bad('invalid-checkpoint', 'issuedAt', 'must be a canonical UTC timestamp (Date#toISOString)');
  const signer = checkpoint.signer;
  if (!isRecord(signer)) {
    bad('invalid-checkpoint', 'signer', 'must be an object');
  } else {
    if (!nonEmpty(signer.keyId)) bad('invalid-checkpoint', 'signer.keyId', 'must be a non-empty string');
    if (signer.id !== undefined && typeof signer.id !== 'string') bad('invalid-checkpoint', 'signer.id', 'must be a string');
    if (signer.name !== undefined && typeof signer.name !== 'string') bad('invalid-checkpoint', 'signer.name', 'must be a string');
  }
  const signatureProblem = signatureEnvelopeProblem(checkpoint.signature);
  if (signatureProblem !== null) bad('checkpoint-invalid-signature', 'signature', signatureProblem);
  return issues;
}

/**
 * Verify a signed checkpoint. Never throws.
 *
 * Checks: structure (version, fields, signature envelope), canonical digest,
 * pinned signer key required, ES256 signature, optional expected signer keyId and
 * optional freshness policy (`maxAgeMs`). `signer.keyId` is a label; trust comes
 * only from the caller-supplied `signerPublicKeyJwk` (the key the caller pinned).
 */
export async function verifyChainCheckpoint(
  checkpoint: unknown,
  options: VerifyCheckpointOptions = {},
): Promise<VerifyCheckpointResult> {
  const checks: CheckpointChecks = { structure: false, signature: false, freshness: false };
  const errors: CheckpointIssue[] = [];
  let digest: string | undefined;
  let pinnedKeySupplied = false;
  const result = (): VerifyCheckpointResult => ({
    ok: errors.length === 0,
    trusted: errors.length === 0 && pinnedKeySupplied,
    ...(digest !== undefined ? { digest } : {}),
    checks,
    errors,
  });
  try {
    const opts: Partial<VerifyCheckpointOptions> = isRecord(options) ? (options as Partial<VerifyCheckpointOptions>) : {};
    if (opts.expectedSignerKeyId !== undefined) checks.signerKeyId = false;

    const shapeIssues = validateChainCheckpoint(checkpoint);
    if (shapeIssues.length > 0) {
      errors.push(...shapeIssues);
      return result();
    }
    checks.structure = true;
    const raw = checkpoint as Record<string, unknown>;
    const cp = checkpoint as unknown as ChainCheckpoint;
    try {
      digest = checkpointDigest(cp);
    } catch {
      checks.structure = false;
      errors.push({ code: 'invalid-checkpoint', path: 'checkpoint', message: 'checkpoint body is not canonicalizable JSON data' });
      return result();
    }

    if (opts.expectedSignerKeyId !== undefined) {
      checks.signerKeyId = cp.signer.keyId === opts.expectedSignerKeyId;
      if (!checks.signerKeyId) {
        errors.push({ code: 'checkpoint-signer-key-id-mismatch', path: 'signer.keyId', message: 'checkpoint signer.keyId does not match expectedSignerKeyId' });
      }
    }
    if (opts.signerPublicKeyJwk === undefined) {
      errors.push({ code: 'checkpoint-signer-key-missing', path: 'signerPublicKeyJwk', message: 'a pinned signer public key is required to verify a checkpoint (a checkpoint embeds no key)' });
      return result();
    }
    pinnedKeySupplied = true;
    const signature = raw.signature as unknown as Signature;
    const verified = await verifyMessage(checkpointSigningMessage(digest), signature.value, opts.signerPublicKeyJwk as PublicKeyJwk);
    if (!verified.ok) {
      errors.push(verified.reason === 'key-invalid'
        ? { code: 'checkpoint-signer-key-invalid', path: 'signerPublicKeyJwk', message: 'checkpoint signer public key is not a valid P-256 JWK' }
        : { code: 'checkpoint-signature-invalid', path: 'signature.value', message: 'checkpoint signature did not verify over the canonical checkpoint body' });
      return result();
    }
    checks.signature = true;

    // Freshness policy (optional). Without maxAgeMs the age is not limited.
    let maxAgeMs: number | undefined;
    if (opts.maxAgeMs !== undefined) {
      if (typeof opts.maxAgeMs !== 'number' || !Number.isFinite(opts.maxAgeMs) || opts.maxAgeMs < 0) {
        errors.push({ code: 'checkpoint-invalid-options', path: 'maxAgeMs', message: 'maxAgeMs must be a finite number >= 0' });
        return result();
      }
      maxAgeMs = opts.maxAgeMs;
    }
    if (opts.now !== undefined || maxAgeMs !== undefined) {
      let nowMs: number;
      try {
        nowMs = resolveNow(opts.now);
      } catch {
        errors.push({ code: 'checkpoint-invalid-options', path: 'now', message: 'now must be a valid time' });
        return result();
      }
      if (maxAgeMs === undefined) {
        checks.freshness = true;
      } else {
        const issuedMs = Date.parse(cp.issuedAt);
        const ageMs = nowMs - issuedMs;
        if (ageMs < 0) {
          checks.freshness = false;
          errors.push({ code: 'checkpoint-not-yet-valid', path: 'issuedAt', message: 'checkpoint issuedAt is after the evaluation time' });
        } else if (ageMs > maxAgeMs) {
          checks.freshness = false;
          errors.push({ code: 'checkpoint-expired', path: 'issuedAt', message: `checkpoint is older than maxAgeMs (${maxAgeMs} ms) at the evaluation time` });
        } else {
          checks.freshness = true;
        }
      }
    } else {
      checks.freshness = true;
    }
    return result();
  } catch {
    errors.push({ code: 'internal-error', message: 'checkpoint verification failed unexpectedly' });
    return result();
  }
}

export interface VerifyChainAgainstCheckpointOptions
  extends Omit<VerifyReceiptChainOptions, 'start' | 'prevDigest'>, VerifyCheckpointOptions {}

export interface VerifyChainAgainstCheckpointResult {
  ok: boolean;
  /** True only when `ok` (which already requires pinned issuer and checkpoint-signer keys). */
  trusted: boolean;
  chainId?: string;
  checkpointSeq?: number;
  /** Receipts fully verified by the chain step. */
  receiptsChecked: number;
  checks: { checkpoint: CheckpointChecks; chainOk: boolean };
  /** Lowercase hex SHA-256 of the canonical checkpoint body, when computable. */
  digest?: string;
  /** The underlying chain verification result (for detailed per-receipt placement). */
  chain: VerifyReceiptChainResult;
  errors: CheckpointIssue[];
}

/**
 * Verify a full receipt chain (starting at seq 1) AND a checkpoint over it. Never
 * throws.
 *
 * Requires the receipts to verify as a chain against pinned issuer (and, with
 * approvals, approver) keys AND the checkpoint to verify against a pinned signer
 * key. Then compares:
 * - chainId must equal the checkpoint's chainId -> `checkpoint-chain-mismatch`;
 * - the receipts must cover at least checkpoint.seq -> otherwise `chain-behind-checkpoint`
 *   (the chain is shorter than the trusted checkpoint: truncation);
 * - the digest of the receipt at checkpoint.seq must equal checkpoint.headDigest
 *   (and body.id must equal headReceiptId when recorded) -> otherwise `checkpoint-fork`.
 *
 * Receipts after checkpoint.seq are allowed as long as the prefix matches; the
 * checkpoint does not claim anything about them.
 */
export async function verifyChainAgainstCheckpoint(
  receipts: unknown,
  checkpoint: unknown,
  options: Partial<VerifyChainAgainstCheckpointOptions> = {},
): Promise<VerifyChainAgainstCheckpointResult> {
  const errors: CheckpointIssue[] = [];
  let chain: VerifyReceiptChainResult = { ok: false, checked: 0, errors: [] };
  let checks: { checkpoint: CheckpointChecks; chainOk: boolean } = {
    checkpoint: { structure: false, signature: false, freshness: false },
    chainOk: false,
  };
  let digest: string | undefined;
  let checkpointResult: VerifyCheckpointResult | undefined;
  try {
    const opts: Partial<VerifyChainAgainstCheckpointOptions> = isRecord(options)
      ? (options as Partial<VerifyChainAgainstCheckpointOptions>)
      : {};

    checkpointResult = await verifyChainCheckpoint(checkpoint, {
      ...(opts.signerPublicKeyJwk !== undefined ? { signerPublicKeyJwk: opts.signerPublicKeyJwk } : {}),
      ...(opts.now !== undefined ? { now: opts.now } : {}),
      ...(opts.maxAgeMs !== undefined ? { maxAgeMs: opts.maxAgeMs } : {}),
      ...(opts.expectedSignerKeyId !== undefined ? { expectedSignerKeyId: opts.expectedSignerKeyId } : {}),
    });
    digest = checkpointResult.digest;

    chain = await verifyReceiptChain(receipts, {
      issuerPublicKeyJwk: opts.issuerPublicKeyJwk as PublicKeyJwk,
      ...(opts.approverPublicKeyJwk !== undefined ? { approverPublicKeyJwk: opts.approverPublicKeyJwk } : {}),
      ...(opts.now !== undefined ? { now: opts.now } : {}),
      ...(opts.requireApproval !== undefined ? { requireApproval: opts.requireApproval } : {}),
      ...(opts.expectedIssuerKeyId !== undefined ? { expectedIssuerKeyId: opts.expectedIssuerKeyId } : {}),
      ...(opts.expectedApproverKeyId !== undefined ? { expectedApproverKeyId: opts.expectedApproverKeyId } : {}),
    });
    checks = { checkpoint: checkpointResult.checks, chainOk: chain.ok };
    for (const issue of checkpointResult.errors) errors.push(issue);
    for (const issue of chain.errors) {
      errors.push({
        code: issue.code,
        message: issue.message,
        ...(issue.path !== undefined ? { path: issue.path } : {}),
        index: issue.index,
        ...(issue.seq !== undefined ? { seq: issue.seq } : {}),
      });
    }

    if (checkpointResult.ok && chain.ok) {
      const cp = checkpoint as unknown as ChainCheckpoint;
      const list: unknown[] = Array.isArray(receipts) ? receipts : [];
      const first = list.length > 0 && isRecord(list[0]) && isRecord(list[0].body) && isRecord(list[0].body.chain)
        ? list[0].body.chain
        : undefined;
      const chainId = first !== undefined && nonEmpty(first.chainId) ? first.chainId : undefined;
      if (chainId === undefined) {
        errors.push({ code: 'chain-behind-checkpoint', message: 'the receipt chain covers no receipts, so it cannot contain the checkpointed head' });
      } else if (chainId !== cp.chainId) {
        errors.push({ code: 'checkpoint-chain-mismatch', path: 'chainId', message: `checkpoint chainId "${cp.chainId}" does not match the receipt chain "${chainId}"` });
      } else if (list.length < cp.seq) {
        errors.push({
          code: 'chain-behind-checkpoint', path: 'seq', seq: cp.seq, index: list.length,
          message: `the receipt chain ends at seq ${list.length}, behind the trusted checkpoint at seq ${cp.seq}`,
        });
      } else {
        const covered: unknown = list[cp.seq - 1];
        const body = isRecord(covered) && isRecord(covered.body) ? covered.body : undefined;
        let headDigest: string | undefined;
        try {
          headDigest = body !== undefined ? receiptBodyDigest(body as unknown as ReceiptBody) : undefined;
        } catch {
          headDigest = undefined;
        }
        if (headDigest !== cp.headDigest) {
          errors.push({
            code: 'checkpoint-fork', path: 'headDigest', seq: cp.seq, index: cp.seq - 1,
            message: 'the receipt at checkpoint.seq does not have the digest recorded in the trusted checkpoint (fork or rewritten history)',
          });
        } else if (cp.headReceiptId !== undefined && body !== undefined && body.id !== cp.headReceiptId) {
          errors.push({
            code: 'checkpoint-fork', path: 'headReceiptId', seq: cp.seq, index: cp.seq - 1,
            message: 'the receipt at checkpoint.seq does not have the id recorded in the trusted checkpoint',
          });
        }
      }
    }
    const ok = errors.length === 0;
    const list: unknown[] = Array.isArray(receipts) ? receipts : [];
    const first = list.length > 0 && isRecord(list[0]) && isRecord(list[0].body) && isRecord(list[0].body.chain) ? list[0].body.chain : undefined;
    return {
      ok,
      trusted: ok && checkpointResult.trusted,
      ...(first !== undefined && nonEmpty(first.chainId) ? { chainId: first.chainId } : {}),
      checkpointSeq: isRecord(checkpoint) && typeof checkpoint.seq === 'number' ? (checkpoint.seq as number) : undefined,
      receiptsChecked: chain.checked,
      checks,
      ...(digest !== undefined ? { digest } : {}),
      chain,
      errors,
    };
  } catch {
    errors.push({ code: 'internal-error', message: 'chain/checkpoint verification failed unexpectedly' });
    return {
      ok: false,
      trusted: false,
      receiptsChecked: chain.checked,
      checks,
      ...(digest !== undefined ? { digest } : {}),
      chain,
      errors,
    };
  }
}
