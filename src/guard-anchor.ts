/**
 * Signed guard audit anchor (anchorVersion 1) — a separate, optional artefact.
 *
 * The guard audit chain is a hash chain, not a signature: anyone who can rewrite
 * every event can recompute a consistent chain. A guard audit anchor is a signed
 * statement by a separately pinned "guard/host" key that a given guard audit
 * chain root (last event hash, or the genesis hash for an empty chain) had a
 * given length at `issuedAt`.
 *
 * Anchor shape (anchorVersion 1):
 *
 *   {
 *     anchorVersion: 1,
 *     auditRoot,          // 64-hex guard audit root (last event hash / genesis hash)
 *     chainLength,        // number of guard audit events (integer >= 0)
 *     issuedAt,           // canonical UTC timestamp
 *     signer: { keyId, id?, name? },
 *     signature: { alg: 'ES256', value }
 *   }
 *
 * Signed message: UTF-8 of `"omni-receipt-v1:guard-anchor:" + guardAnchorDigest(anchor)`
 * where guardAnchorDigest = SHA-256 hex of canonicalJson(anchor without `signature`);
 * ES256 (ECDSA P-256 + SHA-256, IEEE-P1363 r||s in unpadded base64url). The distinct
 * `guard-anchor:` prefix prevents replay of this signature as a receipt, approval,
 * checkpoint, rotation, revocation, witness or evidence-witness signature (and vice
 * versa).
 *
 * Threat model, stated plainly:
 * - A verified anchor proves ONLY that the holder of the pinned guard/host key
 *   signed the claim "the guard audit root is `auditRoot` with `chainLength`
 *   events, at `issuedAt`". Trust comes from the pinned key (`guardPublicKeyJwk`
 *   in verification / evidence packs), never from `signer.keyId`/`id`/`name`.
 * - It does NOT prove the audit content is honest, complete or actually produced
 *   by omni-guard: a host controlling the guard and the guard/host key can sign an
 *   anchor over a fabricated chain. Independent witnesses (see
 *   `src/evidence-witness.ts`) are what stop a single host from fabricating alone.
 * - The anchor does not prevent truncation or forks by itself; it binds one root
 *   and one length at one time. Freshness is verifier policy (`now`, `maxAgeMs`);
 *   an anchor dated in the future is rejected.
 * - An empty chain has the genesis root `'0'.repeat(64)` and `chainLength: 0`; an
 *   anchor over an empty chain is valid but proves nothing about any executed
 *   action.
 * - There is no key discovery, publication channel or transparency log here; the
 *   anchor must be delivered to the verifier by the host/pack.
 *
 * Unknown members of the anchor (including unknown members of `signer` or
 * `signature`) and unknown option names are rejected. Never throws for malformed
 * input in the verify API.
 *
 * Browser-safe: WebCrypto, no node:* imports, no Buffer. Zero runtime dependencies.
 */
import { fingerprint, isSha256Hex } from './hash.ts';
import { signatureEnvelopeProblem, signMessage, verifyMessage } from './keys.ts';
import { isCanonicalTimestamp, resolveNow, toCanonicalTimestamp } from './time.ts';
import { SIGNATURE_ALG } from './types.ts';
import type { PrivateKeyJwk, PublicKeyJwk, Signature, TimeInput } from './types.ts';

export const GUARD_ANCHOR_VERSION = 1 as const;
export const GUARD_ANCHOR_SIGNATURE_PREFIX = 'omni-receipt-v1:guard-anchor:';

export type GuardAnchorErrorCode =
  | 'invalid-guard-anchor'
  | 'guard-anchor-unsupported-version'
  | 'guard-anchor-malformed'
  | 'guard-anchor-invalid-signature'
  | 'guard-anchor-invalid-options'
  | 'guard-anchor-key-missing'
  | 'guard-anchor-key-invalid'
  | 'guard-anchor-key-id-mismatch'
  | 'guard-anchor-signature-invalid'
  | 'guard-anchor-root-mismatch'
  | 'guard-anchor-chain-length-mismatch'
  | 'guard-anchor-issued-in-future'
  | 'guard-anchor-stale'
  | 'guard-anchor-internal-error';

export interface GuardAnchorIssue {
  code: GuardAnchorErrorCode;
  message: string;
  /** Dotted path inside the anchor or the option name, e.g. `signer.keyId`. */
  path?: string;
}

export interface GuardAnchorSigner {
  /** Label of the guard/host signing key. A label, not a trust anchor. */
  keyId: string;
  id?: string;
  name?: string;
}

/** The signed part of a guard audit anchor: every member except `signature`. */
export interface GuardAuditAnchorBody {
  anchorVersion: typeof GUARD_ANCHOR_VERSION;
  /** 64-hex guard audit root: last event hash, or the genesis hash for an empty chain. */
  auditRoot: string;
  /** Number of guard audit events covered by the root (integer >= 0). */
  chainLength: number;
  issuedAt: string;
  signer: GuardAnchorSigner;
}

/** A signed guard audit anchor: a pinned guard/host key endorses a guard audit root. */
export interface GuardAuditAnchor extends GuardAuditAnchorBody {
  signature: Signature;
}

export interface GuardAnchorChecks {
  structure: boolean;
  signature: boolean;
  keyId?: boolean;
  root?: boolean;
  chainLength?: boolean;
  /** True when issuedAt is not in the future and, if maxAgeMs was supplied, within the age bound. */
  freshness: boolean;
}

export interface VerifyGuardAuditAnchorOptions {
  /** Pinned guard/host public key. Trust comes from this key, never from signer.keyId. */
  guardPublicKeyJwk: PublicKeyJwk;
  /** If supplied, anchor.auditRoot must equal it (64 lowercase hex). */
  expectedRoot?: string;
  /** If supplied, anchor.chainLength must equal it (integer >= 0). */
  expectedChainLength?: number;
  /** If supplied, anchor.signer.keyId must equal it. A label check, not a key pin. */
  expectedSignerKeyId?: string;
  /** Evaluation time for freshness. Defaults to the current clock. */
  now?: TimeInput;
  /** Maximum allowed age (now - issuedAt) in milliseconds. */
  maxAgeMs?: number;
}

export interface VerifyGuardAuditAnchorResult {
  ok: boolean;
  /** True only when `ok`; the guard/host key is pinned by the caller, so `ok` implies trust. */
  trusted: boolean;
  /** Lowercase hex SHA-256 of the canonical anchor body without `signature`, when computable. */
  digest?: string;
  checks: GuardAnchorChecks;
  errors: GuardAnchorIssue[];
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0;
const hasOwn = (v: object, key: string): boolean => Object.prototype.hasOwnProperty.call(v, key);

/** Exact member sets: unknown members are rejected (fail closed on typos). */
const ANCHOR_KEYS = ['anchorVersion', 'auditRoot', 'chainLength', 'issuedAt', 'signer', 'signature'] as const;
const SIGNER_KEYS = ['keyId', 'id', 'name'] as const;
const SIGNATURE_KEYS = ['alg', 'value'] as const;
const OPTION_KEYS = ['guardPublicKeyJwk', 'expectedRoot', 'expectedChainLength', 'expectedSignerKeyId', 'now', 'maxAgeMs'] as const;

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

/** The unsigned anchor body: a shallow copy of every member except `signature`. */
function unsignedBody(anchor: Record<string, unknown>): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  for (const key of Object.keys(anchor)) {
    if (key === 'signature') continue;
    body[key] = anchor[key];
  }
  return body;
}

/** SHA-256 hex of canonicalJson(anchor body without its signature). */
export function guardAnchorDigest(anchor: GuardAuditAnchor | GuardAuditAnchorBody): string {
  const candidate: unknown = anchor;
  if (!isRecord(candidate)) throw new TypeError('guardAnchorDigest: expected a guard audit anchor object');
  return fingerprint(hasOwn(candidate, 'signature') ? unsignedBody(candidate) : candidate);
}

/** The exact UTF-8 string the guard/host key signs: prefix + guardAnchorDigest. */
export function guardAnchorSigningMessage(digest: string): string {
  return `${GUARD_ANCHOR_SIGNATURE_PREFIX}${digest}`;
}

/** Shape validation for an untrusted anchor (strict member sets). Never throws. */
export function validateGuardAuditAnchor(anchor: unknown): GuardAnchorIssue[] {
  const issues: GuardAnchorIssue[] = [];
  const bad = (code: GuardAnchorErrorCode, path: string | undefined, message: string): void => {
    issues.push({ code, ...(path !== undefined ? { path } : {}), message });
  };
  if (!isRecord(anchor)) {
    bad('invalid-guard-anchor', undefined, 'guard audit anchor must be an object');
    return issues;
  }
  for (const key of Object.keys(anchor)) {
    if (!(ANCHOR_KEYS as readonly string[]).includes(key)) bad('guard-anchor-malformed', key, `unknown member "${key}"`);
  }
  if (anchor.anchorVersion !== GUARD_ANCHOR_VERSION) {
    bad('guard-anchor-unsupported-version', 'anchorVersion', `unsupported guard anchor version (this verifier implements ${GUARD_ANCHOR_VERSION})`);
  }
  if (!isSha256Hex(anchor.auditRoot)) bad('guard-anchor-malformed', 'auditRoot', 'must be 64 lowercase hex characters (guard audit root)');
  if (!Number.isInteger(anchor.chainLength) || (anchor.chainLength as number) < 0) {
    bad('guard-anchor-malformed', 'chainLength', 'must be a non-negative integer (number of guard audit events)');
  }
  if (!isCanonicalTimestamp(anchor.issuedAt)) bad('guard-anchor-malformed', 'issuedAt', 'must be a canonical UTC timestamp (Date#toISOString)');
  const signer = anchor.signer;
  if (!isRecord(signer)) {
    bad('guard-anchor-malformed', 'signer', 'must be an object');
  } else {
    for (const key of Object.keys(signer)) {
      if (!(SIGNER_KEYS as readonly string[]).includes(key)) bad('guard-anchor-malformed', `signer.${key}`, `unknown member "${key}"`);
    }
    if (!nonEmpty(signer.keyId)) bad('guard-anchor-malformed', 'signer.keyId', 'must be a non-empty string');
    if (signer.id !== undefined && typeof signer.id !== 'string') bad('guard-anchor-malformed', 'signer.id', 'must be a string');
    if (signer.name !== undefined && typeof signer.name !== 'string') bad('guard-anchor-malformed', 'signer.name', 'must be a string');
  }
  const signature = anchor.signature;
  if (isRecord(signature)) {
    for (const key of Object.keys(signature)) {
      if (!(SIGNATURE_KEYS as readonly string[]).includes(key)) bad('guard-anchor-invalid-signature', `signature.${key}`, `unknown member "${key}"`);
    }
  }
  const signatureProblem = signatureEnvelopeProblem(signature);
  if (signatureProblem) bad('guard-anchor-invalid-signature', 'signature', signatureProblem);
  return issues;
}

export interface CreateGuardAuditAnchorInput {
  /** 64-hex guard audit root (last event hash, or genesis hash for an empty chain). */
  auditRoot: string;
  /** Number of guard audit events covered by the root (integer >= 0). */
  chainLength: number;
  /** Label of the guard/host key; pin the matching public key in verifiers. */
  signerKeyId: string;
  /** Optional signer labels (id, name). */
  signer?: { id?: string; name?: string };
  /** The guard/host private P-256 JWK. Used only to sign; never stored. */
  privateKeyJwk: PrivateKeyJwk;
  /** Defaults to `now` (clock override) or the current time. */
  issuedAt?: TimeInput;
  /** Clock override for the default issuedAt. */
  now?: TimeInput;
}

/**
 * Build and sign a guard audit anchor (anchorVersion 1). Throws TypeError /
 * RangeError for invalid input (issuing helper). This endorses a guard audit root
 * with the guard/host key; it does not prove the audit content is honest.
 */
export async function createGuardAuditAnchor(input: CreateGuardAuditAnchorInput): Promise<GuardAuditAnchor> {
  if (!isRecord(input)) throw new TypeError('createGuardAuditAnchor: input is required');
  if (!isSha256Hex(input.auditRoot)) throw new TypeError('createGuardAuditAnchor: auditRoot must be 64 lowercase hex characters');
  if (!Number.isInteger(input.chainLength) || input.chainLength < 0) {
    throw new RangeError('createGuardAuditAnchor: chainLength must be a non-negative integer');
  }
  if (!nonEmpty(input.signerKeyId)) throw new TypeError('createGuardAuditAnchor: signerKeyId must be a non-empty string');
  if (!isPrivateP256Jwk(input.privateKeyJwk)) throw new TypeError('createGuardAuditAnchor: privateKeyJwk must be a P-256 private JWK');
  if (input.signer !== undefined) {
    if (!isRecord(input.signer)) throw new TypeError('createGuardAuditAnchor: signer must be an object when provided');
    for (const key of Object.keys(input.signer)) {
      if (key !== 'id' && key !== 'name') throw new TypeError(`createGuardAuditAnchor: unknown signer member "${key}"`);
    }
    if (input.signer.id !== undefined && typeof input.signer.id !== 'string') throw new TypeError('createGuardAuditAnchor: signer.id must be a string');
    if (input.signer.name !== undefined && typeof input.signer.name !== 'string') throw new TypeError('createGuardAuditAnchor: signer.name must be a string');
  }
  const body: GuardAuditAnchorBody = {
    anchorVersion: GUARD_ANCHOR_VERSION,
    auditRoot: input.auditRoot,
    chainLength: input.chainLength,
    issuedAt: toCanonicalTimestamp(input.issuedAt ?? input.now ?? Date.now(), 'issuedAt'),
    signer: {
      keyId: input.signerKeyId,
      ...(input.signer?.id !== undefined ? { id: input.signer.id } : {}),
      ...(input.signer?.name !== undefined ? { name: input.signer.name } : {}),
    },
  };
  const value = await signMessage(guardAnchorSigningMessage(guardAnchorDigest(body)), input.privateKeyJwk);
  return { ...body, signature: { alg: SIGNATURE_ALG, value } };
}

/**
 * Verify a guard audit anchor against a pinned guard/host public key. Checks the
 * strict shape (unknown members rejected), optional expected root, chain length
 * and signer keyId label, the ES256 signature, and freshness (issuedAt not in the
 * future; within maxAgeMs when supplied). Unknown option names are rejected
 * (`guard-anchor-invalid-options`). Never throws for malformed input.
 */
export async function verifyGuardAuditAnchor(anchor: unknown, options: VerifyGuardAuditAnchorOptions): Promise<VerifyGuardAuditAnchorResult> {
  const checks: GuardAnchorChecks = { structure: false, signature: false, freshness: false };
  const errors: GuardAnchorIssue[] = [];
  let digest: string | undefined;
  const result = (): VerifyGuardAuditAnchorResult => ({
    ok: errors.length === 0,
    trusted: errors.length === 0,
    ...(digest !== undefined ? { digest } : {}),
    checks,
    errors,
  });
  try {
    const opts: Partial<VerifyGuardAuditAnchorOptions> = isRecord(options) ? (options as Partial<VerifyGuardAuditAnchorOptions>) : {};
    if (isRecord(options)) {
      for (const key of Object.keys(options)) {
        if (!(OPTION_KEYS as readonly string[]).includes(key)) {
          errors.push({ code: 'guard-anchor-invalid-options', path: key, message: `unknown option "${key}"` });
        }
      }
    }
    if (errors.length > 0) return result();
    if (opts.expectedRoot !== undefined && !isSha256Hex(opts.expectedRoot)) {
      errors.push({ code: 'guard-anchor-invalid-options', path: 'expectedRoot', message: 'expectedRoot must be 64 lowercase hex characters' });
    }
    if (opts.expectedChainLength !== undefined && (!Number.isInteger(opts.expectedChainLength) || opts.expectedChainLength < 0)) {
      errors.push({ code: 'guard-anchor-invalid-options', path: 'expectedChainLength', message: 'expectedChainLength must be a non-negative integer' });
    }
    if (opts.expectedSignerKeyId !== undefined && typeof opts.expectedSignerKeyId !== 'string') {
      errors.push({ code: 'guard-anchor-invalid-options', path: 'expectedSignerKeyId', message: 'expectedSignerKeyId must be a string' });
    }
    if (opts.maxAgeMs !== undefined && (typeof opts.maxAgeMs !== 'number' || !Number.isFinite(opts.maxAgeMs) || opts.maxAgeMs < 0)) {
      errors.push({ code: 'guard-anchor-invalid-options', path: 'maxAgeMs', message: 'maxAgeMs must be a non-negative finite number' });
    }
    if (errors.length > 0) return result();
    const shapeIssues = validateGuardAuditAnchor(anchor);
    if (shapeIssues.length > 0) {
      errors.push(...shapeIssues);
      return result();
    }
    checks.structure = true;
    const value = anchor as GuardAuditAnchor;
    digest = guardAnchorDigest(value);
    if (opts.expectedSignerKeyId !== undefined) {
      checks.keyId = value.signer.keyId === opts.expectedSignerKeyId;
      if (!checks.keyId) errors.push({ code: 'guard-anchor-key-id-mismatch', path: 'signer.keyId', message: 'guard anchor signer.keyId does not match expectedSignerKeyId' });
    }
    if (opts.guardPublicKeyJwk === undefined) {
      errors.push({ code: 'guard-anchor-key-missing', path: 'guardPublicKeyJwk', message: 'a pinned guard/host public key is required to verify a guard audit anchor' });
      return result();
    }
    if (!isPublicP256Jwk(opts.guardPublicKeyJwk)) {
      errors.push({ code: 'guard-anchor-key-invalid', path: 'guardPublicKeyJwk', message: 'guard public key is not a usable P-256 public JWK (private material is rejected)' });
      return result();
    }
    const verified = await verifyMessage(guardAnchorSigningMessage(digest), value.signature.value, opts.guardPublicKeyJwk);
    if (!verified.ok) {
      errors.push(
        verified.reason === 'key-invalid'
          ? { code: 'guard-anchor-key-invalid', path: 'guardPublicKeyJwk', message: 'guard public key is not a usable P-256 public JWK' }
          : { code: 'guard-anchor-signature-invalid', path: 'signature.value', message: 'guard anchor signature did not verify with the pinned guard/host key' },
      );
      return result();
    }
    checks.signature = true;
    if (opts.expectedRoot !== undefined) {
      checks.root = value.auditRoot === opts.expectedRoot;
      if (!checks.root) errors.push({ code: 'guard-anchor-root-mismatch', path: 'auditRoot', message: 'guard anchor auditRoot does not match expectedRoot' });
    }
    if (opts.expectedChainLength !== undefined) {
      checks.chainLength = value.chainLength === opts.expectedChainLength;
      if (!checks.chainLength) errors.push({ code: 'guard-anchor-chain-length-mismatch', path: 'chainLength', message: 'guard anchor chainLength does not match expectedChainLength' });
    }
    let nowMs: number;
    try {
      nowMs = resolveNow(opts.now);
    } catch {
      errors.push({ code: 'guard-anchor-invalid-options', path: 'now', message: 'now must be a valid time' });
      return result();
    }
    const issuedMs = Date.parse(value.issuedAt);
    if (issuedMs > nowMs) {
      checks.freshness = false;
      errors.push({ code: 'guard-anchor-issued-in-future', path: 'issuedAt', message: 'guard anchor issuedAt is in the future relative to the evaluation time' });
    } else if (opts.maxAgeMs !== undefined && nowMs - issuedMs > opts.maxAgeMs) {
      checks.freshness = false;
      errors.push({ code: 'guard-anchor-stale', path: 'issuedAt', message: 'guard anchor is older than maxAgeMs at the evaluation time' });
    } else {
      checks.freshness = true;
    }
    return result();
  } catch {
    errors.push({ code: 'guard-anchor-internal-error', message: 'guard anchor verification failed unexpectedly' });
    return result();
  }
}
