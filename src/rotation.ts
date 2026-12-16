/**
 * Signed key-rotation statements (rotationVersion 1) — an optional, separate
 * artefact. Receipts, approvals, chains, bundles and checkpoints are unchanged:
 * a rotation statement is a signed endorsement of a NEW key by an OLD key.
 *
 * Statement shape (rotationVersion 1):
 *
 *   {
 *     rotationVersion: 1,
 *     oldKey: { keyId, publicKeyJwk? },
 *     newKey: { keyId, publicKeyJwk },
 *     issuedAt, notBefore?, reason?,
 *     signature: { alg: 'ES256', value }
 *   }
 *
 * Signed message: UTF-8 of `"omni-receipt-v1:rotation:" + rotationDigest(body)`
 * where rotationDigest = SHA-256 hex of canonicalJson(statement without its
 * `signature` member) and the signature is ES256 (ECDSA P-256 + SHA-256,
 * IEEE-P1363 r||s in unpadded base64url). The distinct `rotation:` prefix
 * prevents a rotation signature from being replayed as a receipt, approval,
 * checkpoint or revocation-list signature (and vice versa).
 *
 * Threat model, stated plainly:
 * - A valid rotation statement proves: the holder of the OLD private key signed
 *   a statement endorsing the NEW public key, at the signed `issuedAt`, and
 *   (when the old public key is embedded) that the old key is the one the
 *   verifier pinned.
 * - It proves that ONLY IF the old key was uncompromised at signing time. An
 *   attacker who holds a stolen old key can sign a rotation to their own key.
 *   A rotation statement is NOT a revocation of the old key and NOT proof that
 *   the new key is uncompromised, that any receipt signed by either key is
 *   valid, or that the old key holder still endorses the new key later.
 * - Trust comes from the verifier pinning the OLD public key (or its
 *   fingerprint) — never from the `oldKey.keyId` label or from an embedded key
 *   alone. Chain walking (`resolveRotatedKey` / `verifyKeyRotationChain`) starts
 *   from the verifier's pinned root key; it does not trust any key it merely
 *   finds inside a statement.
 * - Existing receipts reference their signing key's `keyId` and are NOT
 *   rewritten by a rotation. A verifier that wants to accept a receipt signed
 *   by a rotated-to key resolves the key chain from its pinned root and checks
 *   the receipt against the current key (or any key it explicitly accepts).
 *   Rotations say nothing about approval validity, freshness or replay.
 * - Combine rotations with signed revocation lists (`src/revocation.ts`):
 *   rotation says "old endorsed new"; revocation says "stop accepting this
 *   key/receipt/approval". Neither is retroactive proof of safety, and neither
 *   removes the need for key custody.
 *
 * Browser-safe: WebCrypto, no node:* imports, no Buffer. Zero runtime
 * dependencies.
 */
import { fingerprint, isSha256Hex } from './hash.ts';
import { keyIdFromPublicKeyJwk, signatureEnvelopeProblem, signMessage, verifyMessage } from './keys.ts';
import { isCanonicalTimestamp, resolveNow, toCanonicalTimestamp } from './time.ts';
import { SIGNATURE_ALG } from './types.ts';
import type { PrivateKeyJwk, PublicKeyJwk, Signature, TimeInput, VerificationIssue } from './types.ts';

export const ROTATION_VERSION = 1 as const;
export const ROTATION_SIGNATURE_PREFIX = 'omni-receipt-v1:rotation:';

export type RotationErrorCode =
  | 'invalid-rotation'
  | 'rotation-unsupported-version'
  | 'rotation-invalid-signature'
  | 'rotation-invalid-options'
  | 'rotation-old-key-missing'
  | 'rotation-old-key-invalid'
  | 'rotation-old-key-mismatch'
  | 'rotation-old-key-id-mismatch'
  | 'rotation-key-id-mismatch'
  | 'rotation-signature-invalid'
  | 'rotation-not-yet-effective'
  | 'rotation-branching'
  | 'rotation-duplicate'
  | 'rotation-cycle'
  | 'rotation-gap'
  | 'rotation-unexpected-key';

export interface RotationIssue extends Omit<VerificationIssue, 'code'> {
  code: RotationErrorCode;
  /** Index into the statements array for chain-resolution issues. */
  index?: number;
}

/** A key reference inside a rotation statement. `publicKeyJwk` is required for `newKey`. */
export interface RotationKeyRef {
  /** Label carried in the statement. A label, not a trust anchor. */
  keyId: string;
  publicKeyJwk?: PublicKeyJwk;
}

/** The signed part of a rotation statement: every member except `signature`. */
export interface KeyRotationBody {
  rotationVersion: typeof ROTATION_VERSION;
  oldKey: RotationKeyRef;
  newKey: RotationKeyRef & { publicKeyJwk: PublicKeyJwk };
  issuedAt: string;
  /** The new key is not effective before this time (verifier policy). */
  notBefore?: string;
  reason?: string;
}

/** A signed key-rotation statement: the old key endorses the new key. */
export interface KeyRotationStatement extends KeyRotationBody {
  signature: Signature;
}

export interface RotationChecks {
  structure: boolean;
  /** True when the caller pinned the old key (JWK or fingerprint) and it matched. */
  oldKey: boolean;
  signature: boolean;
  /** True when no `notBefore` was supplied, or the evaluation time is at/after it. */
  effective: boolean;
}

export interface VerifyKeyRotationOptions {
  /**
   * Pinned OLD public key. Required for trust unless `expectedOldKeyFingerprint`
   * is supplied (a fingerprint pin resolves the embedded old public key).
   */
  expectedOldKeyJwk?: PublicKeyJwk;
  /** If supplied, statement.oldKey.keyId must equal it. A label check, not a key pin. */
  expectedOldKeyId?: string;
  /** Pinned old-key fingerprint (64 lowercase hex); resolves the embedded old public key. */
  expectedOldKeyFingerprint?: string;
  /** Evaluation time for `notBefore`. Defaults to the current clock. */
  now?: TimeInput;
}

export interface VerifyKeyRotationResult {
  ok: boolean;
  /** True only when `ok` and a pinned old key (JWK or fingerprint) was supplied. */
  trusted: boolean;
  /** Lowercase hex SHA-256 of the canonical rotation body, when computable. */
  digest?: string;
  oldKeyFingerprint?: string;
  newKeyFingerprint?: string;
  checks: RotationChecks;
  errors: RotationIssue[];
}

export interface CreateKeyRotationInput {
  /** Label of the old key (must be non-empty and differ from newKeyId). */
  oldKeyId: string;
  /** Old private P-256 JWK. Used only to sign; never stored in the statement. */
  oldPrivateKeyJwk: PrivateKeyJwk;
  /** Label of the new key (must be non-empty and differ from oldKeyId). */
  newKeyId: string;
  /** New public P-256 JWK (no private `d`). */
  newPublicKeyJwk: PublicKeyJwk;
  /** Defaults to `now` (clock override) or the current time. */
  issuedAt?: TimeInput;
  /** Optional effectiveness time; must not be before `issuedAt`. */
  notBefore?: TimeInput;
  reason?: string;
  /** Clock override for the default issuedAt. */
  now?: TimeInput;
}

export interface ResolveRotatedKeyInput {
  /** Pinned root public key: the trust anchor the walk starts from. */
  rootPublicKeyJwk: PublicKeyJwk;
  /** Optional label of the root key; when supplied, the first oldKey.keyId must equal it. */
  rootKeyId?: string;
  /** Candidate rotation statements (any order); unrelated statements are ignored. */
  statements: unknown;
  /** Evaluation time for each statement's `notBefore`. Defaults to the current clock. */
  now?: TimeInput;
  /** Optional expectation: the resolved key must have this keyId (detects a gap). */
  expectedKeyId?: string;
  /** Optional expectation: the resolved key must have this public key (detects a gap). */
  expectedPublicKeyJwk?: PublicKeyJwk;
  /** Optional expectation: the resolved key must have this fingerprint (detects a gap). */
  expectedKeyFingerprint?: string;
}

export interface ResolvedKeyState {
  keyId?: string;
  publicKeyJwk: PublicKeyJwk;
  fingerprint: string;
}

export interface ResolveRotatedKeyResult {
  /** True iff the root pin was usable and the walk reached the current key without errors. */
  ok: boolean;
  /** True only when `ok`; the root key was pinned by the caller, so `ok` implies trust. */
  trusted: boolean;
  /** The key the walk ended at (the newest reachable key). */
  currentKey?: ResolvedKeyState;
  /** Statements followed, in order from the root. */
  chain: KeyRotationStatement[];
  errors: RotationIssue[];
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0;
const hasOwn = (v: object, key: string): boolean => Object.prototype.hasOwnProperty.call(v, key);
const SHA256_HEX = /^[0-9a-f]{64}$/;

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

/** Strip a public JWK to the essential P-256 fields `{kty, crv, x, y}` (never copies `d` or extras). */
function essentialPublicJwk(jwk: PublicKeyJwk): PublicKeyJwk {
  return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
}

function publicFromPrivate(jwk: PrivateKeyJwk): PublicKeyJwk {
  return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
}

/** Signature that can never be valid (64 zero bytes) — used only to probe key usability. */
const PROBE_SIGNATURE = 'A'.repeat(86);

/** True when WebCrypto can import the public JWK (on-curve P-256); never throws. */
async function usablePublicKey(jwk: PublicKeyJwk): Promise<boolean> {
  const result = await verifyMessage('omni-receipt-v1:rotation-key-check', PROBE_SIGNATURE, jwk);
  return !(result.ok === false && result.reason === 'key-invalid');
}

/** The unsigned rotation body: a shallow copy of every member except `signature`. */
function unsignedBody(statement: Record<string, unknown>): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  for (const key of Object.keys(statement)) {
    if (key === 'signature') continue;
    body[key] = statement[key];
  }
  return body;
}

/** SHA-256 hex of canonicalJson(statement body without its signature). */
export function rotationDigest(statement: KeyRotationStatement | KeyRotationBody): string {
  const candidate: unknown = statement;
  if (!isRecord(candidate)) throw new TypeError('rotationDigest: expected a rotation statement object');
  const record = candidate as Record<string, unknown>;
  return fingerprint(hasOwn(record, 'signature') ? unsignedBody(record) : record);
}

/** The exact UTF-8 string the old key signs: prefix + rotationDigest. */
export function rotationSigningMessage(digest: string): string {
  return `${ROTATION_SIGNATURE_PREFIX}${digest}`;
}

export interface ValidateKeyRotationResult {
  issues: RotationIssue[];
  oldKeyFingerprint?: string;
  newKeyFingerprint?: string;
}

/**
 * Shape validation for an untrusted rotation statement. Never throws. Returns
 * the structure issues plus the key fingerprints when the public keys are usable.
 */
export function validateKeyRotation(statement: unknown): ValidateKeyRotationResult {
  const issues: RotationIssue[] = [];
  const bad = (code: RotationErrorCode, path: string | undefined, message: string): void => {
    issues.push({ code, ...(path !== undefined ? { path } : {}), message });
  };
  if (!isRecord(statement)) {
    bad('invalid-rotation', undefined, 'rotation statement must be an object');
    return { issues };
  }
  if (statement.rotationVersion !== ROTATION_VERSION) {
    bad('rotation-unsupported-version', 'rotationVersion', `unsupported rotationVersion; this verifier implements ${ROTATION_VERSION}`);
  }
  let oldFingerprint: string | undefined;
  let newFingerprint: string | undefined;
  const oldKey = statement.oldKey;
  if (!isRecord(oldKey)) {
    bad('invalid-rotation', 'oldKey', 'must be an object');
  } else {
    if (!nonEmpty(oldKey.keyId)) bad('invalid-rotation', 'oldKey.keyId', 'must be a non-empty string');
    if (oldKey.publicKeyJwk !== undefined) {
      if (!isPublicP256Jwk(oldKey.publicKeyJwk)) {
        bad('invalid-rotation', 'oldKey.publicKeyJwk', 'must be a P-256 EC public JWK without private material');
      } else {
        oldFingerprint = keyIdFromPublicKeyJwk(oldKey.publicKeyJwk);
      }
    }
  }
  const newKey = statement.newKey;
  if (!isRecord(newKey)) {
    bad('invalid-rotation', 'newKey', 'must be an object');
  } else {
    if (!nonEmpty(newKey.keyId)) bad('invalid-rotation', 'newKey.keyId', 'must be a non-empty string');
    if (!isPublicP256Jwk(newKey.publicKeyJwk)) {
      bad('invalid-rotation', 'newKey.publicKeyJwk', 'must be a P-256 EC public JWK without private material');
    } else {
      newFingerprint = keyIdFromPublicKeyJwk(newKey.publicKeyJwk);
    }
  }
  if (isRecord(oldKey) && isRecord(newKey)) {
    if (nonEmpty(oldKey.keyId) && nonEmpty(newKey.keyId) && oldKey.keyId === newKey.keyId) {
      bad('invalid-rotation', 'newKey.keyId', 'must differ from oldKey.keyId');
    }
    if (oldFingerprint !== undefined && newFingerprint !== undefined && oldFingerprint === newFingerprint) {
      bad('invalid-rotation', 'newKey.publicKeyJwk', 'newKey must be a different key from oldKey');
    }
  }
  if (!isCanonicalTimestamp(statement.issuedAt)) bad('invalid-rotation', 'issuedAt', 'must be a canonical UTC timestamp');
  if (statement.notBefore !== undefined) {
    if (!isCanonicalTimestamp(statement.notBefore)) {
      bad('invalid-rotation', 'notBefore', 'must be a canonical UTC timestamp when present');
    } else if (isCanonicalTimestamp(statement.issuedAt) && Date.parse(statement.notBefore) < Date.parse(statement.issuedAt)) {
      bad('invalid-rotation', 'notBefore', 'must not be before issuedAt');
    }
  }
  if (statement.reason !== undefined && !nonEmpty(statement.reason)) {
    bad('invalid-rotation', 'reason', 'must be a non-empty string when present');
  }
  const signatureProblem = signatureEnvelopeProblem(statement.signature);
  if (signatureProblem !== null) bad('rotation-invalid-signature', 'signature', signatureProblem);
  return {
    issues,
    ...(oldFingerprint !== undefined ? { oldKeyFingerprint: oldFingerprint } : {}),
    ...(newFingerprint !== undefined ? { newKeyFingerprint: newFingerprint } : {}),
  };
}

/**
 * Build and sign a key-rotation statement: the old key endorses the new key.
 * Throws TypeError/RangeError on invalid input (non-P-256 keys, empty/equal
 * keyIds, notBefore before issuedAt, same old/new key). Does not revoke the old
 * key and does not rewrite any receipt.
 */
export async function createKeyRotation(input: CreateKeyRotationInput): Promise<KeyRotationStatement> {
  if (!isRecord(input)) throw new TypeError('createKeyRotation: input is required');
  if (!nonEmpty(input.oldKeyId)) throw new TypeError('createKeyRotation: oldKeyId must be a non-empty string');
  if (!nonEmpty(input.newKeyId)) throw new TypeError('createKeyRotation: newKeyId must be a non-empty string');
  if (input.oldKeyId === input.newKeyId) throw new RangeError('createKeyRotation: oldKeyId and newKeyId must differ');
  if (!isPrivateP256Jwk(input.oldPrivateKeyJwk)) throw new TypeError('createKeyRotation: oldPrivateKeyJwk must be a P-256 EC private JWK');
  if (!isPublicP256Jwk(input.newPublicKeyJwk)) {
    throw new TypeError('createKeyRotation: newPublicKeyJwk must be a P-256 EC public JWK without private material');
  }
  const oldPublic = publicFromPrivate(input.oldPrivateKeyJwk);
  const newPublic = essentialPublicJwk(input.newPublicKeyJwk);
  const oldFingerprint = keyIdFromPublicKeyJwk(oldPublic);
  const newFingerprint = keyIdFromPublicKeyJwk(newPublic);
  if (oldFingerprint === newFingerprint) throw new RangeError('createKeyRotation: newKey must be a different key from the old key');
  if (!(await usablePublicKey(newPublic))) throw new TypeError('createKeyRotation: newPublicKeyJwk is not a usable P-256 public key');
  if (input.reason !== undefined && !nonEmpty(input.reason)) throw new TypeError('createKeyRotation: reason must be a non-empty string when provided');

  const issuedAt = input.issuedAt !== undefined
    ? toCanonicalTimestamp(input.issuedAt, 'issuedAt')
    : toCanonicalTimestamp(input.now ?? Date.now(), 'issuedAt');
  let notBefore: string | undefined;
  if (input.notBefore !== undefined) {
    notBefore = toCanonicalTimestamp(input.notBefore, 'notBefore');
    if (Date.parse(notBefore) < Date.parse(issuedAt)) {
      throw new RangeError('createKeyRotation: notBefore must not be before issuedAt');
    }
  }
  const body: KeyRotationBody = {
    rotationVersion: ROTATION_VERSION,
    oldKey: { keyId: input.oldKeyId, publicKeyJwk: oldPublic },
    newKey: { keyId: input.newKeyId, publicKeyJwk: newPublic },
    issuedAt,
    ...(notBefore !== undefined ? { notBefore } : {}),
    ...(input.reason !== undefined ? { reason: input.reason } : {}),
  };
  const digest = fingerprint(body);
  const signature = await signMessage(rotationSigningMessage(digest), input.oldPrivateKeyJwk);
  // Defensive: ensure the private JWK actually corresponds to the derived public half.
  const check = await verifyMessage(rotationSigningMessage(digest), signature, oldPublic);
  if (!check.ok) throw new TypeError('createKeyRotation: oldPrivateKeyJwk is not a usable P-256 private key');
  return { ...body, signature: { alg: SIGNATURE_ALG, value: signature } };
}

/**
 * Verify a signed key-rotation statement. Never throws.
 *
 * Trust: the caller must pin the OLD key — either `expectedOldKeyJwk` or
 * `expectedOldKeyFingerprint` (which resolves the embedded `oldKey.publicKeyJwk`).
 * Without such a pin verification fails closed (`rotation-old-key-missing`);
 * the self-declared `oldKey.keyId` label and the embedded key alone are NOT
 * trust. `expectedOldKeyId` is an additional label check.
 *
 * A valid statement says the old key holder endorsed the new key; it does NOT
 * revoke the old key or prove the new key is uncompromised.
 */
export async function verifyKeyRotation(
  statement: unknown,
  options: VerifyKeyRotationOptions = {},
): Promise<VerifyKeyRotationResult> {
  const checks: RotationChecks = { structure: false, oldKey: false, signature: false, effective: false };
  const errors: RotationIssue[] = [];
  let digest: string | undefined;
  let oldKeyFingerprint: string | undefined;
  let newKeyFingerprint: string | undefined;
  let pinned = false;
  const result = (): VerifyKeyRotationResult => ({
    ok: errors.length === 0,
    trusted: errors.length === 0 && pinned,
    ...(digest !== undefined ? { digest } : {}),
    ...(oldKeyFingerprint !== undefined ? { oldKeyFingerprint } : {}),
    ...(newKeyFingerprint !== undefined ? { newKeyFingerprint } : {}),
    checks,
    errors,
  });
  try {
    const opts: Partial<VerifyKeyRotationOptions> = isRecord(options) ? (options as Partial<VerifyKeyRotationOptions>) : {};
    const shape = validateKeyRotation(statement);
    if (shape.issues.length > 0) {
      errors.push(...shape.issues);
      return result();
    }
    checks.structure = true;
    const st = statement as unknown as KeyRotationStatement;
    oldKeyFingerprint = shape.oldKeyFingerprint;
    newKeyFingerprint = shape.newKeyFingerprint;
    try {
      digest = rotationDigest(st);
    } catch {
      checks.structure = false;
      errors.push({ code: 'invalid-rotation', path: 'rotation', message: 'rotation body is not canonicalizable JSON data' });
      return result();
    }

    if (opts.expectedOldKeyId !== undefined) {
      if (typeof opts.expectedOldKeyId !== 'string' || opts.expectedOldKeyId.length === 0) {
        errors.push({ code: 'rotation-invalid-options', path: 'expectedOldKeyId', message: 'expectedOldKeyId must be a non-empty string' });
      } else if (st.oldKey.keyId !== opts.expectedOldKeyId) {
        errors.push({ code: 'rotation-old-key-id-mismatch', path: 'oldKey.keyId', message: 'statement oldKey.keyId does not match expectedOldKeyId' });
      }
    }

    let pinnedKey: PublicKeyJwk | undefined;
    if (opts.expectedOldKeyJwk !== undefined) {
      if (!isPublicP256Jwk(opts.expectedOldKeyJwk)) {
        errors.push({ code: 'rotation-old-key-invalid', path: 'expectedOldKeyJwk', message: 'expectedOldKeyJwk is not a P-256 EC public JWK without private material' });
        return result();
      }
      const pinJwk = essentialPublicJwk(opts.expectedOldKeyJwk);
      if (!(await usablePublicKey(pinJwk))) {
        errors.push({ code: 'rotation-old-key-invalid', path: 'expectedOldKeyJwk', message: 'expectedOldKeyJwk is not a usable P-256 public key' });
        return result();
      }
      const pinFingerprint = keyIdFromPublicKeyJwk(pinJwk);
      if (opts.expectedOldKeyFingerprint !== undefined) {
        if (!isSha256Hex(opts.expectedOldKeyFingerprint)) {
          errors.push({ code: 'rotation-invalid-options', path: 'expectedOldKeyFingerprint', message: 'expectedOldKeyFingerprint must be 64 lowercase hex characters' });
          return result();
        }
        if (opts.expectedOldKeyFingerprint !== pinFingerprint) {
          errors.push({ code: 'rotation-old-key-mismatch', path: 'expectedOldKeyFingerprint', message: 'expectedOldKeyFingerprint does not match expectedOldKeyJwk' });
          return result();
        }
      }
      if (oldKeyFingerprint !== undefined && oldKeyFingerprint !== pinFingerprint) {
        errors.push({ code: 'rotation-old-key-mismatch', path: 'oldKey.publicKeyJwk', message: 'statement oldKey.publicKeyJwk is not the pinned old key' });
        return result();
      }
      pinnedKey = pinJwk;
      oldKeyFingerprint = pinFingerprint;
    } else if (opts.expectedOldKeyFingerprint !== undefined) {
      if (!isSha256Hex(opts.expectedOldKeyFingerprint)) {
        errors.push({ code: 'rotation-invalid-options', path: 'expectedOldKeyFingerprint', message: 'expectedOldKeyFingerprint must be 64 lowercase hex characters' });
        return result();
      }
      if (st.oldKey.publicKeyJwk === undefined) {
        errors.push({ code: 'rotation-old-key-missing', path: 'oldKey.publicKeyJwk', message: 'a fingerprint pin needs the statement to carry oldKey.publicKeyJwk; none was supplied' });
        return result();
      }
      if (oldKeyFingerprint !== opts.expectedOldKeyFingerprint) {
        errors.push({ code: 'rotation-old-key-mismatch', path: 'oldKey.publicKeyJwk', message: 'statement oldKey.publicKeyJwk does not match expectedOldKeyFingerprint' });
        return result();
      }
      pinnedKey = essentialPublicJwk(st.oldKey.publicKeyJwk);
    } else {
      errors.push({ code: 'rotation-old-key-missing', path: 'expectedOldKeyJwk', message: 'a pinned old public key (or its fingerprint) is required to verify a rotation statement' });
      return result();
    }

    if (st.oldKey.publicKeyJwk !== undefined) oldKeyFingerprint = keyIdFromPublicKeyJwk(st.oldKey.publicKeyJwk);
    else if (oldKeyFingerprint === undefined && pinnedKey !== undefined) oldKeyFingerprint = keyIdFromPublicKeyJwk(pinnedKey);
    pinned = true;
    checks.oldKey = true;
    const verified = await verifyMessage(rotationSigningMessage(digest), st.signature.value, pinnedKey as PublicKeyJwk);
    if (!verified.ok) {
      errors.push(verified.reason === 'key-invalid'
        ? { code: 'rotation-old-key-invalid', path: 'expectedOldKeyJwk', message: 'pinned old public key is not a valid P-256 JWK' }
        : { code: 'rotation-signature-invalid', path: 'signature.value', message: 'rotation signature did not verify over the canonical rotation body with the pinned old key' });
      return result();
    }
    checks.signature = true;

    if (st.notBefore !== undefined) {
      let nowMs: number;
      try {
        nowMs = resolveNow(opts.now);
      } catch {
        errors.push({ code: 'rotation-invalid-options', path: 'now', message: 'now must be a valid time' });
        return result();
      }
      if (nowMs < Date.parse(st.notBefore)) {
        checks.effective = false;
        errors.push({ code: 'rotation-not-yet-effective', path: 'notBefore', message: 'the rotation is not yet effective at the evaluation time' });
      } else {
        checks.effective = true;
      }
    } else {
      checks.effective = true;
    }
    return result();
  } catch {
    errors.push({ code: 'invalid-rotation', message: 'rotation verification failed unexpectedly' });
    return result();
  }
}

/** Structural issue for a statement in a chain pool. */
function statementIssue(st: KeyRotationStatement, index: number, code: RotationErrorCode, message: string, path?: string): RotationIssue {
  return { code, index, ...(path !== undefined ? { path } : {}), message };
}

/**
 * Resolve the current key by walking signed rotation statements from a pinned
 * root public key. Never throws.
 *
 * Each step is followed only when a statement's `oldKey.publicKeyJwk` has the
 * same fingerprint as the current key, the statement's signature verifies with
 * the current key, `oldKey.keyId` matches the current keyId (when known),
 * `notBefore` has passed and the new key differs from every key already
 * visited. Multiple applicable statements (branching / duplicate), keyId
 * mismatches, missing link material, cycles, invalid statements, not-yet-
 * effective statements and invalid signatures stop the walk and are reported as
 * errors. Statements that do not connect to the pinned root are ignored.
 *
 * Limits: a statement that is missing from the pool so that nothing refers to
 * the current key is indistinguishable from "no further rotation". Pass
 * `expectedKeyId` / `expectedKeyFingerprint` / `expectedPublicKeyJwk` to make a
 * missing link an error (`rotation-unexpected-key`). The walk does not check
 * revocation, receipt validity or freshness of receipts: combine with
 * `verifyRevocationList` / `checkRevocation` and the receipt verifiers.
 *
 * `verifyKeyRotationChain` is an alias of this function.
 */
export async function resolveRotatedKey(input: ResolveRotatedKeyInput): Promise<ResolveRotatedKeyResult> {
  const errors: RotationIssue[] = [];
  const chain: KeyRotationStatement[] = [];
  let current: ResolvedKeyState | undefined;
  const finish = (): ResolveRotatedKeyResult => {
    const ok = errors.length === 0 && current !== undefined;
    return {
      ok,
      trusted: ok,
      ...(current !== undefined ? { currentKey: current } : {}),
      chain,
      errors,
    };
  };
  try {
    if (!isRecord(input)) {
      errors.push({ code: 'rotation-invalid-options', message: 'resolveRotatedKey: input is required' });
      return { ok: false, trusted: false, chain, errors };
    }
    if (!isPublicP256Jwk(input.rootPublicKeyJwk) || !(await usablePublicKey(essentialPublicJwk(input.rootPublicKeyJwk)))) {
      errors.push({ code: 'rotation-old-key-invalid', path: 'rootPublicKeyJwk', message: 'rootPublicKeyJwk must be a usable P-256 public JWK without private material' });
      return { ok: false, trusted: false, chain, errors };
    }
    if (input.rootKeyId !== undefined && !nonEmpty(input.rootKeyId)) {
      errors.push({ code: 'rotation-invalid-options', path: 'rootKeyId', message: 'rootKeyId must be a non-empty string when supplied' });
      return { ok: false, trusted: false, chain, errors };
    }
    if (!Array.isArray(input.statements)) {
      errors.push({ code: 'rotation-invalid-options', path: 'statements', message: 'statements must be an array' });
      return { ok: false, trusted: false, chain, errors };
    }
    let nowMs: number;
    try {
      nowMs = resolveNow(input.now);
    } catch {
      errors.push({ code: 'rotation-invalid-options', path: 'now', message: 'now must be a valid time' });
      return { ok: false, trusted: false, chain, errors };
    }
    if (input.expectedKeyId !== undefined && !nonEmpty(input.expectedKeyId)) {
      errors.push({ code: 'rotation-invalid-options', path: 'expectedKeyId', message: 'expectedKeyId must be a non-empty string when supplied' });
      return { ok: false, trusted: false, chain, errors };
    }
    if (input.expectedKeyFingerprint !== undefined && !isSha256Hex(input.expectedKeyFingerprint)) {
      errors.push({ code: 'rotation-invalid-options', path: 'expectedKeyFingerprint', message: 'expectedKeyFingerprint must be 64 lowercase hex characters' });
      return { ok: false, trusted: false, chain, errors };
    }
    if (input.expectedPublicKeyJwk !== undefined && !isPublicP256Jwk(input.expectedPublicKeyJwk)) {
      errors.push({ code: 'rotation-invalid-options', path: 'expectedPublicKeyJwk', message: 'expectedPublicKeyJwk must be a P-256 public JWK without private material' });
      return { ok: false, trusted: false, chain, errors };
    }

    const statements: KeyRotationStatement[] = [];
    for (let index = 0; index < input.statements.length; index += 1) {
      const candidate: unknown = input.statements[index];
      const shape = validateKeyRotation(candidate);
      if (shape.issues.length > 0) {
        for (const issue of shape.issues) {
          errors.push({ code: issue.code, index, ...(issue.path !== undefined ? { path: issue.path } : {}), message: issue.message });
        }
        return { ok: false, trusted: false, chain, errors };
      }
      const st = candidate as KeyRotationStatement;
      // Chain walking matches keys by fingerprint, so the old public key must be present.
      if (st.oldKey.publicKeyJwk === undefined) {
        errors.push(statementIssue(st, index, 'rotation-gap', 'statement has no oldKey.publicKeyJwk, so it cannot be linked to a key fingerprint', 'oldKey.publicKeyJwk'));
        return { ok: false, trusted: false, chain, errors };
      }
      statements.push(st);
    }

    const rootJwk = essentialPublicJwk(input.rootPublicKeyJwk);
    current = {
      ...(input.rootKeyId !== undefined ? { keyId: input.rootKeyId } : {}),
      publicKeyJwk: rootJwk,
      fingerprint: keyIdFromPublicKeyJwk(rootJwk),
    };
    const visitedFingerprints = new Set<string>([current.fingerprint]);
    const visitedKeyIds = new Set<string>(input.rootKeyId !== undefined ? [input.rootKeyId] : []);
    const used = new Set<number>();

    let progressed = true;
    while (progressed) {
      progressed = false;
      const applicable: number[] = [];
      for (let index = 0; index < statements.length; index += 1) {
        if (used.has(index)) continue;
        const st = statements[index] as KeyRotationStatement;
        const oldPublic = st.oldKey.publicKeyJwk;
        if (oldPublic === undefined) continue;
        if (keyIdFromPublicKeyJwk(oldPublic) === current.fingerprint) applicable.push(index);
      }

      if (applicable.length === 0) {
        // A statement that claims the current keyId but carries different key material
        // is a broken/forged link: report it instead of silently stopping.
        let labelClaim = false;
        for (let index = 0; index < statements.length; index += 1) {
          if (used.has(index)) continue;
          const st = statements[index] as KeyRotationStatement;
          if (current.keyId !== undefined && st.oldKey.keyId === current.keyId) {
            const oldPublic = st.oldKey.publicKeyJwk;
            if (oldPublic === undefined || keyIdFromPublicKeyJwk(oldPublic) !== current.fingerprint) {
              errors.push(statementIssue(st, index, 'rotation-gap', 'statement claims the current keyId but its old public key does not match the current key', 'oldKey.keyId'));
              labelClaim = true;
            }
          }
        }
        void labelClaim;
        break;
      }
      if (applicable.length > 1) {
        const newFingerprints = new Set<string>();
        let duplicate = false;
        for (const index of applicable) {
          const st = statements[index] as KeyRotationStatement;
          const fp = keyIdFromPublicKeyJwk(st.newKey.publicKeyJwk);
          if (newFingerprints.has(fp)) duplicate = true;
          newFingerprints.add(fp);
        }
        const firstIndex = applicable[0] as number;
        errors.push(statementIssue(
          statements[firstIndex] as KeyRotationStatement,
          firstIndex,
          duplicate ? 'rotation-duplicate' : 'rotation-branching',
          duplicate
            ? 'multiple rotation statements from the current key endorse the same new key (duplicate)'
            : 'multiple rotation statements from the current key endorse different new keys (branching)',
        ));
        break;
      }

      const index = applicable[0] as number;
      const st = statements[index] as KeyRotationStatement;
      if (current.keyId !== undefined && st.oldKey.keyId !== current.keyId) {
        errors.push(statementIssue(st, index, 'rotation-key-id-mismatch', 'statement oldKey.keyId does not match the current keyId', 'oldKey.keyId'));
        break;
      }
      const verified = await verifyMessage(rotationSigningMessage(rotationDigest(st)), st.signature.value, current.publicKeyJwk);
      if (!verified.ok) {
        errors.push(statementIssue(
          st, index,
          verified.reason === 'key-invalid' ? 'rotation-old-key-invalid' : 'rotation-signature-invalid',
          'rotation signature did not verify with the current key',
          'signature.value',
        ));
        break;
      }
      if (st.notBefore !== undefined && nowMs < Date.parse(st.notBefore)) {
        errors.push(statementIssue(st, index, 'rotation-not-yet-effective', 'the rotation is not yet effective at the evaluation time', 'notBefore'));
        break;
      }
      const newJwk = essentialPublicJwk(st.newKey.publicKeyJwk);
      const newFingerprint = keyIdFromPublicKeyJwk(newJwk);
      if (visitedFingerprints.has(newFingerprint) || visitedKeyIds.has(st.newKey.keyId)) {
        errors.push(statementIssue(st, index, 'rotation-cycle', 'the rotation returns to a key already visited in the chain', 'newKey'));
        break;
      }
      used.add(index);
      chain.push(st);
      current = { keyId: st.newKey.keyId, publicKeyJwk: newJwk, fingerprint: newFingerprint };
      visitedFingerprints.add(newFingerprint);
      visitedKeyIds.add(st.newKey.keyId);
      progressed = true;
    }

    if (errors.length === 0) {
      if (input.expectedKeyId !== undefined && current.keyId !== input.expectedKeyId) {
        errors.push({ code: 'rotation-unexpected-key', path: 'expectedKeyId', message: `resolved keyId ${String(current.keyId)} is not the expected ${input.expectedKeyId} (missing rotation statement?)` });
      }
      if (input.expectedKeyFingerprint !== undefined && current.fingerprint !== input.expectedKeyFingerprint) {
        errors.push({ code: 'rotation-unexpected-key', path: 'expectedKeyFingerprint', message: 'resolved key fingerprint is not the expected fingerprint (missing rotation statement?)' });
      }
      if (input.expectedPublicKeyJwk !== undefined) {
        const expectedFp = keyIdFromPublicKeyJwk(essentialPublicJwk(input.expectedPublicKeyJwk));
        if (current.fingerprint !== expectedFp) {
          errors.push({ code: 'rotation-unexpected-key', path: 'expectedPublicKeyJwk', message: 'resolved key is not the expected public key (missing rotation statement?)' });
        }
      }
    }
    return finish();
  } catch {
    errors.push({ code: 'invalid-rotation', message: 'rotation chain resolution failed unexpectedly' });
    return { ok: false, trusted: false, chain, errors };
  }
}

/** Alias of `resolveRotatedKey`: resolve the current key from a pinned root by verifying the rotation chain. */
export const verifyKeyRotationChain = resolveRotatedKey;
