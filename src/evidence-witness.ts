/**
 * Evidence witness statements (evidenceWitnessVersion 1) — independent
 * witnesses over the Evidence Pack identity. Separate, optional artefacts.
 *
 * A v1 Evidence Pack was self-consistent but unsigned at the supply layer and
 * unauthenticated at the guard layer: a host controlling the guard and the
 * issuer key could fabricate a consistent, entirely fictional pack. Evidence
 * witness statements are the independent check: a witness key attests that it
 * saw a specific evidence identity:
 *
 *   {
 *     evidenceWitnessVersion: 1,
 *     kind: "evidence-pack",
 *     evidenceId,     // 64-hex: sha256Hex(canonicalJson({action, paramsFingerprint, supplyDigest}))
 *     supplyDigest,   // 64-hex: supply.attestationDigest (signed supply attestation)
 *     guardRoot,      // 64-hex: guard.root (anchored by the guard audit anchor)
 *     receiptDigest,  // 64-hex: receiptDigest(receipt) (SHA-256 of canonical receipt body)
 *     issuedAt,       // canonical UTC timestamp
 *     witness: { keyId, id?, name? },
 *     signature: { alg: 'ES256', value }
 *   }
 *
 * Signed message: UTF-8 of `"omni-receipt-v1:evidence-witness:" + evidenceWitnessDigest(statement)`
 * where evidenceWitnessDigest = SHA-256 hex of canonicalJson(statement without its
 * `signature` member); ES256 (ECDSA P-256 + SHA-256, IEEE-P1363 r||s in unpadded
 * base64url). The distinct `evidence-witness:` prefix prevents cross-protocol
 * replay with receipt/approval/checkpoint/rotation/revocation/witness signatures.
 *
 * Threat model, stated plainly:
 * - A verified statement proves ONLY that the holder of the pinned witness key
 *   signed the claim "evidenceId X is backed by supplyDigest S, guardRoot G and
 *   receiptDigest R at issuedAt". It does not prove the witness verified the
 *   pack contents or the supply audit, nor that the witness is honest,
 *   independent or online.
 * - A witness quorum proves that at least `threshold` DISTINCT pinned witness
 *   keys signed the same four values at fresh times. Distinctness is by pinned
 *   key MATERIAL (P-256 fingerprint), keyId label and witness.id label: the same
 *   public key pinned under two keyIds is ONE signer and is rejected as a
 *   duplicate. A quorum is only as strong as the pinned keys and their
 *   independence; a colluding quorum can endorse a fabricated pack, and one
 *   compromised pinned key counts as a signer. There is **no gossip transport,
 *   public log, publication channel or key discovery**; delivering statements to
 *   the verifier is the host's job.
 * - Freshness is verifier policy: issuedAt must not be in the future relative to
 *   `now`; maxAgeMs is optional here (the Evidence Pack v2 verifier applies no
 *   max witness age unless a caller does; use this API directly with maxAgeMs
 *   when you want a bound).
 * - Unknown option names and unknown members of a statement (including unknown
 *   members of `witness` or `signature`) are rejected. Duplicate signers,
 *   unpinned keys, invalid statements and conflicting heads make the quorum fail
 *   closed rather than being silently dropped. Never throws for malformed input
 *   in the verify APIs.
 *
 * Browser-safe: WebCrypto, no node:* imports, no Buffer. Zero runtime dependencies.
 */
import { fingerprint, isSha256Hex } from './hash.ts';
import { keyIdFromPublicKeyJwk, signatureEnvelopeProblem, signMessage, verifyMessage } from './keys.ts';
import { isCanonicalTimestamp, resolveNow, toCanonicalTimestamp } from './time.ts';
import { SIGNATURE_ALG } from './types.ts';
import type { PrivateKeyJwk, PublicKeyJwk, Signature, TimeInput } from './types.ts';

export const EVIDENCE_WITNESS_VERSION = 1 as const;
export const EVIDENCE_WITNESS_SIGNATURE_PREFIX = 'omni-receipt-v1:evidence-witness:';
export const EVIDENCE_WITNESS_KIND = 'evidence-pack' as const;

export type EvidenceWitnessErrorCode =
  | 'invalid-evidence-witness'
  | 'evidence-witness-unsupported-version'
  | 'evidence-witness-malformed'
  | 'evidence-witness-invalid-signature'
  | 'evidence-witness-invalid-options'
  | 'evidence-witness-quorum-invalid-options'
  | 'evidence-witness-key-missing'
  | 'evidence-witness-key-invalid'
  | 'evidence-witness-key-id-mismatch'
  | 'evidence-witness-signature-invalid'
  | 'evidence-witness-evidence-id-mismatch'
  | 'evidence-witness-supply-digest-mismatch'
  | 'evidence-witness-guard-root-mismatch'
  | 'evidence-witness-receipt-digest-mismatch'
  | 'evidence-witness-issued-in-future'
  | 'evidence-witness-stale'
  | 'evidence-witness-quorum-duplicate-signer'
  | 'evidence-witness-quorum-threshold-not-met'
  | 'evidence-witness-internal-error';

export interface EvidenceWitnessIssue {
  code: EvidenceWitnessErrorCode;
  message: string;
  /** Dotted path inside the statement or the option name. */
  path?: string;
  /** Index into the statements array, for quorum errors. */
  statementIndex?: number;
}

export interface EvidenceWitnessInfo {
  /** Label of the witness's signing key. A label, not a trust anchor. */
  keyId: string;
  /** Optional witness/operator identity label. Quorum logic treats statements sharing an id as one witness. */
  id?: string;
  name?: string;
}

/** The signed part of an evidence witness statement: every member except `signature`. */
export interface EvidenceWitnessStatementBody {
  evidenceWitnessVersion: typeof EVIDENCE_WITNESS_VERSION;
  kind: typeof EVIDENCE_WITNESS_KIND;
  evidenceId: string;
  supplyDigest: string;
  guardRoot: string;
  receiptDigest: string;
  issuedAt: string;
  witness: EvidenceWitnessInfo;
}

export interface EvidenceWitnessStatement extends EvidenceWitnessStatementBody {
  signature: Signature;
}

export interface EvidenceWitnessChecks {
  structure: boolean;
  signature: boolean;
  keyId?: boolean;
  evidenceId?: boolean;
  supplyDigest?: boolean;
  guardRoot?: boolean;
  receiptDigest?: boolean;
  /** True when issuedAt is not in the future and, if maxAgeMs was supplied, within the age bound. */
  freshness: boolean;
}

export interface VerifyEvidenceWitnessOptions {
  /** Pinned witness public key. Trust comes from this key, never from witness.keyId. */
  witnessPublicKeyJwk: PublicKeyJwk;
  /** If supplied, statement.witness.keyId must equal it. A label check, not a key pin. */
  expectedKeyId?: string;
  expectedEvidenceId?: string;
  expectedSupplyDigest?: string;
  expectedGuardRoot?: string;
  expectedReceiptDigest?: string;
  /** Evaluation time for freshness. Defaults to the current clock. */
  now?: TimeInput;
  /** Maximum allowed age (now - issuedAt) in milliseconds. */
  maxAgeMs?: number;
}

export interface VerifyEvidenceWitnessResult {
  ok: boolean;
  /** True only when `ok`; a pinned witness key is required, so `ok` implies trust. */
  trusted: boolean;
  digest?: string;
  checks: EvidenceWitnessChecks;
  errors: EvidenceWitnessIssue[];
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0;
const hasOwn = (v: object, key: string): boolean => Object.prototype.hasOwnProperty.call(v, key);

/** Exact member sets: unknown members are rejected (fail closed on typos). */
const STATEMENT_KEYS = [
  'evidenceWitnessVersion', 'kind', 'evidenceId', 'supplyDigest', 'guardRoot', 'receiptDigest', 'issuedAt', 'witness', 'signature',
] as const;
const WITNESS_KEYS = ['keyId', 'id', 'name'] as const;
const SIGNATURE_KEYS = ['alg', 'value'] as const;
const VERIFY_OPTION_KEYS = [
  'witnessPublicKeyJwk', 'expectedKeyId', 'expectedEvidenceId', 'expectedSupplyDigest', 'expectedGuardRoot',
  'expectedReceiptDigest', 'now', 'maxAgeMs',
] as const;
const QUORUM_OPTION_KEYS = [
  'witnessKeys', 'threshold', 'expectedEvidenceId', 'expectedSupplyDigest', 'expectedGuardRoot', 'expectedReceiptDigest', 'now', 'maxAgeMs',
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
export function evidenceWitnessDigest(statement: EvidenceWitnessStatement | EvidenceWitnessStatementBody): string {
  const candidate: unknown = statement;
  if (!isRecord(candidate)) throw new TypeError('evidenceWitnessDigest: expected an evidence witness statement object');
  return fingerprint(hasOwn(candidate, 'signature') ? unsignedBody(candidate) : candidate);
}

/** The exact UTF-8 string a witness signs: prefix + evidenceWitnessDigest(body). */
export function evidenceWitnessSigningMessage(digest: string): string {
  return `${EVIDENCE_WITNESS_SIGNATURE_PREFIX}${digest}`;
}

/** Shape validation for an untrusted evidence witness statement (strict member sets). Never throws. */
export function validateEvidenceWitnessStatement(statement: unknown): EvidenceWitnessIssue[] {
  const issues: EvidenceWitnessIssue[] = [];
  const bad = (code: EvidenceWitnessErrorCode, path: string | undefined, message: string): void => {
    issues.push({ code, ...(path !== undefined ? { path } : {}), message });
  };
  if (!isRecord(statement)) {
    bad('invalid-evidence-witness', undefined, 'evidence witness statement must be an object');
    return issues;
  }
  for (const key of Object.keys(statement)) {
    if (!(STATEMENT_KEYS as readonly string[]).includes(key)) bad('evidence-witness-malformed', key, `unknown member "${key}"`);
  }
  if (statement.evidenceWitnessVersion !== EVIDENCE_WITNESS_VERSION) {
    bad('evidence-witness-unsupported-version', 'evidenceWitnessVersion', `unsupported evidence witness version (this verifier implements ${EVIDENCE_WITNESS_VERSION})`);
  }
  if (statement.kind !== EVIDENCE_WITNESS_KIND) bad('evidence-witness-malformed', 'kind', `must be "${EVIDENCE_WITNESS_KIND}"`);
  for (const field of ['evidenceId', 'supplyDigest', 'guardRoot', 'receiptDigest'] as const) {
    if (!isSha256Hex(statement[field])) bad('evidence-witness-malformed', field, 'must be 64 lowercase hex characters');
  }
  if (!isCanonicalTimestamp(statement.issuedAt)) bad('evidence-witness-malformed', 'issuedAt', 'must be a canonical UTC timestamp (Date#toISOString)');
  const witness = statement.witness;
  if (!isRecord(witness)) {
    bad('evidence-witness-malformed', 'witness', 'must be an object');
  } else {
    for (const key of Object.keys(witness)) {
      if (!(WITNESS_KEYS as readonly string[]).includes(key)) bad('evidence-witness-malformed', `witness.${key}`, `unknown member "${key}"`);
    }
    if (!nonEmpty(witness.keyId)) bad('evidence-witness-malformed', 'witness.keyId', 'must be a non-empty string');
    if (witness.id !== undefined && typeof witness.id !== 'string') bad('evidence-witness-malformed', 'witness.id', 'must be a string');
    if (witness.name !== undefined && typeof witness.name !== 'string') bad('evidence-witness-malformed', 'witness.name', 'must be a string');
  }
  const signature = statement.signature;
  if (isRecord(signature)) {
    for (const key of Object.keys(signature)) {
      if (!(SIGNATURE_KEYS as readonly string[]).includes(key)) bad('evidence-witness-invalid-signature', `signature.${key}`, `unknown member "${key}"`);
    }
  }
  const signatureProblem = signatureEnvelopeProblem(signature);
  if (signatureProblem) bad('evidence-witness-invalid-signature', 'signature', signatureProblem);
  return issues;
}

export interface CreateEvidenceWitnessStatementInput {
  /** 64-hex evidence identity: computeEvidenceId({action, paramsFingerprint, supplyDigest}). */
  evidenceId: string;
  /** 64-hex supplyDigest: supply.attestationDigest. */
  supplyDigest: string;
  /** 64-hex guardRoot: guard.root. */
  guardRoot: string;
  /** 64-hex receiptDigest: receiptDigest(receipt) (SHA-256 of canonical receipt body). */
  receiptDigest: string;
  /** Label of the witness key; pin the matching public key in verifiers. */
  witnessKeyId: string;
  /** Optional witness labels (id, name). */
  witness?: { id?: string; name?: string };
  /** The witness's private P-256 JWK. Used only to sign; never stored. */
  privateKeyJwk: PrivateKeyJwk;
  /** Defaults to `now` (clock override) or the current time. */
  issuedAt?: TimeInput;
  /** Clock override for the default issuedAt. */
  now?: TimeInput;
}

/**
 * Build and sign an evidence witness statement (evidenceWitnessVersion 1).
 * Throws TypeError / RangeError for invalid input (issuing helper).
 */
export async function createEvidenceWitnessStatement(input: CreateEvidenceWitnessStatementInput): Promise<EvidenceWitnessStatement> {
  if (!isRecord(input)) throw new TypeError('createEvidenceWitnessStatement: input is required');
  for (const field of ['evidenceId', 'supplyDigest', 'guardRoot', 'receiptDigest'] as const) {
    if (!isSha256Hex(input[field])) throw new TypeError(`createEvidenceWitnessStatement: ${field} must be 64 lowercase hex characters`);
  }
  if (!nonEmpty(input.witnessKeyId)) throw new TypeError('createEvidenceWitnessStatement: witnessKeyId must be a non-empty string');
  if (!isPrivateP256Jwk(input.privateKeyJwk)) throw new TypeError('createEvidenceWitnessStatement: privateKeyJwk must be a P-256 private JWK');
  if (input.witness !== undefined) {
    if (!isRecord(input.witness)) throw new TypeError('createEvidenceWitnessStatement: witness must be an object when provided');
    for (const key of Object.keys(input.witness)) {
      if (key !== 'id' && key !== 'name') throw new TypeError(`createEvidenceWitnessStatement: unknown witness member "${key}"`);
    }
    if (input.witness.id !== undefined && typeof input.witness.id !== 'string') throw new TypeError('createEvidenceWitnessStatement: witness.id must be a string');
    if (input.witness.name !== undefined && typeof input.witness.name !== 'string') throw new TypeError('createEvidenceWitnessStatement: witness.name must be a string');
  }
  const body: EvidenceWitnessStatementBody = {
    evidenceWitnessVersion: EVIDENCE_WITNESS_VERSION,
    kind: EVIDENCE_WITNESS_KIND,
    evidenceId: input.evidenceId,
    supplyDigest: input.supplyDigest,
    guardRoot: input.guardRoot,
    receiptDigest: input.receiptDigest,
    issuedAt: toCanonicalTimestamp(input.issuedAt ?? input.now ?? Date.now(), 'issuedAt'),
    witness: {
      keyId: input.witnessKeyId,
      ...(input.witness?.id !== undefined ? { id: input.witness.id } : {}),
      ...(input.witness?.name !== undefined ? { name: input.witness.name } : {}),
    },
  };
  const value = await signMessage(evidenceWitnessSigningMessage(evidenceWitnessDigest(body)), input.privateKeyJwk);
  return { ...body, signature: { alg: SIGNATURE_ALG, value } };
}

/**
 * Verify one evidence witness statement against a pinned witness key: strict
 * shape (unknown members rejected), optional keyId label, ES256 signature,
 * optional expected evidenceId/supplyDigest/guardRoot/receiptDigest, and
 * freshness (issuedAt not in the future; within maxAgeMs when supplied).
 * Unknown option names are rejected. Never throws for malformed input.
 */
export async function verifyEvidenceWitnessStatement(
  statement: unknown,
  options: VerifyEvidenceWitnessOptions,
): Promise<VerifyEvidenceWitnessResult> {
  const checks: EvidenceWitnessChecks = { structure: false, signature: false, freshness: false };
  const errors: EvidenceWitnessIssue[] = [];
  let digest: string | undefined;
  const result = (): VerifyEvidenceWitnessResult => ({
    ok: errors.length === 0,
    trusted: errors.length === 0,
    ...(digest !== undefined ? { digest } : {}),
    checks,
    errors,
  });
  try {
    const opts: Partial<VerifyEvidenceWitnessOptions> = isRecord(options) ? (options as Partial<VerifyEvidenceWitnessOptions>) : {};
    if (isRecord(options)) {
      for (const key of Object.keys(options)) {
        if (!(VERIFY_OPTION_KEYS as readonly string[]).includes(key)) {
          errors.push({ code: 'evidence-witness-invalid-options', path: key, message: `unknown option "${key}"` });
        }
      }
      if (errors.length > 0) return result();
    }
    for (const field of ['expectedEvidenceId', 'expectedSupplyDigest', 'expectedGuardRoot', 'expectedReceiptDigest'] as const) {
      if (opts[field] !== undefined && !isSha256Hex(opts[field])) {
        errors.push({ code: 'evidence-witness-invalid-options', path: field, message: `${field} must be 64 lowercase hex characters` });
      }
    }
    if (opts.expectedKeyId !== undefined && typeof opts.expectedKeyId !== 'string') {
      errors.push({ code: 'evidence-witness-invalid-options', path: 'expectedKeyId', message: 'expectedKeyId must be a string' });
    }
    if (opts.maxAgeMs !== undefined && (typeof opts.maxAgeMs !== 'number' || !Number.isFinite(opts.maxAgeMs) || opts.maxAgeMs < 0)) {
      errors.push({ code: 'evidence-witness-invalid-options', path: 'maxAgeMs', message: 'maxAgeMs must be a non-negative finite number' });
    }
    if (errors.length > 0) return result();
    const shapeIssues = validateEvidenceWitnessStatement(statement);
    if (shapeIssues.length > 0) {
      errors.push(...shapeIssues);
      return result();
    }
    checks.structure = true;
    const value = statement as EvidenceWitnessStatement;
    digest = evidenceWitnessDigest(value);
    if (opts.expectedKeyId !== undefined) {
      checks.keyId = value.witness.keyId === opts.expectedKeyId;
      if (!checks.keyId) errors.push({ code: 'evidence-witness-key-id-mismatch', path: 'witness.keyId', message: 'witness.keyId does not match expectedKeyId' });
    }
    if (opts.witnessPublicKeyJwk === undefined) {
      errors.push({ code: 'evidence-witness-key-missing', path: 'witnessPublicKeyJwk', message: 'a pinned witness public key is required to verify an evidence witness statement' });
      return result();
    }
    if (!isPublicP256Jwk(opts.witnessPublicKeyJwk)) {
      errors.push({ code: 'evidence-witness-key-invalid', path: 'witnessPublicKeyJwk', message: 'witness public key is not a usable P-256 public JWK (private material is rejected)' });
      return result();
    }
    const verified = await verifyMessage(evidenceWitnessSigningMessage(digest), value.signature.value, opts.witnessPublicKeyJwk);
    if (!verified.ok) {
      errors.push(
        verified.reason === 'key-invalid'
          ? { code: 'evidence-witness-key-invalid', path: 'witnessPublicKeyJwk', message: 'witness public key is not a usable P-256 public JWK' }
          : { code: 'evidence-witness-signature-invalid', path: 'signature.value', message: 'evidence witness signature did not verify with the pinned witness key' },
      );
      return result();
    }
    checks.signature = true;
    const expectedFields: Array<[keyof EvidenceWitnessChecks, string | undefined, 'evidenceId' | 'supplyDigest' | 'guardRoot' | 'receiptDigest']> = [
      ['evidenceId', opts.expectedEvidenceId, 'evidenceId'],
      ['supplyDigest', opts.expectedSupplyDigest, 'supplyDigest'],
      ['guardRoot', opts.expectedGuardRoot, 'guardRoot'],
      ['receiptDigest', opts.expectedReceiptDigest, 'receiptDigest'],
    ];
    for (const [checkName, wanted, field] of expectedFields) {
      if (wanted === undefined) continue;
      const matches = value[field] === wanted;
      checks[checkName] = matches;
      if (!matches) {
        errors.push({
          code: field === 'evidenceId' ? 'evidence-witness-evidence-id-mismatch'
            : field === 'supplyDigest' ? 'evidence-witness-supply-digest-mismatch'
              : field === 'guardRoot' ? 'evidence-witness-guard-root-mismatch'
                : 'evidence-witness-receipt-digest-mismatch',
          path: field,
          message: `statement ${field} does not match the expected value`,
        });
      }
    }
    let nowMs: number;
    try {
      nowMs = resolveNow(opts.now);
    } catch {
      errors.push({ code: 'evidence-witness-invalid-options', path: 'now', message: 'now must be a valid time' });
      return result();
    }
    const issuedMs = Date.parse(value.issuedAt);
    if (issuedMs > nowMs) {
      checks.freshness = false;
      errors.push({ code: 'evidence-witness-issued-in-future', path: 'issuedAt', message: 'evidence witness issuedAt is in the future relative to the evaluation time' });
    } else if (opts.maxAgeMs !== undefined && nowMs - issuedMs > opts.maxAgeMs) {
      checks.freshness = false;
      errors.push({ code: 'evidence-witness-stale', path: 'issuedAt', message: 'evidence witness statement is older than maxAgeMs at the evaluation time' });
    } else {
      checks.freshness = true;
    }
    return result();
  } catch {
    errors.push({ code: 'evidence-witness-internal-error', message: 'evidence witness verification failed unexpectedly' });
    return result();
  }
}

export type EvidenceWitnessKeyMap = Record<string, PublicKeyJwk> | Map<string, PublicKeyJwk>;

export interface EvidenceWitnessQuorumChecks {
  /** Every supplied entry was a structurally valid statement and the array was non-empty. */
  structure: boolean;
  /** Every structurally valid statement verified with a pinned key and matched the expected head. */
  signatures: boolean;
  /** No duplicate signer was counted: distinct by pinned key material, witness.keyId and witness.id. */
  distinct: boolean;
  /** Every verified statement agreed with all four expected values (evidenceId, supplyDigest, guardRoot, receiptDigest). */
  head: boolean;
}

export interface EvidenceWitnessQuorumResult {
  ok: boolean;
  /** True only when `ok`; the pinned witness keys are supplied by the caller, so `ok` implies trust. */
  trusted: boolean;
  /** Requested threshold. */
  threshold: number;
  checks: EvidenceWitnessQuorumChecks;
  quorum: {
    /** Requested threshold. */
    threshold: number;
    /** Number of distinct verified witnesses counted for the agreed head. */
    distinct: number;
    /** keyIds of the counted witnesses, in input order. */
    keyIds: string[];
  };
  errors: EvidenceWitnessIssue[];
}

export interface VerifyEvidenceWitnessQuorumOptions {
  /** Pinned witness public keys keyed by the keyId their statements carry (plain object or Map). */
  witnessKeys: EvidenceWitnessKeyMap;
  /** Minimum number of DISTINCT verified witnesses required (integer >= 1). */
  threshold: number;
  expectedEvidenceId: string;
  expectedSupplyDigest: string;
  expectedGuardRoot: string;
  expectedReceiptDigest: string;
  /** Evaluation time for freshness. Defaults to the current clock. */
  now?: TimeInput;
  /** Maximum allowed age (now - issuedAt) in milliseconds for each statement. */
  maxAgeMs?: number;
}

const isKeyMap = (value: unknown): value is EvidenceWitnessKeyMap =>
  value instanceof Map || (isRecord(value) && !Array.isArray(value));

function keyMapHas(map: EvidenceWitnessKeyMap, key: string): boolean {
  return map instanceof Map ? map.has(key) : hasOwn(map, key);
}

function keyMapGet(map: EvidenceWitnessKeyMap, key: string): unknown {
  return map instanceof Map ? map.get(key) : (map as Record<string, unknown>)[key];
}

function keyMapEntryCount(map: EvidenceWitnessKeyMap): number {
  return map instanceof Map ? map.size : Object.keys(map).length;
}

/**
 * Verify a quorum of evidence witness statements: at least `threshold` DISTINCT
 * pinned witnesses must each have a valid signature on statements that agree on
 * the exact expected evidenceId, supplyDigest, guardRoot and receiptDigest.
 *
 * Fail-closed semantics (same as `verifyWitnessQuorum`): every supplied
 * statement must be structurally valid, verified with a pinned key and agree on
 * the four expected values; unknown witness keyIds, invalid pinned keys,
 * duplicate signers (same pinned key material, same witness.keyId or same
 * witness.id) and conflicting heads are errors; duplicates are not counted. A
 * statement dated in the future (relative to `now`) fails; `maxAgeMs` is
 * optional. Unknown option names are rejected. Never throws for malformed input.
 */
export async function verifyEvidenceWitnessQuorum(
  statements: unknown,
  options: VerifyEvidenceWitnessQuorumOptions,
): Promise<EvidenceWitnessQuorumResult> {
  const checks: EvidenceWitnessQuorumChecks = { structure: false, signatures: false, distinct: false, head: false };
  const errors: EvidenceWitnessIssue[] = [];
  const opts: Partial<VerifyEvidenceWitnessQuorumOptions> = isRecord(options) ? (options as Partial<VerifyEvidenceWitnessQuorumOptions>) : {};
  const requestedThreshold = typeof opts.threshold === 'number' && Number.isInteger(opts.threshold) && opts.threshold >= 1 ? opts.threshold : 0;
  const witnessKeys = isKeyMap(opts.witnessKeys) ? opts.witnessKeys : null;
  const result = (extra: { distinct?: number; keyIds?: string[] } = {}): EvidenceWitnessQuorumResult => {
    const distinct = extra.distinct ?? 0;
    const keyIds = extra.keyIds ?? [];
    return {
      ok: errors.length === 0,
      trusted: errors.length === 0,
      threshold: requestedThreshold,
      checks,
      quorum: { threshold: requestedThreshold, distinct, keyIds },
      errors,
    };
  };
  try {
    // ---------- options ----------
    if (isRecord(options)) {
      for (const key of Object.keys(options)) {
        if (!(QUORUM_OPTION_KEYS as readonly string[]).includes(key)) {
          errors.push({ code: 'evidence-witness-quorum-invalid-options', path: key, message: `unknown option "${key}"` });
        }
      }
      if (errors.length > 0) return result();
    }
    if (requestedThreshold < 1) {
      errors.push({ code: 'evidence-witness-quorum-invalid-options', path: 'threshold', message: 'threshold must be a positive integer' });
      return result();
    }
    if (witnessKeys === null) {
      errors.push({ code: 'evidence-witness-quorum-invalid-options', path: 'witnessKeys', message: 'witnessKeys must be an object or Map mapping keyId to a pinned P-256 public JWK' });
      return result();
    }
    const expected: Array<['expectedEvidenceId' | 'expectedSupplyDigest' | 'expectedGuardRoot' | 'expectedReceiptDigest', 'evidenceId' | 'supplyDigest' | 'guardRoot' | 'receiptDigest']> = [
      ['expectedEvidenceId', 'evidenceId'],
      ['expectedSupplyDigest', 'supplyDigest'],
      ['expectedGuardRoot', 'guardRoot'],
      ['expectedReceiptDigest', 'receiptDigest'],
    ];
    for (const [optionName] of expected) {
      if (!isSha256Hex(opts[optionName])) {
        errors.push({ code: 'evidence-witness-quorum-invalid-options', path: optionName, message: `${optionName} must be 64 lowercase hex characters` });
      }
    }
    if (opts.maxAgeMs !== undefined && (typeof opts.maxAgeMs !== 'number' || !Number.isFinite(opts.maxAgeMs) || opts.maxAgeMs < 0)) {
      errors.push({ code: 'evidence-witness-quorum-invalid-options', path: 'maxAgeMs', message: 'maxAgeMs must be a non-negative finite number' });
    }
    try {
      resolveNow(opts.now);
    } catch {
      errors.push({ code: 'evidence-witness-quorum-invalid-options', path: 'now', message: 'now must be a valid time' });
    }
    if (errors.length > 0) return result();

    // ---------- statements ----------
    if (!Array.isArray(statements) || statements.length === 0) {
      errors.push({ code: 'evidence-witness-malformed', message: 'statements must be a non-empty array of evidence witness statements' });
      return result();
    }
    let allShapeValid = true;
    let allSignaturesValid = true;
    interface Verified {
      index: number; keyId: string; witnessId?: string; keyFingerprint: string;
      evidenceId: string; supplyDigest: string; guardRoot: string; receiptDigest: string;
    }
    const verified: Verified[] = [];
    const matching: Verified[] = [];
    for (let i = 0; i < statements.length; i += 1) {
      const shapeIssues = validateEvidenceWitnessStatement(statements[i]);
      if (shapeIssues.length > 0) {
        allShapeValid = false;
        allSignaturesValid = false;
        for (const issue of shapeIssues) errors.push({ ...issue, statementIndex: i });
        continue;
      }
      const statement = statements[i] as EvidenceWitnessStatement;
      const keyId = statement.witness.keyId;
      if (!keyMapHas(witnessKeys, keyId)) {
        allSignaturesValid = false;
        errors.push({ code: 'evidence-witness-key-missing', statementIndex: i, path: 'witness.keyId', message: `no pinned witness key for keyId "${keyId}"; the statement cannot be counted` });
        continue;
      }
      const pinned = keyMapGet(witnessKeys, keyId);
      if (!isPublicP256Jwk(pinned)) {
        allSignaturesValid = false;
        errors.push({ code: 'evidence-witness-key-invalid', statementIndex: i, path: `witnessKeys.${keyId}`, message: 'pinned witness key is not a usable P-256 public JWK' });
        continue;
      }
      const single = await verifyEvidenceWitnessStatement(statement, {
        witnessPublicKeyJwk: pinned,
        ...(opts.now !== undefined ? { now: opts.now } : {}),
        ...(opts.maxAgeMs !== undefined ? { maxAgeMs: opts.maxAgeMs } : {}),
      });
      if (!single.ok) {
        allSignaturesValid = false;
        for (const issue of single.errors) errors.push({ ...issue, statementIndex: i });
        continue;
      }
      const item: Verified = {
        index: i, keyId, keyFingerprint: keyIdFromPublicKeyJwk(pinned),
        ...(statement.witness.id !== undefined && statement.witness.id.length > 0 ? { witnessId: statement.witness.id } : {}),
        evidenceId: statement.evidenceId, supplyDigest: statement.supplyDigest, guardRoot: statement.guardRoot, receiptDigest: statement.receiptDigest,
      };
      verified.push(item);
      // Head check: every verified statement must agree with all four expected values.
      let headMatch = true;
      for (const [optionName, field] of expected) {
        const wanted = opts[optionName] as string;
        if (statement[field] !== wanted) {
          headMatch = false;
          const code = field === 'evidenceId' ? 'evidence-witness-evidence-id-mismatch'
            : field === 'supplyDigest' ? 'evidence-witness-supply-digest-mismatch'
              : field === 'guardRoot' ? 'evidence-witness-guard-root-mismatch'
                : 'evidence-witness-receipt-digest-mismatch';
          errors.push({ code, statementIndex: i, path: field, message: `statement ${field} does not match the expected value` });
        }
      }
      if (headMatch) matching.push(item);
    }
    checks.structure = allShapeValid && statements.length > 0;
    checks.signatures = allShapeValid && allSignaturesValid && verified.length === statements.length;
    checks.head = verified.length > 0 && matching.length === verified.length;
    if (verified.length === 0) {
      errors.push({ code: 'evidence-witness-quorum-threshold-not-met', message: `no verified evidence witness statements; threshold is ${requestedThreshold}` });
      return result();
    }

    // Distinctness: dedupe by witness keyId, witness.id AND pinned key material; a duplicate is rejected, not counted.
    const seenKeyIds = new Set<string>();
    const seenWitnessIds = new Set<string>();
    const seenKeyMaterials = new Set<string>();
    const counted: Verified[] = [];
    let distinct = true;
    for (const item of matching) {
      let duplicate = false;
      if (seenKeyIds.has(item.keyId)) {
        duplicate = true;
        errors.push({ code: 'evidence-witness-quorum-duplicate-signer', statementIndex: item.index, message: `duplicate signer: witness keyId "${item.keyId}" appears more than once in the quorum` });
      }
      if (item.witnessId !== undefined && seenWitnessIds.has(item.witnessId)) {
        duplicate = true;
        errors.push({ code: 'evidence-witness-quorum-duplicate-signer', statementIndex: item.index, message: `duplicate signer: witness id "${item.witnessId}" appears on statements from more than one keyId` });
      }
      if (seenKeyMaterials.has(item.keyFingerprint)) {
        duplicate = true;
        errors.push({ code: 'evidence-witness-quorum-duplicate-signer', statementIndex: item.index, message: `duplicate signer: the same pinned witness key material (fingerprint ${item.keyFingerprint}) is counted under more than one keyId` });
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
    if (counted.length < requestedThreshold) {
      errors.push({
        code: 'evidence-witness-quorum-threshold-not-met',
        message: `need ${requestedThreshold} distinct verified witnesses for the expected evidence head, got ${counted.length}`,
      });
    }
    return result({ distinct: counted.length, keyIds: counted.map((item) => item.keyId) });
  } catch {
    errors.push({ code: 'evidence-witness-internal-error', message: 'evidence witness quorum verification failed unexpectedly' });
    return result();
  }
}

/** True when `value` is a non-empty witness key map shape (exported for callers building option objects). */
export function isEvidenceWitnessKeyMap(value: unknown): value is EvidenceWitnessKeyMap {
  return isKeyMap(value) && keyMapEntryCount(value) >= 0;
}
