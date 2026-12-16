/**
 * Signed revocation lists / status (revocationVersion 1) — an optional, separate
 * artefact. Receipts, approvals, chains, bundles, checkpoints and rotation
 * statements are unchanged.
 *
 * RevocationList shape (revocationVersion 1):
 *
 *   {
 *     revocationVersion: 1,
 *     listId,
 *     issuer: { keyId, id?, name? },
 *     issuedAt, nextUpdateAt?,
 *     entries: [
 *       { kind: 'receipt' | 'approval' | 'key', id, digest?, fingerprint?, revokedAt, reason? }
 *     ],
 *     signature: { alg: 'ES256', value }
 *   }
 *
 * Signed message: UTF-8 of `"omni-receipt-v1:revocation:" + revocationListDigest(body)`
 * where revocationListDigest = SHA-256 hex of canonicalJson(list without its
 * `signature` member); ES256 (ECDSA P-256 + SHA-256, IEEE-P1363 r||s in unpadded
 * base64url). The distinct `revocation:` prefix prevents replay of this
 * signature as a receipt, approval, checkpoint or rotation signature.
 *
 * Threat model, stated plainly:
 * - Revocation only works if the verifier obtains a CURRENT, AUTHENTICATED list
 *   over a channel it trusts and pins the revoker's public key. Lists are signed
 *   by configured revoker key(s), which may be the issuer key or a separate
 *   status-authority key. `issuer.keyId` and `issuer.name` are labels, not
 *   trust anchors. There is no push, online OCSP-like lookup, gossip,
 *   transparency log, key discovery or freshness oracle.
 * - A stale or suppressed list is a risk: an old list (or no list at all) can
 *   make a revoked artefact look valid. Use `nextUpdateAt` and/or `maxAgeMs`
 *   freshness policy (`requireFresh` refuses a list with no freshness bound at
 *   all) and fetch the list over a trusted channel. Replay/freshness helpers do
 *   not fetch or validate lists by themselves.
 * - `checkRevocation` / `isRevoked` only match entries against a list; they do
 *   NOT verify list signatures. Call `verifyRevocationList` with a pinned
 *   revoker key first and only then query. This module never decides whether a
 *   key was valid at signing time; a revocation entry with a `revokedAt` after
 *   a signature was made does not by itself make that signature invalid.
 * - Revocation is not retroactive proof of safety, and non-revocation is not
 *   proof that something is safe or that a key was uncompromised.
 * - What an entry matches:
 *     kind 'receipt': `id` is `receipt.body.id`; an optional `digest` is
 *       `receiptBodyDigest(body)` and, when present, must match too.
 *     kind 'approval': `id` is `approval.payload.approvalId`; an optional
 *       `digest` is `approvalDigest(payload)` and must match when present.
 *     kind 'key': `id` and/or `fingerprint` match an issuer/approver keyId or
 *       key fingerprint supplied by the caller (a keyId is a label; a
 *       fingerprint identifies a key). No key material is looked up online.
 *   Entries with an unknown kind or missing id are ignored by matching and
 *   flagged by `verifyRevocationList` / `validateRevocationList`.
 * - Existing receipts/approvals are NOT rewritten when revoked, and revocation
 *   says nothing about whether an unredeemed revocation should be honoured;
 *   that is verifier policy.
 *
 * Browser-safe: WebCrypto, no node:* imports, no Buffer. Zero runtime
 * dependencies.
 */
import { approvalDigest } from './approval.ts';
import { fingerprint, isSha256Hex, toHex } from './hash.ts';
import { keyIdFromPublicKeyJwk, signatureEnvelopeProblem, signMessage, verifyMessage } from './keys.ts';
import { receiptBodyDigest } from './receipt.ts';
import { isCanonicalTimestamp, resolveNow, toCanonicalTimestamp } from './time.ts';
import { SIGNATURE_ALG } from './types.ts';
import type { ApprovalAttestation, PrivateKeyJwk, PublicKeyJwk, Receipt, Signature, TimeInput, VerificationIssue } from './types.ts';

export const REVOCATION_VERSION = 1 as const;
export const REVOCATION_SIGNATURE_PREFIX = 'omni-receipt-v1:revocation:';

export type RevocationErrorCode =
  | 'invalid-revocation-list'
  | 'revocation-unsupported-version'
  | 'revocation-invalid-signature'
  | 'revocation-duplicate-entry'
  | 'revocation-invalid-options'
  | 'revocation-signer-key-missing'
  | 'revocation-signer-key-invalid'
  | 'revocation-signature-invalid'
  | 'revocation-list-not-yet-valid'
  | 'revocation-list-expired'
  | 'revocation-list-stale';

export interface RevocationIssue extends Omit<VerificationIssue, 'code'> {
  code: RevocationErrorCode;
  /** Index into `entries` for entry-level issues. */
  index?: number;
  /** Index into the `lists` array for checkRevocation issues. */
  listIndex?: number;
}

export type RevocationEntryKind = 'receipt' | 'approval' | 'key';
const REVOCATION_ENTRY_KINDS: readonly RevocationEntryKind[] = ['receipt', 'approval', 'key'];

export interface RevocationEntry {
  kind: RevocationEntryKind;
  /** Receipt id, approval id, or keyId/fingerprint for `kind: 'key'`. */
  id: string;
  /** Optional digest: receiptBodyDigest(body) for receipts, approvalDigest(payload) for approvals. */
  digest?: string;
  /** Optional key fingerprint for `kind: 'key'`. */
  fingerprint?: string;
  revokedAt: string;
  reason?: string;
}

export interface RevocationIssuer {
  /** Label of the revoker's key. A label, not a trust anchor. */
  keyId: string;
  id?: string;
  name?: string;
}

/** The signed part of a revocation list: every member except `signature`. */
export interface RevocationListBody {
  revocationVersion: typeof REVOCATION_VERSION;
  listId: string;
  issuer: RevocationIssuer;
  issuedAt: string;
  /** When present, the list must not be used at/after this time. */
  nextUpdateAt?: string;
  entries: RevocationEntry[];
}

/** A signed revocation list. */
export interface RevocationList extends RevocationListBody {
  signature: Signature;
}

export interface RevocationListChecks {
  structure: boolean;
  signature: boolean;
  freshness: boolean;
}

export interface VerifyRevocationListOptions {
  /**
   * Pinned revoker public key. REQUIRED: a list embeds no key, so without it
   * verification fails closed (`revocation-signer-key-missing`). Lists from
   * different revokers are verified separately.
   */
  signerPublicKeyJwk?: PublicKeyJwk;
  /** Evaluation time for freshness. Defaults to the current clock. */
  now?: TimeInput;
  /**
   * Optional maximum age policy: reject when now - issuedAt > maxAgeMs
   * (`revocation-list-expired`).
   */
  maxAgeMs?: number;
  /**
   * When true, reject a list that has neither `nextUpdateAt` nor a `maxAgeMs`
   * freshness policy (`revocation-list-stale`): the verifier cannot bound how
   * current it is. When false/omitted, only `nextUpdateAt` and `maxAgeMs` (when
   * supplied) bound freshness.
   */
  requireFresh?: boolean;
}

export interface VerifyRevocationListResult {
  ok: boolean;
  /** True only when `ok` and the caller pinned the signer key. */
  trusted: boolean;
  /** Lowercase hex SHA-256 of the canonical list body, when computable. */
  digest?: string;
  listId?: string;
  checks: RevocationListChecks;
  errors: RevocationIssue[];
}

export interface CreateRevocationListInput {
  /** Label of the revoker's key. */
  issuerKeyId: string;
  issuer?: { id?: string; name?: string };
  /** Revoker private P-256 JWK. Never stored in the list. */
  privateKeyJwk: PrivateKeyJwk;
  entries: unknown;
  /** Defaults to `now` (clock override) or the current time. */
  issuedAt?: TimeInput;
  /** Optional next-update time; must be after `issuedAt`. */
  nextUpdateAt?: TimeInput;
  /** Defaults to a random `revocation-<32 hex>` id. */
  listId?: string;
  now?: TimeInput;
}

export interface RevocationSubject {
  receipt?: unknown;
  approval?: unknown;
  issuerKeyId?: string;
  approverKeyId?: string;
  /** Optional key fingerprints to match `kind: 'key'` entries against. */
  issuerKeyFingerprint?: string;
  approverKeyFingerprint?: string;
}

export interface RevocationMatch {
  listId: string;
  kind: RevocationEntryKind;
  id: string;
  /** Present when the entry carried a digest that matched the subject's digest. */
  digestMatch?: boolean;
  fingerprint?: string;
  revokedAt?: string;
  reason?: string;
}

export interface CheckRevocationResult {
  revoked: boolean;
  matches: RevocationMatch[];
  /** Shape problems in the supplied lists (never thrown). Signatures are NOT checked here. */
  errors: RevocationIssue[];
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0;
const hasOwn = (v: object, key: string): boolean => Object.prototype.hasOwnProperty.call(v, key);
const oneOfKind = (v: unknown): v is RevocationEntryKind => typeof v === 'string' && (REVOCATION_ENTRY_KINDS as readonly string[]).includes(v);

function isPublicP256Jwk(value: unknown): value is PublicKeyJwk {
  return isRecord(value) && value.kty === 'EC' && value.crv === 'P-256'
    && nonEmpty(value.x) && nonEmpty(value.y) && !hasOwn(value, 'd');
}

function isPrivateP256Jwk(value: unknown): value is PrivateKeyJwk {
  return isRecord(value) && value.kty === 'EC' && value.crv === 'P-256'
    && nonEmpty(value.x) && nonEmpty(value.y) && nonEmpty(value.d);
}

function essentialPublicJwk(jwk: PublicKeyJwk): PublicKeyJwk {
  return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
}

function publicFromPrivate(jwk: PrivateKeyJwk): PublicKeyJwk {
  return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
}

const PROBE_SIGNATURE = 'A'.repeat(86);

async function usablePublicKey(jwk: PublicKeyJwk): Promise<boolean> {
  const result = await verifyMessage('omni-receipt-v1:revocation-key-check', PROBE_SIGNATURE, jwk);
  return !(result.ok === false && result.reason === 'key-invalid');
}

function unsignedBody(list: Record<string, unknown>): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  for (const key of Object.keys(list)) {
    if (key === 'signature') continue;
    body[key] = list[key];
  }
  return body;
}

/** SHA-256 hex of canonicalJson(list body without its signature). */
export function revocationListDigest(list: RevocationList | RevocationListBody): string {
  const candidate: unknown = list;
  if (!isRecord(candidate)) throw new TypeError('revocationListDigest: expected a revocation list object');
  const record = candidate as Record<string, unknown>;
  return fingerprint(hasOwn(record, 'signature') ? unsignedBody(record) : record);
}

/** The exact UTF-8 string the revoker signs: prefix + revocationListDigest. */
export function revocationSigningMessage(digest: string): string {
  return `${REVOCATION_SIGNATURE_PREFIX}${digest}`;
}

function randomListId(): string {
  const webcrypto = globalThis.crypto;
  if (!webcrypto || typeof webcrypto.getRandomValues !== 'function') {
    throw new Error('createRevocationList: no randomness source for a default listId; supply listId explicitly');
  }
  const bytes = new Uint8Array(16);
  webcrypto.getRandomValues(bytes);
  return `revocation-${toHex(bytes)}`;
}

function defined(source: object | undefined, keys: readonly string[]): Record<string, unknown> {
  const record = source as Record<string, unknown> | undefined;
  const out: Record<string, unknown> = {};
  if (record) for (const key of keys) if (record[key] !== undefined) out[key] = record[key];
  return out;
}

/**
 * Shape validation for an untrusted revocation list. Never throws. Checks
 * structure, version, timestamps, entries (unknown kind, missing id, bad
 * digest/fingerprint, duplicates by kind+id) and the signature envelope. Does
 * NOT verify the signature or freshness.
 */
export function validateRevocationList(list: unknown): RevocationIssue[] {
  const issues: RevocationIssue[] = [];
  const bad = (code: RevocationErrorCode, path: string | undefined, message: string, index?: number): void => {
    issues.push({ code, ...(path !== undefined ? { path } : {}), ...(index !== undefined ? { index } : {}), message });
  };
  if (!isRecord(list)) {
    bad('invalid-revocation-list', undefined, 'revocation list must be an object');
    return issues;
  }
  if (list.revocationVersion !== REVOCATION_VERSION) {
    bad('revocation-unsupported-version', 'revocationVersion', `unsupported revocationVersion; this verifier implements ${REVOCATION_VERSION}`);
  }
  if (!nonEmpty(list.listId)) bad('invalid-revocation-list', 'listId', 'must be a non-empty string');
  const issuer = list.issuer;
  if (!isRecord(issuer)) {
    bad('invalid-revocation-list', 'issuer', 'must be an object');
  } else {
    if (!nonEmpty(issuer.keyId)) bad('invalid-revocation-list', 'issuer.keyId', 'must be a non-empty string');
    if (issuer.id !== undefined && typeof issuer.id !== 'string') bad('invalid-revocation-list', 'issuer.id', 'must be a string');
    if (issuer.name !== undefined && typeof issuer.name !== 'string') bad('invalid-revocation-list', 'issuer.name', 'must be a string');
  }
  if (!isCanonicalTimestamp(list.issuedAt)) bad('invalid-revocation-list', 'issuedAt', 'must be a canonical UTC timestamp');
  if (list.nextUpdateAt !== undefined) {
    if (!isCanonicalTimestamp(list.nextUpdateAt)) {
      bad('invalid-revocation-list', 'nextUpdateAt', 'must be a canonical UTC timestamp when present');
    } else if (isCanonicalTimestamp(list.issuedAt) && Date.parse(list.nextUpdateAt) <= Date.parse(list.issuedAt)) {
      bad('invalid-revocation-list', 'nextUpdateAt', 'must be after issuedAt when present');
    }
  }
  if (!Array.isArray(list.entries)) {
    bad('invalid-revocation-list', 'entries', 'must be an array');
  } else {
    const seen = new Set<string>();
    for (let index = 0; index < list.entries.length; index += 1) {
      const entry: unknown = list.entries[index];
      if (!isRecord(entry)) {
        bad('invalid-revocation-list', `entries[${index}]`, 'must be an object', index);
        continue;
      }
      if (!oneOfKind(entry.kind)) bad('invalid-revocation-list', `entries[${index}].kind`, 'must be receipt, approval or key', index);
      if (!nonEmpty(entry.id)) bad('invalid-revocation-list', `entries[${index}].id`, 'must be a non-empty string', index);
      if (entry.digest !== undefined && !isSha256Hex(entry.digest)) bad('invalid-revocation-list', `entries[${index}].digest`, 'must be 64 lowercase hex characters when present', index);
      if (entry.fingerprint !== undefined && !isSha256Hex(entry.fingerprint)) bad('invalid-revocation-list', `entries[${index}].fingerprint`, 'must be 64 lowercase hex characters when present', index);
      if (!isCanonicalTimestamp(entry.revokedAt)) bad('invalid-revocation-list', `entries[${index}].revokedAt`, 'must be a canonical UTC timestamp', index);
      if (entry.reason !== undefined && typeof entry.reason !== 'string') bad('invalid-revocation-list', `entries[${index}].reason`, 'must be a string when present', index);
      if (oneOfKind(entry.kind) && nonEmpty(entry.id)) {
        const key = `${entry.kind}\u0000${entry.id}`;
        if (seen.has(key)) {
          bad('revocation-duplicate-entry', `entries[${index}]`, `duplicate entry for kind "${entry.kind}" and id "${entry.id}"`, index);
        }
        seen.add(key);
      }
    }
  }
  const signatureProblem = signatureEnvelopeProblem(list.signature);
  if (signatureProblem !== null) bad('revocation-invalid-signature', 'signature', signatureProblem);
  return issues;
}

interface NormalisedEntry {
  kind: RevocationEntryKind;
  id: string;
  digest?: string;
  fingerprint?: string;
  revokedAt: string;
  reason?: string;
}

/**
 * Build and sign a revocation list. Throws TypeError/RangeError on invalid
 * input (bad keys, duplicate kind+id entries, invalid entries, nextUpdateAt not
 * after issuedAt). Does not fetch or publish anything; distribution, freshness
 * and pinning are the caller's responsibility.
 */
export async function createRevocationList(input: CreateRevocationListInput): Promise<RevocationList> {
  if (!isRecord(input)) throw new TypeError('createRevocationList: input is required');
  if (!nonEmpty(input.issuerKeyId)) throw new TypeError('createRevocationList: issuerKeyId must be a non-empty string');
  if (input.issuer !== undefined) {
    if (!isRecord(input.issuer)) throw new TypeError('createRevocationList: issuer must be an object when provided');
    for (const field of ['id', 'name'] as const) {
      if (input.issuer[field] !== undefined && typeof input.issuer[field] !== 'string') {
        throw new TypeError(`createRevocationList: issuer.${field} must be a string`);
      }
    }
  }
  if (!isPrivateP256Jwk(input.privateKeyJwk)) throw new TypeError('createRevocationList: privateKeyJwk must be a P-256 EC private JWK');
  const signerPublic = publicFromPrivate(input.privateKeyJwk);
  if (!(await usablePublicKey(signerPublic))) throw new TypeError('createRevocationList: privateKeyJwk is not a usable P-256 private key');
  if (typeof input.listId !== 'undefined' && !nonEmpty(input.listId)) throw new TypeError('createRevocationList: listId must be a non-empty string when provided');
  const issuedAt = input.issuedAt !== undefined
    ? toCanonicalTimestamp(input.issuedAt, 'issuedAt')
    : toCanonicalTimestamp(input.now ?? Date.now(), 'issuedAt');
  let nextUpdateAt: string | undefined;
  if (input.nextUpdateAt !== undefined) {
    nextUpdateAt = toCanonicalTimestamp(input.nextUpdateAt, 'nextUpdateAt');
    if (Date.parse(nextUpdateAt) <= Date.parse(issuedAt)) {
      throw new RangeError('createRevocationList: nextUpdateAt must be after issuedAt');
    }
  }
  if (!Array.isArray(input.entries)) throw new TypeError('createRevocationList: entries must be an array');
  const entries: NormalisedEntry[] = [];
  const seen = new Set<string>();
  for (let index = 0; index < input.entries.length; index += 1) {
    const raw: unknown = input.entries[index];
    if (!isRecord(raw)) throw new TypeError(`createRevocationList: entries[${index}] must be an object`);
    if (!oneOfKind(raw.kind)) throw new TypeError(`createRevocationList: entries[${index}].kind must be receipt, approval or key`);
    if (!nonEmpty(raw.id)) throw new TypeError(`createRevocationList: entries[${index}].id must be a non-empty string`);
    if (raw.digest !== undefined && !isSha256Hex(raw.digest)) throw new TypeError(`createRevocationList: entries[${index}].digest must be 64 lowercase hex characters`);
    if (raw.fingerprint !== undefined && !isSha256Hex(raw.fingerprint)) throw new TypeError(`createRevocationList: entries[${index}].fingerprint must be 64 lowercase hex characters`);
    if (raw.reason !== undefined && typeof raw.reason !== 'string') throw new TypeError(`createRevocationList: entries[${index}].reason must be a string`);
    const revokedAt = raw.revokedAt !== undefined
      ? toCanonicalTimestamp(raw.revokedAt as TimeInput, `entries[${index}].revokedAt`)
      : issuedAt;
    const key = `${raw.kind}\u0000${raw.id}`;
    if (seen.has(key)) throw new RangeError(`createRevocationList: duplicate entry for kind "${raw.kind}" and id "${raw.id}"`);
    seen.add(key);
    entries.push({
      kind: raw.kind,
      id: raw.id,
      ...(raw.digest !== undefined ? { digest: raw.digest } : {}),
      ...(raw.fingerprint !== undefined ? { fingerprint: raw.fingerprint } : {}),
      revokedAt,
      ...(raw.reason !== undefined ? { reason: raw.reason } : {}),
    });
  }
  const listId = input.listId ?? randomListId();
  const body: RevocationListBody = {
    revocationVersion: REVOCATION_VERSION,
    listId,
    issuer: { keyId: input.issuerKeyId, ...defined(input.issuer, ['id', 'name']) } as RevocationIssuer,
    issuedAt,
    ...(nextUpdateAt !== undefined ? { nextUpdateAt } : {}),
    entries,
  };
  const digest = fingerprint(body);
  const signature = await signMessage(revocationSigningMessage(digest), input.privateKeyJwk);
  const check = await verifyMessage(revocationSigningMessage(digest), signature, signerPublic);
  if (!check.ok) throw new TypeError('createRevocationList: privateKeyJwk is not a usable P-256 private key');
  return { ...body, signature: { alg: SIGNATURE_ALG, value: signature } };
}

/**
 * Verify a signed revocation list. Never throws.
 *
 * Checks: structure and entry rules, canonical digest, pinned revoker key
 * required (`revocation-signer-key-missing` otherwise), ES256 signature over
 * the canonical body, and freshness: `issuedAt` not in the future
 * (`revocation-list-not-yet-valid`), `now >= nextUpdateAt` or
 * `now - issuedAt > maxAgeMs` -> `revocation-list-expired`, and with
 * `requireFresh` a list carrying neither `nextUpdateAt` nor `maxAgeMs` is
 * `revocation-list-stale`. `ok` iff no errors; `trusted = ok AND pinned key`.
 * A verified list is only as current as the verifier's clock, freshness policy
 * and delivery channel; this is not an online status check.
 */
export async function verifyRevocationList(
  list: unknown,
  options: VerifyRevocationListOptions = {},
): Promise<VerifyRevocationListResult> {
  const checks: RevocationListChecks = { structure: false, signature: false, freshness: false };
  const errors: RevocationIssue[] = [];
  let digest: string | undefined;
  let listId: string | undefined;
  let pinnedKeySupplied = false;
  const result = (): VerifyRevocationListResult => ({
    ok: errors.length === 0,
    trusted: errors.length === 0 && pinnedKeySupplied,
    ...(digest !== undefined ? { digest } : {}),
    ...(listId !== undefined ? { listId } : {}),
    checks,
    errors,
  });
  try {
    const opts: Partial<VerifyRevocationListOptions> = isRecord(options) ? (options as Partial<VerifyRevocationListOptions>) : {};
    const shapeIssues = validateRevocationList(list);
    if (shapeIssues.length > 0) {
      errors.push(...shapeIssues);
      return result();
    }
    checks.structure = true;
    const raw = list as Record<string, unknown>;
    const rl = list as unknown as RevocationList;
    listId = rl.listId;
    try {
      digest = revocationListDigest(rl);
    } catch {
      checks.structure = false;
      errors.push({ code: 'invalid-revocation-list', path: 'list', message: 'revocation list body is not canonicalizable JSON data' });
      return result();
    }
    if (opts.signerPublicKeyJwk === undefined) {
      errors.push({ code: 'revocation-signer-key-missing', path: 'signerPublicKeyJwk', message: 'a pinned revoker public key is required to verify a revocation list (a list embeds no key)' });
      return result();
    }
    if (!isPublicP256Jwk(opts.signerPublicKeyJwk) || !(await usablePublicKey(essentialPublicJwk(opts.signerPublicKeyJwk)))) {
      errors.push({ code: 'revocation-signer-key-invalid', path: 'signerPublicKeyJwk', message: 'revoker public key is not a valid P-256 public JWK' });
      return result();
    }
    pinnedKeySupplied = true;
    const signature = raw.signature as unknown as Signature;
    const verified = await verifyMessage(revocationSigningMessage(digest), signature.value, opts.signerPublicKeyJwk as PublicKeyJwk);
    if (!verified.ok) {
      errors.push({ code: 'revocation-signature-invalid', path: 'signature.value', message: 'revocation list signature did not verify over the canonical list body with the pinned revoker key' });
      return result();
    }
    checks.signature = true;

    // Freshness policy. A list is evaluated against `now` (verifier clock).
    let maxAgeMs: number | undefined;
    if (opts.maxAgeMs !== undefined) {
      if (typeof opts.maxAgeMs !== 'number' || !Number.isFinite(opts.maxAgeMs) || opts.maxAgeMs < 0) {
        errors.push({ code: 'revocation-invalid-options', path: 'maxAgeMs', message: 'maxAgeMs must be a finite number >= 0' });
        return result();
      }
      maxAgeMs = opts.maxAgeMs;
    }
    if (opts.requireFresh !== undefined && typeof opts.requireFresh !== 'boolean') {
      errors.push({ code: 'revocation-invalid-options', path: 'requireFresh', message: 'requireFresh must be a boolean when supplied' });
      return result();
    }
    let nowMs: number;
    try {
      nowMs = resolveNow(opts.now);
    } catch {
      errors.push({ code: 'revocation-invalid-options', path: 'now', message: 'now must be a valid time' });
      return result();
    }
    const issuedMs = Date.parse(rl.issuedAt);
    let fresh = true;
    if (issuedMs > nowMs) {
      fresh = false;
      errors.push({ code: 'revocation-list-not-yet-valid', path: 'issuedAt', message: 'revocation list issuedAt is after the evaluation time' });
    }
    if (rl.nextUpdateAt !== undefined && nowMs >= Date.parse(rl.nextUpdateAt)) {
      fresh = false;
      errors.push({ code: 'revocation-list-expired', path: 'nextUpdateAt', message: 'revocation list nextUpdateAt is at or before the evaluation time' });
    }
    if (maxAgeMs !== undefined && nowMs - issuedMs > maxAgeMs) {
      fresh = false;
      errors.push({ code: 'revocation-list-expired', path: 'issuedAt', message: `revocation list is older than maxAgeMs (${maxAgeMs} ms) at the evaluation time` });
    }
    if (opts.requireFresh === true && rl.nextUpdateAt === undefined && maxAgeMs === undefined) {
      fresh = false;
      errors.push({ code: 'revocation-list-stale', path: 'nextUpdateAt', message: 'requireFresh was set but the list carries neither nextUpdateAt nor a maxAgeMs policy; its currency cannot be bounded' });
    }
    checks.freshness = fresh;
    return result();
  } catch {
    errors.push({ code: 'invalid-revocation-list', message: 'revocation list verification failed unexpectedly' });
    return result();
  }
}

interface KeyTarget {
  keyId?: string;
  fingerprint?: string;
}

function keyMatches(entry: { id: string; fingerprint?: string }, target: KeyTarget): boolean {
  if (target.keyId !== undefined) {
    if (entry.id === target.keyId) return true;
    if (entry.fingerprint !== undefined && entry.fingerprint === target.keyId) return true;
  }
  if (target.fingerprint !== undefined) {
    if (entry.id === target.fingerprint) return true;
    if (entry.fingerprint !== undefined && entry.fingerprint === target.fingerprint) return true;
  }
  return false;
}

function addKeyMatches(
  matches: RevocationMatch[],
  listId: string,
  entry: { id: string; fingerprint?: string; revokedAt?: string; reason?: string },
  target: KeyTarget,
): void {
  if (!keyMatches(entry, target)) return;
  if (matches.some((match) => match.listId === listId && match.kind === 'key' && match.id === entry.id && match.fingerprint === entry.fingerprint)) return;
  matches.push({
    listId,
    kind: 'key',
    id: entry.id,
    ...(entry.fingerprint !== undefined ? { fingerprint: entry.fingerprint } : {}),
    ...(entry.revokedAt !== undefined ? { revokedAt: entry.revokedAt } : {}),
    ...(entry.reason !== undefined ? { reason: entry.reason } : {}),
  });
}

/**
 * Check whether a receipt, approval or issuer/approver key matches an entry in
 * the supplied revocation lists. Never throws.
 *
 * IMPORTANT: this function does NOT verify list signatures or freshness. Only
 * pass lists you have already authenticated with `verifyRevocationList` (pinned
 * revoker key + freshness policy) or obtained over a trusted channel. Returns
 * `{ revoked, matches, errors }`; `errors` reports malformed list shapes.
 */
export function checkRevocation(subject: RevocationSubject, lists: unknown): CheckRevocationResult {
  const matches: RevocationMatch[] = [];
  const errors: RevocationIssue[] = [];
  try {
    if (!isRecord(subject)) {
      errors.push({ code: 'revocation-invalid-options', path: 'subject', message: 'subject must be an object' });
      return { revoked: false, matches, errors };
    }
    if (!Array.isArray(lists)) {
      errors.push({ code: 'revocation-invalid-options', path: 'lists', message: 'lists must be an array of revocation lists' });
      return { revoked: false, matches, errors };
    }
    // Re-read through the declared type: the isRecord() guard above narrows optional
    // members to `unknown` in a way that loses their declared types.
    const subjectInput = subject as unknown as RevocationSubject;

    let receiptId: string | undefined;
    let receiptDigest: string | undefined;
    let approvalId: string | undefined;
    let approvalDigestValue: string | undefined;
    let issuerKeyId = subjectInput.issuerKeyId;
    let approverKeyId = subjectInput.approverKeyId;

    if (subjectInput.receipt !== undefined) {
      const receipt = subjectInput.receipt;
      if (isRecord(receipt) && isRecord(receipt.body)) {
        const body = receipt.body;
        if (nonEmpty(body.id)) receiptId = body.id;
        try {
          receiptDigest = receiptBodyDigest(body as unknown as Receipt['body']);
        } catch {
          receiptDigest = undefined;
        }
        if (issuerKeyId === undefined && isRecord(body.issuer) && nonEmpty(body.issuer.keyId)) issuerKeyId = body.issuer.keyId;
        if (body.approval !== undefined && isRecord(body.approval) && isRecord(body.approval.payload)) {
          const payload = body.approval.payload;
          if (nonEmpty(payload.approvalId)) approvalId = payload.approvalId;
          try {
            approvalDigestValue = approvalDigest(payload as unknown as ApprovalAttestation['payload']);
          } catch {
            approvalDigestValue = undefined;
          }
          if (approverKeyId === undefined && isRecord(payload.approver) && nonEmpty(payload.approver.keyId)) approverKeyId = payload.approver.keyId;
        }
      }
    }
    if (subjectInput.approval !== undefined) {
      const approval = subjectInput.approval;
      if (isRecord(approval) && isRecord(approval.payload)) {
        const payload = approval.payload;
        if (nonEmpty(payload.approvalId)) approvalId = payload.approvalId;
        try {
          approvalDigestValue = approvalDigest(payload as unknown as ApprovalAttestation['payload']);
        } catch {
          approvalDigestValue = undefined;
        }
        if (approverKeyId === undefined && isRecord(payload.approver) && nonEmpty(payload.approver.keyId)) approverKeyId = payload.approver.keyId;
      }
    }
    const issuerTarget: KeyTarget = {
      ...(issuerKeyId !== undefined ? { keyId: issuerKeyId } : {}),
      ...(subjectInput.issuerKeyFingerprint !== undefined ? { fingerprint: subjectInput.issuerKeyFingerprint } : {}),
    };
    const approverTarget: KeyTarget = {
      ...(approverKeyId !== undefined ? { keyId: approverKeyId } : {}),
      ...(subjectInput.approverKeyFingerprint !== undefined ? { fingerprint: subjectInput.approverKeyFingerprint } : {}),
    };

    for (let listIndex = 0; listIndex < lists.length; listIndex += 1) {
      const rawList: unknown = lists[listIndex];
      if (!isRecord(rawList) || !Array.isArray(rawList.entries) || !nonEmpty(rawList.listId)) {
        errors.push({ code: 'invalid-revocation-list', listIndex, message: 'list is not a revocation list with a listId and entries array; skipped' });
        continue;
      }
      const listId = rawList.listId as string;
      for (let entryIndex = 0; entryIndex < rawList.entries.length; entryIndex += 1) {
        const entry: unknown = rawList.entries[entryIndex];
        if (!isRecord(entry) || !oneOfKind(entry.kind) || !nonEmpty(entry.id)) continue;
        const id = entry.id;
        const digest = typeof entry.digest === 'string' ? entry.digest : undefined;
        const fingerprintValue = typeof entry.fingerprint === 'string' ? entry.fingerprint : undefined;
        const revokedAt = typeof entry.revokedAt === 'string' ? entry.revokedAt : undefined;
        const reason = typeof entry.reason === 'string' ? entry.reason : undefined;
        const base = {
          listId,
          kind: entry.kind,
          id,
          ...(fingerprintValue !== undefined ? { fingerprint: fingerprintValue } : {}),
          ...(revokedAt !== undefined ? { revokedAt } : {}),
          ...(reason !== undefined ? { reason } : {}),
        } as const;
        if (entry.kind === 'receipt') {
          if (receiptId === undefined || id !== receiptId) continue;
          if (digest !== undefined) {
            if (receiptDigest === undefined || digest !== receiptDigest) continue;
            matches.push({ ...base, digestMatch: true });
          } else {
            matches.push({ ...base });
          }
        } else if (entry.kind === 'approval') {
          if (approvalId === undefined || id !== approvalId) continue;
          if (digest !== undefined) {
            if (approvalDigestValue === undefined || digest !== approvalDigestValue) continue;
            matches.push({ ...base, digestMatch: true });
          } else {
            matches.push({ ...base });
          }
        } else {
          addKeyMatches(matches, listId, { id, ...(fingerprintValue !== undefined ? { fingerprint: fingerprintValue } : {}), ...(revokedAt !== undefined ? { revokedAt } : {}), ...(reason !== undefined ? { reason } : {}) }, issuerTarget);
          addKeyMatches(matches, listId, { id, ...(fingerprintValue !== undefined ? { fingerprint: fingerprintValue } : {}), ...(revokedAt !== undefined ? { revokedAt } : {}), ...(reason !== undefined ? { reason } : {}) }, approverTarget);
        }
      }
    }
    return { revoked: matches.length > 0, matches, errors };
  } catch {
    errors.push({ code: 'invalid-revocation-list', message: 'revocation check failed unexpectedly' });
    return { revoked: false, matches, errors };
  }
}

/** Boolean convenience wrapper around `checkRevocation`. Never throws. */
export function isRevoked(subject: RevocationSubject, lists: unknown): boolean {
  return checkRevocation(subject, lists).revoked;
}
