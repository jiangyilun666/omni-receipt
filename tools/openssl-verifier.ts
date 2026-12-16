/**
 * Independent Node/OpenSSL conformance implementation (tools only).
 *
 * This is a SECOND implementation path for format version 1, deliberately not
 * sharing any runtime code with the reference browser-safe library:
 *
 * - canonical JSON and SHA-256 are implemented here (node:crypto `createHash`);
 * - ECDSA P-256 / SHA-256 (ES256, IEEE-P1363 r||s) verifies and signs through
 *   node:crypto / OpenSSL (`createPublicKey`, `verify`, `sign`) instead of WebCrypto;
 * - shape validation, receipt/approval/chain/bundle algorithms and error codes are
 *   re-implemented from SPEC.md, not imported from `src/receipt.ts` etc.
 *
 * Only TypeScript types are imported from the reference package (erased at runtime),
 * so a bug in the reference verification code cannot be hidden by this adapter
 * calling it. It implements the same adapter contract as
 * `referenceConformanceImplementation` (`src/conformance.ts`) and is wired into the
 * CLI as `omni-receipt conformance --implementation openssl`.
 *
 * Honest scope: this is same-author cross-crypto-stack evidence (a second crypto
 * stack and a second code path), NOT an independent third-party implementation or
 * an audit. See tools/README.md and GOVERNANCE.md.
 */
import { createHash, createPrivateKey, createPublicKey, randomUUID, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import type {
  ApprovalAttestation, ApprovalPayload, ChainCheckpoint, CheckpointConformanceImplementation,
  ConformanceImplementation, CreateChainCheckpointInput, IssueApprovalInput, IssueReceiptInput,
  PrivateKeyJwk, PublicKeyJwk, Receipt, ReceiptBody, VerifyApprovalOptions, VerifyChainAgainstCheckpointOptions,
  VerifyCheckpointOptions, VerifyReceiptBundleOptions, VerifyReceiptChainOptions, VerifyReceiptOptions,
} from '../src/index.ts';

// ---------------------------------------------------------------------------
// Constants (format v1; restated here so there is no runtime import from src/)
// ---------------------------------------------------------------------------

const RECEIPT_VERSION = 1;
const APPROVAL_VERSION = 1;
const BUNDLE_VERSION = 1;
const SIGNATURE_ALG = 'ES256';
const RECEIPT_SIGNATURE_PREFIX = 'omni-receipt-v1:receipt:';
const APPROVAL_SIGNATURE_PREFIX = 'omni-receipt-v1:approval:';
const DEFAULT_APPROVAL_TTL_MS = 15 * 60 * 1000;
const SIGNATURE_BYTES = 64;
const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;
const TIMESTAMP_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const ACTOR_TYPES = ['agent', 'human', 'service'] as const;
const DECISIONS = ['approved', 'auto-approved', 'denied', 'not-required'] as const;
const RISK_LEVELS = ['low', 'medium', 'high', 'unknown'] as const;
const REVERSIBILITIES = ['reversible', 'compensable', 'irreversible', 'unknown'] as const;
const OUTCOME_STATUSES = ['succeeded', 'failed', 'blocked', 'cancelled'] as const;

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0;
const hasOwn = (v: object, key: string): boolean => Object.prototype.hasOwnProperty.call(v, key);
const oneOf = <T extends string>(values: readonly T[], v: unknown): v is T =>
  typeof v === 'string' && (values as readonly string[]).includes(v);
const isSha256Hex = (v: unknown): v is string => typeof v === 'string' && SHA256_HEX_PATTERN.test(v);

interface Issue {
  code: string;
  message: string;
  path?: string;
}

// ---------------------------------------------------------------------------
// Own canonical JSON and SHA-256 (no reference helpers)
// ---------------------------------------------------------------------------

function serializeCanonical(value: unknown, path: string): string {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'string':
      return JSON.stringify(value);
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(value)) throw new TypeError(`canonicalJson: non-finite number at ${path}`);
      return JSON.stringify(value);
    case 'object': {
      if (Array.isArray(value)) {
        const items: string[] = [];
        for (let i = 0; i < value.length; i += 1) items.push(serializeCanonical(value[i], `${path}[${i}]`));
        return `[${items.join(',')}]`;
      }
      const prototype = Object.getPrototypeOf(value);
      if (prototype !== Object.prototype && prototype !== null) {
        throw new TypeError(`canonicalJson: non-plain object at ${path}`);
      }
      if (Object.getOwnPropertySymbols(value).length > 0) throw new TypeError(`canonicalJson: symbol-keyed property at ${path}`);
      const record = value as Record<string, unknown>;
      const parts: string[] = [];
      for (const key of Object.keys(record).sort()) {
        const item = record[key];
        if (item === undefined) throw new TypeError(`canonicalJson: undefined value at ${path}.${key}`);
        parts.push(`${JSON.stringify(key)}:${serializeCanonical(item, `${path}.${key}`)}`);
      }
      return `{${parts.join(',')}}`;
    }
    default:
      throw new TypeError(`canonicalJson: unsupported value of type ${typeof value} at ${path}`);
  }
}

export function canonicalJson(value: unknown): string {
  return serializeCanonical(value, '$');
}

/** SHA-256 hex via OpenSSL (node:crypto createHash). */
export function sha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

export function fingerprint(value: unknown): string {
  return sha256Hex(canonicalJson(value));
}

export function paramsFingerprint(params: unknown): string {
  return fingerprint(params);
}

// ---------------------------------------------------------------------------
// Own base64url + ES256 via node:crypto/OpenSSL
// ---------------------------------------------------------------------------

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const DECODE = new Int16Array(128).fill(-1);
for (let i = 0; i < ALPHABET.length; i += 1) DECODE[ALPHABET.charCodeAt(i)] = i;

function base64UrlEncode(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const has1 = i + 1 < bytes.length;
    const has2 = i + 2 < bytes.length;
    const b0 = bytes[i] as number;
    const b1 = has1 ? (bytes[i + 1] as number) : 0;
    const b2 = has2 ? (bytes[i + 2] as number) : 0;
    out += ALPHABET[b0 >> 2];
    out += ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
    if (has1) out += ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)];
    if (has2) out += ALPHABET[b2 & 0x3f];
  }
  return out;
}

function base64UrlDecode(text: string): Uint8Array | null {
  if (typeof text !== 'string' || text.length % 4 === 1) return null;
  const out = new Uint8Array(Math.floor((text.length * 3) / 4));
  let buffer = 0;
  let bits = 0;
  let offset = 0;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    const value = code < 128 ? DECODE[code] : undefined;
    if (value === undefined || value < 0) return null;
    buffer = ((buffer << 6) | value) & 0xffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[offset] = (buffer >> bits) & 0xff;
      offset += 1;
    }
  }
  if ((buffer & ((1 << bits) - 1)) !== 0) return null;
  return out;
}

function p256PublicFields(jwk: unknown): { x: string; y: string } | null {
  if (!isRecord(jwk)) return null;
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') return null;
  if (typeof jwk.x !== 'string' || typeof jwk.y !== 'string' || jwk.x.length === 0 || jwk.y.length === 0) return null;
  // Like the reference WebCrypto import, a public-key position must not carry private material.
  if (hasOwn(jwk, 'd')) return null;
  return { x: jwk.x, y: jwk.y };
}

function importPublicKey(jwk: unknown): KeyObject | null {
  const fields = p256PublicFields(jwk);
  if (fields === null) return null;
  try {
    return createPublicKey({
      key: { kty: 'EC', crv: 'P-256', x: fields.x, y: fields.y } as never,
      format: 'jwk',
    });
  } catch {
    return null;
  }
}

function importPrivateKey(jwk: unknown): KeyObject {
  if (!isRecord(jwk) || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string' || typeof jwk.d !== 'string') {
    throw new TypeError('expected a P-256 EC private JWK');
  }
  return createPrivateKey({ key: jwk as never, format: 'jwk' });
}

type VerifyOutcome = { ok: true } | { ok: false; reason: 'key-invalid' | 'signature-invalid' };

function verifyEs256(message: string, signatureBase64Url: string, publicKeyJwk: unknown): VerifyOutcome {
  const signature = typeof signatureBase64Url === 'string' ? base64UrlDecode(signatureBase64Url) : null;
  if (!signature || signature.length !== SIGNATURE_BYTES) return { ok: false, reason: 'signature-invalid' };
  const key = importPublicKey(publicKeyJwk);
  if (key === null) return { ok: false, reason: 'key-invalid' };
  try {
    const valid = cryptoVerify('sha256', Buffer.from(message, 'utf8'), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature));
    return valid ? { ok: true } : { ok: false, reason: 'signature-invalid' };
  } catch {
    return { ok: false, reason: 'signature-invalid' };
  }
}

function signEs256(message: string, privateKeyJwk: unknown): string {
  const key = importPrivateKey(privateKeyJwk);
  const signature = cryptoSign('sha256', Buffer.from(message, 'utf8'), { key, dsaEncoding: 'ieee-p1363' });
  return base64UrlEncode(new Uint8Array(signature));
}

/** Human-readable problem with a `{alg, value}` signature envelope, or null when well-formed. */
function signatureEnvelopeProblem(signature: unknown): string | null {
  if (!isRecord(signature)) return 'signature must be an object';
  if (signature.alg !== SIGNATURE_ALG) return `signature.alg must be "${SIGNATURE_ALG}"`;
  if (typeof signature.value !== 'string') return 'signature.value must be an unpadded base64url string';
  const bytes = base64UrlDecode(signature.value);
  if (!bytes || bytes.length !== SIGNATURE_BYTES) {
    return `signature.value must encode exactly ${SIGNATURE_BYTES} bytes (IEEE-P1363 r||s)`;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Time helpers
// ---------------------------------------------------------------------------

function isCanonicalTimestamp(value: unknown): value is string {
  if (typeof value !== 'string' || !TIMESTAMP_PATTERN.test(value)) return false;
  const ms = Date.parse(value);
  return Number.isFinite(ms) && new Date(ms).toISOString() === value;
}

function timeToMs(value: unknown, label: string): number {
  let ms: number;
  if (value instanceof Date) ms = value.getTime();
  else if (typeof value === 'number') ms = value;
  else if (typeof value === 'string') ms = Date.parse(value);
  else throw new TypeError(`${label}: expected a Date, epoch-millisecond number or ISO string`);
  if (!Number.isFinite(ms)) throw new RangeError(`${label}: invalid time`);
  return ms;
}

function toCanonicalTimestamp(value: unknown, label: string): string {
  return new Date(timeToMs(value, label)).toISOString();
}

function resolveNow(now: unknown): number {
  return now === undefined ? Date.now() : timeToMs(now, 'now');
}

// ---------------------------------------------------------------------------
// Approval attestation
// ---------------------------------------------------------------------------

function approvalDigest(payload: ApprovalPayload): string {
  return fingerprint(payload);
}

function approvalSigningMessage(payload: ApprovalPayload): string {
  return `${APPROVAL_SIGNATURE_PREFIX}${approvalDigest(payload)}`;
}

function validateApprovalAttestation(attestation: unknown): Issue[] {
  const issues: Issue[] = [];
  const bad = (path: string | undefined, message: string): void => {
    issues.push({ code: 'approval-malformed', ...(path !== undefined ? { path } : {}), message });
  };
  if (!isRecord(attestation)) {
    bad(undefined, 'approval must be an object');
    return issues;
  }
  const payload = attestation.payload;
  if (!isRecord(payload)) {
    bad('payload', 'approval.payload must be an object');
  } else {
    if (payload.version !== APPROVAL_VERSION) bad('payload.version', 'unsupported approval version');
    if (!nonEmpty(payload.approvalId)) bad('payload.approvalId', 'must be a non-empty string');
    const approver = payload.approver;
    if (!isRecord(approver)) {
      bad('payload.approver', 'must be an object');
    } else {
      if (!nonEmpty(approver.id)) bad('payload.approver.id', 'must be a non-empty string');
      if (!nonEmpty(approver.keyId)) bad('payload.approver.keyId', 'must be a non-empty string');
      if (approver.name !== undefined && typeof approver.name !== 'string') bad('payload.approver.name', 'must be a string');
    }
    for (const field of ['actor', 'service', 'action', 'resource'] as const) {
      if (!nonEmpty(payload[field])) bad(`payload.${field}`, 'must be a non-empty string');
    }
    if (!isSha256Hex(payload.paramsFingerprint)) bad('payload.paramsFingerprint', 'must be 64 lowercase hex characters');
    if (!isCanonicalTimestamp(payload.approvedAt)) bad('payload.approvedAt', 'must be a canonical UTC timestamp');
    if (!isCanonicalTimestamp(payload.expiresAt)) bad('payload.expiresAt', 'must be a canonical UTC timestamp');
    if (payload.note !== undefined && typeof payload.note !== 'string') bad('payload.note', 'must be a string');
  }
  const signatureProblem = signatureEnvelopeProblem(attestation.signature);
  if (signatureProblem) bad('signature', signatureProblem);
  return issues;
}

interface BindingTarget {
  actor: string;
  service: string;
  action: string;
  resource: string;
  paramsFingerprint: string;
}

function approvalBindingIssues(attestation: ApprovalAttestation, target: BindingTarget): Issue[] {
  const payload = attestation.payload;
  const issues: Issue[] = [];
  const check = (code: string, path: string, ok: boolean, message: string): void => {
    if (!ok) issues.push({ code, path, message });
  };
  check('approval-actor-mismatch', 'payload.actor', payload.actor === target.actor, 'approval actor does not match the receipt actor id');
  check('approval-service-mismatch', 'payload.service', payload.service === target.service, 'approval service does not match the receipt action.service');
  check('approval-action-mismatch', 'payload.action', payload.action === target.action, 'approval action does not match the receipt action.action');
  check('approval-resource-mismatch', 'payload.resource', payload.resource === target.resource, 'approval resource does not match the receipt action.resource');
  check('approval-params-mismatch', 'payload.paramsFingerprint', payload.paramsFingerprint === target.paramsFingerprint, 'approval paramsFingerprint does not match the receipt action.paramsFingerprint');
  return issues;
}

interface ApprovalChecks {
  structure: boolean;
  signature: boolean;
  timestamps: boolean;
  expiry: boolean;
  approverKeyId?: boolean;
}

async function verifyApproval(attestation: unknown, options: VerifyApprovalOptions): Promise<{
  ok: boolean;
  digest?: string;
  checks: ApprovalChecks;
  errors: Issue[];
}> {
  const checks: ApprovalChecks = { structure: false, signature: false, timestamps: false, expiry: false };
  const errors: Issue[] = [];
  let digest: string | undefined;
  const result = (): { ok: boolean; digest?: string; checks: ApprovalChecks; errors: Issue[] } => ({
    ok: errors.length === 0,
    ...(digest !== undefined ? { digest } : {}),
    checks,
    errors,
  });
  try {
    const opts: Partial<VerifyApprovalOptions> = isRecord(options) ? (options as Partial<VerifyApprovalOptions>) : {};
    const shapeIssues = validateApprovalAttestation(attestation);
    if (shapeIssues.length > 0) {
      errors.push(...shapeIssues);
      return result();
    }
    checks.structure = true;
    const { payload, signature } = attestation as ApprovalAttestation;
    digest = approvalDigest(payload);

    if (opts.expectedApproverKeyId !== undefined) {
      checks.approverKeyId = payload.approver.keyId === opts.expectedApproverKeyId;
      if (!checks.approverKeyId) {
        errors.push({ code: 'approver-key-id-mismatch', path: 'payload.approver.keyId', message: 'approval approver.keyId does not match expectedApproverKeyId' });
      }
    }
    if (opts.approverPublicKeyJwk === undefined) {
      errors.push({ code: 'approver-key-missing', path: 'approverPublicKeyJwk', message: 'an approver public key is required to verify an approval' });
      return result();
    }
    const verified = verifyEs256(approvalSigningMessage(payload), signature.value, opts.approverPublicKeyJwk);
    if (!verified.ok) {
      errors.push(verified.reason === 'key-invalid'
        ? { code: 'approver-key-invalid', path: 'approverPublicKeyJwk', message: 'approver public key is not a valid P-256 JWK' }
        : { code: 'approval-signature-invalid', path: 'signature.value', message: 'approval signature did not verify with the approver key' });
      return result();
    }
    checks.signature = true;

    const approvedMs = Date.parse(payload.approvedAt);
    const expiresMs = Date.parse(payload.expiresAt);
    checks.timestamps = expiresMs > approvedMs;
    if (!checks.timestamps) {
      errors.push({ code: 'approval-window-invalid', path: 'payload.expiresAt', message: 'expiresAt must be after approvedAt' });
    }
    let nowMs: number;
    try {
      nowMs = resolveNow(opts.now);
    } catch {
      errors.push({ code: 'invalid-options', path: 'now', message: 'now must be a valid time' });
      return result();
    }
    checks.expiry = nowMs < expiresMs;
    if (!checks.expiry) {
      errors.push({ code: 'approval-expired', path: 'payload.expiresAt', message: 'approval has expired at the evaluation time (now must be before expiresAt)' });
    }
    return result();
  } catch {
    errors.push({ code: 'internal-error', message: 'approval verification failed unexpectedly' });
    return result();
  }
}

// ---------------------------------------------------------------------------
// Receipts
// ---------------------------------------------------------------------------

function receiptBodyDigest(body: ReceiptBody): string {
  return fingerprint(body);
}

function receiptSigningMessage(digest: string): string {
  return `${RECEIPT_SIGNATURE_PREFIX}${digest}`;
}

interface ReceiptChecks {
  structure: boolean;
  digest: boolean;
  signature: boolean;
  timestamps: boolean;
  approval: boolean;
  approvalPresent: boolean;
  params?: boolean;
  issuerKeyId?: boolean;
}

function collectBodyIssues(body: Record<string, unknown>): Issue[] {
  const issues: Issue[] = [];
  const bad = (path: string, message: string): void => { issues.push({ code: 'invalid-body', path, message }); };
  if (!nonEmpty(body.id)) bad('id', 'must be a non-empty string');
  if (!isCanonicalTimestamp(body.issuedAt)) bad('issuedAt', 'must be a canonical UTC timestamp');

  const issuer = body.issuer;
  if (!isRecord(issuer)) bad('issuer', 'must be an object');
  else {
    if (!nonEmpty(issuer.keyId)) bad('issuer.keyId', 'must be a non-empty string');
    if (issuer.id !== undefined && typeof issuer.id !== 'string') bad('issuer.id', 'must be a string');
    if (issuer.name !== undefined && typeof issuer.name !== 'string') bad('issuer.name', 'must be a string');
  }
  const actor = body.actor;
  if (!isRecord(actor)) bad('actor', 'must be an object');
  else {
    if (!oneOf(ACTOR_TYPES, actor.type)) bad('actor.type', 'must be a valid actor type');
    if (!nonEmpty(actor.id)) bad('actor.id', 'must be a non-empty string');
    if (actor.name !== undefined && typeof actor.name !== 'string') bad('actor.name', 'must be a string');
  }
  const action = body.action;
  if (!isRecord(action)) bad('action', 'must be an object');
  else {
    if (!nonEmpty(action.service)) bad('action.service', 'must be a non-empty string');
    if (!nonEmpty(action.action)) bad('action.action', 'must be a non-empty string');
    if (!nonEmpty(action.resource)) bad('action.resource', 'must be a non-empty string');
    if (!isSha256Hex(action.paramsFingerprint)) bad('action.paramsFingerprint', 'must be 64 lowercase hex characters');
  }
  const decision = body.decision;
  if (!isRecord(decision)) bad('decision', 'must be an object');
  else {
    if (!oneOf(DECISIONS, decision.decision)) bad('decision.decision', 'must be a valid decision');
    if (!oneOf(RISK_LEVELS, decision.risk)) bad('decision.risk', 'must be a valid risk');
    if (!oneOf(REVERSIBILITIES, decision.reversibility)) bad('decision.reversibility', 'must be a valid reversibility');
    if (decision.policyId !== undefined && typeof decision.policyId !== 'string') bad('decision.policyId', 'must be a string');
  }
  const outcome = body.outcome;
  if (!isRecord(outcome)) bad('outcome', 'must be an object');
  else {
    if (!oneOf(OUTCOME_STATUSES, outcome.status)) bad('outcome.status', 'must be a valid outcome status');
    if (!isCanonicalTimestamp(outcome.startedAt)) bad('outcome.startedAt', 'must be a canonical UTC timestamp');
    if (!isCanonicalTimestamp(outcome.finishedAt)) bad('outcome.finishedAt', 'must be a canonical UTC timestamp');
    if (outcome.errorCode !== undefined && typeof outcome.errorCode !== 'string') bad('outcome.errorCode', 'must be a string');
    if (outcome.resultSummary !== undefined && typeof outcome.resultSummary !== 'string') bad('outcome.resultSummary', 'must be a string');
  }
  if (body.chain !== undefined) {
    const chain = body.chain;
    if (!isRecord(chain)) bad('chain', 'must be an object');
    else {
      if (!nonEmpty(chain.chainId)) bad('chain.chainId', 'must be a non-empty string');
      if (!Number.isInteger(chain.seq) || (chain.seq as number) < 1) bad('chain.seq', 'must be an integer >= 1');
      if (chain.seq === 1) {
        if (chain.prevReceipt !== null) bad('chain.prevReceipt', 'must be null for seq 1');
      } else if (!isSha256Hex(chain.prevReceipt)) {
        bad('chain.prevReceipt', 'must be the 64-hex digest of the previous receipt for seq > 1');
      }
    }
  }
  if (body.auditAnchor !== undefined && !isSha256Hex(body.auditAnchor)) bad('auditAnchor', 'must be 64 lowercase hex characters');
  if (body.display !== undefined) {
    const display = body.display;
    if (!isRecord(display)) bad('display', 'must be an object');
    else if (display.summary !== undefined && typeof display.summary !== 'string') bad('display.summary', 'must be a string');
  }
  return issues;
}

async function verifyReceipt(receipt: unknown, options: VerifyReceiptOptions): Promise<{
  ok: boolean;
  digest?: string;
  checks: ReceiptChecks;
  errors: Issue[];
}> {
  const checks: ReceiptChecks = {
    structure: false, digest: false, signature: false, timestamps: false, approval: false, approvalPresent: false,
  };
  const errors: Issue[] = [];
  let digest: string | undefined;
  const result = (): { ok: boolean; digest?: string; checks: ReceiptChecks; errors: Issue[] } => ({
    ok: errors.length === 0,
    ...(digest !== undefined ? { digest } : {}),
    checks,
    errors,
  });
  try {
    const opts: Partial<VerifyReceiptOptions> = isRecord(options) ? (options as Partial<VerifyReceiptOptions>) : {};
    if (opts.expectedIssuerKeyId !== undefined) checks.issuerKeyId = false;
    if (hasOwn(opts, 'expectedParams')) checks.params = false;

    if (!isRecord(receipt)) {
      errors.push({ code: 'invalid-receipt', message: 'receipt must be an object' });
      return result();
    }
    const rawBody = receipt.body;
    if (!isRecord(rawBody)) {
      errors.push({ code: 'invalid-receipt', path: 'body', message: 'receipt.body must be an object' });
      return result();
    }
    if (rawBody.version !== RECEIPT_VERSION) {
      errors.push({ code: 'unsupported-version', path: 'body.version', message: 'unsupported receipt version' });
      return result();
    }
    const signatureProblem = signatureEnvelopeProblem(receipt.signature);
    if (signatureProblem) errors.push({ code: 'invalid-signature', path: 'signature', message: signatureProblem });
    errors.push(...collectBodyIssues(rawBody));
    if (errors.length > 0) return result();

    checks.structure = true;
    checks.approvalPresent = rawBody.approval !== undefined;
    const body = rawBody as unknown as ReceiptBody;
    try {
      digest = receiptBodyDigest(body);
    } catch {
      checks.structure = false;
      errors.push({ code: 'invalid-body', path: 'body', message: 'receipt body is not canonicalizable JSON data' });
      return result();
    }
    checks.digest = true;

    const signature = receipt.signature as unknown as { value: string };
    const verified = verifyEs256(receiptSigningMessage(digest), signature.value, opts.issuerPublicKeyJwk);
    if (!verified.ok) {
      errors.push(verified.reason === 'key-invalid'
        ? { code: 'issuer-key-invalid', path: 'issuerPublicKeyJwk', message: 'issuer public key is not a valid P-256 JWK' }
        : { code: 'signature-invalid', path: 'signature.value', message: 'issuer signature did not verify over the canonical receipt body' });
      return result();
    }
    checks.signature = true;

    if (opts.expectedIssuerKeyId !== undefined) {
      checks.issuerKeyId = body.issuer.keyId === opts.expectedIssuerKeyId;
      if (!checks.issuerKeyId) errors.push({ code: 'issuer-key-id-mismatch', path: 'issuer.keyId', message: 'receipt issuer.keyId does not match expectedIssuerKeyId' });
    }
    const startedMs = Date.parse(body.outcome.startedAt);
    const finishedMs = Date.parse(body.outcome.finishedAt);
    checks.timestamps = finishedMs >= startedMs;
    if (!checks.timestamps) errors.push({ code: 'outcome-time-order', path: 'outcome.finishedAt', message: 'outcome.finishedAt must not be before outcome.startedAt' });

    if (hasOwn(opts, 'expectedParams')) {
      let actual: string | undefined;
      try {
        actual = paramsFingerprint(opts.expectedParams);
      } catch {
        actual = undefined;
      }
      if (actual === undefined) {
        checks.params = false;
        errors.push({ code: 'invalid-options', path: 'expectedParams', message: 'expectedParams must be JSON data' });
      } else {
        checks.params = actual === body.action.paramsFingerprint;
        if (!checks.params) errors.push({ code: 'params-mismatch', path: 'action.paramsFingerprint', message: 'action.paramsFingerprint does not equal the canonical SHA-256 of expectedParams' });
      }
    }

    if (body.approval === undefined) {
      if (opts.requireApproval === true) {
        errors.push({ code: 'approval-missing', path: 'approval', message: 'requireApproval is set but the receipt embeds no approval attestation' });
        checks.approval = false;
      } else {
        checks.approval = true;
      }
    } else {
      let nowMs: number;
      try {
        nowMs = resolveNow(opts.now);
      } catch {
        errors.push({ code: 'invalid-options', path: 'now', message: 'now must be a valid time' });
        return result();
      }
      const approval = body.approval;
      const approvalResult = await verifyApproval(approval, {
        ...(opts.approverPublicKeyJwk !== undefined ? { approverPublicKeyJwk: opts.approverPublicKeyJwk } : {}),
        now: nowMs,
        ...(opts.expectedApproverKeyId !== undefined ? { expectedApproverKeyId: opts.expectedApproverKeyId } : {}),
      });
      for (const issue of approvalResult.errors) errors.push({ ...issue, path: issue.path ? `approval.${issue.path}` : 'approval' });
      let approvalOk = approvalResult.ok;
      if (approvalResult.checks.structure) {
        const bindingIssues = approvalBindingIssues(approval, {
          actor: body.actor.id, service: body.action.service, action: body.action.action,
          resource: body.action.resource, paramsFingerprint: body.action.paramsFingerprint,
        });
        for (const issue of bindingIssues) errors.push({ ...issue, path: issue.path ? `approval.${issue.path}` : 'approval' });
        approvalOk = approvalOk && bindingIssues.length === 0;
        const approvalPayload = approval.payload;
        const approvedMs = Date.parse(approvalPayload.approvedAt);
        const expiresMs = Date.parse(approvalPayload.expiresAt);
        if (approvedMs > startedMs) {
          errors.push({ code: 'approval-after-execution', path: 'approval.payload.approvedAt', message: 'approval approvedAt is after outcome.startedAt' });
          approvalOk = false;
        }
        if (startedMs >= expiresMs) {
          errors.push({ code: 'approval-expired-at-execution', path: 'approval.payload.expiresAt', message: 'approval had already expired when execution started (outcome.startedAt)' });
          approvalOk = false;
        }
      } else {
        approvalOk = false;
      }
      checks.approval = approvalOk;
    }
    return result();
  } catch {
    errors.push({ code: 'internal-error', message: 'receipt verification failed unexpectedly' });
    return result();
  }
}

// ---------------------------------------------------------------------------
// Receipt chains
// ---------------------------------------------------------------------------

interface ChainIssue extends Issue {
  index: number;
  seq?: number;
}

async function verifyReceiptChain(receipts: unknown, options: VerifyReceiptChainOptions): Promise<{
  ok: boolean;
  checked: number;
  errors: ChainIssue[];
}> {
  const errors: ChainIssue[] = [];
  let checked = 0;
  try {
    if (!Array.isArray(receipts)) {
      errors.push({ index: -1, code: 'invalid-chain', message: 'receipts must be an array' });
      return { ok: false, checked, errors };
    }
    const opts: Partial<VerifyReceiptChainOptions> = isRecord(options) ? (options as Partial<VerifyReceiptChainOptions>) : {};
    const start = opts.start ?? 1;
    if (!Number.isInteger(start) || start < 1) {
      errors.push({ index: -1, code: 'chain-start-invalid', message: 'start must be an integer >= 1' });
      return { ok: false, checked, errors };
    }
    let expectedPrev: string | null;
    if (start === 1) {
      if (opts.prevDigest !== undefined && opts.prevDigest !== null) {
        errors.push({ index: -1, code: 'chain-start-invalid', message: 'prevDigest must be omitted or null when start is 1' });
        return { ok: false, checked, errors };
      }
      expectedPrev = null;
    } else {
      if (!isSha256Hex(opts.prevDigest)) {
        errors.push({ index: -1, code: 'chain-start-unanchored', message: 'verifying a slice that starts after seq 1 requires prevDigest' });
        return { ok: false, checked, errors };
      }
      expectedPrev = opts.prevDigest;
    }
    const receiptOptions: VerifyReceiptOptions = {
      issuerPublicKeyJwk: opts.issuerPublicKeyJwk as PublicKeyJwk,
      approverPublicKeyJwk: opts.approverPublicKeyJwk,
      now: opts.now,
      requireApproval: opts.requireApproval,
      expectedIssuerKeyId: opts.expectedIssuerKeyId,
      expectedApproverKeyId: opts.expectedApproverKeyId,
    };

    let chainId: string | undefined;
    for (let index = 0; index < receipts.length; index += 1) {
      const entry: unknown = receipts[index];
      const expectedSeq = start + index;
      const link = isRecord(entry) && isRecord(entry.body) && isRecord(entry.body.chain) ? entry.body.chain : undefined;
      const seq = link !== undefined && typeof link.seq === 'number' ? link.seq : undefined;
      const withIndex = (issue: Issue): ChainIssue => ({ ...issue, index, ...(seq !== undefined ? { seq } : {}) });

      const result = await verifyReceipt(entry, receiptOptions);
      if (!result.ok) {
        errors.push(...result.errors.map(withIndex));
        return { ok: false, checked, errors };
      }
      if (link === undefined) {
        errors.push({ index, code: 'chain-missing', path: 'body.chain', message: 'receipt has no chain link' });
        return { ok: false, checked, errors };
      }
      if (link.seq !== expectedSeq) {
        errors.push({ index, ...(typeof link.seq === 'number' ? { seq: link.seq } : {}), code: 'chain-seq-mismatch', path: 'body.chain.seq', message: `expected chain seq ${expectedSeq}, found ${String(link.seq)}` });
        return { ok: false, checked, errors };
      }
      if (index === 0) chainId = link.chainId as string;
      else if (link.chainId !== chainId) {
        errors.push({ index, seq: expectedSeq, code: 'chain-id-mismatch', path: 'body.chain.chainId', message: 'chainId differs from the first receipt in this chain' });
        return { ok: false, checked, errors };
      }
      if (link.prevReceipt !== expectedPrev) {
        errors.push({ index, seq: expectedSeq, code: 'chain-prev-mismatch', path: 'body.chain.prevReceipt', message: index === 0 ? 'prevReceipt does not equal the expected previous digest' : 'prevReceipt does not equal the digest of the previous receipt' });
        return { ok: false, checked, errors };
      }
      expectedPrev = result.digest as string;
      checked += 1;
    }
    return { ok: true, checked, errors };
  } catch {
    errors.push({ index: -1, code: 'internal-error', message: 'receipt chain verification failed unexpectedly' });
    return { ok: false, checked, errors };
  }
}

// ---------------------------------------------------------------------------
// Portable bundles
// ---------------------------------------------------------------------------

interface BundleKeyResult {
  keyId: string;
  publicKeyJwk: PublicKeyJwk;
}

function keyIdFromPublicKeyJwk(jwk: unknown): string {
  if (!isRecord(jwk) || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    throw new TypeError('expected a P-256 EC public JWK');
  }
  return fingerprint({ crv: 'P-256', kty: 'EC', x: jwk.x, y: jwk.y });
}

function keyFingerprint(jwk: unknown): string | null {
  try {
    return keyIdFromPublicKeyJwk(jwk);
  } catch {
    return null;
  }
}

function isPinned(jwk: PublicKeyJwk, pins: Array<PublicKeyJwk | string>): boolean {
  const fp = keyFingerprint(jwk);
  if (fp === null) return false;
  for (const pin of pins) {
    if (typeof pin === 'string') {
      if (pin === fp) return true;
    } else if (keyFingerprint(pin) === fp) {
      return true;
    }
  }
  return false;
}

function emptyReceiptChecks(): ReceiptChecks {
  return { structure: false, digest: false, signature: false, timestamps: false, approval: false, approvalPresent: false };
}

async function verifyReceiptBundle(bundle: unknown, options: VerifyReceiptBundleOptions = {}): Promise<{
  ok: boolean;
  trusted: boolean;
  trust: { trusted: boolean; reason: string; issuerKeysPinned: boolean; approverKeysPinned: boolean };
  bundleVersion?: number;
  receipts: Array<{ ok: boolean; trusted?: boolean; errors: Array<{ code: string; path?: string; message?: string }> }>;
  errors: Array<{ code: string; path?: string; message?: string }>;
}> {
  const invalidBundle = (message: string, path?: string, bundleVersion?: number) => ({
    ok: false,
    trusted: false,
    trust: { trusted: false, reason: 'verification-failed', issuerKeysPinned: false, approverKeysPinned: false },
    ...(bundleVersion !== undefined ? { bundleVersion } : {}),
    receipts: [],
    errors: [{ code: 'invalid-bundle', ...(path !== undefined ? { path } : {}), message }],
  });
  try {
    if (!isRecord(bundle)) return invalidBundle('bundle must be an object');
    const version = bundle.bundleVersion;
    if (version !== BUNDLE_VERSION) {
      return invalidBundle(`unsupported bundleVersion; this verifier implements ${BUNDLE_VERSION}`, 'bundleVersion', typeof version === 'number' ? version : undefined);
    }
    const opts: VerifyReceiptBundleOptions = isRecord(options) ? (options as VerifyReceiptBundleOptions) : {};
    if (!Array.isArray(bundle.receipts)) return invalidBundle('bundle.receipts must be an array', 'receipts', version);
    if (!isRecord(bundle.keys)) return invalidBundle('bundle.keys must be an object', 'keys', version);
    if (!Array.isArray(bundle.keys.issuers)) return invalidBundle('bundle.keys.issuers must be an array', 'keys.issuers', version);
    if (bundle.keys.approvers !== undefined && !Array.isArray(bundle.keys.approvers)) {
      return invalidBundle('bundle.keys.approvers must be an array when present', 'keys.approvers', version);
    }
    if (bundle.createdAt !== undefined && !isCanonicalTimestamp(bundle.createdAt)) {
      return invalidBundle('bundle.createdAt must be a canonical UTC timestamp', 'createdAt', version);
    }
    if (bundle.note !== undefined && typeof bundle.note !== 'string') {
      return invalidBundle('bundle.note must be a string when present', 'note', version);
    }

    const embeddedIssuers: BundleKeyResult[] = [];
    const embeddedApprovers: BundleKeyResult[] = [];
    for (const [label, list, target] of [
      ['keys.issuers', bundle.keys.issuers, embeddedIssuers],
      ['keys.approvers', bundle.keys.approvers ?? [], embeddedApprovers],
    ] as Array<[string, unknown[], BundleKeyResult[]]>) {
      for (let i = 0; i < list.length; i += 1) {
        const entry: unknown = list[i];
        const path = `${label}[${i}]`;
        if (!isRecord(entry)) return invalidBundle(`${path} must be an object`, path, version);
        if (!nonEmpty(entry.keyId)) return invalidBundle(`${path}.keyId must be a non-empty string`, `${path}.keyId`, version);
        if (!isRecord(entry.publicKeyJwk)) return invalidBundle(`${path}.publicKeyJwk must be an object`, `${path}.publicKeyJwk`, version);
        if (hasOwn(entry.publicKeyJwk, 'd')) {
          return invalidBundle(
            `${path}.publicKeyJwk contains private key material ("d"); private keys MUST NOT appear in a bundle`,
            `${path}.publicKeyJwk.d`, version,
          );
        }
        target.push({ keyId: entry.keyId, publicKeyJwk: entry.publicKeyJwk as unknown as PublicKeyJwk });
      }
    }

    const pinErrors: Array<{ code: string; path?: string; message: string }> = [];
    const readPins = (label: string, pins: unknown): Array<PublicKeyJwk | string> => {
      if (pins === undefined) return [];
      if (!Array.isArray(pins)) {
        pinErrors.push({ code: 'invalid-options', path: label, message: `${label} must be an array of JWKs or fingerprints` });
        return [];
      }
      const out: Array<PublicKeyJwk | string> = [];
      for (let i = 0; i < pins.length; i += 1) {
        const pin: unknown = pins[i];
        if (typeof pin === 'string') {
          if (nonEmpty(pin)) out.push(pin);
          else pinErrors.push({ code: 'invalid-options', path: `${label}[${i}]`, message: 'a pin string must be a non-empty key fingerprint' });
        } else if (isRecord(pin) && !hasOwn(pin, 'd') && keyFingerprint(pin) !== null) {
          out.push(pin as unknown as PublicKeyJwk);
        } else {
          pinErrors.push({ code: 'invalid-options', path: `${label}[${i}]`, message: 'a pin must be a public P-256 JWK or a key fingerprint string' });
        }
      }
      return out;
    };
    const trustedIssuerPins = readPins('trustedIssuerKeys', opts.trustedIssuerKeys);
    const trustedApproverPins = readPins('trustedApproverKeys', opts.trustedApproverKeys);
    let nowMs: number | undefined;
    if (opts.now !== undefined) {
      try {
        nowMs = resolveNow(opts.now);
      } catch {
        pinErrors.push({ code: 'invalid-options', path: 'now', message: 'now must be a valid time' });
      }
    }
    if (pinErrors.length > 0) {
      return {
        ok: false,
        trusted: false,
        trust: { trusted: false, reason: 'verification-failed', issuerKeysPinned: false, approverKeysPinned: false },
        bundleVersion: version,
        receipts: [],
        errors: pinErrors,
      };
    }

    if (bundle.receipts.length === 0) {
      return {
        ok: false,
        trusted: false,
        trust: { trusted: false, reason: 'verification-failed', issuerKeysPinned: false, approverKeysPinned: false },
        bundleVersion: version,
        receipts: [],
        errors: [{ code: 'bundle-empty', path: 'receipts', message: 'bundle.receipts must contain at least one receipt' }],
      };
    }

    const receiptsInput = bundle.receipts;
    interface BundleEntry {
      index: number; ok: boolean; trusted: boolean; issuerKeyPinned: boolean; approverKeyPinned: boolean | null;
      issuerKeyId?: string; approverKeyId?: string; checks: ReceiptChecks; digest?: string;
      errors: Array<{ code: string; path?: string; message?: string }>;
    }
    const results: BundleEntry[] = [];

    for (let index = 0; index < receiptsInput.length; index += 1) {
      const receipt: unknown = receiptsInput[index];
      const body = isRecord(receipt) && isRecord(receipt.body) ? receipt.body : undefined;
      const issuerInfo = body !== undefined && isRecord(body.issuer) ? body.issuer : undefined;
      const issuerLabel = issuerInfo !== undefined && nonEmpty(issuerInfo.keyId) ? issuerInfo.keyId : undefined;
      const approvalPresent = body !== undefined && body.approval !== undefined;
      const approval = approvalPresent && body !== undefined && isRecord(body.approval) ? body.approval : undefined;
      const approvalPayload = approval !== undefined && isRecord(approval.payload) ? approval.payload : undefined;
      const approverInfo = approvalPayload !== undefined && isRecord(approvalPayload.approver) ? approvalPayload.approver : undefined;
      const approverLabel = approverInfo !== undefined && nonEmpty(approverInfo.keyId) ? approverInfo.keyId : undefined;

      const entry: BundleEntry = {
        index,
        ok: false,
        trusted: false,
        ...(issuerLabel !== undefined ? { issuerKeyId: issuerLabel } : {}),
        ...(approverLabel !== undefined ? { approverKeyId: approverLabel } : {}),
        issuerKeyPinned: false,
        approverKeyPinned: approvalPresent ? false : null,
        checks: emptyReceiptChecks(),
        errors: [],
      };
      results.push(entry);

      const baseOptions = (issuerJwk: PublicKeyJwk | undefined, approverJwk: PublicKeyJwk | undefined): VerifyReceiptOptions => ({
        issuerPublicKeyJwk: issuerJwk as PublicKeyJwk,
        ...(approverJwk !== undefined ? { approverPublicKeyJwk: approverJwk } : {}),
        ...(nowMs !== undefined ? { now: nowMs } : {}),
        ...(opts.requireApproval !== undefined ? { requireApproval: opts.requireApproval } : {}),
        ...(opts.expectedIssuerKeyId !== undefined ? { expectedIssuerKeyId: opts.expectedIssuerKeyId } : {}),
        ...(opts.expectedApproverKeyId !== undefined ? { expectedApproverKeyId: opts.expectedApproverKeyId } : {}),
      });

      if (issuerLabel === undefined) {
        const fallback = embeddedIssuers[0]?.publicKeyJwk;
        const result = await verifyReceipt(receipt, baseOptions(fallback, undefined));
        entry.ok = result.ok;
        entry.checks = result.checks;
        if (result.digest !== undefined) entry.digest = result.digest;
        entry.errors = result.errors;
        continue;
      }

      const issuerCandidates = embeddedIssuers.filter((key) => key.keyId === issuerLabel);
      if (issuerCandidates.length === 0) {
        entry.errors.push({
          code: 'issuer-key-unknown',
          path: `receipts[${index}].body.issuer.keyId`,
          message: `no embedded issuer key has keyId "${issuerLabel}"`,
        });
        continue;
      }

      const approverLookupNeeded = approvalPresent && approverLabel !== undefined;
      const approverCandidates = approverLookupNeeded
        ? embeddedApprovers.filter((key) => key.keyId === approverLabel)
        : [];
      const approverUnknown = approverLookupNeeded && approverCandidates.length === 0;
      const approverChoices: Array<BundleKeyResult | undefined> =
        approvalPresent && !approverUnknown && approverCandidates.length > 0 ? approverCandidates : [undefined];

      type Attempt = { result: Awaited<ReturnType<typeof verifyReceipt>>; issuer: BundleKeyResult; approver?: BundleKeyResult };
      let best: Attempt | undefined;
      for (const issuerKey of issuerCandidates) {
        for (const approverKey of approverChoices) {
          const result = await verifyReceipt(receipt, baseOptions(issuerKey.publicKeyJwk, approverKey?.publicKeyJwk));
          const attempt: Attempt = { result, issuer: issuerKey, ...(approverKey !== undefined ? { approver: approverKey } : {}) };
          if (result.ok) {
            best = attempt;
            break;
          }
          if (best === undefined || result.errors.length < best.result.errors.length) best = attempt;
        }
        if (best?.result.ok) break;
      }
      const chosen = best as Attempt;
      const result = chosen.result;
      entry.ok = result.ok;
      entry.checks = result.checks;
      if (result.digest !== undefined) entry.digest = result.digest;
      let issues = result.errors;
      if (approverUnknown && issues.some((issue) => issue.code === 'approver-key-missing')) {
        issues = issues.map((issue) =>
          issue.code === 'approver-key-missing'
            ? {
                code: 'approver-key-unknown',
                path: `receipts[${index}].body.approval.payload.approver.keyId`,
                message: `no embedded approver key has keyId "${approverLabel}"`,
              }
            : issue,
        );
      }
      entry.errors = issues;
      entry.issuerKeyPinned = isPinned(chosen.issuer.publicKeyJwk, trustedIssuerPins);
      if (approvalPresent) {
        entry.approverKeyPinned = chosen.approver !== undefined && isPinned(chosen.approver.publicKeyJwk, trustedApproverPins);
      } else {
        entry.approverKeyPinned = null;
      }
    }

    const topErrors: Array<{ code: string; message?: string; path?: string }> = [];
    const anyChainLink = receiptsInput.some((receipt) => {
      const body = isRecord(receipt) && isRecord(receipt.body) ? receipt.body : undefined;
      return body !== undefined && body.chain !== undefined;
    });
    if (anyChainLink && results.every((entry) => entry.ok)) {
      const start = opts.chainStart ?? 1;
      let anchor: string | null = null;
      let chainOptionsOk = true;
      if (!Number.isInteger(start) || start < 1) {
        topErrors.push({ code: 'chain-start-invalid' });
        chainOptionsOk = false;
      } else if (start === 1) {
        if (opts.chainPrevDigest !== undefined && opts.chainPrevDigest !== null) {
          topErrors.push({ code: 'chain-start-invalid' });
          chainOptionsOk = false;
        }
        anchor = null;
      } else if (!isSha256Hex(opts.chainPrevDigest)) {
        topErrors.push({ code: 'chain-start-unanchored' });
        chainOptionsOk = false;
      } else {
        anchor = opts.chainPrevDigest;
      }
      if (chainOptionsOk) {
        let expectedPrev: string | null = anchor;
        let chainId: string | undefined;
        for (let index = 0; index < receiptsInput.length; index += 1) {
          const receipt = receiptsInput[index] as unknown;
          const body = isRecord(receipt) && isRecord(receipt.body) ? receipt.body : undefined;
          const link = body !== undefined && isRecord(body.chain) ? body.chain : undefined;
          const entry = results[index] as (typeof results)[number];
          if (link === undefined) {
            entry.errors.push({ code: 'chain-missing' });
            entry.ok = false;
            break;
          }
          const expectedSeq = start + index;
          if (link.seq !== expectedSeq) {
            entry.errors.push({ code: 'chain-seq-mismatch' });
            entry.ok = false;
            break;
          }
          if (index === 0) chainId = link.chainId as string;
          else if (link.chainId !== chainId) {
            entry.errors.push({ code: 'chain-id-mismatch' });
            entry.ok = false;
            break;
          }
          if (link.prevReceipt !== expectedPrev) {
            entry.errors.push({ code: 'chain-prev-mismatch' });
            entry.ok = false;
            break;
          }
          expectedPrev = entry.digest as string;
        }
      }
    }

    const ok = topErrors.length === 0 && results.every((entry) => entry.ok);
    const issuerKeysPinned = results.length > 0 && results.every((entry) => entry.issuerKeyPinned);
    const approverKeysPinned = results.every((entry) => entry.approverKeyPinned === null || entry.approverKeyPinned === true);
    const anyPins = trustedIssuerPins.length + trustedApproverPins.length > 0;
    const trusted = ok && issuerKeysPinned && approverKeysPinned;
    let reason: string;
    if (!ok) reason = 'verification-failed';
    else if (trusted) reason = 'all-signing-keys-pinned';
    else if (!anyPins) reason = 'no-pinned-keys';
    else if (!issuerKeysPinned && !approverKeysPinned) reason = 'keys-unpinned';
    else if (!issuerKeysPinned) reason = 'issuer-key-unpinned';
    else reason = 'approver-key-unpinned';

    for (const entry of results) {
      entry.trusted = entry.ok && entry.issuerKeyPinned && (entry.approverKeyPinned === null || entry.approverKeyPinned === true);
    }

    return {
      ok,
      trusted,
      trust: { trusted, reason, issuerKeysPinned, approverKeysPinned },
      bundleVersion: version,
      receipts: results,
      errors: topErrors,
    };
  } catch {
    return {
      ok: false,
      trusted: false,
      trust: { trusted: false, reason: 'verification-failed', issuerKeysPinned: false, approverKeysPinned: false },
      receipts: [],
      errors: [{ code: 'internal-error', message: 'bundle verification failed unexpectedly' }],
    };
  }
}

// ---------------------------------------------------------------------------
// Signed chain checkpoints (checkpointVersion 1) — independent implementation
// ---------------------------------------------------------------------------

const CHECKPOINT_VERSION = 1;
const CHECKPOINT_SIGNATURE_PREFIX = 'omni-receipt-v1:checkpoint:';

interface CheckpointChecks {
  structure: boolean;
  signature: boolean;
  freshness: boolean;
  signerKeyId?: boolean;
}

interface CheckpointIssue extends Issue {
  index?: number;
  seq?: number;
}

function unsignedCheckpointBody(checkpoint: Record<string, unknown>): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  for (const key of Object.keys(checkpoint)) {
    if (key === 'signature') continue;
    body[key] = checkpoint[key];
  }
  return body;
}

function checkpointDigest(checkpoint: unknown): string {
  if (!isRecord(checkpoint)) throw new TypeError('checkpointDigest: expected a checkpoint object');
  return fingerprint(hasOwn(checkpoint, 'signature') ? unsignedCheckpointBody(checkpoint) : checkpoint);
}

function checkpointSigningMessage(digest: string): string {
  return `${CHECKPOINT_SIGNATURE_PREFIX}${digest}`;
}

function validateChainCheckpoint(checkpoint: unknown): CheckpointIssue[] {
  const issues: CheckpointIssue[] = [];
  const bad = (code: string, path: string | undefined, message: string): void => {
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

async function verifyChainCheckpoint(checkpoint: unknown, options: VerifyCheckpointOptions = {}): Promise<{
  ok: boolean;
  trusted: boolean;
  digest?: string;
  checks: CheckpointChecks;
  errors: CheckpointIssue[];
}> {
  const checks: CheckpointChecks = { structure: false, signature: false, freshness: false };
  const errors: CheckpointIssue[] = [];
  let digest: string | undefined;
  let pinnedKeySupplied = false;
  const result = () => ({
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
    const signature = raw.signature as unknown as { value: string };
    const verified = verifyEs256(checkpointSigningMessage(digest), signature.value, opts.signerPublicKeyJwk);
    if (!verified.ok) {
      errors.push(verified.reason === 'key-invalid'
        ? { code: 'checkpoint-signer-key-invalid', path: 'signerPublicKeyJwk', message: 'checkpoint signer public key is not a valid P-256 JWK' }
        : { code: 'checkpoint-signature-invalid', path: 'signature.value', message: 'checkpoint signature did not verify over the canonical checkpoint body' });
      return result();
    }
    checks.signature = true;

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

async function createChainCheckpoint(input: CreateChainCheckpointInput): Promise<ChainCheckpoint> {
  if (!isRecord(input)) throw new TypeError('createChainCheckpoint: input is required');
  const inputRecord = input as unknown as Record<string, unknown>;
  if (typeof input.signerKeyId !== 'string' || input.signerKeyId.length === 0) throw new TypeError('createChainCheckpoint: signerKeyId must be a non-empty string');
  if (input.signer !== undefined) {
    if (!isRecord(input.signer)) throw new TypeError('createChainCheckpoint: signer must be an object when provided');
    for (const field of ['id', 'name'] as const) {
      if (input.signer[field] !== undefined && typeof input.signer[field] !== 'string') {
        throw new TypeError(`createChainCheckpoint: signer.${field} must be a string`);
      }
    }
  }
  if (input.chainId !== undefined && (typeof input.chainId !== 'string' || input.chainId.length === 0)) {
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
  const body: Record<string, unknown> = {
    checkpointVersion: CHECKPOINT_VERSION,
    chainId: derivedChainId,
    seq: receipts.length,
    headDigest,
    ...(headReceiptId !== undefined ? { headReceiptId } : {}),
    issuedAt,
    signer: { keyId: input.signerKeyId, ...defined(input.signer, ['id', 'name']) },
  };
  const digest = fingerprint(body);
  const value = signEs256(checkpointSigningMessage(digest), inputRecord.privateKeyJwk);
  return { ...body, signature: { alg: SIGNATURE_ALG, value } } as unknown as ChainCheckpoint;
}

async function verifyChainAgainstCheckpoint(
  receipts: unknown,
  checkpoint: unknown,
  options: Partial<VerifyChainAgainstCheckpointOptions> = {},
): Promise<{
  ok: boolean;
  trusted: boolean;
  chainId?: string;
  checkpointSeq?: number;
  receiptsChecked: number;
  checks: { checkpoint: CheckpointChecks; chainOk: boolean };
  digest?: string;
  chain: { ok: boolean; checked: number; errors: Array<{ code: string; path?: string; message: string; index?: number; seq?: number }> };
  errors: CheckpointIssue[];
}> {
  const errors: CheckpointIssue[] = [];
  let chain: { ok: boolean; checked: number; errors: Array<{ code: string; path?: string; message: string; index?: number; seq?: number }> } = { ok: false, checked: 0, errors: [] };
  let checks: { checkpoint: CheckpointChecks; chainOk: boolean } = {
    checkpoint: { structure: false, signature: false, freshness: false },
    chainOk: false,
  };
  let digest: string | undefined;
  let checkpointResult: { ok: boolean; trusted: boolean; digest?: string; checks: CheckpointChecks; errors: CheckpointIssue[] } | undefined;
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
        ...(issue.index !== undefined ? { index: issue.index } : {}),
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
      ...(first !== undefined && nonEmpty(first.chainId) ? { chainId: first.chainId as string } : {}),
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

// ---------------------------------------------------------------------------
// Issuing (reference-independent; needed for L5 issue-* cases)
// ---------------------------------------------------------------------------

function defined(source: object | undefined, keys: readonly string[]): Record<string, unknown> {
  const record = source as Record<string, unknown> | undefined;
  const out: Record<string, unknown> = {};
  if (record) for (const key of keys) if (record[key] !== undefined) out[key] = record[key];
  return out;
}

function newId(): string {
  return randomUUID();
}

async function issueApprovalAttestation(input: IssueApprovalInput): Promise<ApprovalAttestation> {
  if (!isRecord(input)) throw new TypeError('issueApprovalAttestation: input is required');
  const inputRecord = input as unknown as Record<string, unknown>;
  for (const field of ['approver', 'approverKeyId', 'actor', 'service', 'action', 'resource'] as const) {
    if (typeof inputRecord[field] !== 'string' || (inputRecord[field] as string).length === 0) {
      throw new TypeError(`issueApprovalAttestation: ${field} must be a non-empty string`);
    }
  }
  for (const field of ['approverName', 'note'] as const) {
    if (inputRecord[field] !== undefined && typeof inputRecord[field] !== 'string') {
      throw new TypeError(`issueApprovalAttestation: ${field} must be a string`);
    }
  }
  if (inputRecord.approvalId !== undefined && !nonEmpty(inputRecord.approvalId)) {
    throw new TypeError('issueApprovalAttestation: approvalId must be a non-empty string');
  }
  const baseMs = inputRecord.now !== undefined ? timeToMs(inputRecord.now, 'now') : Date.now();
  const approvedAtMs = inputRecord.approvedAt !== undefined ? timeToMs(inputRecord.approvedAt, 'approvedAt') : baseMs;
  const expiresAtMs = inputRecord.expiresAt !== undefined
    ? timeToMs(inputRecord.expiresAt, 'expiresAt')
    : approvedAtMs + DEFAULT_APPROVAL_TTL_MS;
  if (expiresAtMs <= approvedAtMs) throw new RangeError('issueApprovalAttestation: expiresAt must be after approvedAt');
  const approvalId = inputRecord.approvalId !== undefined ? (inputRecord.approvalId as string) : newId();
  const approver: Record<string, unknown> = { id: input.approver, keyId: input.approverKeyId };
  if (input.approverName !== undefined) approver.name = input.approverName;
  const payload = {
    version: APPROVAL_VERSION,
    approvalId,
    approver,
    actor: input.actor,
    service: input.service,
    action: input.action,
    resource: input.resource,
    paramsFingerprint: paramsFingerprint(input.params),
    approvedAt: new Date(approvedAtMs).toISOString(),
    expiresAt: new Date(expiresAtMs).toISOString(),
    ...(input.note !== undefined ? { note: input.note } : {}),
  } as unknown as ApprovalPayload;
  return {
    payload,
    signature: { alg: SIGNATURE_ALG, value: signEs256(approvalSigningMessage(payload), input.privateKeyJwk) },
  };
}

async function issueReceipt(input: IssueReceiptInput): Promise<Receipt> {
  if (!isRecord(input)) throw new TypeError('issueReceipt: input is required');
  const inputRecord = input as unknown as Record<string, unknown>;
  const { issuerKeyId, issuer } = input;
  if (!nonEmpty(issuerKeyId)) throw new TypeError('issueReceipt: issuerKeyId must be a non-empty string');
  if (issuer !== undefined && !isRecord(issuer)) throw new TypeError('issueReceipt: issuer must be an object when provided');
  if (issuer?.id !== undefined && typeof issuer.id !== 'string') throw new TypeError('issueReceipt: issuer.id must be a string');
  if (issuer?.name !== undefined && typeof issuer.name !== 'string') throw new TypeError('issueReceipt: issuer.name must be a string');
  for (const name of ['actor', 'action', 'decision', 'outcome'] as const) {
    if (!isRecord(inputRecord[name])) throw new TypeError(`issueReceipt: ${name} is required`);
  }

  const outcome = input.outcome as unknown as Record<string, unknown>;
  const startedAt = toCanonicalTimestamp(outcome.startedAt, 'outcome.startedAt');
  const finishedAt = toCanonicalTimestamp(outcome.finishedAt, 'outcome.finishedAt');
  const issuedAt = input.issuedAt !== undefined
    ? toCanonicalTimestamp(input.issuedAt, 'issuedAt')
    : toCanonicalTimestamp(input.now ?? Date.now(), 'issuedAt');
  const body = {
    version: RECEIPT_VERSION,
    id: input.id ?? newId(),
    issuedAt,
    issuer: { keyId: issuerKeyId, ...defined(issuer, ['id', 'name']) },
    actor: defined(input.actor, ['type', 'id', 'name']),
    action: { ...defined(input.action, ['service', 'action', 'resource']), paramsFingerprint: paramsFingerprint(input.params) },
    decision: defined(input.decision, ['decision', 'risk', 'reversibility', 'policyId']),
    outcome: { ...defined(input.outcome as unknown as object, ['status', 'errorCode', 'resultSummary']), startedAt, finishedAt },
    ...(input.approval !== undefined ? { approval: input.approval } : {}),
    ...(input.chain !== undefined ? { chain: input.chain } : {}),
    ...(input.auditAnchor !== undefined ? { auditAnchor: input.auditAnchor } : {}),
    ...(input.display !== undefined ? { display: input.display } : {}),
  } as unknown as ReceiptBody;

  if (input.approval !== undefined) {
    const approval = input.approval;
    const shapeIssues = validateApprovalAttestation(approval);
    if (shapeIssues.length > 0) throw new TypeError(`issueReceipt: invalid approval attestation: ${shapeIssues[0]?.message ?? 'malformed'}`);
    const bodyRecord = body as unknown as Record<string, unknown>;
    const actionRecord = bodyRecord.action as Record<string, unknown>;
    const actorRecord = bodyRecord.actor as Record<string, unknown>;
    const bindingIssues = approvalBindingIssues(approval, {
      actor: actorRecord.id as string,
      service: actionRecord.service as string,
      action: actionRecord.action as string,
      resource: actionRecord.resource as string,
      paramsFingerprint: actionRecord.paramsFingerprint as string,
    });
    if (bindingIssues.length > 0) throw new TypeError(`issueReceipt: approval does not bind this receipt: ${bindingIssues[0]?.message ?? 'mismatch'}`);
    const approvedMs = Date.parse(approval.payload.approvedAt);
    const expiresMs = Date.parse(approval.payload.expiresAt);
    const startedMs = Date.parse(startedAt);
    if (approvedMs >= expiresMs) throw new RangeError('issueReceipt: approval expiresAt must be after approvedAt');
    if (approvedMs > startedMs) throw new RangeError('issueReceipt: approval approvedAt is after outcome.startedAt');
    if (startedMs >= expiresMs) throw new RangeError('issueReceipt: approval expired before outcome.startedAt');
  }

  const bodyIssues = collectBodyIssues(body as unknown as Record<string, unknown>);
  if (bodyIssues.length > 0) {
    const first = bodyIssues[0] as Issue;
    throw new TypeError(`issueReceipt: invalid receipt field ${first.path ?? ''}: ${first.message}`);
  }
  if (Date.parse(finishedAt) < Date.parse(startedAt)) {
    throw new RangeError('issueReceipt: outcome.finishedAt must not be before outcome.startedAt');
  }
  const digest = receiptBodyDigest(body);
  return {
    body,
    signature: { alg: SIGNATURE_ALG, value: signEs256(receiptSigningMessage(digest), input.privateKeyJwk) },
  };
}

// ---------------------------------------------------------------------------
// Conformance adapter
// ---------------------------------------------------------------------------

/**
 * The independent implementation in the adapter shape the conformance runner
 * expects. Every operation is implemented in this file (no fallback to the
 * reference WebCrypto code at runtime).
 */
export const opensslConformanceImplementation: ConformanceImplementation = {
  canonicalJson,
  fingerprint,
  verifyReceipt: verifyReceipt as ConformanceImplementation['verifyReceipt'],
  verifyApproval: verifyApproval as ConformanceImplementation['verifyApproval'],
  verifyReceiptChain: verifyReceiptChain as ConformanceImplementation['verifyReceiptChain'],
  verifyReceiptBundle: verifyReceiptBundle as ConformanceImplementation['verifyReceiptBundle'],
  issueReceipt: issueReceipt as ConformanceImplementation['issueReceipt'],
  issueApprovalAttestation: issueApprovalAttestation as ConformanceImplementation['issueApprovalAttestation'],
};

export const opensslImplementationName = 'openssl (node:crypto, independent canonical JSON/SHA-256/ECDSA; tools/openssl-verifier.ts)';

/**
 * The independent implementation in the adapter shape the checkpoint-v1
 * conformance runner expects (verifyChainCheckpoint, verifyChainAgainstCheckpoint,
 * createChainCheckpoint are all implemented in this file on top of its own
 * canonical JSON/SHA-256/ECDSA, not imported from src/).
 */
export const opensslCheckpointConformanceImplementation: CheckpointConformanceImplementation = {
  canonicalJson,
  fingerprint,
  verifyChainCheckpoint: verifyChainCheckpoint as CheckpointConformanceImplementation['verifyChainCheckpoint'],
  verifyChainAgainstCheckpoint: verifyChainAgainstCheckpoint as CheckpointConformanceImplementation['verifyChainAgainstCheckpoint'],
  createChainCheckpoint: createChainCheckpoint as CheckpointConformanceImplementation['createChainCheckpoint'],
};

export const opensslCheckpointImplementationName = 'openssl checkpoint (node:crypto, independent canonical JSON/SHA-256/ECDSA; tools/openssl-verifier.ts)';
