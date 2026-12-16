/**
 * Approval attestations — the countersignature half of a two-party receipt.
 *
 * A human (or anything holding an approver key) signs an ApprovalPayload naming the
 * actor, service, action, resource, paramsFingerprint and validity window. The
 * issuer embeds that attestation in a receipt and signs the receipt too, so a third
 * party holding both pinned public keys can check offline that the approver signed
 * exactly the parameters the receipt says were executed.
 *
 * Signed message: UTF-8 of `"omni-receipt-v1:approval:" + approvalDigest(payload)`
 * where approvalDigest = SHA-256 hex of canonicalJson(payload); ES256 then hashes
 * that message with SHA-256. The distinct `receipt:` prefix prevents an approval
 * signature from being replayed as a receipt signature.
 */
import { fingerprint, isSha256Hex, paramsFingerprint } from './hash.ts';
import { signatureEnvelopeProblem, signMessage, verifyMessage } from './keys.ts';
import { isCanonicalTimestamp, resolveNow, timeToMs } from './time.ts';
import { APPROVAL_VERSION, SIGNATURE_ALG } from './types.ts';
import type {
  ApprovalAttestation, ApprovalChecks, ApprovalPayload, PrivateKeyJwk, PublicKeyJwk, TimeInput,
  VerificationErrorCode, VerificationIssue, VerifyApprovalOptions, VerifyApprovalResult,
} from './types.ts';

export const APPROVAL_SIGNATURE_PREFIX = 'omni-receipt-v1:approval:';
/** Default validity window when expiresAt is omitted: 15 minutes after approvedAt. */
export const DEFAULT_APPROVAL_TTL_MS = 15 * 60 * 1000;

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0;

function newApprovalId(): string {
  const webcrypto = globalThis.crypto;
  if (!webcrypto || typeof webcrypto.randomUUID !== 'function') {
    throw new Error('omni-receipt: crypto.randomUUID is not available; pass approvalId explicitly');
  }
  return webcrypto.randomUUID();
}

export interface IssueApprovalInput {
  /** Approver id (human or service acting for a human). */
  approver: string;
  /** Label for the approver's signing key; embedded in the signed payload. */
  approverKeyId: string;
  approverName?: string;
  /** The approver's private P-256 JWK. Never stored in the attestation. */
  privateKeyJwk: PrivateKeyJwk;
  /** Receipt actor id this approval is for (e.g. the agent id). */
  actor: string;
  service: string;
  action: string;
  resource: string;
  /** The exact parameter value the approver saw; only its fingerprint is signed. */
  params: unknown;
  /** Defaults to `now`. */
  approvedAt?: TimeInput;
  /** Defaults to approvedAt + DEFAULT_APPROVAL_TTL_MS. Must be after approvedAt. */
  expiresAt?: TimeInput;
  approvalId?: string;
  note?: string;
  /** Clock override used when approvedAt (and a default expiresAt) is omitted. */
  now?: TimeInput;
}
export type CreateApprovalPayloadInput = Omit<IssueApprovalInput, 'privateKeyJwk'>;

/** SHA-256 hex of canonicalJson(payload). */
export function approvalDigest(payload: ApprovalPayload): string {
  return fingerprint(payload);
}

/** The exact UTF-8 string the approver signs: prefix + approvalDigest(payload). */
export function approvalSigningMessage(payload: ApprovalPayload): string {
  return `${APPROVAL_SIGNATURE_PREFIX}${approvalDigest(payload)}`;
}

/** Build the unsigned approval payload; throws on invalid input. */
export function createApprovalPayload(input: CreateApprovalPayloadInput): ApprovalPayload {
  if (!isRecord(input)) throw new TypeError('createApprovalPayload: input is required');
  for (const field of ['approver', 'approverKeyId', 'actor', 'service', 'action', 'resource'] as const) {
    if (!nonEmpty(input[field])) throw new TypeError(`createApprovalPayload: ${field} must be a non-empty string`);
  }
  for (const field of ['approverName', 'note'] as const) {
    if (input[field] !== undefined && typeof input[field] !== 'string') {
      throw new TypeError(`createApprovalPayload: ${field} must be a string`);
    }
  }
  if (input.approvalId !== undefined && !nonEmpty(input.approvalId)) {
    throw new TypeError('createApprovalPayload: approvalId must be a non-empty string');
  }
  const baseMs = input.now !== undefined ? timeToMs(input.now, 'now') : Date.now();
  const approvedAtMs = input.approvedAt !== undefined ? timeToMs(input.approvedAt, 'approvedAt') : baseMs;
  const expiresAtMs =
    input.expiresAt !== undefined ? timeToMs(input.expiresAt, 'expiresAt') : approvedAtMs + DEFAULT_APPROVAL_TTL_MS;
  if (expiresAtMs <= approvedAtMs) throw new RangeError('createApprovalPayload: expiresAt must be after approvedAt');
  return {
    version: APPROVAL_VERSION,
    approvalId: input.approvalId ?? newApprovalId(),
    approver: {
      id: input.approver,
      keyId: input.approverKeyId,
      ...(input.approverName !== undefined ? { name: input.approverName } : {}),
    },
    actor: input.actor,
    service: input.service,
    action: input.action,
    resource: input.resource,
    paramsFingerprint: paramsFingerprint(input.params),
    approvedAt: new Date(approvedAtMs).toISOString(),
    expiresAt: new Date(expiresAtMs).toISOString(),
    ...(input.note !== undefined ? { note: input.note } : {}),
  };
}

/** Sign an already-built payload with the approver's key. */
export async function signApproval(payload: ApprovalPayload, privateKeyJwk: PrivateKeyJwk): Promise<ApprovalAttestation> {
  return { payload, signature: { alg: SIGNATURE_ALG, value: await signMessage(approvalSigningMessage(payload), privateKeyJwk) } };
}

/** Create and sign an approval attestation in one call. */
export async function issueApprovalAttestation(input: IssueApprovalInput): Promise<ApprovalAttestation> {
  if (!isRecord(input)) throw new TypeError('issueApprovalAttestation: input is required');
  const { privateKeyJwk, ...payloadInput } = input;
  return signApproval(createApprovalPayload(payloadInput), privateKeyJwk);
}

/** Shape validation for an untrusted attestation. Paths are relative to the attestation. */
export function validateApprovalAttestation(attestation: unknown): VerificationIssue[] {
  const issues: VerificationIssue[] = [];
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
    if (payload.version !== APPROVAL_VERSION) bad('payload.version', `unsupported approval version (this verifier implements ${APPROVAL_VERSION})`);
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
    if (!isSha256Hex(payload.paramsFingerprint)) bad('payload.paramsFingerprint', 'must be 64 lowercase hex characters (SHA-256 of canonical params)');
    if (!isCanonicalTimestamp(payload.approvedAt)) bad('payload.approvedAt', 'must be a canonical UTC timestamp (Date#toISOString)');
    if (!isCanonicalTimestamp(payload.expiresAt)) bad('payload.expiresAt', 'must be a canonical UTC timestamp (Date#toISOString)');
    if (payload.note !== undefined && typeof payload.note !== 'string') bad('payload.note', 'must be a string');
  }
  const signatureProblem = signatureEnvelopeProblem(attestation.signature);
  if (signatureProblem) bad('signature', signatureProblem);
  return issues;
}

/** What the receipt claims was authorised; the approval must agree with all of it. */
export interface ApprovalBindingTarget {
  actor: string;
  service: string;
  action: string;
  resource: string;
  paramsFingerprint: string;
}

/** Compare an approval payload with the receipt's claims (caller must validate shape first). */
export function approvalBindingIssues(attestation: ApprovalAttestation, target: ApprovalBindingTarget): VerificationIssue[] {
  const payload = attestation.payload;
  const issues: VerificationIssue[] = [];
  const check = (code: VerificationErrorCode, path: string, ok: boolean, message: string): void => {
    if (!ok) issues.push({ code, path, message });
  };
  check('approval-actor-mismatch', 'payload.actor', payload.actor === target.actor, 'approval actor does not match the receipt actor id');
  check('approval-service-mismatch', 'payload.service', payload.service === target.service, 'approval service does not match the receipt action.service');
  check('approval-action-mismatch', 'payload.action', payload.action === target.action, 'approval action does not match the receipt action.action');
  check('approval-resource-mismatch', 'payload.resource', payload.resource === target.resource, 'approval resource does not match the receipt action.resource');
  check(
    'approval-params-mismatch', 'payload.paramsFingerprint', payload.paramsFingerprint === target.paramsFingerprint,
    'approval paramsFingerprint does not match the receipt action.paramsFingerprint (parameters changed after approval?)',
  );
  return issues;
}

/**
 * Verify an approval attestation on its own: structure, approver signature, optional
 * key-id expectation, validity window (approvedAt < expiresAt) and freshness
 * (now < expiresAt). Never throws. Receipt binding and approvedAt <= execution time
 * need the receipt context and are checked by verifyReceipt.
 */
export async function verifyApproval(attestation: unknown, options: VerifyApprovalOptions): Promise<VerifyApprovalResult> {
  const checks: ApprovalChecks = { structure: false, signature: false, timestamps: false, expiry: false };
  const errors: VerificationIssue[] = [];
  let digest: string | undefined;
  const result = (): VerifyApprovalResult => ({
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
    const verified = await verifyMessage(approvalSigningMessage(payload), signature.value, opts.approverPublicKeyJwk as PublicKeyJwk);
    if (!verified.ok) {
      errors.push(
        verified.reason === 'key-invalid'
          ? { code: 'approver-key-invalid', path: 'approverPublicKeyJwk', message: 'approver public key is not a valid P-256 JWK' }
          : { code: 'approval-signature-invalid', path: 'signature.value', message: 'approval signature did not verify with the approver key' },
      );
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
