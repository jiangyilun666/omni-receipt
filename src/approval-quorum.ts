/**
 * m-of-n multi-signature approval quorums (approvalQuorumVersion 1) — an
 * optional, separate artefact. Receipts, approvals, chains, bundles,
 * checkpoints, rotations, revocations and witness statements are unchanged.
 *
 * BE HONEST ABOUT WHAT THIS IS: an approval quorum is an m-of-n
 * MULTI-SIGNATURE CERTIFICATE. Every approver signs their own ApprovalPayload
 * (the same ES256 `omni-receipt-v1:approval:` attestation a receipt embeds),
 * all signatures travel in the `approvals` array, and the threshold is
 * enforced at verification time by counting distinct valid approvals against
 * pinned approver keys. It is NOT a compact / single aggregated threshold
 * signature (not FROST, not a BLS aggregate, not MuSig2, no DKG): the
 * certificate grows linearly with the number of signers, and anyone holding
 * the artefact learns who signed. Do not describe it as "one signature on
 * chain".
 *
 * Quorum shape (approvalQuorumVersion 1):
 *
 *   {
 *     approvalQuorumVersion: 1,
 *     threshold,                                  // m (1 <= m <= approvals.length)
 *     payload: {                                  // shared action identity
 *       actor, service, action, resource, paramsFingerprint
 *     },
 *     approvals: [ ApprovalAttestation, ... ]     // each with its own
 *                                                 // approvalId, approver,
 *                                                 // approvedAt, expiresAt
 *   }
 *
 * The container itself is NOT signed. Its integrity comes from the individual
 * approval signatures: each ApprovalAttestation signs
 * `"omni-receipt-v1:approval:" + approvalDigest(its own payload)` (the same
 * message as a receipt-embedded approval), and its payload must agree with the
 * shared `payload` on actor/service/action/resource/paramsFingerprint. The
 * shared `payload` and `threshold` are therefore only as trustworthy as the
 * verification result: a verifier must check the expected action fields and
 * the threshold, not merely count signatures.
 *
 * Threat model, stated plainly:
 * - A verified m-of-n quorum proves: at least m DISTINCT pinned approver keys
 *   each signed an approval for exactly the quorum's
 *   actor/service/action/resource/paramsFingerprint, within each counted
 *   approval's validity window, at the evaluation time. Trust comes from the
 *   pinned approver keys you supply, never from approver.id / approver.keyId
 *   labels or from the quorum container.
 * - Collecting approvals is not a consensus protocol: a verifier may see a
 *   subset of approvals, approvals may be withheld, and different verifiers
 *   may see different certificates. There is no gossip, no public log and no
 *   ordering guarantee between approvals.
 * - m-of-n is only as strong as key custody and independence. A compromised or
 *   colluding set of m approver keys can approve anything; a duplicated
 *   signer (same approver id, same keyId or same approvalId) is rejected, not
 *   counted twice.
 * - `createApprovalQuorum` is an issuing helper: it checks signer distinctness
 *   and threshold bounds and produces one approval attestation per signer. It
 *   does not guarantee signer independence or that signers saw the same
 *   parameters beyond the fingerprint.
 * - This is NOT a receipt. It does not embed in a receipt (the receipt format
 *   is unchanged); `verifyReceiptWithApprovalQuorum` verifies a receipt and a
 *   quorum separately and checks that both bind the same action, actor, service,
 *   resource and paramsFingerprint, and that any approval embedded in the
 *   receipt is also one of the quorum's approvals.
 *
 * Browser-safe: WebCrypto, no node:* imports, no Buffer. Zero runtime
 * dependencies.
 */
import {
  DEFAULT_APPROVAL_TTL_MS, approvalDigest, approvalSigningMessage, signApproval, validateApprovalAttestation,
} from './approval.ts';
import { isSha256Hex, paramsFingerprint } from './hash.ts';
import { keyIdFromPublicKeyJwk, verifyMessage } from './keys.ts';
import { verifyReceipt } from './receipt.ts';
import { resolveNow, timeToMs } from './time.ts';
import { APPROVAL_VERSION } from './types.ts';
import type {
  ApprovalAttestation, ApprovalPayload, PrivateKeyJwk, PublicKeyJwk, ReceiptBody, TimeInput, VerifyReceiptResult,
} from './types.ts';

export const APPROVAL_QUORUM_VERSION = 1 as const;

export type ApprovalQuorumErrorCode =
  | 'invalid-approval-quorum'
  | 'quorum-unsupported-version'
  | 'quorum-malformed'
  | 'quorum-invalid-threshold'
  | 'quorum-invalid-options'
  | 'quorum-approval-malformed'
  | 'quorum-approval-binding-mismatch'
  | 'quorum-approval-key-missing'
  | 'quorum-approval-key-invalid'
  | 'quorum-approval-signature-invalid'
  | 'quorum-approval-window-invalid'
  | 'quorum-approval-not-yet-valid'
  | 'quorum-approval-expired'
  | 'quorum-approval-after-start'
  | 'quorum-approval-expired-at-start'
  | 'quorum-duplicate-approver'
  | 'quorum-duplicate-key'
  | 'quorum-duplicate-approval-id'
  | 'quorum-actor-mismatch'
  | 'quorum-service-mismatch'
  | 'quorum-action-mismatch'
  | 'quorum-resource-mismatch'
  | 'quorum-params-mismatch'
  | 'quorum-threshold-too-low'
  | 'quorum-threshold-not-met'
  | 'quorum-receipt-approval-mismatch'
  | 'quorum-internal-error';

export interface ApprovalQuorumIssue {
  code: ApprovalQuorumErrorCode;
  message: string;
  /** Dotted path, e.g. `approvals[0].payload.action` or `payload.actor`. */
  path?: string;
  /** Index into `approvals` for approval-level issues. */
  approvalIndex?: number;
}

/** The shared action identity every approval in the quorum must agree on. */
export interface ApprovalQuorumPayload {
  actor: string;
  service: string;
  action: string;
  resource: string;
  paramsFingerprint: string;
}

export interface ApprovalQuorum {
  approvalQuorumVersion: typeof APPROVAL_QUORUM_VERSION;
  /** m in m-of-n: minimum number of distinct valid approvals required. */
  threshold: number;
  payload: ApprovalQuorumPayload;
  /** One ApprovalAttestation per signer; all signatures travel in this array (multi-signature, not aggregated). */
  approvals: ApprovalAttestation[];
}

export interface CreateApprovalQuorumSigner {
  /** Approver id (human or service acting for a human). Must be distinct within the quorum. */
  approver: string;
  /** Label of the approver's signing key. Must be distinct within the quorum. */
  approverKeyId: string;
  approverName?: string;
  /** The approver's private P-256 JWK. Used only to sign; never stored. */
  privateKeyJwk: PrivateKeyJwk;
  /** Per-signer override; defaults to the shared approvedAt / now. */
  approvedAt?: TimeInput;
  /** Per-signer override; defaults to the shared expiresAt, else approvedAt + DEFAULT_APPROVAL_TTL_MS. */
  expiresAt?: TimeInput;
  /** Per-signer override; defaults to a fresh random UUID. Must be distinct within the quorum. */
  approvalId?: string;
  note?: string;
}

export interface CreateApprovalQuorumInput {
  actor: string;
  service: string;
  action: string;
  resource: string;
  /** The exact parameter value all approvers approve; only its fingerprint is stored. */
  params?: unknown;
  /** Alternative to `params`: the 64-hex paramsFingerprint the approvers saw. */
  paramsFingerprint?: string;
  signers: ReadonlyArray<CreateApprovalQuorumSigner>;
  /** m in m-of-n: 1 <= threshold <= signers.length. */
  threshold: number;
  /** Shared default approvedAt for signers that omit it. Defaults to `now` / the current clock. */
  approvedAt?: TimeInput;
  /** Shared default expiresAt for signers that omit it. Defaults to approvedAt + 15 minutes. */
  expiresAt?: TimeInput;
  /** Clock override for default approvedAt values. */
  now?: TimeInput;
}

export interface ApprovalQuorumChecks {
  structure: boolean;
  /** Every structurally valid approval's payload agreed with the shared payload and its signature verified. */
  approvals: boolean;
  /** Every approval that reached timestamp checks passed its window, freshness and (when supplied) startedAt bounds. */
  timestamps: boolean;
  /** No duplicate approver id, keyId or approvalId among the counted approvals. */
  distinct: boolean;
  /** The quorum's declared threshold is at least the requested threshold and enough distinct approvals counted. */
  threshold: boolean;
  /** The shared payload matched every expected field that was supplied (true when none were supplied). */
  expected: boolean;
}

export interface VerifyApprovalQuorumOptions {
  /** Pinned approver public keys keyed by the keyId each approval's payload carries. */
  approverKeys: Record<string, PublicKeyJwk>;
  /** Minimum number of approvals the verifier requires (>= 1). The quorum's own threshold must be >= this. */
  threshold: number;
  expectedActor?: string;
  expectedService?: string;
  expectedAction?: string;
  expectedResource?: string;
  expectedParamsFingerprint?: string;
  /** Evaluation time for freshness (now < expiresAt) and approvedAt <= now. Defaults to the current clock. */
  now?: TimeInput;
  /**
   * Execution start time. When supplied, each counted approval must satisfy
   * approvedAt <= startedAt < expiresAt. When omitted, only the approval's own
   * window and freshness at `now` are checked.
   */
  startedAt?: TimeInput;
}

export interface VerifyApprovalQuorumResult {
  ok: boolean;
  /** The quorum's declared threshold when readable. */
  quorumThreshold?: number;
  /** The threshold the verifier requested. */
  threshold: number;
  /** Number of distinct valid approvals that passed every check. */
  count: number;
  approverIds: string[];
  approverKeyIds: string[];
  approvalIds: string[];
  checks: ApprovalQuorumChecks;
  errors: ApprovalQuorumIssue[];
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0;
const hasOwn = (v: object, key: string): boolean => Object.prototype.hasOwnProperty.call(v, key);

/**
 * Keys accepted by each options object. Unknown option names are rejected
 * (`quorum-invalid-options`) so a typo such as `started` instead of
 * `startedAt` cannot silently disable the execution-window check.
 */
const VERIFY_QUORUM_OPTION_KEYS = [
  'approverKeys', 'threshold', 'expectedActor', 'expectedService', 'expectedAction', 'expectedResource',
  'expectedParamsFingerprint', 'now', 'startedAt',
] as const;
const VERIFY_RECEIPT_WITH_QUORUM_OPTION_KEYS = [
  'issuerPublicKeyJwk', 'approverKeys', 'threshold', 'now', 'expectedIssuerKeyId',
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

/**
 * Create an m-of-n approval quorum: one signed ApprovalAttestation per signer,
 * all bound to the same actor/service/action/resource/paramsFingerprint.
 * Throws TypeError/RangeError for invalid input (issuing helper): duplicate
 * approver ids, duplicate keyIds, duplicate approvalIds, a threshold outside
 * [1, signers.length], missing fields or an invalid private key.
 *
 * This produces a multi-signature certificate; it does not create a compact
 * threshold signature and does not guarantee signer independence.
 */
export async function createApprovalQuorum(input: CreateApprovalQuorumInput): Promise<ApprovalQuorum> {
  if (!isRecord(input)) throw new TypeError('createApprovalQuorum: input is required');
  for (const field of ['actor', 'service', 'action', 'resource'] as const) {
    if (!nonEmpty(input[field])) throw new TypeError(`createApprovalQuorum: ${field} must be a non-empty string`);
  }
  const hasParams = hasOwn(input, 'params') && input.params !== undefined;
  if (hasParams && input.paramsFingerprint !== undefined) {
    throw new TypeError('createApprovalQuorum: pass either params or paramsFingerprint, not both');
  }
  let fingerprintValue: string;
  if (hasParams) fingerprintValue = paramsFingerprint(input.params);
  else if (isSha256Hex(input.paramsFingerprint)) fingerprintValue = input.paramsFingerprint;
  else throw new TypeError('createApprovalQuorum: params (or a 64-hex paramsFingerprint) is required');
  if (!Array.isArray(input.signers) || input.signers.length === 0) {
    throw new TypeError('createApprovalQuorum: signers must be a non-empty array');
  }
  if (!Number.isInteger(input.threshold) || input.threshold < 1 || input.threshold > input.signers.length) {
    throw new RangeError(`createApprovalQuorum: threshold must be an integer in [1, ${input.signers.length}]`);
  }
  // Resolve shared defaults once so every signer without an override gets the same window.
  let sharedApprovedMs: number | undefined;
  let sharedExpiresMs: number | undefined;
  if (input.approvedAt !== undefined) sharedApprovedMs = timeToMs(input.approvedAt, 'approvedAt');
  if (input.expiresAt !== undefined) sharedExpiresMs = timeToMs(input.expiresAt, 'expiresAt');
  if (input.now !== undefined) timeToMs(input.now, 'now');

  const seenApprovers = new Set<string>();
  const seenKeyIds = new Set<string>();
  const seenKeyMaterials = new Set<string>();
  const seenApprovalIds = new Set<string>();
  const approvals: ApprovalAttestation[] = [];
  for (let i = 0; i < input.signers.length; i += 1) {
    const signer = input.signers[i];
    if (!isRecord(signer)) throw new TypeError(`createApprovalQuorum: signers[${i}] must be an object`);
    if (!nonEmpty(signer.approver)) throw new TypeError(`createApprovalQuorum: signers[${i}].approver must be a non-empty string`);
    if (!nonEmpty(signer.approverKeyId)) throw new TypeError(`createApprovalQuorum: signers[${i}].approverKeyId must be a non-empty string`);
    if (signer.approverName !== undefined && typeof signer.approverName !== 'string') {
      throw new TypeError(`createApprovalQuorum: signers[${i}].approverName must be a string`);
    }
    if (signer.note !== undefined && typeof signer.note !== 'string') {
      throw new TypeError(`createApprovalQuorum: signers[${i}].note must be a string`);
    }
    if (!isPrivateP256Jwk(signer.privateKeyJwk)) {
      throw new TypeError(`createApprovalQuorum: signers[${i}].privateKeyJwk must be a P-256 private JWK`);
    }
    if (signer.approvalId !== undefined && !nonEmpty(signer.approvalId)) {
      throw new TypeError(`createApprovalQuorum: signers[${i}].approvalId must be a non-empty string`);
    }
    if (seenApprovers.has(signer.approver)) throw new RangeError(`createApprovalQuorum: duplicate approver id "${signer.approver}"`);
    if (seenKeyIds.has(signer.approverKeyId)) throw new RangeError(`createApprovalQuorum: duplicate approverKeyId "${signer.approverKeyId}"`);
    // Distinct signers are distinct by key MATERIAL too: the same private key under two keyIds would be one signer.
    const signerPrivate = signer.privateKeyJwk as PrivateKeyJwk;
    const signerKeyFingerprint = keyIdFromPublicKeyJwk({ kty: 'EC', crv: 'P-256', x: signerPrivate.x, y: signerPrivate.y });
    if (seenKeyMaterials.has(signerKeyFingerprint)) {
      throw new RangeError(`createApprovalQuorum: signers[${i}] uses the same P-256 key material as an earlier signer`);
    }
    seenApprovers.add(signer.approver);
    seenKeyIds.add(signer.approverKeyId);
    seenKeyMaterials.add(signerKeyFingerprint);

    const baseMs = input.now !== undefined ? timeToMs(input.now, 'now') : Date.now();
    const approvedAtMs = signer.approvedAt !== undefined
      ? timeToMs(signer.approvedAt, `signers[${i}].approvedAt`)
      : sharedApprovedMs ?? baseMs;
    const expiresAtMs = signer.expiresAt !== undefined
      ? timeToMs(signer.expiresAt, `signers[${i}].expiresAt`)
      : sharedExpiresMs ?? approvedAtMs + DEFAULT_APPROVAL_TTL_MS;
    if (expiresAtMs <= approvedAtMs) {
      throw new RangeError(`createApprovalQuorum: signers[${i}] expiresAt must be after approvedAt`);
    }
    const approvalId = signer.approvalId ?? (globalThis.crypto && typeof globalThis.crypto.randomUUID === 'function' ? globalThis.crypto.randomUUID() : undefined);
    if (approvalId === undefined) {
      throw new Error('createApprovalQuorum: crypto.randomUUID is not available; pass approvalId for each signer explicitly');
    }
    if (seenApprovalIds.has(approvalId)) throw new RangeError(`createApprovalQuorum: duplicate approvalId "${approvalId}"`);
    seenApprovalIds.add(approvalId);

    // Same payload shape, canonical timestamps and approval signing message as a
    // receipt-embedded approval (approval.ts): prefix + approvalDigest(payload).
    const payload: ApprovalPayload = {
      version: APPROVAL_VERSION,
      approvalId,
      approver: {
        id: signer.approver,
        keyId: signer.approverKeyId,
        ...(signer.approverName !== undefined ? { name: signer.approverName } : {}),
      },
      actor: input.actor,
      service: input.service,
      action: input.action,
      resource: input.resource,
      paramsFingerprint: fingerprintValue,
      approvedAt: new Date(approvedAtMs).toISOString(),
      expiresAt: new Date(expiresAtMs).toISOString(),
      ...(signer.note !== undefined ? { note: signer.note } : {}),
    };
    approvals.push(await signApproval(payload, signer.privateKeyJwk));
  }
  return {
    approvalQuorumVersion: APPROVAL_QUORUM_VERSION,
    threshold: input.threshold,
    payload: {
      actor: input.actor,
      service: input.service,
      action: input.action,
      resource: input.resource,
      paramsFingerprint: fingerprintValue,
    },
    approvals,
  };
}

export interface ValidateApprovalQuorumResult {
  issues: ApprovalQuorumIssue[];
}

/** Shape validation for an untrusted approval quorum (container only). Never throws. */
export function validateApprovalQuorum(quorum: unknown): ValidateApprovalQuorumResult {
  const issues: ApprovalQuorumIssue[] = [];
  const bad = (code: ApprovalQuorumErrorCode, path: string | undefined, message: string): void => {
    issues.push({ code, ...(path !== undefined ? { path } : {}), message });
  };
  if (!isRecord(quorum)) {
    bad('invalid-approval-quorum', undefined, 'approval quorum must be an object');
    return { issues };
  }
  if (quorum.approvalQuorumVersion !== APPROVAL_QUORUM_VERSION) {
    bad('quorum-unsupported-version', 'approvalQuorumVersion', `unsupported approval quorum version (this verifier implements ${APPROVAL_QUORUM_VERSION})`);
  }
  if (!Number.isInteger(quorum.threshold) || (quorum.threshold as number) < 1) {
    bad('quorum-invalid-threshold', 'threshold', 'threshold must be a positive integer');
  }
  const payload = quorum.payload;
  if (!isRecord(payload)) {
    bad('quorum-malformed', 'payload', 'payload must be an object with the shared action identity');
  } else {
    for (const field of ['actor', 'service', 'action', 'resource'] as const) {
      if (!nonEmpty(payload[field])) bad('quorum-malformed', `payload.${field}`, 'must be a non-empty string');
    }
    if (!isSha256Hex(payload.paramsFingerprint)) {
      bad('quorum-malformed', 'payload.paramsFingerprint', 'must be 64 lowercase hex characters (SHA-256 of canonical params)');
    }
  }
  if (!Array.isArray(quorum.approvals)) {
    bad('quorum-malformed', 'approvals', 'approvals must be an array of ApprovalAttestations');
  }
  return { issues };
}

/**
 * Verify an approval quorum against pinned approver keys. Checks the container
 * shape, every approval's own structure/signature/validity window, that each
 * approval's payload matches the shared quorum payload, that expected action
 * fields (when supplied) match, that counted approvers are distinct (approver
 * id, keyId and approvalId), and that the number of counted approvals reaches
 * both the quorum's declared threshold and the requested threshold. Never
 * throws for malformed input.
 *
 * Counted approvals must have approvedAt < expiresAt, approvedAt <= now <
 * expiresAt and, when `startedAt` is supplied, approvedAt <= startedAt <
 * expiresAt. Approvals that fail any check are not counted; any error makes
 * `ok` false.
 */
export async function verifyApprovalQuorum(
  quorum: unknown,
  options: VerifyApprovalQuorumOptions,
): Promise<VerifyApprovalQuorumResult> {
  const checks: ApprovalQuorumChecks = { structure: false, approvals: false, timestamps: false, distinct: false, threshold: false, expected: true };
  const errors: ApprovalQuorumIssue[] = [];
  const opts: Partial<VerifyApprovalQuorumOptions> = isRecord(options) ? (options as Partial<VerifyApprovalQuorumOptions>) : {};
  const requestedThreshold = typeof opts.threshold === 'number' && Number.isInteger(opts.threshold) && opts.threshold >= 1 ? opts.threshold : 0;
  const approverKeys = isRecord(opts.approverKeys) ? opts.approverKeys : null;
  const result = (extra: Partial<VerifyApprovalQuorumResult> = {}): VerifyApprovalQuorumResult => ({
    ok: errors.length === 0,
    threshold: requestedThreshold,
    count: 0,
    approverIds: [],
    approverKeyIds: [],
    approvalIds: [],
    ...extra,
    checks,
    errors,
  });
  try {
    if (isRecord(options)) {
      for (const key of Object.keys(options)) {
        if (!(VERIFY_QUORUM_OPTION_KEYS as readonly string[]).includes(key)) {
          errors.push({ code: 'quorum-invalid-options', path: key, message: `unknown option "${key}"` });
        }
      }
      if (errors.length > 0) return result();
    }
    const shape = validateApprovalQuorum(quorum);
    if (shape.issues.length > 0) {
      errors.push(...shape.issues);
      return result();
    }
    checks.structure = true;
    const value = quorum as unknown as ApprovalQuorum;
    if (requestedThreshold < 1) {
      errors.push({ code: 'quorum-invalid-options', path: 'threshold', message: 'threshold must be a positive integer' });
      return result({ quorumThreshold: value.threshold });
    }
    if (approverKeys === null) {
      errors.push({ code: 'quorum-invalid-options', path: 'approverKeys', message: 'approverKeys must be an object mapping keyId to a pinned P-256 public JWK' });
      return result({ quorumThreshold: value.threshold });
    }
    let nowMs: number;
    let startedMs: number | undefined;
    try {
      nowMs = resolveNow(opts.now);
      if (opts.startedAt !== undefined) startedMs = timeToMs(opts.startedAt, 'startedAt');
    } catch {
      errors.push({ code: 'quorum-invalid-options', path: opts.now !== undefined ? 'now' : 'startedAt', message: 'now and startedAt must be valid times' });
      return result({ quorumThreshold: value.threshold });
    }

    // Expected action identity: compare against the shared payload.
    const expected: Array<[keyof ApprovalQuorumPayload, string | undefined, ApprovalQuorumErrorCode]> = [
      ['actor', opts.expectedActor, 'quorum-actor-mismatch'],
      ['service', opts.expectedService, 'quorum-service-mismatch'],
      ['action', opts.expectedAction, 'quorum-action-mismatch'],
      ['resource', opts.expectedResource, 'quorum-resource-mismatch'],
      ['paramsFingerprint', opts.expectedParamsFingerprint, 'quorum-params-mismatch'],
    ];
    for (const [field, wanted, code] of expected) {
      if (wanted === undefined) continue;
      if (value.payload[field] !== wanted) {
        checks.expected = false;
        errors.push({ code, path: `payload.${field}`, message: `quorum payload.${field} does not match the expected value` });
      }
    }
    if (value.threshold < requestedThreshold) {
      errors.push({
        code: 'quorum-threshold-too-low', path: 'threshold',
        message: `quorum declares threshold ${value.threshold} but the verifier requires at least ${requestedThreshold}`,
      });
    }

    let allValid = true;
    let allTimestamps = true;
    interface Counted {
      index: number; approverId: string; keyId: string; approvalId: string;
      /** Fingerprint of the pinned approver key MATERIAL (not the label); two keyIds pinning the same key share it. */
      keyFingerprint: string;
    }
    const candidates: Counted[] = [];
    for (let i = 0; i < value.approvals.length; i += 1) {
      const approval = value.approvals[i];
      const approvalPath = `approvals[${i}]`;
      const fail = (code: ApprovalQuorumErrorCode, path: string | undefined, message: string): void => {
        errors.push({ code, approvalIndex: i, ...(path !== undefined ? { path: `${approvalPath}.${path}` } : { path: approvalPath }), message });
      };
      const shapeIssues = validateApprovalAttestation(approval);
      if (shapeIssues.length > 0) {
        allValid = false;
        for (const issue of shapeIssues) fail('quorum-approval-malformed', issue.path, issue.message);
        continue;
      }
      const attestation = approval as ApprovalAttestation;
      const { payload } = attestation;
      // Binding to the shared action identity.
      let bound = true;
      for (const field of ['actor', 'service', 'action', 'resource', 'paramsFingerprint'] as const) {
        if (payload[field] !== value.payload[field]) {
          bound = false;
          allValid = false;
          fail('quorum-approval-binding-mismatch', `payload.${field}`, `approval payload.${field} does not match the quorum payload.${field}`);
        }
      }
      if (!bound) continue;
      // Pinned key lookup by the approval's approver.keyId label.
      const keyId = payload.approver.keyId;
      const pinned = hasOwn(approverKeys, keyId) ? approverKeys[keyId] : undefined;
      if (pinned === undefined) {
        allValid = false;
        fail('quorum-approval-key-missing', 'payload.approver.keyId', `no pinned approver key for keyId "${keyId}"; the approval cannot be counted`);
        continue;
      }
      if (!isPublicP256Jwk(pinned)) {
        allValid = false;
        fail('quorum-approval-key-invalid', undefined, 'pinned approver key is not a usable P-256 public JWK (private material is rejected)');
        continue;
      }
      let digest: string;
      try {
        digest = approvalDigest(payload);
      } catch {
        allValid = false;
        fail('quorum-approval-malformed', 'payload', 'approval payload is not canonicalizable JSON data');
        continue;
      }
      const verified = await verifyMessage(approvalSigningMessage(payload), attestation.signature.value, pinned);
      if (!verified.ok) {
        allValid = false;
        fail(
          verified.reason === 'key-invalid' ? 'quorum-approval-key-invalid' : 'quorum-approval-signature-invalid',
          verified.reason === 'key-invalid' ? undefined : 'signature.value',
          verified.reason === 'key-invalid'
            ? 'pinned approver key is not a usable P-256 public JWK'
            : 'approval signature did not verify with the pinned approver key',
        );
        continue;
      }
      void digest;
      // Validity window: approvedAt < expiresAt; approvedAt <= now < expiresAt; approvedAt <= startedAt < expiresAt.
      const approvedMs = Date.parse(payload.approvedAt);
      const expiresMs = Date.parse(payload.expiresAt);
      if (!(expiresMs > approvedMs)) {
        allValid = false;
        allTimestamps = false;
        fail('quorum-approval-window-invalid', 'payload.expiresAt', 'expiresAt must be after approvedAt');
        continue;
      }
      if (approvedMs > nowMs) {
        allValid = false;
        allTimestamps = false;
        fail('quorum-approval-not-yet-valid', 'payload.approvedAt', 'approval approvedAt is after the evaluation time (now)');
        continue;
      }
      if (nowMs >= expiresMs) {
        allValid = false;
        allTimestamps = false;
        fail('quorum-approval-expired', 'payload.expiresAt', 'approval has expired at the evaluation time (now must be before expiresAt)');
        continue;
      }
      if (startedMs !== undefined) {
        if (approvedMs > startedMs) {
          allValid = false;
          allTimestamps = false;
          fail('quorum-approval-after-start', 'payload.approvedAt', 'approval approvedAt is after the execution start time (startedAt)');
          continue;
        }
        if (startedMs >= expiresMs) {
          allValid = false;
          allTimestamps = false;
          fail('quorum-approval-expired-at-start', 'payload.expiresAt', 'approval had already expired when execution started (startedAt)');
          continue;
        }
      }
      candidates.push({ index: i, approverId: payload.approver.id, keyId, approvalId: payload.approvalId, keyFingerprint: keyIdFromPublicKeyJwk(pinned) });
    }
    checks.approvals = allValid;
    checks.timestamps = allTimestamps;

    // Distinctness: dedupe by approver.id, keyId, approvalId AND the pinned key MATERIAL
    // (the same key pinned under two keyIds is one signer); a duplicate is rejected, not counted.
    const seenApprovers = new Set<string>();
    const seenKeys = new Set<string>();
    const seenKeyMaterials = new Set<string>();
    const seenApprovalIds = new Set<string>();
    const counted: Counted[] = [];
    let distinct = true;
    for (const candidate of candidates) {
      let duplicate = false;
      if (seenApprovers.has(candidate.approverId)) {
        duplicate = true;
        errors.push({ code: 'quorum-duplicate-approver', approvalIndex: candidate.index, path: `approvals[${candidate.index}].payload.approver.id`, message: `approver id "${candidate.approverId}" appears more than once in the quorum` });
      }
      if (seenKeys.has(candidate.keyId)) {
        duplicate = true;
        errors.push({ code: 'quorum-duplicate-key', approvalIndex: candidate.index, path: `approvals[${candidate.index}].payload.approver.keyId`, message: `approver keyId "${candidate.keyId}" appears more than once in the quorum` });
      }
      if (seenKeyMaterials.has(candidate.keyFingerprint)) {
        duplicate = true;
        errors.push({ code: 'quorum-duplicate-key', approvalIndex: candidate.index, path: `approvals[${candidate.index}].payload.approver.keyId`, message: `the same pinned approver key material (fingerprint ${candidate.keyFingerprint}) is counted under more than one keyId` });
      }
      if (seenApprovalIds.has(candidate.approvalId)) {
        duplicate = true;
        errors.push({ code: 'quorum-duplicate-approval-id', approvalIndex: candidate.index, path: `approvals[${candidate.index}].payload.approvalId`, message: `approvalId "${candidate.approvalId}" appears more than once in the quorum` });
      }
      if (duplicate) {
        distinct = false;
        continue;
      }
      seenApprovers.add(candidate.approverId);
      seenKeys.add(candidate.keyId);
      seenKeyMaterials.add(candidate.keyFingerprint);
      seenApprovalIds.add(candidate.approvalId);
      counted.push(candidate);
    }
    checks.distinct = distinct;
    const reached = counted.length >= value.threshold && value.threshold >= requestedThreshold && counted.length >= requestedThreshold;
    checks.threshold = reached;
    if (counted.length < value.threshold) {
      errors.push({
        code: 'quorum-threshold-not-met',
        message: `quorum threshold is ${value.threshold} but only ${counted.length} distinct valid approvals counted`,
      });
    }
    return result({
      quorumThreshold: value.threshold,
      count: counted.length,
      approverIds: counted.map((c) => c.approverId),
      approverKeyIds: counted.map((c) => c.keyId),
      approvalIds: counted.map((c) => c.approvalId),
    });
  } catch {
    errors.push({ code: 'quorum-internal-error', message: 'approval quorum verification failed unexpectedly' });
    return result();
  }
}

export interface VerifyReceiptWithQuorumIssue {
  code: string;
  message: string;
  path?: string;
  source: 'receipt' | 'quorum' | 'linkage';
  approvalIndex?: number;
}

export interface VerifyReceiptWithApprovalQuorumOptions {
  /** Pinned issuer public key for the receipt. */
  issuerPublicKeyJwk: PublicKeyJwk;
  /** Pinned approver public keys keyed by keyId; used for the quorum and any approval embedded in the receipt. */
  approverKeys: Record<string, PublicKeyJwk>;
  /** Minimum number of distinct approvals the verifier requires (>= 1). */
  threshold: number;
  /** Evaluation time for freshness; defaults to the current clock. */
  now?: TimeInput;
  /** If supplied, receipt.body.issuer.keyId must equal it. */
  expectedIssuerKeyId?: string;
}

export interface VerifyReceiptWithQuorumChecks {
  /** The receipt verified on its own (structure, signature, timestamps, any embedded approval). */
  receipt: boolean;
  /** The quorum verified on its own and bound the receipt's actor/service/action/resource/paramsFingerprint. */
  quorum: boolean;
  /** Any approval embedded in the receipt is also one of the quorum's approvals. */
  linkage: boolean;
}

export interface VerifyReceiptWithApprovalQuorumResult {
  ok: boolean;
  receipt: VerifyReceiptResult;
  /** Null when the receipt is too malformed to derive the expected action identity. */
  quorum: VerifyApprovalQuorumResult | null;
  checks: VerifyReceiptWithQuorumChecks;
  errors: VerifyReceiptWithQuorumIssue[];
}

/**
 * Verify a receipt together with a separate m-of-n approval quorum (both are
 * additive artefacts; the receipt wire format is unchanged):
 *
 * 1. `verifyReceipt(receipt, { issuerPublicKeyJwk, now, expectedIssuerKeyId,
 *    requireApproval: false })` — the receipt must verify on its own. If the
 *    receipt embeds an approval, the pinned key for its approver.keyId must be
 *    in `approverKeys`; the embedded approval is verified as usual.
 * 2. `verifyApprovalQuorum(quorum, { approverKeys, threshold, now,
 *    startedAt: receipt.body.outcome.startedAt, expectedActor: actor.id,
 *    expectedService/Action/Resource/ParamsFingerprint: receipt.body.action.* })`
 *    — the quorum must bind exactly the receipt's action identity and be valid
 *    at the receipt's execution start time and at `now`.
 * 3. If the receipt embeds an approval, that approval (matching approvalId and
 *    payload digest) must be one of the quorum's approvals.
 *
 * Never throws for malformed input. `ok` is the conjunction of all three.
 */
export async function verifyReceiptWithApprovalQuorum(
  receipt: unknown,
  quorum: unknown,
  options: VerifyReceiptWithApprovalQuorumOptions,
): Promise<VerifyReceiptWithApprovalQuorumResult> {
  const errors: VerifyReceiptWithQuorumIssue[] = [];
  const checks: VerifyReceiptWithQuorumChecks = { receipt: false, quorum: false, linkage: false };
  const opts: Partial<VerifyReceiptWithApprovalQuorumOptions> = isRecord(options) ? (options as Partial<VerifyReceiptWithApprovalQuorumOptions>) : {};
  const approverKeys = isRecord(opts.approverKeys) ? opts.approverKeys : {};
  const baseReceipt = async (): Promise<VerifyReceiptResult> => verifyReceipt(receipt, {
    issuerPublicKeyJwk: opts.issuerPublicKeyJwk as PublicKeyJwk,
    ...(opts.now !== undefined ? { now: opts.now } : {}),
    ...(opts.expectedIssuerKeyId !== undefined ? { expectedIssuerKeyId: opts.expectedIssuerKeyId } : {}),
    requireApproval: false,
  });
  try {
    // Unknown option names are rejected before any check runs (fail closed on typos).
    const unknownOptions: VerifyReceiptWithQuorumIssue[] = [];
    if (isRecord(options)) {
      for (const key of Object.keys(options)) {
        if (!(VERIFY_RECEIPT_WITH_QUORUM_OPTION_KEYS as readonly string[]).includes(key)) {
          unknownOptions.push({ code: 'quorum-invalid-options', source: 'quorum', path: key, message: `unknown option "${key}"` });
        }
      }
    }
    // Find the embedded approval's key so verifyReceipt can verify it against the pinned map.
    let embeddedKey: PublicKeyJwk | undefined;
    if (isRecord(receipt) && isRecord(receipt.body) && isRecord(receipt.body.approval) && isRecord(receipt.body.approval.payload)
      && isRecord(receipt.body.approval.payload.approver) && typeof receipt.body.approval.payload.approver.keyId === 'string') {
      const keyId = receipt.body.approval.payload.approver.keyId;
      if (hasOwn(approverKeys, keyId) && isPublicP256Jwk(approverKeys[keyId])) embeddedKey = approverKeys[keyId];
    }
    const receiptResult = await verifyReceipt(receipt, {
      issuerPublicKeyJwk: opts.issuerPublicKeyJwk as PublicKeyJwk,
      ...(embeddedKey !== undefined ? { approverPublicKeyJwk: embeddedKey } : {}),
      ...(opts.now !== undefined ? { now: opts.now } : {}),
      ...(opts.expectedIssuerKeyId !== undefined ? { expectedIssuerKeyId: opts.expectedIssuerKeyId } : {}),
      requireApproval: false,
    });
    checks.receipt = receiptResult.ok;
    errors.push(...unknownOptions);
    for (const issue of receiptResult.errors) {
      errors.push({ code: issue.code, message: issue.message, source: 'receipt', ...(issue.path !== undefined ? { path: `receipt.${issue.path}` } : {}) });
    }

    if (unknownOptions.length > 0) {
      // Invalid options: report the receipt step for context, but do not run the quorum (fail closed).
      checks.linkage = false;
      return { ok: false, receipt: receiptResult, quorum: null, checks, errors };
    }
    if (!receiptResult.checks.structure) {
      checks.linkage = false;
      return { ok: false, receipt: receiptResult, quorum: null, checks, errors };
    }
    const body = (receipt as { body: ReceiptBody }).body;
    let quorumResult: VerifyApprovalQuorumResult;
    try {
      quorumResult = await verifyApprovalQuorum(quorum, {
        approverKeys: approverKeys as Record<string, PublicKeyJwk>,
        threshold: opts.threshold as number,
        expectedActor: body.actor.id,
        expectedService: body.action.service,
        expectedAction: body.action.action,
        expectedResource: body.action.resource,
        expectedParamsFingerprint: body.action.paramsFingerprint,
        startedAt: body.outcome.startedAt,
        ...(opts.now !== undefined ? { now: opts.now } : {}),
      });
    } catch {
      errors.push({ code: 'quorum-internal-error', message: 'approval quorum verification failed unexpectedly', source: 'quorum' });
      return { ok: false, receipt: receiptResult, quorum: null, checks, errors };
    }
    if (!Array.isArray(quorumResult.errors)) {
      // Defensive: verifyApprovalQuorum never throws, but a hostile options object could not get here.
      errors.push({ code: 'quorum-internal-error', message: 'approval quorum verification returned a malformed result', source: 'quorum' });
      return { ok: false, receipt: receiptResult, quorum: null, checks, errors };
    }
    checks.quorum = quorumResult.ok && quorumResult.checks.expected;
    for (const issue of quorumResult.errors) {
      errors.push({ code: issue.code, message: issue.message, source: 'quorum', ...(issue.path !== undefined ? { path: issue.path } : {}), ...(issue.approvalIndex !== undefined ? { approvalIndex: issue.approvalIndex } : {}) });
    }

    // Linkage: any approval embedded in the receipt must be one of the quorum's approvals.
    let linkage = true;
    if (body.approval !== undefined) {
      let linked = false;
      try {
        const embeddedId = body.approval.payload.approvalId;
        const embeddedDigest = approvalDigest(body.approval.payload);
        const quorumValue = quorum as Partial<ApprovalQuorum>;
        if (Array.isArray(quorumValue.approvals)) {
          for (const candidate of quorumValue.approvals) {
            if (!isRecord(candidate) || !isRecord(candidate.payload)) continue;
            try {
              if (candidate.payload.approvalId === embeddedId && approvalDigest(candidate.payload as never) === embeddedDigest) {
                linked = true;
                break;
              }
            } catch {
              // non-canonicalizable candidate payload: cannot match
            }
          }
        }
      } catch {
        linked = false;
      }
      if (!linked) {
        linkage = false;
        errors.push({
          code: 'quorum-receipt-approval-mismatch', source: 'linkage', path: 'receipt.body.approval',
          message: 'the approval embedded in the receipt is not one of the approvals in the quorum',
        });
      }
    }
    checks.linkage = linkage;
    const ok = checks.receipt && checks.quorum && checks.linkage && errors.length === 0;
    return { ok, receipt: receiptResult, quorum: quorumResult, checks, errors };
  } catch {
    errors.push({ code: 'quorum-internal-error', message: 'receipt/quorum verification failed unexpectedly', source: 'linkage' });
    let receiptResult: VerifyReceiptResult;
    try {
      receiptResult = await baseReceipt();
    } catch {
      receiptResult = {
        ok: false,
        checks: { structure: false, digest: false, signature: false, timestamps: false, approval: false, approvalPresent: false },
        errors: [{ code: 'internal-error', message: 'receipt verification failed unexpectedly' }],
      };
    }
    return { ok: false, receipt: receiptResult, quorum: null, checks, errors };
  }
}
