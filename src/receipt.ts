/**
 * Receipts — the issuer-signed half of an Agent Action Receipt.
 *
 * The body names the issuer, actor, action, policy decision, outcome and optionally
 * an approval attestation, chain link, audit anchor and display data. It stores the
 * SHA-256 fingerprint of the parameters, never the parameters. The issuer signs the
 * UTF-8 string `"omni-receipt-v1:receipt:" + receiptBodyDigest(body)` with ES256.
 * Format rules are normative in SPEC.md §5–§7.
 */
import { approvalBindingIssues, validateApprovalAttestation, verifyApproval } from './approval.ts';
import { fingerprint, isSha256Hex, paramsFingerprint } from './hash.ts';
import { signatureEnvelopeProblem, signMessage, verifyMessage } from './keys.ts';
import { isCanonicalTimestamp, resolveNow, toCanonicalTimestamp } from './time.ts';
import {
  ACTOR_TYPES, DECISIONS, OUTCOME_STATUSES, RECEIPT_VERSION, REVERSIBILITIES, RISK_LEVELS, SIGNATURE_ALG,
} from './types.ts';
import type {
  Actor, ApprovalAttestation, ChainLink, DecisionInfo, DisplayInfo, OutcomeStatus, PrivateKeyJwk, PublicKeyJwk,
  Receipt, ReceiptBody, ReceiptChainIssue, ReceiptChecks, Signature, TimeInput, VerificationIssue,
  VerifyReceiptChainOptions, VerifyReceiptChainResult, VerifyReceiptOptions, VerifyReceiptResult,
} from './types.ts';

export const RECEIPT_SIGNATURE_PREFIX = 'omni-receipt-v1:receipt:';

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0;
const oneOf = <T extends string>(values: readonly T[], v: unknown): v is T =>
  typeof v === 'string' && (values as readonly string[]).includes(v);

function newReceiptId(): string {
  const webcrypto = globalThis.crypto;
  if (!webcrypto || typeof webcrypto.randomUUID !== 'function') {
    throw new Error('omni-receipt: crypto.randomUUID is not available; pass id explicitly');
  }
  return webcrypto.randomUUID();
}

/** Copy the listed own members that are !== undefined (canonical JSON rejects undefined). */
function defined(source: object | undefined, keys: readonly string[]): Record<string, unknown> {
  const record = source as Record<string, unknown> | undefined;
  const out: Record<string, unknown> = {};
  if (record) for (const key of keys) if (record[key] !== undefined) out[key] = record[key];
  return out;
}

/**
 * SHA-256 hex of canonicalJson(body) when the caller knows it holds a receipt BODY.
 * Because SPEC §2 allows extra members, a body may legitimately contain objects
 * named `body` and `signature`; this function hashes the whole value unconditionally,
 * which is what §2.2/§6.2 require. Issuance, verification and chain linking use this.
 */
export function receiptBodyDigest(body: ReceiptBody): string {
  return fingerprint(body);
}

/**
 * Convenience helper: SHA-256 hex of canonicalJson(body), accepting either a receipt
 * body or a whole receipt (in which case its `body` member is used).
 *
 * AMBIGUITY (documented, SPEC §15): the whole-receipt form is detected by the
 * presence of object `body` and `signature` members. Since extra members are allowed,
 * a signed BODY that itself carries extra object members named `body` and `signature`
 * is misread by this helper. Verifiers and chain logic therefore use
 * `receiptBodyDigest(body)`; when you hold a body, prefer that function.
 */
export function receiptDigest(receiptOrBody: Receipt | ReceiptBody): string {
  const candidate: unknown = receiptOrBody;
  if (isRecord(candidate) && isRecord(candidate.body) && isRecord(candidate.signature)) return fingerprint(candidate.body);
  return fingerprint(receiptOrBody);
}

/** The exact UTF-8 string the issuer signs: prefix + digest. */
export function receiptSigningMessage(digest: string): string {
  return `${RECEIPT_SIGNATURE_PREFIX}${digest}`;
}

/** Outcome as accepted by issueReceipt: times may be Date, epoch ms or ISO strings. */
export interface OutcomeInput {
  status: OutcomeStatus;
  startedAt: TimeInput;
  finishedAt: TimeInput;
  errorCode?: string;
  resultSummary?: string;
}

export interface IssueReceiptInput {
  /** The issuer's private P-256 JWK. Never stored in the receipt. */
  privateKeyJwk: PrivateKeyJwk;
  /** Label for the issuer's key; copied into body.issuer.keyId. */
  issuerKeyId: string;
  issuer?: { id?: string; name?: string };
  actor: Actor;
  action: { service: string; action: string; resource: string };
  /** Raw parameters. Only their canonical SHA-256 fingerprint is stored. */
  params: unknown;
  decision: DecisionInfo;
  outcome: OutcomeInput;
  approval?: ApprovalAttestation;
  chain?: ChainLink;
  auditAnchor?: string;
  display?: DisplayInfo;
  /** Defaults to a random UUIDv4. */
  id?: string;
  /** Defaults to `now` (clock override) or the current time. */
  issuedAt?: TimeInput;
  /** Clock override for the default issuedAt. */
  now?: TimeInput;
}

/** Validate the receipt body structure. Returns no issues for a well-formed body. */
function collectBodyIssues(body: Record<string, unknown>): VerificationIssue[] {
  const issues: VerificationIssue[] = [];
  const bad = (path: string, message: string): void => { issues.push({ code: 'invalid-body', path, message }); };
  if (!nonEmpty(body.id)) bad('id', 'must be a non-empty string');
  if (!isCanonicalTimestamp(body.issuedAt)) bad('issuedAt', 'must be a canonical UTC timestamp (Date#toISOString)');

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
    if (!oneOf(ACTOR_TYPES, actor.type)) bad('actor.type', `must be one of ${ACTOR_TYPES.join(', ')}`);
    if (!nonEmpty(actor.id)) bad('actor.id', 'must be a non-empty string');
    if (actor.name !== undefined && typeof actor.name !== 'string') bad('actor.name', 'must be a string');
  }
  const action = body.action;
  if (!isRecord(action)) bad('action', 'must be an object');
  else {
    if (!nonEmpty(action.service)) bad('action.service', 'must be a non-empty string');
    if (!nonEmpty(action.action)) bad('action.action', 'must be a non-empty string');
    if (!nonEmpty(action.resource)) bad('action.resource', 'must be a non-empty string');
    if (!isSha256Hex(action.paramsFingerprint)) bad('action.paramsFingerprint', 'must be 64 lowercase hex characters (SHA-256 of canonical params)');
  }
  const decision = body.decision;
  if (!isRecord(decision)) bad('decision', 'must be an object');
  else {
    if (!oneOf(DECISIONS, decision.decision)) bad('decision.decision', `must be one of ${DECISIONS.join(', ')}`);
    if (!oneOf(RISK_LEVELS, decision.risk)) bad('decision.risk', `must be one of ${RISK_LEVELS.join(', ')}`);
    if (!oneOf(REVERSIBILITIES, decision.reversibility)) bad('decision.reversibility', `must be one of ${REVERSIBILITIES.join(', ')}`);
    if (decision.policyId !== undefined && typeof decision.policyId !== 'string') bad('decision.policyId', 'must be a string');
  }
  const outcome = body.outcome;
  if (!isRecord(outcome)) bad('outcome', 'must be an object');
  else {
    if (!oneOf(OUTCOME_STATUSES, outcome.status)) bad('outcome.status', `must be one of ${OUTCOME_STATUSES.join(', ')}`);
    if (!isCanonicalTimestamp(outcome.startedAt)) bad('outcome.startedAt', 'must be a canonical UTC timestamp (Date#toISOString)');
    if (!isCanonicalTimestamp(outcome.finishedAt)) bad('outcome.finishedAt', 'must be a canonical UTC timestamp (Date#toISOString)');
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
  if (body.auditAnchor !== undefined && !isSha256Hex(body.auditAnchor)) bad('auditAnchor', 'must be 64 lowercase hex characters (SHA-256)');
  if (body.display !== undefined) {
    const display = body.display;
    if (!isRecord(display)) bad('display', 'must be an object');
    else if (display.summary !== undefined && typeof display.summary !== 'string') bad('display.summary', 'must be a string');
  }
  return issues;
}

/**
 * Build, validate and sign a receipt. Throws on invalid input (bad timestamps,
 * non-JSON params, an approval that does not bind the action, reversed times,
 * malformed chain link, ...) so the issuer never signs a receipt its own verifier
 * would reject. Freshness at verification time (now < expiresAt) is verifier policy
 * and not checked here; that the approval covers the execution is checked.
 */
export async function issueReceipt(input: IssueReceiptInput): Promise<Receipt> {
  if (!isRecord(input)) throw new TypeError('issueReceipt: input is required');
  const { privateKeyJwk, issuerKeyId, issuer } = input;
  if (!nonEmpty(issuerKeyId)) throw new TypeError('issueReceipt: issuerKeyId must be a non-empty string');
  if (issuer !== undefined && !isRecord(issuer)) throw new TypeError('issueReceipt: issuer must be an object when provided');
  if (issuer?.id !== undefined && typeof issuer.id !== 'string') throw new TypeError('issueReceipt: issuer.id must be a string');
  if (issuer?.name !== undefined && typeof issuer.name !== 'string') throw new TypeError('issueReceipt: issuer.name must be a string');
  for (const name of ['actor', 'action', 'decision', 'outcome'] as const) {
    if (!isRecord(input[name])) throw new TypeError(`issueReceipt: ${name} is required`);
  }

  const startedAt = toCanonicalTimestamp(input.outcome.startedAt, 'outcome.startedAt');
  const finishedAt = toCanonicalTimestamp(input.outcome.finishedAt, 'outcome.finishedAt');
  const issuedAt = input.issuedAt !== undefined
    ? toCanonicalTimestamp(input.issuedAt, 'issuedAt')
    : toCanonicalTimestamp(input.now ?? Date.now(), 'issuedAt');
  const body = {
    version: RECEIPT_VERSION,
    id: input.id ?? newReceiptId(),
    issuedAt,
    issuer: { keyId: issuerKeyId, ...defined(issuer, ['id', 'name']) },
    actor: defined(input.actor, ['type', 'id', 'name']),
    action: { ...defined(input.action, ['service', 'action', 'resource']), paramsFingerprint: paramsFingerprint(input.params) },
    decision: defined(input.decision, ['decision', 'risk', 'reversibility', 'policyId']),
    outcome: { ...defined(input.outcome, ['status', 'errorCode', 'resultSummary']), startedAt, finishedAt },
    ...(input.approval !== undefined ? { approval: input.approval } : {}),
    ...(input.chain !== undefined ? { chain: input.chain } : {}),
    ...(input.auditAnchor !== undefined ? { auditAnchor: input.auditAnchor } : {}),
    ...(input.display !== undefined ? { display: input.display } : {}),
  } as unknown as ReceiptBody;

  if (input.approval !== undefined) {
    const approval = input.approval;
    const shapeIssues = validateApprovalAttestation(approval);
    if (shapeIssues.length > 0) throw new TypeError(`issueReceipt: invalid approval attestation: ${shapeIssues[0]?.message ?? 'malformed'}`);
    const bindingIssues = approvalBindingIssues(approval, {
      actor: body.actor.id, service: body.action.service, action: body.action.action,
      resource: body.action.resource, paramsFingerprint: body.action.paramsFingerprint,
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
    const first = bodyIssues[0] as VerificationIssue;
    throw new TypeError(`issueReceipt: invalid receipt field ${first.path ?? ''}: ${first.message}`);
  }
  if (Date.parse(finishedAt) < Date.parse(startedAt)) {
    throw new RangeError('issueReceipt: outcome.finishedAt must not be before outcome.startedAt');
  }
  const digest = receiptBodyDigest(body);
  return { body, signature: { alg: SIGNATURE_ALG, value: await signMessage(receiptSigningMessage(digest), privateKeyJwk) } };
}

/**
 * Verify a receipt offline against pinned public keys. Never throws.
 * Stages (SPEC.md §6.2): structure → canonical digest → issuer signature →
 * expectations (keyId, outcome order, expectedParams) → approval (signature,
 * binding, window, freshness, execution-time validity). `ok` iff no errors.
 */
export async function verifyReceipt(receipt: unknown, options: VerifyReceiptOptions): Promise<VerifyReceiptResult> {
  const checks: ReceiptChecks = {
    structure: false, digest: false, signature: false, timestamps: false, approval: false, approvalPresent: false,
  };
  const errors: VerificationIssue[] = [];
  let digest: string | undefined;
  const result = (): VerifyReceiptResult => ({
    ok: errors.length === 0,
    ...(digest !== undefined ? { digest } : {}),
    checks,
    errors,
  });
  try {
    const opts: Partial<VerifyReceiptOptions> = isRecord(options) ? (options as Partial<VerifyReceiptOptions>) : {};
    if (opts.expectedIssuerKeyId !== undefined) checks.issuerKeyId = false;
    if (Object.prototype.hasOwnProperty.call(opts, 'expectedParams')) checks.params = false;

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
      errors.push({ code: 'unsupported-version', path: 'body.version', message: `unsupported receipt version; this verifier implements version ${RECEIPT_VERSION}` });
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

    const signature = receipt.signature as unknown as Signature;
    const verified = await verifyMessage(receiptSigningMessage(digest), signature.value, opts.issuerPublicKeyJwk as PublicKeyJwk);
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

    if (Object.prototype.hasOwnProperty.call(opts, 'expectedParams')) {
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
        const approvedMs = Date.parse(approval.payload.approvedAt);
        const expiresMs = Date.parse(approval.payload.expiresAt);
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

/**
 * Build the chain link for the receipt that follows `previous` (pass null for the
 * first receipt). Throws when `previous` has no chain link or another chainId.
 * The returned link goes into issueReceipt({ chain }).
 */
export function nextChainLink(previous: Receipt | null, chainId: string): ChainLink {
  if (!nonEmpty(chainId)) throw new TypeError('nextChainLink: chainId must be a non-empty string');
  if (previous === null) return { chainId, seq: 1, prevReceipt: null };
  if (!isRecord(previous) || !isRecord(previous.body) || !isRecord(previous.body.chain)) {
    throw new TypeError('nextChainLink: previous receipt has no chain link');
  }
  const chain = previous.body.chain;
  if (chain.chainId !== chainId) throw new Error('nextChainLink: chainId does not match the previous receipt');
  return { chainId, seq: (chain.seq as number) + 1, prevReceipt: receiptBodyDigest(previous.body) };
}

/**
 * Verify an ordered receipt chain: every receipt verifies on its own, every receipt
 * has a chain link with the same chainId, seq runs start..start+n-1 and each
 * prevReceipt equals the previous receipt's digest. The first receipt's prevReceipt
 * is null when start is 1; a slice starting later must be anchored with `prevDigest`
 * (the digest of receipt seq start-1). Never throws.
 */
export async function verifyReceiptChain(receipts: unknown, options: VerifyReceiptChainOptions): Promise<VerifyReceiptChainResult> {
  const errors: ReceiptChainIssue[] = [];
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
        errors.push({ index: -1, code: 'chain-start-unanchored', message: 'verifying a slice that starts after seq 1 requires prevDigest (the digest of the preceding receipt)' });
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
      const withIndex = (issue: VerificationIssue): ReceiptChainIssue => ({ ...issue, index, ...(seq !== undefined ? { seq } : {}) });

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
