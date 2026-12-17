/**
 * Unified Evidence Pack verifier (evidenceVersion 1).
 *
 * An Evidence Pack ties together three artefacts produced by three repositories:
 *
 *   supply  — agent-supply's unsigned Supply Attestation (skill audit), whose
 *             attestationDigest is SHA-256 of its canonical JSON body;
 *   guard   — omni-guard's hash-chained audit log and its root (last event hash,
 *             or 64 zeros for an empty chain);
 *   receipt — omni-receipt's issuer-signed receipt, whose auditAnchor is the
 *             guard root and whose action.paramsFingerprint is the guard
 *             fingerprint of the executed call.
 *
 * `evidenceId = sha256Hex(canonicalJson({ action, paramsFingerprint, supplyDigest }))`
 * is the shared identity that links all three (contract §1). The guard event of
 * the executed call carries it, and this verifier recomputes it from the receipt
 * action and the supply digest.
 *
 * What verification proves (and what it does NOT):
 *   - It proves that, under the pinned issuer key (and approver key when an
 *     approval is embedded), the three artefacts are internally consistent:
 *     the supply digest recomputes, the evidenceId recomputes and matches, the
 *     guard audit chain is self-consistent and ends at guard.root, the receipt
 *     is validly signed and anchored at guard.root, one executed/success guard
 *     event matches the evidenceId, action, service, paramsFingerprint and
 *     approval link, and the receipt's approval (if any) verifies.
 *   - It does NOT prove that the supply audit or the guard were honest. The
 *     supply attestation is unsigned and the guard audit chain is unauthenticated
 *     and could be fabricated at issuance by a dishonest host; a malicious issuer
 *     holding the issuer key can sign an arbitrary receipt, and a host can choose
 *     which guard events and supply artefact to present. It also does not prove
 *     that the parameters hashed to paramsFingerprint are the "real" parameters,
 *     that the skill files listed in the supply attestation are the bytes that
 *     ran, or anything about the state of the world outside the pack.
 *   - The receipt.auditAnchor binding means an issuer who signed the receipt
 *     committed to that guard root at signing time. Without an independent
 *     witness of the root, a host controlling both the guard and the issuer key
 *     can still produce a consistent, entirely fictional pack.
 *
 * Trust anchors are the pinned public keys supplied in options, never key ids
 * carried inside the artefacts. `keyId` expectations (expectedIssuerKeyId,
 * expectedApproverKeyId) are label checks only.
 *
 * Fail-closed rules: this function never throws for malformed input; every
 * missing/unknown/malformed member, an unsupported version, an invalid option or
 * an invalid key produces errors and `ok: false`. Unknown top-level pack members,
 * unknown supply/guard members and unknown option names are rejected so a typo
 * cannot silently weaken verification. The receipt itself keeps the format-v1
 * rule that extra signed members are allowed (they are covered by its signature).
 *
 * The result's `evidenceId` is present only when the evidenceId check passed
 * (i.e. it equals the recomputed id); it is the recomputed 64-hex value.
 */
import { canonicalJson, isSha256Hex, paramsFingerprint, sha256Hex } from './hash.ts';
import { GUARD_GENESIS_HASH, verifyGuardAuditChain } from './guard-audit.ts';
import { verifyReceipt } from './receipt.ts';
import { isCanonicalTimestamp, resolveNow } from './time.ts';
import type { PublicKeyJwk, TimeInput, VerifyReceiptOptions } from './types.ts';

/** The only Evidence Pack version this verifier implements. */
export const EVIDENCE_VERSION = 1 as const;

/** Kind string required on the embedded agent-supply Supply Attestation. */
export const SUPPLY_ATTESTATION_KIND = 'agent-supply.skill-audit' as const;

/**
 * Closed error-code vocabulary for evidence-pack verification.
 *
 *  - invalid-pack / unsupported-version: the pack envelope is not an evidence
 *    pack this verifier understands (non-object, unknown top-level member,
 *    missing evidenceVersion, or evidenceVersion other than 1).
 *  - invalid-options: options are missing/invalid, carry an unknown option name,
 *    or an option value has the wrong type/value (now, expectedParams,
 *    requireApproval, requireSupplyVerdict, key-id expectations).
 *  - issuer-key-missing / issuer-key-invalid / approver-key-invalid: the pinned
 *    public key is absent or not a P-256 EC public JWK. Verification fails closed
 *    before any check runs.
 *  - supply-invalid: the supply attestation is missing, not an object, carries
 *    unknown/missing members, or has a wrongly typed/missing field.
 *  - supply-digest-mismatch: attestationDigest differs from sha256Hex(canonicalJson(
 *    supply minus attestationDigest)).
 *  - supply-verdict: verdict is "fail" while requireSupplyVerdict is "pass"
 *    (the default). With requireSupplyVerdict "any" a consistent "fail"
 *    attestation passes the supply check (and only the supply check's verdict rule
 *    is relaxed; every other check still applies).
 *  - evidence-id-invalid: pack.evidenceId is missing/not 64-hex, or the inputs to
 *    recompute it (receipt action fields, supply attestationDigest) are malformed.
 *  - evidence-id-mismatch: the recomputed evidenceId differs from pack.evidenceId.
 *  - guard-invalid: guard is missing, not an object, has unknown members, or
 *    guard.audit / guard.root is not an array / 64-hex string.
 *  - guard-chain-invalid: verifyGuardAuditChain rejected the audit chain.
 *  - guard-root-mismatch: guard.root does not equal the last event's hash (or the
 *    genesis hash for an empty chain).
 *  - guard-event-missing: no executed/success event matches the evidenceId,
 *    receipt action.action, action.service and action.paramsFingerprint. An empty
 *    audit chain fails here ("no executed event"), even though an empty chain is
 *    a valid empty guard chain with the genesis root.
 *  - approval-link-mismatch: a matching executed/success event exists but its
 *    approvalId does not equal the embedded approval's approvalId, or an event of
 *    an approval-less (auto-allowed) receipt carries an approvalId.
 *  - receipt-invalid: verifyReceipt rejected the receipt. One issue is emitted per
 *    underlying receipt issue; its message starts with `[<receipt-error-code>]`
 *    and its path is `receipt.` + the receipt issue path (key/option paths keep
 *    their own name). Underlying receipt codes come from the receipt verifier's
 *    closed vocabulary, e.g. [signature-invalid], [params-mismatch],
 *    [approval-missing], [approver-key-missing], [approval-expired].
 *  - receipt-anchor-mismatch: receipt.body.auditAnchor is missing/not 64-hex or
 *    differs from guard.root.
 *  - internal-error: an unexpected exception was caught and verification failed
 *    closed.
 */
export const EVIDENCE_ERROR_CODES = [
  'invalid-pack',
  'unsupported-version',
  'invalid-options',
  'issuer-key-missing',
  'issuer-key-invalid',
  'approver-key-invalid',
  'supply-invalid',
  'supply-digest-mismatch',
  'supply-verdict',
  'evidence-id-invalid',
  'evidence-id-mismatch',
  'guard-invalid',
  'guard-chain-invalid',
  'guard-root-mismatch',
  'guard-event-missing',
  'approval-link-mismatch',
  'receipt-invalid',
  'receipt-anchor-mismatch',
  'internal-error',
] as const;
export type EvidenceErrorCode = (typeof EVIDENCE_ERROR_CODES)[number];

export interface EvidenceIssue {
  code: EvidenceErrorCode;
  message: string;
  /** Dotted path into the pack/options, e.g. `supply.attestationDigest` or `guard.audit[0]`. */
  path?: string;
}

/**
 * One boolean per check. `ok` is true iff all seven are true AND there are no
 * errors. A check that could not be reached after a structural failure stays
 * false; rely on `ok` and `errors`.
 */
export interface EvidenceChecks {
  /** Supply structure valid, digest recomputes, and verdict passes the configured rule. */
  supply: boolean;
  /** evidenceId recomputed from receipt action + supply digest equals pack.evidenceId. */
  evidenceId: boolean;
  /** Guard audit chain passes verifyGuardAuditChain (seq, prevHash, per-event hash). */
  guardAudit: boolean;
  /** guard.root equals the last audit event's hash (genesis hash for an empty chain). */
  guardRoot: boolean;
  /** A matching executed/success event exists with the correct evidence, action and approval link. */
  guardEvent: boolean;
  /** verifyReceipt passed with the pinned issuer key and the supplied options. */
  receipt: boolean;
  /** receipt.body.auditAnchor equals guard.root. */
  receiptAnchor: boolean;
}

export interface VerifyEvidencePackOptions {
  /**
   * Pinned issuer public key (P-256 JWK). Required for a verified result; if it
   * is missing or not a P-256 EC public JWK, verification fails closed before any
   * check. Trust comes from this key, never from receipt.body.issuer.keyId.
   */
  issuerPublicKeyJwk: PublicKeyJwk;
  /** Pinned approver public key; required whenever the receipt embeds an approval. */
  approverPublicKeyJwk?: PublicKeyJwk;
  /** Evaluation time for approval freshness (`now < expiresAt`); defaults to the current clock. */
  now?: TimeInput;
  /** When true, a receipt without an embedded approval is rejected (receipt check). */
  requireApproval?: boolean;
  /** If supplied, the receipt's paramsFingerprint must equal the canonical fingerprint of this value. */
  expectedParams?: unknown;
  /** If supplied, receipt.body.issuer.keyId must equal it. */
  expectedIssuerKeyId?: string;
  /** If supplied and the receipt embeds an approval, its approver.keyId must equal it. */
  expectedApproverKeyId?: string;
  /**
   * Supply verdict policy: "pass" (default) requires supply.verdict === "pass";
   * "any" accepts a structurally valid, correctly digested attestation with
   * either verdict. The guard and receipt checks are unchanged.
   */
  requireSupplyVerdict?: 'pass' | 'any';
}

export interface VerifyEvidencePackResult {
  /** True iff all seven checks are true and errors is empty. */
  ok: boolean;
  checks: EvidenceChecks;
  errors: EvidenceIssue[];
  /** Recomputed evidenceId, present only when the evidenceId check passed. */
  evidenceId?: string;
}

/** Input to computeEvidenceId. Only the three named members are read. */
export interface EvidenceIdInput {
  /** Full action id, e.g. "email.send". */
  action: string;
  /** 64-hex fingerprint of the normalized parameters (sha256Hex(canonicalJson(params))). */
  paramsFingerprint: string;
  /** agent-supply attestationDigest (64-hex). */
  supplyDigest: string;
}

/**
 * Evidence identity (contract §1):
 *   evidenceId = sha256Hex(canonicalJson({ action, paramsFingerprint, supplyDigest }))
 *
 * Validates only that the three inputs are strings (like omni-guard's exported
 * helper, so both repositories compute identically on any string input). Shape
 * rules (non-empty action, 64-hex fingerprint and digest) are enforced by
 * verifyEvidencePack, not here. Throws TypeError for non-string inputs.
 */
export function computeEvidenceId(input: EvidenceIdInput): string {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) {
    throw new TypeError('computeEvidenceId: input must be an object with action, paramsFingerprint and supplyDigest');
  }
  const record = input as unknown as Record<string, unknown>;
  const { action, paramsFingerprint: fingerprintValue, supplyDigest } = record;
  if (typeof action !== 'string' || typeof fingerprintValue !== 'string' || typeof supplyDigest !== 'string') {
    throw new TypeError('computeEvidenceId: action, paramsFingerprint and supplyDigest must be strings');
  }
  return sha256Hex(canonicalJson({ action, paramsFingerprint: fingerprintValue, supplyDigest }));
}

const PACK_KEYS = ['evidenceVersion', 'evidenceId', 'supply', 'guard', 'receipt'] as const;
const SUPPLY_KEYS = ['attestationVersion', 'kind', 'issuedAt', 'skill', 'verdict', 'summary', 'findings', 'attestationDigest'] as const;
const SKILL_KEYS = ['name', 'version', 'files'] as const;
const SKILL_FILE_KEYS = ['path', 'sha256'] as const;
const SUMMARY_KEYS = ['errors', 'warnings', 'info'] as const;
const FINDING_KEYS = ['severity', 'code', 'message', 'field'] as const;
const FINDING_SEVERITIES = ['error', 'warning', 'info'] as const;
const GUARD_KEYS = ['audit', 'root'] as const;
const OPTION_KEYS = [
  'issuerPublicKeyJwk', 'approverPublicKeyJwk', 'now', 'requireApproval', 'expectedParams',
  'expectedIssuerKeyId', 'expectedApproverKeyId', 'requireSupplyVerdict',
] as const;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const nonEmptyString = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const hasOwn = (value: object, key: string): boolean => Object.prototype.hasOwnProperty.call(value, key);
const isNonNegativeInteger = (value: unknown): value is number =>
  typeof value === 'number' && Number.isInteger(value) && value >= 0;
const isP256PublicJwkShape = (value: unknown): value is PublicKeyJwk =>
  isRecord(value) && value.kty === 'EC' && value.crv === 'P-256' && nonEmptyString(value.x) && nonEmptyString(value.y);

type AddIssue = (code: EvidenceErrorCode, message: string, path?: string) => void;

function rejectUnknownKeys(
  record: Record<string, unknown>,
  allowed: readonly string[],
  prefix: string,
  onUnknown: (key: string, path: string) => void,
): void {
  for (const key of Object.keys(record)) {
    if (!allowed.includes(key)) onUnknown(key, prefix === '' ? key : `${prefix}.${key}`);
  }
}

/**
 * Validate the supply attestation and the verdict rule. Returns true only when
 * structure, digest recomputation and the configured verdict rule all pass.
 * Pushes its own errors (supply-invalid / supply-digest-mismatch / supply-verdict).
 */
function verifySupply(supply: unknown, requireVerdict: 'pass' | 'any', add: AddIssue): boolean {
  if (!isRecord(supply)) {
    add('supply-invalid', 'supply must be an object (agent-supply Supply Attestation)', 'supply');
    return false;
  }
  let ok = true;
  const bad = (message: string, path: string): void => {
    ok = false;
    add('supply-invalid', message, `supply.${path}`);
  };
  const badUnknown = (key: string, path: string): void => bad(`unknown member "${key}"`, path);
  rejectUnknownKeys(supply, SUPPLY_KEYS, '', badUnknown);

  if (supply.attestationVersion !== 1) bad('attestationVersion must be 1', 'attestationVersion');
  if (supply.kind !== SUPPLY_ATTESTATION_KIND) bad(`kind must be "${SUPPLY_ATTESTATION_KIND}"`, 'kind');
  if (!isCanonicalTimestamp(supply.issuedAt)) bad('issuedAt must be a canonical UTC timestamp (Date#toISOString)', 'issuedAt');

  const skill = supply.skill;
  if (!isRecord(skill)) bad('skill must be an object', 'skill');
  else {
    rejectUnknownKeys(skill, SKILL_KEYS, 'skill', badUnknown);
    if (!nonEmptyString(skill.name)) bad('skill.name must be a non-empty string', 'skill.name');
    if (!nonEmptyString(skill.version)) bad('skill.version must be a non-empty string', 'skill.version');
    if (!Array.isArray(skill.files)) bad('skill.files must be an array', 'skill.files');
    else {
      for (let index = 0; index < skill.files.length; index += 1) {
        const file: unknown = skill.files[index];
        const base = `skill.files[${index}]`;
        if (!isRecord(file)) {
          bad('file entry must be an object', base);
          continue;
        }
        rejectUnknownKeys(file, SKILL_FILE_KEYS, base, badUnknown);
        if (!nonEmptyString(file.path)) bad('file path must be a non-empty string', `${base}.path`);
        if (!isSha256Hex(file.sha256)) bad('file sha256 must be 64 lowercase hex characters', `${base}.sha256`);
      }
    }
  }

  const verdict = supply.verdict;
  const verdictValid = verdict === 'pass' || verdict === 'fail';
  if (!verdictValid) bad('verdict must be "pass" or "fail"', 'verdict');

  const summary = supply.summary;
  if (!isRecord(summary)) bad('summary must be an object with errors, warnings and info counts', 'summary');
  else {
    rejectUnknownKeys(summary, SUMMARY_KEYS, 'summary', badUnknown);
    for (const key of SUMMARY_KEYS) {
      if (!isNonNegativeInteger(summary[key])) bad(`summary.${key} must be a non-negative integer`, `summary.${key}`);
    }
  }

  const findings = supply.findings;
  if (!Array.isArray(findings)) bad('findings must be an array', 'findings');
  else {
    for (let index = 0; index < findings.length; index += 1) {
      const finding: unknown = findings[index];
      const base = `findings[${index}]`;
      if (!isRecord(finding)) {
        bad('finding must be an object', base);
        continue;
      }
      rejectUnknownKeys(finding, FINDING_KEYS, base, badUnknown);
      if (typeof finding.severity !== 'string' || !(FINDING_SEVERITIES as readonly string[]).includes(finding.severity)) {
        bad(`finding severity must be one of ${FINDING_SEVERITIES.join(', ')}`, `${base}.severity`);
      }
      if (!nonEmptyString(finding.code)) bad('finding code must be a non-empty string', `${base}.code`);
      if (!nonEmptyString(finding.message)) bad('finding message must be a non-empty string', `${base}.message`);
      if (finding.field !== undefined && typeof finding.field !== 'string') bad('finding field must be a string when present', `${base}.field`);
    }
  }

  const digestValid = isSha256Hex(supply.attestationDigest);
  if (!digestValid) bad('attestationDigest must be 64 lowercase hex characters', 'attestationDigest');

  // Digest recomputation: sha256Hex(canonicalJson(supply minus attestationDigest)).
  // Computed whenever a well-formed digest field exists, even if other structural
  // issues were reported, so a tampered digest and a tampered body are both surfaced.
  if (digestValid) {
    try {
      const body: Record<string, unknown> = {};
      for (const key of Object.keys(supply)) {
        if (key !== 'attestationDigest') body[key] = supply[key];
      }
      const recomputed = sha256Hex(canonicalJson(body));
      if (recomputed !== supply.attestationDigest) {
        ok = false;
        add('supply-digest-mismatch', 'attestationDigest does not equal sha256Hex(canonicalJson(supply without attestationDigest))', 'supply.attestationDigest');
      }
    } catch {
      ok = false;
      add('supply-invalid', 'supply is not canonicalizable JSON data', 'supply');
    }
  }

  // Verdict rule: checked only when verdict is structurally valid (otherwise already reported).
  if (requireVerdict === 'pass' && verdictValid && verdict !== 'pass') {
    ok = false;
    add('supply-verdict', `supply verdict is "${verdict}" but requireSupplyVerdict is "pass"`, 'supply.verdict');
  }
  return ok;
}

/** Structural validation of the receipt's body.action fields needed for cross-artefact matching. */
function readReceiptAction(receipt: unknown): { action: string; service: string; paramsFingerprint: string } | undefined {
  if (!isRecord(receipt) || !isRecord(receipt.body) || !isRecord(receipt.body.action)) return undefined;
  const action = receipt.body.action;
  if (!nonEmptyString(action.action) || !nonEmptyString(action.service) || !isSha256Hex(action.paramsFingerprint)) return undefined;
  return { action: action.action, service: action.service, paramsFingerprint: action.paramsFingerprint };
}

/**
 * Verify the guard envelope, audit chain, root and executed-event link. Updates
 * checks.guardAudit / guardRoot / guardEvent and pushes the corresponding errors.
 */
function verifyGuardAndEvent(
  guard: unknown,
  packEvidenceId: unknown,
  receipt: unknown,
  checks: EvidenceChecks,
  add: AddIssue,
): void {
  if (!isRecord(guard)) {
    add('guard-invalid', 'guard must be an object with audit and root', 'guard');
    return;
  }
  rejectUnknownKeys(guard, GUARD_KEYS, 'guard', (key, path) => add('guard-invalid', `unknown member "${key}"`, path));
  const audit = guard.audit;
  const rootValue = guard.root;
  if (!Array.isArray(audit)) add('guard-invalid', 'guard.audit must be an array of guard audit events', 'guard.audit');
  if (!isSha256Hex(rootValue)) add('guard-invalid', 'guard.root must be 64 lowercase hex characters', 'guard.root');
  if (!Array.isArray(audit)) return;

  // (1) chain: seq, prevHash, per-event recomputed hash. Same rules as omni-guard.
  try {
    const chain = verifyGuardAuditChain(audit);
    if (chain.ok) {
      checks.guardAudit = true;
    } else {
      const first = chain.errors[0];
      const where = first?.index !== undefined ? `guard.audit[${first.index}]` : 'guard.audit';
      const at = chain.brokenAtSeq !== undefined ? ` (broken at seq ${chain.brokenAtSeq})` : '';
      add('guard-chain-invalid', `guard audit chain is invalid: ${first?.message ?? 'unknown failure'}${at}`, where);
    }
  } catch {
    add('guard-chain-invalid', 'guard audit chain could not be verified', 'guard.audit');
  }

  // (2) root: last event hash, or the genesis hash when the chain is empty.
  let computedRoot: string | undefined;
  if (audit.length === 0) computedRoot = GUARD_GENESIS_HASH;
  else {
    const last: unknown = audit[audit.length - 1];
    if (isRecord(last) && typeof last.hash === 'string') computedRoot = last.hash;
  }
  if (isSha256Hex(rootValue) && computedRoot !== undefined && rootValue === computedRoot) checks.guardRoot = true;
  else {
    add(
      'guard-root-mismatch',
      audit.length === 0
        ? 'guard.root must equal the genesis hash (64 zeros) for an empty audit chain'
        : 'guard.root does not equal the hash of the last guard audit event',
      'guard.root',
    );
  }

  // (3) executed event: evidenceId, action, service, fingerprint and approval link.
  // Matching needs the receipt action, pack evidenceId and audit events; if the
  // receipt/evidence fields are malformed, the receipt/evidenceId checks already
  // fail and this check stays false without a misleading extra error.
  const receiptAction = readReceiptAction(receipt);
  const evidenceId = isSha256Hex(packEvidenceId) ? packEvidenceId : undefined;
  if (receiptAction === undefined || evidenceId === undefined) return;

  const body = (receipt as Record<string, unknown>).body as Record<string, unknown>;
  const hasApproval = body.approval !== undefined;
  let approvalId: string | undefined;
  if (hasApproval && isRecord(body.approval) && isRecord(body.approval.payload) && nonEmptyString(body.approval.payload.approvalId)) {
    approvalId = body.approval.payload.approvalId;
  }

  const candidates = audit.filter((event: unknown): event is Record<string, unknown> =>
    isRecord(event)
    && event.type === 'executed'
    && event.result === 'success'
    && event.evidenceId === evidenceId
    && event.action === receiptAction.action
    && event.service === receiptAction.service
    && event.fingerprint === receiptAction.paramsFingerprint);
  if (candidates.length === 0) {
    add(
      'guard-event-missing',
      'no executed/success guard audit event matches pack.evidenceId and the receipt action.action, action.service and action.paramsFingerprint',
      'guard.audit',
    );
    return;
  }
  // Existence: at least one matching event must also carry the right approval link.
  // Embedded approval  -> event.approvalId === approval.payload.approvalId.
  // No embedded approval -> event.approvalId must be absent (auto-allowed call).
  const linked = candidates.some((event) =>
    hasApproval ? approvalId !== undefined && event.approvalId === approvalId : event.approvalId === undefined);
  if (linked) {
    checks.guardEvent = true;
    return;
  }
  let message: string;
  if (!hasApproval) message = 'executed/success guard audit event carries an approvalId but the receipt embeds no approval';
  else if (approvalId === undefined) message = 'receipt embeds an approval whose payload.approvalId is missing or malformed';
  else message = `executed/success guard audit event approvalId does not equal the receipt approval id "${approvalId}"`;
  add('approval-link-mismatch', message, 'guard.audit');
}

/**
 * Verify a Unified Evidence Pack (evidenceVersion 1) offline. Never throws.
 *
 * Checks, each reflected in `result.checks` and in `result.errors`:
 *   supply        — structure, attestation digest recomputation, verdict rule;
 *   evidenceId    — recomputed from receipt action + supply digest equals pack.evidenceId;
 *   guardAudit    — omni-guard-compatible chain verification (see guard-audit.ts);
 *   guardRoot     — guard.root equals the last event hash (genesis for empty chain);
 *   guardEvent    — an executed/success event matches evidenceId, action, service,
 *                   paramsFingerprint and the approval link;
 *   receipt       — verifyReceipt passes with the pinned keys and supplied options;
 *   receiptAnchor — receipt.body.auditAnchor equals guard.root.
 *
 * `ok` is true iff all checks are true and no errors were recorded. Options are
 * validated first and fail closed: a missing/invalid issuer key, unknown option
 * name or malformed option value returns `ok: false` with every check false.
 */
export async function verifyEvidencePack(pack: unknown, options: VerifyEvidencePackOptions): Promise<VerifyEvidencePackResult> {
  const checks: EvidenceChecks = {
    supply: false,
    evidenceId: false,
    guardAudit: false,
    guardRoot: false,
    guardEvent: false,
    receipt: false,
    receiptAnchor: false,
  };
  const errors: EvidenceIssue[] = [];
  let evidenceId: string | undefined;
  const add: AddIssue = (code, message, path) => {
    errors.push(path === undefined ? { code, message } : { code, message, path });
  };
  const finish = (): VerifyEvidencePackResult => ({
    ok: checks.supply && checks.evidenceId && checks.guardAudit && checks.guardRoot && checks.guardEvent
      && checks.receipt && checks.receiptAnchor && errors.length === 0,
    checks,
    errors,
    ...(evidenceId !== undefined ? { evidenceId } : {}),
  });

  try {
    // ---------- options (fail closed before any pack check) ----------
    if (!isRecord(options)) {
      add('invalid-options', 'options must be an object with issuerPublicKeyJwk', 'options');
      return finish();
    }
    rejectUnknownKeys(options, OPTION_KEYS, '', (key, path) => add('invalid-options', `unknown option "${key}"`, path));

    let issuerKey: PublicKeyJwk | undefined;
    if (options.issuerPublicKeyJwk === undefined) {
      add('issuer-key-missing', 'issuerPublicKeyJwk is required (pinned issuer public key)', 'issuerPublicKeyJwk');
    } else if (!isP256PublicJwkShape(options.issuerPublicKeyJwk)) {
      add('issuer-key-invalid', 'issuerPublicKeyJwk is not a P-256 EC public JWK', 'issuerPublicKeyJwk');
    } else {
      issuerKey = options.issuerPublicKeyJwk;
    }
    let approverKey: PublicKeyJwk | undefined;
    if (options.approverPublicKeyJwk !== undefined) {
      if (!isP256PublicJwkShape(options.approverPublicKeyJwk)) {
        add('approver-key-invalid', 'approverPublicKeyJwk is not a P-256 EC public JWK', 'approverPublicKeyJwk');
      } else {
        approverKey = options.approverPublicKeyJwk;
      }
    }
    if (options.expectedIssuerKeyId !== undefined && !nonEmptyString(options.expectedIssuerKeyId)) {
      add('invalid-options', 'expectedIssuerKeyId must be a non-empty string when provided', 'expectedIssuerKeyId');
    }
    if (options.expectedApproverKeyId !== undefined && !nonEmptyString(options.expectedApproverKeyId)) {
      add('invalid-options', 'expectedApproverKeyId must be a non-empty string when provided', 'expectedApproverKeyId');
    }
    if (options.requireApproval !== undefined && typeof options.requireApproval !== 'boolean') {
      add('invalid-options', 'requireApproval must be a boolean when provided', 'requireApproval');
    }
    let requireVerdict: 'pass' | 'any' = 'pass';
    if (options.requireSupplyVerdict !== undefined) {
      if (options.requireSupplyVerdict === 'pass' || options.requireSupplyVerdict === 'any') requireVerdict = options.requireSupplyVerdict;
      else add('invalid-options', 'requireSupplyVerdict must be "pass" or "any" when provided', 'requireSupplyVerdict');
    }
    if (options.now !== undefined) {
      try {
        resolveNow(options.now);
      } catch {
        add('invalid-options', 'now must be a Date, epoch-millisecond number or parseable time string', 'now');
      }
    }
    const hasExpectedParams = hasOwn(options, 'expectedParams');
    if (hasExpectedParams) {
      try {
        paramsFingerprint(options.expectedParams);
      } catch {
        add('invalid-options', 'expectedParams must be unambiguous JSON data', 'expectedParams');
      }
    }
    if (errors.length > 0 || issuerKey === undefined) return finish();

    // ---------- pack envelope ----------
    if (!isRecord(pack)) {
      add('invalid-pack', 'evidence pack must be a JSON object');
      return finish();
    }
    rejectUnknownKeys(pack, PACK_KEYS, '', (key, path) => add('invalid-pack', `unknown top-level evidence pack member "${key}"`, path));
    if (pack.evidenceVersion === undefined) {
      add('invalid-pack', `evidenceVersion is required (this verifier implements version ${EVIDENCE_VERSION})`, 'evidenceVersion');
    } else if (pack.evidenceVersion !== EVIDENCE_VERSION) {
      add('unsupported-version', `unsupported evidence pack version; this verifier implements version ${EVIDENCE_VERSION}`, 'evidenceVersion');
    }
    if (errors.length > 0) return finish();

    // ---------- (a) supply ----------
    checks.supply = verifySupply(pack.supply, requireVerdict, add);

    // ---------- (b) evidenceId ----------
    const receiptAction = readReceiptAction(pack.receipt);
    const supplyRecord = isRecord(pack.supply) ? pack.supply : undefined;
    const supplyDigest = supplyRecord !== undefined && isSha256Hex(supplyRecord.attestationDigest)
      ? supplyRecord.attestationDigest
      : undefined;
    if (!isSha256Hex(pack.evidenceId)) {
      add('evidence-id-invalid', 'evidenceId must be 64 lowercase hex characters', 'evidenceId');
    } else if (receiptAction === undefined || supplyDigest === undefined) {
      add('evidence-id-invalid', 'evidenceId cannot be recomputed: receipt.body.action or supply.attestationDigest is missing or malformed', 'evidenceId');
    } else {
      const computed = computeEvidenceId({
        action: receiptAction.action,
        paramsFingerprint: receiptAction.paramsFingerprint,
        supplyDigest,
      });
      if (computed === pack.evidenceId) {
        checks.evidenceId = true;
        evidenceId = computed;
      } else {
        add('evidence-id-mismatch', 'evidenceId does not equal sha256Hex(canonicalJson({ action, paramsFingerprint, supplyDigest }))', 'evidenceId');
      }
    }

    // ---------- (c) guard chain + root, (d) executed event ----------
    verifyGuardAndEvent(pack.guard, pack.evidenceId, pack.receipt, checks, add);

    // ---------- (e) receipt ----------
    const receiptOptions: VerifyReceiptOptions = {
      issuerPublicKeyJwk: issuerKey,
      ...(approverKey !== undefined ? { approverPublicKeyJwk: approverKey } : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
      ...(options.requireApproval !== undefined ? { requireApproval: options.requireApproval } : {}),
      ...(options.expectedIssuerKeyId !== undefined ? { expectedIssuerKeyId: options.expectedIssuerKeyId } : {}),
      ...(options.expectedApproverKeyId !== undefined ? { expectedApproverKeyId: options.expectedApproverKeyId } : {}),
      ...(hasExpectedParams ? { expectedParams: options.expectedParams } : {}),
    };
    let receiptResult: Awaited<ReturnType<typeof verifyReceipt>> | undefined;
    try {
      receiptResult = await verifyReceipt(pack.receipt, receiptOptions);
    } catch {
      add('receipt-invalid', 'receipt verification failed unexpectedly', 'receipt');
    }
    if (receiptResult !== undefined) {
      checks.receipt = receiptResult.ok;
      if (!receiptResult.ok) {
        for (const issue of receiptResult.errors) {
          // receipt issue paths are relative to the receipt (or name an option/key);
          // keep key/option paths unchanged and prefix receipt-relative paths.
          const optionLevel = issue.path === 'issuerPublicKeyJwk' || issue.path === 'approverPublicKeyJwk' || issue.path === 'expectedParams' || issue.path === 'now';
          const path = issue.path === undefined ? 'receipt' : optionLevel ? issue.path : `receipt.${issue.path}`;
          add('receipt-invalid', `[${issue.code}] ${issue.message}`, path);
        }
      }
    }

    // ---------- receipt anchor ----------
    const guardRoot = isRecord(pack.guard) && isSha256Hex(pack.guard.root) ? pack.guard.root : undefined;
    const receiptBody = isRecord(pack.receipt) && isRecord(pack.receipt.body) ? pack.receipt.body : undefined;
    const auditAnchor = receiptBody !== undefined && isSha256Hex(receiptBody.auditAnchor) ? receiptBody.auditAnchor : undefined;
    if (guardRoot !== undefined && auditAnchor !== undefined && auditAnchor === guardRoot) {
      checks.receiptAnchor = true;
    } else {
      add('receipt-anchor-mismatch', 'receipt.body.auditAnchor must be a 64-hex digest equal to guard.root', 'receipt.body.auditAnchor');
    }

    return finish();
  } catch {
    add('internal-error', 'evidence pack verification failed unexpectedly');
    return finish();
  }
}
