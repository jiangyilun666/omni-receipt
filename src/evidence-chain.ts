/**
 * Unified Evidence Pack verifier — evidenceVersion 1 and evidenceVersion 2.
 *
 * An Evidence Pack ties together artefacts produced by three repositories:
 *
 *   supply  — agent-supply's Supply Attestation (skill audit), whose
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
 * evidenceVersion 1 (frozen behaviour, still supported):
 *   { evidenceVersion: 1, evidenceId, supply, guard: { audit, root }, receipt }
 *   The supply attestation is UNSIGNED and the guard audit chain is
 *   UNAUTHENTICATED. Verification proves internal consistency under the pinned
 *   issuer key (and approver key when an approval is embedded): the supply digest
 *   recomputes, the evidenceId recomputes and matches, the guard audit chain is
 *   self-consistent and ends at guard.root, the receipt is validly signed and
 *   anchored at guard.root, one executed/success guard event matches the
 *   evidenceId, action, service, paramsFingerprint and approval link, and the
 *   receipt's approval (if any) verifies. It does NOT prove the supply audit or
 *   the guard were honest: a host controlling the guard and the issuer key can
 *   fabricate a consistent, entirely fictional pack. The v1 result carries
 *   `evidenceVersion: 1` and an `assurance` block (all new assurances false).
 *
 * evidenceVersion 2 (0.6.0) closes that hole with independent attestation:
 *   { evidenceVersion: 2, evidenceId, supply (+ Ed25519 signature),
 *     guard: { audit, root, anchor }, receipt, witnesses: [...],
 *     timestamp? }
 *   In addition to the v1 consistency checks, v2 requires:
 *     - supply signature: Ed25519 over
 *       `"agent-supply-v1:attestation:" + attestationDigest` with the pinned
 *       supply key (signature.keyId checked against expectedSupplyKeyId when
 *       supplied). The signature does not change attestationDigest.
 *     - guard audit anchor: ES256 over `"omni-receipt-v1:guard-anchor:" + digest`
 *       with the pinned guard/host key, binding guard.root and audit.length; the
 *       anchor must not be dated in the future.
 *     - strict guard events: every event must have only known members, its
 *       display id must equal `evt-` + seq zero-padded to 6 digits, and hashing
 *       stays omni-guard-compatible.
 *     - independent witness quorum: at least witnessThreshold DISTINCT pinned
 *       witness keys (distinct by key material, keyId and witness.id) signed the
 *       exact pack evidenceId, supplyDigest, guardRoot and receiptDigest, none in
 *       the future; every supplied statement must verify and agree.
 *     - optional RFC 3161 timestamp evidence verified with a pinned TSA key and
 *       bound to receiptDigest.
 *   Verifying v2 proves the artefacts are consistent under the pinned issuer,
 *   supply, guard, witness (and optional TSA) keys AND that the supply digest
 *   was signed by the supply key, the guard root was endorsed by the guard/host
 *   key, and a quorum of pinned witnesses attested to the same identity. It
 *   still does NOT prove the supply audit or guard were honest: a colluding
 *   quorum of the pinned witness keys, or a compromised supply/guard key, can
 *   endorse a fabricated pack; the host chooses what to present. It does not
 *   prove the parameters hashed to paramsFingerprint are the "real" parameters,
 *   that the skill files listed in the supply attestation are the bytes that
 *   ran, or anything about the state of the world outside the pack.
 *
 * Trust anchors are the pinned public keys supplied in options, never key ids
 * carried inside the artefacts. `keyId` expectations are label checks only.
 *
 * Fail-closed rules: this function never throws for malformed input; every
 * missing/unknown/malformed member, an unsupported version, an invalid option or
 * an invalid key produces errors and `ok: false`. Unknown top-level pack members,
 * unknown supply/guard members and unknown option names are rejected. v2 also
 * rejects unknown guard-event members, unknown anchor members and unknown
 * witness-statement members. The receipt itself keeps the format-v1 rule that
 * extra signed members are allowed (they are covered by its signature).
 *
 * The result's `evidenceId` is present only when the evidenceId check passed
 * (i.e. it equals the recomputed id); it is the recomputed 64-hex value.
 * `evidenceVersion` is present when the pack declared a supported version.
 */
import { base64UrlDecode } from './encoding.ts';
import { canonicalJson, isSha256Hex, paramsFingerprint, sha256Hex, utf8Bytes } from './hash.ts';
import { GUARD_GENESIS_HASH, verifyGuardAuditChain } from './guard-audit.ts';
import { verifyGuardAuditAnchor } from './guard-anchor.ts';
import { verifyEvidenceWitnessQuorum } from './evidence-witness.ts';
import type { EvidenceWitnessKeyMap, EvidenceWitnessQuorumResult } from './evidence-witness.ts';
import { receiptDigest, verifyReceipt } from './receipt.ts';
import { isTimestampPublicKeyJwk, verifyReceiptTimestamp } from './timestamp.ts';
import type { TimestampPublicKeyJwk } from './timestamp.ts';
import { isCanonicalTimestamp, resolveNow } from './time.ts';
import type { PublicKeyJwk, TimeInput, VerifyReceiptOptions } from './types.ts';

/** All Evidence Pack versions this verifier implements, oldest first. */
export const EVIDENCE_VERSIONS = [1, 2] as const;
export type EvidenceVersion = (typeof EVIDENCE_VERSIONS)[number];
/** Latest Evidence Pack version this verifier implements (v1 packs remain supported). */
export const EVIDENCE_VERSION = 2 as const;

/** Kind string required on the embedded agent-supply Supply Attestation. */
export const SUPPLY_ATTESTATION_KIND = 'agent-supply.skill-audit' as const;
/** Signature algorithm and signed-message prefix of a signed supply attestation (v2). */
export const SUPPLY_ATTESTATION_SIGNATURE_ALG = 'Ed25519' as const;
export const SUPPLY_ATTESTATION_SIGNATURE_PREFIX = 'agent-supply-v1:attestation:' as const;

/** Ed25519 public JWK as mapped from agent-supply's key file (`public_key` -> `x`). */
export interface Ed25519PublicKeyJwk {
  kty: 'OKP';
  crv: 'Ed25519';
  /** Unpadded base64url of the raw 32-byte Ed25519 public key. */
  x: string;
  [member: string]: unknown;
}

/**
 * Closed error-code vocabulary for evidence-pack verification.
 *
 * v1 codes (unchanged):
 *  - invalid-pack / unsupported-version: the pack envelope is not an evidence
 *    pack this verifier understands (non-object, unknown top-level member,
 *    missing evidenceVersion, or an evidenceVersion outside EVIDENCE_VERSIONS).
 *  - invalid-options: options are missing/invalid, carry an unknown option name,
 *    or an option value has the wrong type/value (now, expectedParams,
 *    requireApproval, requireSupplyVerdict, key-id expectations, v2 key maps).
 *  - issuer-key-missing / issuer-key-invalid / approver-key-invalid: the pinned
 *    public key is absent or not a P-256 EC public JWK.
 *  - supply-invalid: the supply attestation is missing, not an object, carries
 *    unknown/missing members, or has a wrongly typed/missing field.
 *  - supply-digest-mismatch: attestationDigest differs from
 *    sha256Hex(canonicalJson(supply minus attestationDigest [and signature])).
 *  - supply-verdict: verdict is "fail" while requireSupplyVerdict is "pass".
 *  - evidence-id-invalid: pack.evidenceId is missing/not 64-hex, or the inputs to
 *    recompute it are malformed.
 *  - evidence-id-mismatch: the recomputed evidenceId differs from pack.evidenceId.
 *  - guard-invalid: guard is missing, not an object, has unknown members, or
 *    guard.audit / guard.root is not an array / 64-hex string.
 *  - guard-chain-invalid: verifyGuardAuditChain rejected the audit chain (v2
 *    error messages carry the underlying code, e.g. `[id-mismatch]` or
 *    `[invalid-event]`).
 *  - guard-root-mismatch: guard.root does not equal the last event's hash (or the
 *    genesis hash for an empty chain).
 *  - guard-event-missing: no executed/success event matches the evidenceId,
 *    receipt action.action, action.service and action.paramsFingerprint.
 *  - approval-link-mismatch: a matching executed/success event has the wrong
 *    approvalId link (or an approval-less receipt event carries an approvalId).
 *  - receipt-invalid: verifyReceipt rejected the receipt. One issue is emitted
 *    per underlying receipt issue; its message starts with `[<receipt-code>]`.
 *  - receipt-anchor-mismatch: receipt.body.auditAnchor is missing/not 64-hex or
 *    differs from guard.root.
 *  - internal-error: an unexpected exception was caught (fail closed).
 *
 * v2 codes (0.6.0):
 *  - supply-key-missing / supply-key-invalid: supplyPublicKeyJwk option absent /
 *    not a usable Ed25519 OKP public JWK (no `d`), or Ed25519 is not available
 *    in the runtime's WebCrypto.
 *  - supply-signature-missing: supply.signature is absent in a v2 pack.
 *  - supply-signature-invalid: supply.signature malformed (not `{alg, keyId,
 *    value}` with alg "Ed25519", non-empty keyId, 64-byte base64url value) or
 *    the signature does not verify over the signed-message prefix + digest.
 *  - supply-key-id-mismatch: supply.signature.keyId differs from
 *    expectedSupplyKeyId.
 *  - guard-key-missing / guard-key-invalid: guardPublicKeyJwk option absent /
 *    not a usable P-256 public JWK.
 *  - guard-anchor-missing: guard.anchor is absent in a v2 pack.
 *  - guard-anchor-invalid: anchor malformed / unsupported version / unknown
 *    member / bad signature envelope / future issuedAt (message carries the
 *    underlying guard-anchor code).
 *  - guard-anchor-signature-invalid: anchor ES256 signature failed with the
 *    pinned guard/host key.
 *  - guard-anchor-root-mismatch / guard-anchor-chain-length-mismatch: the anchor
 *    does not bind guard.root / audit.length.
 *  - guard-anchor-signer-key-id-mismatch: anchor.signer.keyId differs from
 *    expectedGuardKeyId.
 *  - guard-anchor-issued-in-future: anchor.issuedAt is after the evaluation time.
 *  - witness-keys-missing / witness-key-invalid / witness-threshold-invalid:
 *    witnessKeys option absent / a pinned key is not a P-256 public JWK /
 *    witnessThreshold is not an integer >= 1.
 *  - evidence-witness-quorum-failed: witnesses missing/non-array/empty, or the
 *    witness quorum failed (messages carry `[<evidence-witness-code>]`).
 *  - tsa-key-missing / tsa-key-invalid: pack.timestamp is present but
 *    tsaPublicKeyJwk is absent / not a usable EC P-256 or RSA public JWK.
 *  - timestamp-invalid: timestamp evidence failed (messages carry
 *    `[<timestamp-code>]`).
 */
export const EVIDENCE_ERROR_CODES = [
  // v1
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
  // v2
  'supply-key-missing',
  'supply-key-invalid',
  'supply-signature-missing',
  'supply-signature-invalid',
  'supply-key-id-mismatch',
  'guard-key-missing',
  'guard-key-invalid',
  'guard-anchor-missing',
  'guard-anchor-invalid',
  'guard-anchor-signature-invalid',
  'guard-anchor-root-mismatch',
  'guard-anchor-chain-length-mismatch',
  'guard-anchor-signer-key-id-mismatch',
  'guard-anchor-issued-in-future',
  'witness-keys-missing',
  'witness-key-invalid',
  'witness-threshold-invalid',
  'evidence-witness-quorum-failed',
  'tsa-key-missing',
  'tsa-key-invalid',
  'timestamp-invalid',
] as const;
export type EvidenceErrorCode = (typeof EVIDENCE_ERROR_CODES)[number];

export interface EvidenceIssue {
  code: EvidenceErrorCode;
  message: string;
  /** Dotted path into the pack/options, e.g. `supply.attestationDigest` or `guard.audit[0]`. */
  path?: string;
}

/**
 * One boolean per check for evidenceVersion 1. `ok` is true iff all seven are
 * true AND there are no errors. A check that could not be reached after a
 * structural failure stays false; rely on `ok` and `errors`.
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

/**
 * Checks for evidenceVersion 2: the seven v1 consistency checks plus the
 * independent-attestation checks. `structure` covers the v2 envelope; `ok`
 * requires all booleans except `timestampPresent` (a presence flag) to be true.
 */
export interface EvidencePackV2Checks extends EvidenceChecks {
  /** v2 envelope shape: strict top-level members, required members, container types, 64-hex evidenceId. */
  structure: boolean;
  /** Pinned Ed25519 supply key verified supply.signature over prefix + attestationDigest. */
  supplySignature: boolean;
  /** Pinned guard/host ES256 key verified guard.anchor, binding guard.root and audit.length. */
  guardAnchor: boolean;
  /** Witness quorum: >= threshold distinct pinned witnesses over evidenceId/supplyDigest/guardRoot/receiptDigest. */
  witnessQuorum: boolean;
  /** Timestamp check: true when absent OR the token verifies against the pinned TSA key and binds receiptDigest. */
  timestamp: boolean;
  /** True when pack.timestamp is present (whether or not it verified). */
  timestampPresent: boolean;
}

/** Independent-assurance summary derived from the checks (v1 reports only selfConsistent). */
export interface EvidenceAssurance {
  /** The underlying artefacts are consistent under the pinned keys (v1: all checks; v2: structure+supply+evidenceId+guardAudit+guardRoot+guardEvent+receipt+receiptAnchor). */
  selfConsistent: boolean;
  /** v2: supply.signature verified with the pinned Ed25519 supply key (false for v1). */
  supplySigned: boolean;
  /** v2: guard.anchor verified with the pinned guard/host key and binds guard.root + audit.length (false for v1). */
  guardAnchored: boolean;
  /** v2: witness quorum reached with distinct pinned witnesses over the exact evidence head (false for v1). */
  witnessed: boolean;
  /** v2: a timestamp is present and verified against the pinned TSA key (false when absent or v1). */
  timestamped: boolean;
  /** v2 witness quorum summary (threshold requested, distinct counted, counted keyIds). */
  witnesses?: { threshold: number; distinct: number; keyIds: string[] };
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
  /** Evaluation time for approval freshness (`now < expiresAt`) and v2 freshness; defaults to the current clock. */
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
  /** **evidenceVersion 2 required.** Pinned Ed25519 public key for the signed supply attestation (`{kty:'OKP', crv:'Ed25519', x}`). */
  supplyPublicKeyJwk?: Ed25519PublicKeyJwk;
  /** **evidenceVersion 2 required.** Pinned guard/host P-256 public key that signed `guard.anchor`. */
  guardPublicKeyJwk?: PublicKeyJwk;
  /** **evidenceVersion 2 required.** Pinned witness public keys keyed by the `witness.keyId` their statements carry (plain object or Map). */
  witnessKeys?: EvidenceWitnessKeyMap;
  /** **evidenceVersion 2 required.** Minimum number of distinct verified witnesses for the witness quorum (integer >= 1). */
  witnessThreshold?: number;
  /** **evidenceVersion 2.** Pinned TSA public key; required iff `pack.timestamp` is present. */
  tsaPublicKeyJwk?: TimestampPublicKeyJwk;
  /** If supplied, supply.signature.keyId must equal it. A label check, not a key pin (v2). */
  expectedSupplyKeyId?: string;
  /** If supplied, guard.anchor.signer.keyId must equal it. A label check, not a key pin (v2). */
  expectedGuardKeyId?: string;
}

export interface VerifyEvidencePackResult {
  /** True iff every required check is true and errors is empty. */
  ok: boolean;
  /** Pack version this result was produced for (present when the pack declared a supported version). */
  evidenceVersion?: EvidenceVersion;
  /**
   * v1: the seven EvidenceChecks. v2: EvidencePackV2Checks (the seven plus v2 checks).
   */
  checks: EvidenceChecks | EvidencePackV2Checks;
  /** Independent-assurance summary. */
  assurance: EvidenceAssurance;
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
const PACK_KEYS_V2 = ['evidenceVersion', 'evidenceId', 'supply', 'guard', 'receipt', 'witnesses', 'timestamp'] as const;
const SUPPLY_KEYS = ['attestationVersion', 'kind', 'issuedAt', 'skill', 'verdict', 'summary', 'findings', 'attestationDigest'] as const;
const SUPPLY_SIGNATURE_KEYS = ['alg', 'keyId', 'value'] as const;
const SKILL_KEYS = ['name', 'version', 'files'] as const;
const SKILL_FILE_KEYS = ['path', 'sha256'] as const;
const SUMMARY_KEYS = ['errors', 'warnings', 'info'] as const;
const FINDING_KEYS = ['severity', 'code', 'message', 'field'] as const;
const FINDING_SEVERITIES = ['error', 'warning', 'info'] as const;
const GUARD_KEYS = ['audit', 'root'] as const;
const GUARD_KEYS_V2 = ['audit', 'root', 'anchor'] as const;
const OPTION_KEYS = [
  'issuerPublicKeyJwk', 'approverPublicKeyJwk', 'now', 'requireApproval', 'expectedParams',
  'expectedIssuerKeyId', 'expectedApproverKeyId', 'requireSupplyVerdict',
] as const;
const OPTION_KEYS_V2 = [
  ...OPTION_KEYS,
  'supplyPublicKeyJwk', 'guardPublicKeyJwk', 'witnessKeys', 'witnessThreshold', 'tsaPublicKeyJwk',
  'expectedSupplyKeyId', 'expectedGuardKeyId',
] as const;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const nonEmptyString = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const hasOwn = (value: object, key: string): boolean => Object.prototype.hasOwnProperty.call(value, key);
const isNonNegativeInteger = (value: unknown): value is number =>
  typeof value === 'number' && Number.isInteger(value) && value >= 0;
const isP256PublicJwkShape = (value: unknown): value is PublicKeyJwk =>
  isRecord(value) && value.kty === 'EC' && value.crv === 'P-256' && nonEmptyString(value.x) && nonEmptyString(value.y);
/** Ed25519 OKP public JWK shape; private `d` is rejected. */
const isEd25519PublicJwkShape = (value: unknown): value is Ed25519PublicKeyJwk =>
  isRecord(value) && value.kty === 'OKP' && value.crv === 'Ed25519' && nonEmptyString(value.x) && !hasOwn(value, 'd');
const isWitnessKeyMap = (value: unknown): value is EvidenceWitnessKeyMap =>
  value instanceof Map || (isRecord(value) && !Array.isArray(value));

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

// ---------------------------------------------------------------------------
// Ed25519 supply-attestation signature verification (WebCrypto, v2)
// ---------------------------------------------------------------------------

/** Verify a detached Ed25519 signature (RFC 8032) over UTF-8 message bytes with WebCrypto. Never throws. */
async function verifyEd25519Signature(
  message: string,
  signatureBase64Url: string,
  jwk: Ed25519PublicKeyJwk,
): Promise<{ ok: true } | { ok: false; reason: 'key-invalid' | 'signature-invalid' }> {
  const signature = base64UrlDecode(signatureBase64Url);
  if (!signature || signature.length !== 64) return { ok: false, reason: 'signature-invalid' };
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('omni-receipt: WebCrypto (globalThis.crypto.subtle) is not available in this runtime');
  let key: CryptoKey;
  try {
    key = await subtle.importKey(
      'jwk',
      { kty: 'OKP', crv: 'Ed25519', x: jwk.x } as unknown as JsonWebKey,
      { name: 'Ed25519' },
      false,
      ['verify'],
    );
  } catch {
    return { ok: false, reason: 'key-invalid' };
  }
  try {
    const valid = await subtle.verify({ name: 'Ed25519' }, key, signature as BufferSource, utf8Bytes(message) as BufferSource);
    return valid ? { ok: true } : { ok: false, reason: 'signature-invalid' };
  } catch {
    return { ok: false, reason: 'signature-invalid' };
  }
}

// ---------------------------------------------------------------------------
// Supply attestation (shared by v1 unsigned and v2 signed)
// ---------------------------------------------------------------------------

interface SupplyVerifyContext {
  v2: boolean;
  /** Pinned Ed25519 supply key (v2 only). */
  supplyKey?: Ed25519PublicKeyJwk;
  expectedSupplyKeyId?: string;
}

/**
 * Validate a supply attestation and the verdict rule. In v2 mode the supply
 * member set additionally allows (and requires) the top-level `signature`, which
 * is excluded from the digest body, and the Ed25519 signature is verified over
 * `"agent-supply-v1:attestation:" + attestationDigest` with the pinned supply
 * key (and expectedSupplyKeyId when supplied).
 *
 * Returns `{ supply, signature }`: `supply` covers structure, digest
 * recomputation and verdict; `signature` (v2 only) covers the signature over the
 * claimed attestationDigest. Pushes its own errors.
 */
async function verifySupplyAttestation(
  supply: unknown,
  requireVerdict: 'pass' | 'any',
  context: SupplyVerifyContext,
  add: AddIssue,
): Promise<{ supply: boolean; signature: boolean }> {
  if (!isRecord(supply)) {
    add('supply-invalid', 'supply must be an object (agent-supply Supply Attestation)', 'supply');
    return { supply: false, signature: false };
  }
  let ok = true;
  let signatureOk = false;
  const bad = (message: string, path: string): void => {
    ok = false;
    add('supply-invalid', message, `supply.${path}`);
  };
  const badUnknown = (key: string, path: string): void => bad(`unknown member "${key}"`, path);
  rejectUnknownKeys(supply, context.v2 ? [...SUPPLY_KEYS, 'signature'] : SUPPLY_KEYS, '', badUnknown);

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

  // Digest recomputation: sha256Hex(canonicalJson(supply minus attestationDigest
  // and, in v2, minus signature)). v1 is unchanged: only attestationDigest is
  // removed from the body (v1 forbids a signature member anyway).
  if (digestValid) {
    try {
      const body: Record<string, unknown> = {};
      for (const key of Object.keys(supply)) {
        if (key === 'attestationDigest') continue;
        if (context.v2 && key === 'signature') continue;
        body[key] = supply[key];
      }
      const recomputed = sha256Hex(canonicalJson(body));
      if (recomputed !== supply.attestationDigest) {
        ok = false;
        add(
          'supply-digest-mismatch',
          context.v2
            ? 'attestationDigest does not equal sha256Hex(canonicalJson(supply without attestationDigest and signature))'
            : 'attestationDigest does not equal sha256Hex(canonicalJson(supply without attestationDigest))',
          'supply.attestationDigest',
        );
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

  // v2: Ed25519 signature over the claimed attestationDigest (independent of the
  // body/digest check above: the signature binds the digest, the digest binds the body).
  if (context.v2) {
    const signature = supply.signature;
    if (signature === undefined) {
      add('supply-signature-missing', 'supply.signature is required for evidenceVersion 2 (a signed supply attestation)', 'supply.signature');
    } else if (!isRecord(signature)) {
      add('supply-signature-invalid', 'supply.signature must be an object with alg, keyId and value', 'supply.signature');
    } else {
      let shapeOk = true;
      for (const key of Object.keys(signature)) {
        if (!(SUPPLY_SIGNATURE_KEYS as readonly string[]).includes(key)) {
          shapeOk = false;
          add('supply-signature-invalid', `supply.signature has unknown member "${key}"`, `supply.signature.${key}`);
        }
      }
      if (signature.alg !== SUPPLY_ATTESTATION_SIGNATURE_ALG) {
        shapeOk = false;
        add('supply-signature-invalid', `supply.signature.alg must be "${SUPPLY_ATTESTATION_SIGNATURE_ALG}"`, 'supply.signature.alg');
      }
      if (!nonEmptyString(signature.keyId)) {
        shapeOk = false;
        add('supply-signature-invalid', 'supply.signature.keyId must be a non-empty string', 'supply.signature.keyId');
      }
      if (typeof signature.value !== 'string' || signature.value.length === 0) {
        shapeOk = false;
        add('supply-signature-invalid', 'supply.signature.value must be an unpadded base64url string', 'supply.signature.value');
      }
      if (shapeOk && context.supplyKey !== undefined) {
        let keyIdOk = true;
        if (context.expectedSupplyKeyId !== undefined && signature.keyId !== context.expectedSupplyKeyId) {
          keyIdOk = false;
          add('supply-key-id-mismatch', `supply.signature.keyId does not equal expectedSupplyKeyId "${context.expectedSupplyKeyId}"`, 'supply.signature.keyId');
        }
        if (digestValid) {
          const verified = await verifyEd25519Signature(
            `${SUPPLY_ATTESTATION_SIGNATURE_PREFIX}${supply.attestationDigest as string}`,
            signature.value as string,
            context.supplyKey,
          );
          if (!verified.ok) {
            if (verified.reason === 'key-invalid') {
              add('supply-key-invalid', 'supplyPublicKeyJwk is not a usable Ed25519 public JWK in this runtime', 'supplyPublicKeyJwk');
            } else {
              add('supply-signature-invalid', 'supply attestation signature did not verify with the pinned Ed25519 supply key', 'supply.signature.value');
            }
          } else if (keyIdOk) {
            signatureOk = true;
          }
        }
      }
    }
  }
  return { supply: ok, signature: signatureOk };
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/** Structural validation of the receipt's body.action fields needed for cross-artefact matching. */
function readReceiptAction(receipt: unknown): { action: string; service: string; paramsFingerprint: string } | undefined {
  if (!isRecord(receipt) || !isRecord(receipt.body) || !isRecord(receipt.body.action)) return undefined;
  const action = receipt.body.action;
  if (!nonEmptyString(action.action) || !nonEmptyString(action.service) || !isSha256Hex(action.paramsFingerprint)) return undefined;
  return { action: action.action, service: action.service, paramsFingerprint: action.paramsFingerprint };
}

interface CommonResolvedOptions {
  issuerKey: PublicKeyJwk;
  approverKey?: PublicKeyJwk;
  requireVerdict: 'pass' | 'any';
  hasExpectedParams: boolean;
  now?: TimeInput;
  requireApproval?: boolean;
  expectedIssuerKeyId?: string;
  expectedApproverKeyId?: string;
  expectedParams?: unknown;
}

/** Verify the receipt step and record receipt-invalid issues (shared by v1 and v2; identical semantics). */
async function verifyReceiptStep(
  receipt: unknown,
  resolved: CommonResolvedOptions,
  add: AddIssue,
): Promise<boolean> {
  const receiptOptions: VerifyReceiptOptions = {
    issuerPublicKeyJwk: resolved.issuerKey,
    ...(resolved.approverKey !== undefined ? { approverPublicKeyJwk: resolved.approverKey } : {}),
    ...(resolved.now !== undefined ? { now: resolved.now } : {}),
    ...(resolved.requireApproval !== undefined ? { requireApproval: resolved.requireApproval } : {}),
    ...(resolved.expectedIssuerKeyId !== undefined ? { expectedIssuerKeyId: resolved.expectedIssuerKeyId } : {}),
    ...(resolved.expectedApproverKeyId !== undefined ? { expectedApproverKeyId: resolved.expectedApproverKeyId } : {}),
    ...(resolved.hasExpectedParams ? { expectedParams: resolved.expectedParams } : {}),
  };
  let receiptResult: Awaited<ReturnType<typeof verifyReceipt>> | undefined;
  try {
    receiptResult = await verifyReceipt(receipt, receiptOptions);
  } catch {
    add('receipt-invalid', 'receipt verification failed unexpectedly', 'receipt');
    return false;
  }
  if (!receiptResult.ok) {
    for (const issue of receiptResult.errors) {
      // receipt issue paths are relative to the receipt (or name an option/key);
      // keep key/option paths unchanged and prefix receipt-relative paths.
      const optionLevel = issue.path === 'issuerPublicKeyJwk' || issue.path === 'approverPublicKeyJwk' || issue.path === 'expectedParams' || issue.path === 'now';
      const path = issue.path === undefined ? 'receipt' : optionLevel ? issue.path : `receipt.${issue.path}`;
      add('receipt-invalid', `[${issue.code}] ${issue.message}`, path);
    }
  }
  return receiptResult.ok;
}

/** Recompute and compare the evidenceId; sets evidenceId when the check passes. */
function verifyEvidenceIdStep(
  pack: Record<string, unknown>,
  receipt: unknown,
  supply: unknown,
  add: AddIssue,
): { ok: boolean; evidenceId?: string } {
  const receiptAction = readReceiptAction(receipt);
  const supplyRecord = isRecord(supply) ? supply : undefined;
  const supplyDigest = supplyRecord !== undefined && isSha256Hex(supplyRecord.attestationDigest)
    ? supplyRecord.attestationDigest
    : undefined;
  if (!isSha256Hex(pack.evidenceId)) {
    add('evidence-id-invalid', 'evidenceId must be 64 lowercase hex characters', 'evidenceId');
    return { ok: false };
  }
  if (receiptAction === undefined || supplyDigest === undefined) {
    add('evidence-id-invalid', 'evidenceId cannot be recomputed: receipt.body.action or supply.attestationDigest is missing or malformed', 'evidenceId');
    return { ok: false };
  }
  const computed = computeEvidenceId({
    action: receiptAction.action,
    paramsFingerprint: receiptAction.paramsFingerprint,
    supplyDigest,
  });
  if (computed === pack.evidenceId) return { ok: true, evidenceId: computed };
  add('evidence-id-mismatch', 'evidenceId does not equal sha256Hex(canonicalJson({ action, paramsFingerprint, supplyDigest }))', 'evidenceId');
  return { ok: false };
}

/** Verify receipt.body.auditAnchor === guard.root. */
function verifyReceiptAnchorStep(guard: unknown, receipt: unknown, add: AddIssue): boolean {
  const guardRoot = isRecord(guard) && isSha256Hex(guard.root) ? guard.root : undefined;
  const receiptBody = isRecord(receipt) && isRecord(receipt.body) ? receipt.body : undefined;
  const auditAnchor = receiptBody !== undefined && isSha256Hex(receiptBody.auditAnchor) ? receiptBody.auditAnchor : undefined;
  if (guardRoot !== undefined && auditAnchor !== undefined && auditAnchor === guardRoot) return true;
  add('receipt-anchor-mismatch', 'receipt.body.auditAnchor must be a 64-hex digest equal to guard.root', 'receipt.body.auditAnchor');
  return false;
}

interface GuardMode {
  v2: boolean;
  guardKey?: PublicKeyJwk;
  expectedGuardKeyId?: string;
  now?: TimeInput;
}

/**
 * Verify the guard envelope, audit chain, root, executed-event link and (v2)
 * the signed guard anchor. Updates checks.guardAudit / guardRoot / guardEvent /
 * guardAnchor and pushes the corresponding errors.
 */
async function verifyGuardAndEvent(
  guard: unknown,
  packEvidenceId: unknown,
  receipt: unknown,
  mode: GuardMode,
  checks: EvidenceChecks | EvidencePackV2Checks,
  add: AddIssue,
): Promise<void> {
  if (!isRecord(guard)) {
    add('guard-invalid', mode.v2 ? 'guard must be an object with audit, root and anchor' : 'guard must be an object with audit and root', 'guard');
    return;
  }
  rejectUnknownKeys(guard, mode.v2 ? GUARD_KEYS_V2 : GUARD_KEYS, 'guard', (key, path) => add('guard-invalid', `unknown member "${key}"`, path));
  const audit = guard.audit;
  const rootValue = guard.root;
  if (!Array.isArray(audit)) add('guard-invalid', 'guard.audit must be an array of guard audit events', 'guard.audit');
  if (!isSha256Hex(rootValue)) add('guard-invalid', 'guard.root must be 64 lowercase hex characters', 'guard.root');
  if (!Array.isArray(audit)) return;

  // (1) chain: seq, prevHash, per-event recomputed hash. Same rules as omni-guard;
  // v2 additionally requires the evt-NNNNNN id and rejects unknown event members.
  try {
    const chain = verifyGuardAuditChain(audit, mode.v2 ? { strictIds: true, strictMembers: true } : undefined);
    if (chain.ok) {
      checks.guardAudit = true;
    } else {
      const first = chain.errors[0];
      const where = first?.index !== undefined ? `guard.audit[${first.index}]` : 'guard.audit';
      const at = chain.brokenAtSeq !== undefined ? ` (broken at seq ${chain.brokenAtSeq})` : '';
      const core = mode.v2
        ? `[${first?.code ?? 'unknown'}] ${first?.message ?? 'unknown failure'}`
        : `${first?.message ?? 'unknown failure'}`;
      add('guard-chain-invalid', `guard audit chain is invalid: ${core}${at}`, where);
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

  // (2b) v2: signed guard audit anchor binds guard.root and audit.length.
  if (mode.v2) {
    const anchor = guard.anchor;
    if (anchor === undefined) {
      add('guard-anchor-missing', 'guard.anchor is required for evidenceVersion 2 (a signed guard audit anchor)', 'guard.anchor');
    } else if (mode.guardKey !== undefined) {
      const anchorResult = await verifyGuardAuditAnchor(anchor, {
        guardPublicKeyJwk: mode.guardKey,
        ...(isSha256Hex(guard.root) ? { expectedRoot: guard.root } : {}),
        expectedChainLength: audit.length,
        ...(mode.expectedGuardKeyId !== undefined ? { expectedSignerKeyId: mode.expectedGuardKeyId } : {}),
        ...(mode.now !== undefined ? { now: mode.now } : {}),
      });
      checks.guardAnchor = anchorResult.ok;
      for (const issue of anchorResult.errors) {
        const code: EvidenceErrorCode = issue.code === 'guard-anchor-signature-invalid' ? 'guard-anchor-signature-invalid'
          : issue.code === 'guard-anchor-root-mismatch' ? 'guard-anchor-root-mismatch'
            : issue.code === 'guard-anchor-chain-length-mismatch' ? 'guard-anchor-chain-length-mismatch'
              : issue.code === 'guard-anchor-key-id-mismatch' ? 'guard-anchor-signer-key-id-mismatch'
                : issue.code === 'guard-anchor-issued-in-future' ? 'guard-anchor-issued-in-future'
                  : 'guard-anchor-invalid';
        add(code, `[${issue.code}] ${issue.message}`, issue.path !== undefined ? `guard.anchor.${issue.path}` : 'guard.anchor');
      }
    }
  }

  // (3) executed event: evidenceId, action, service, fingerprint and approval link.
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
    // v2: the matching event only counts when the whole chain (ids, members, hashes) is valid.
    checks.guardEvent = mode.v2 ? checks.guardAudit === true : true;
    return;
  }
  let message: string;
  if (!hasApproval) message = 'executed/success guard audit event carries an approvalId but the receipt embeds no approval';
  else if (approvalId === undefined) message = 'receipt embeds an approval whose payload.approvalId is missing or malformed';
  else message = `executed/success guard audit event approvalId does not equal the receipt approval id "${approvalId}"`;
  add('approval-link-mismatch', message, 'guard.audit');
}

/**
 * Verify a Unified Evidence Pack offline (evidenceVersion 1 or 2, auto-detected
 * from `pack.evidenceVersion`). Never throws.
 *
 * v1 (evidenceVersion 1): the frozen 0.5.0 checks — supply, evidenceId,
 * guardAudit, guardRoot, guardEvent, receipt, receiptAnchor. The supply is
 * unsigned and the guard chain unauthenticated; see the module comment.
 *
 * v2 (evidenceVersion 2): additionally requires the signed supply attestation,
 * the guard audit anchor, strict guard events (evt-NNNNNN ids, known members),
 * a witness quorum and (when present) timestamp evidence; see the module
 * comment. `ok` is true iff every check except `timestampPresent` is true and no
 * errors were recorded.
 *
 * `assurance` summarises what was independently established. Options are
 * validated first per detected version and fail closed.
 */
export async function verifyEvidencePack(pack: unknown, options: VerifyEvidencePackOptions): Promise<VerifyEvidencePackResult> {
  try {
    if (!isRecord(pack)) {
      return baseInvalidResult('invalid-pack', 'evidence pack must be a JSON object');
    }
    const version = pack.evidenceVersion;
    if (version === undefined) {
      return baseInvalidResult('invalid-pack', `evidenceVersion is required (this verifier implements versions ${EVIDENCE_VERSIONS.join(' and ')})`, 'evidenceVersion');
    }
    if (version !== 1 && version !== 2) {
      return baseInvalidResult('unsupported-version', `unsupported evidence pack version; this verifier implements versions ${EVIDENCE_VERSIONS.join(' and ')}`, 'evidenceVersion');
    }
    return version === 1 ? await verifyEvidencePackV1(pack, options) : await verifyEvidencePackV2(pack, options);
  } catch {
    return baseInvalidResult('internal-error', 'evidence pack verification failed unexpectedly');
  }
}

// ---------------------------------------------------------------------------
// Shared result helpers
// ---------------------------------------------------------------------------

function emptyAssurance(): EvidenceAssurance {
  return { selfConsistent: false, supplySigned: false, guardAnchored: false, witnessed: false, timestamped: false };
}

function v1ChecksAllFalse(): EvidenceChecks {
  return { supply: false, evidenceId: false, guardAudit: false, guardRoot: false, guardEvent: false, receipt: false, receiptAnchor: false };
}

function v2ChecksAllFalse(): EvidencePackV2Checks {
  return {
    ...v1ChecksAllFalse(), structure: false, supplySignature: false, guardAnchor: false, witnessQuorum: false,
    timestamp: false, timestampPresent: false,
  };
}

/** Result for a pack whose version could not be established (or an unexpected failure). */
function baseInvalidResult(code: EvidenceErrorCode, message: string, path?: string): VerifyEvidencePackResult {
  return {
    ok: false,
    checks: v1ChecksAllFalse(),
    assurance: emptyAssurance(),
    errors: [path === undefined ? { code, message } : { code, message, path }],
  };
}

// ---------------------------------------------------------------------------
// evidenceVersion 1 (frozen behaviour)
// ---------------------------------------------------------------------------

async function verifyEvidencePackV1(pack: Record<string, unknown>, options: unknown): Promise<VerifyEvidencePackResult> {
  const checks = v1ChecksAllFalse();
  const errors: EvidenceIssue[] = [];
  let evidenceId: string | undefined;
  const add: AddIssue = (code, message, path) => {
    errors.push(path === undefined ? { code, message } : { code, message, path });
  };
  const finish = (): VerifyEvidencePackResult => {
    const ok = checks.supply && checks.evidenceId && checks.guardAudit && checks.guardRoot && checks.guardEvent
      && checks.receipt && checks.receiptAnchor && errors.length === 0;
    return {
      ok,
      evidenceVersion: 1,
      checks,
      assurance: { selfConsistent: ok, supplySigned: false, guardAnchored: false, witnessed: false, timestamped: false },
      errors,
      ...(evidenceId !== undefined ? { evidenceId } : {}),
    };
  };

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

    // ---------- pack envelope (version already established by the dispatcher) ----------
    rejectUnknownKeys(pack, PACK_KEYS, '', (key, path) => add('invalid-pack', `unknown top-level evidence pack member "${key}"`, path));
    if (errors.length > 0) return finish();

    const resolved: CommonResolvedOptions = {
      issuerKey,
      ...(approverKey !== undefined ? { approverKey } : {}),
      requireVerdict,
      hasExpectedParams,
      ...(options.now !== undefined ? { now: options.now } : {}),
      ...(options.requireApproval !== undefined ? { requireApproval: options.requireApproval } : {}),
      ...(options.expectedIssuerKeyId !== undefined ? { expectedIssuerKeyId: options.expectedIssuerKeyId } : {}),
      ...(options.expectedApproverKeyId !== undefined ? { expectedApproverKeyId: options.expectedApproverKeyId } : {}),
      ...(hasExpectedParams ? { expectedParams: options.expectedParams } : {}),
    };

    // ---------- (a) supply ----------
    checks.supply = (await verifySupplyAttestation(pack.supply, requireVerdict, { v2: false }, add)).supply;

    // ---------- (b) evidenceId ----------
    const evidenceIdResult = verifyEvidenceIdStep(pack, pack.receipt, pack.supply, add);
    checks.evidenceId = evidenceIdResult.ok;
    if (evidenceIdResult.evidenceId !== undefined) evidenceId = evidenceIdResult.evidenceId;

    // ---------- (c) guard chain + root, (d) executed event ----------
    await verifyGuardAndEvent(pack.guard, pack.evidenceId, pack.receipt, { v2: false }, checks, add);

    // ---------- (e) receipt ----------
    checks.receipt = await verifyReceiptStep(pack.receipt, resolved, add);

    // ---------- receipt anchor ----------
    checks.receiptAnchor = verifyReceiptAnchorStep(pack.guard, pack.receipt, add);

    return finish();
  } catch {
    add('internal-error', 'evidence pack verification failed unexpectedly');
    return finish();
  }
}

// ---------------------------------------------------------------------------
// evidenceVersion 2
// ---------------------------------------------------------------------------

async function verifyEvidencePackV2(pack: Record<string, unknown>, options: unknown): Promise<VerifyEvidencePackResult> {
  const checks = v2ChecksAllFalse();
  const errors: EvidenceIssue[] = [];
  let evidenceId: string | undefined;
  let witnessSummary: { threshold: number; distinct: number; keyIds: string[] } = { threshold: 0, distinct: 0, keyIds: [] };
  const add: AddIssue = (code, message, path) => {
    errors.push(path === undefined ? { code, message } : { code, message, path });
  };
  const finish = (): VerifyEvidencePackResult => {
    const ok = checks.structure && checks.supply && checks.supplySignature && checks.evidenceId && checks.guardAudit
      && checks.guardRoot && checks.guardAnchor && checks.guardEvent && checks.receipt && checks.receiptAnchor
      && checks.witnessQuorum && checks.timestamp && errors.length === 0;
    return {
      ok,
      evidenceVersion: 2,
      checks,
      assurance: {
        selfConsistent: checks.structure && checks.supply && checks.evidenceId && checks.guardAudit && checks.guardRoot
          && checks.guardEvent && checks.receipt && checks.receiptAnchor,
        supplySigned: checks.supplySignature,
        guardAnchored: checks.guardAnchor,
        witnessed: checks.witnessQuorum,
        timestamped: checks.timestampPresent && checks.timestamp,
        witnesses: { threshold: witnessSummary.threshold, distinct: witnessSummary.distinct, keyIds: witnessSummary.keyIds },
      },
      errors,
      ...(evidenceId !== undefined ? { evidenceId } : {}),
    };
  };

  try {
    // ---------- options (fail closed before any pack check) ----------
    if (!isRecord(options)) {
      add('invalid-options', 'options must be an object with issuerPublicKeyJwk and the evidenceVersion 2 keys (supplyPublicKeyJwk, guardPublicKeyJwk, witnessKeys, witnessThreshold)', 'options');
      return finish();
    }
    rejectUnknownKeys(options, OPTION_KEYS_V2, '', (key, path) => add('invalid-options', `unknown option "${key}"`, path));

    // Common options: identical validation to v1.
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
    if (options.expectedSupplyKeyId !== undefined && !nonEmptyString(options.expectedSupplyKeyId)) {
      add('invalid-options', 'expectedSupplyKeyId must be a non-empty string when provided', 'expectedSupplyKeyId');
    }
    if (options.expectedGuardKeyId !== undefined && !nonEmptyString(options.expectedGuardKeyId)) {
      add('invalid-options', 'expectedGuardKeyId must be a non-empty string when provided', 'expectedGuardKeyId');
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

    // v2 option keys.
    let supplyKey: Ed25519PublicKeyJwk | undefined;
    if (options.supplyPublicKeyJwk === undefined) {
      add('supply-key-missing', 'supplyPublicKeyJwk is required for evidenceVersion 2 (pinned Ed25519 public key of the supply attestation)', 'supplyPublicKeyJwk');
    } else if (!isEd25519PublicJwkShape(options.supplyPublicKeyJwk)) {
      add('supply-key-invalid', 'supplyPublicKeyJwk is not a usable Ed25519 OKP public JWK (private material is rejected)', 'supplyPublicKeyJwk');
    } else {
      supplyKey = options.supplyPublicKeyJwk;
    }
    let guardKey: PublicKeyJwk | undefined;
    if (options.guardPublicKeyJwk === undefined) {
      add('guard-key-missing', 'guardPublicKeyJwk is required for evidenceVersion 2 (pinned P-256 public key that signed guard.anchor)', 'guardPublicKeyJwk');
    } else if (!isP256PublicJwkShape(options.guardPublicKeyJwk) || hasOwn(options.guardPublicKeyJwk, 'd')) {
      add('guard-key-invalid', 'guardPublicKeyJwk is not a P-256 EC public JWK (private material is rejected)', 'guardPublicKeyJwk');
    } else {
      guardKey = options.guardPublicKeyJwk;
    }
    let witnessKeys: EvidenceWitnessKeyMap | undefined;
    if (options.witnessKeys === undefined) {
      add('witness-keys-missing', 'witnessKeys is required for evidenceVersion 2 (pinned witness keys keyed by witness.keyId)', 'witnessKeys');
    } else if (!isWitnessKeyMap(options.witnessKeys)) {
      add('invalid-options', 'witnessKeys must be an object or Map mapping keyId to a pinned P-256 public JWK', 'witnessKeys');
    } else {
      const entries: Array<[unknown, unknown]> = options.witnessKeys instanceof Map
        ? [...options.witnessKeys.entries()]
        : Object.entries(options.witnessKeys);
      let keysOk = true;
      for (const [keyId, jwk] of entries) {
        if (typeof keyId !== 'string' || keyId.length === 0) {
          keysOk = false;
          add('witness-key-invalid', 'witnessKeys has an empty or non-string keyId', 'witnessKeys');
          continue;
        }
        if (!isP256PublicJwkShape(jwk) || hasOwn(jwk, 'd')) {
          keysOk = false;
          add('witness-key-invalid', `witnessKeys["${keyId}"] is not a usable P-256 public JWK (private material is rejected)`, `witnessKeys.${keyId}`);
        }
      }
      if (keysOk) witnessKeys = options.witnessKeys;
    }
    let witnessThreshold: number | undefined;
    if (options.witnessThreshold === undefined) {
      add('witness-threshold-invalid', 'witnessThreshold is required for evidenceVersion 2 (integer >= 1)', 'witnessThreshold');
    } else if (typeof options.witnessThreshold !== 'number' || !Number.isInteger(options.witnessThreshold) || options.witnessThreshold < 1) {
      add('witness-threshold-invalid', 'witnessThreshold must be an integer >= 1', 'witnessThreshold');
    } else {
      witnessThreshold = options.witnessThreshold as number;
    }
    let tsaKey: TimestampPublicKeyJwk | undefined;
    if (options.tsaPublicKeyJwk !== undefined) {
      if (!isTimestampPublicKeyJwk(options.tsaPublicKeyJwk)) {
        add('tsa-key-invalid', 'tsaPublicKeyJwk is not a usable EC P-256 or RSA public JWK (private material is rejected)', 'tsaPublicKeyJwk');
      } else {
        tsaKey = options.tsaPublicKeyJwk;
      }
    }
    if (errors.length > 0 || issuerKey === undefined || supplyKey === undefined || guardKey === undefined
      || witnessKeys === undefined || witnessThreshold === undefined) {
      return finish();
    }
    if (tsaKey === undefined && options.tsaPublicKeyJwk !== undefined) return finish();

    const resolved: CommonResolvedOptions = {
      issuerKey,
      ...(approverKey !== undefined ? { approverKey } : {}),
      requireVerdict,
      hasExpectedParams,
      ...(options.now !== undefined ? { now: options.now } : {}),
      ...(options.requireApproval !== undefined ? { requireApproval: options.requireApproval } : {}),
      ...(options.expectedIssuerKeyId !== undefined ? { expectedIssuerKeyId: options.expectedIssuerKeyId } : {}),
      ...(options.expectedApproverKeyId !== undefined ? { expectedApproverKeyId: options.expectedApproverKeyId } : {}),
      ...(hasExpectedParams ? { expectedParams: options.expectedParams } : {}),
    };

    // ---------- v2 envelope (strict top-level members, required members, container types) ----------
    const errorsBeforeTop = errors.length;
    rejectUnknownKeys(pack, PACK_KEYS_V2, '', (key, path) => add('invalid-pack', `unknown top-level evidence pack member "${key}"`, path));
    let envelopeOk = errors.length === errorsBeforeTop;
    const requiredTop = ['evidenceVersion', 'evidenceId', 'supply', 'guard', 'receipt', 'witnesses'] as const;
    for (const key of requiredTop) {
      if (pack[key] === undefined) {
        envelopeOk = false;
        add('invalid-pack', `evidenceVersion 2 pack requires "${key}"`, key);
      }
    }
    if (pack.evidenceId !== undefined && !isSha256Hex(pack.evidenceId)) {
      envelopeOk = false;
      add('invalid-pack', 'evidenceId must be 64 lowercase hex characters', 'evidenceId');
    }
    if (pack.supply !== undefined && !isRecord(pack.supply)) {
      envelopeOk = false;
      add('invalid-pack', 'supply must be an object (signed agent-supply Supply Attestation)', 'supply');
    }
    if (pack.guard !== undefined && !isRecord(pack.guard)) {
      envelopeOk = false;
      add('invalid-pack', 'guard must be an object with audit, root and anchor', 'guard');
    }
    if (pack.receipt !== undefined && !isRecord(pack.receipt)) {
      envelopeOk = false;
      add('invalid-pack', 'receipt must be an object', 'receipt');
    }
    if (pack.witnesses !== undefined && !Array.isArray(pack.witnesses)) {
      envelopeOk = false;
      add('invalid-pack', 'witnesses must be an array of evidence witness statements', 'witnesses');
    }
    if (pack.timestamp !== undefined && !isRecord(pack.timestamp)) {
      envelopeOk = false;
      add('invalid-pack', 'timestamp must be a timestampVersion 1 timestamp evidence object when present', 'timestamp');
    }
    checks.structure = envelopeOk;
    checks.timestampPresent = pack.timestamp !== undefined;

    // ---------- (a) supply + signed supply attestation ----------
    const supplyResult = await verifySupplyAttestation(pack.supply, requireVerdict, {
      v2: true,
      supplyKey,
      ...(options.expectedSupplyKeyId !== undefined ? { expectedSupplyKeyId: options.expectedSupplyKeyId } : {}),
    }, add);
    checks.supply = supplyResult.supply;
    checks.supplySignature = supplyResult.signature;

    // ---------- (b) evidenceId ----------
    const evidenceIdResult = verifyEvidenceIdStep(pack, pack.receipt, pack.supply, add);
    checks.evidenceId = evidenceIdResult.ok;
    if (evidenceIdResult.evidenceId !== undefined) evidenceId = evidenceIdResult.evidenceId;

    // ---------- (c) strict guard chain + root + anchor, (d) executed event ----------
    await verifyGuardAndEvent(pack.guard, pack.evidenceId, pack.receipt, {
      v2: true,
      guardKey,
      ...(options.expectedGuardKeyId !== undefined ? { expectedGuardKeyId: options.expectedGuardKeyId } : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
    }, checks, add);

    // ---------- (e) receipt ----------
    checks.receipt = await verifyReceiptStep(pack.receipt, resolved, add);

    // ---------- receipt anchor ----------
    checks.receiptAnchor = verifyReceiptAnchorStep(pack.guard, pack.receipt, add);

    // ---------- (f) independent witness quorum ----------
    const supplyRecord = isRecord(pack.supply) ? pack.supply : undefined;
    const guardRecord = isRecord(pack.guard) ? pack.guard : undefined;
    const expectedEvidenceId = isSha256Hex(pack.evidenceId) ? pack.evidenceId : undefined;
    const expectedSupplyDigest = supplyRecord !== undefined && isSha256Hex(supplyRecord.attestationDigest) ? supplyRecord.attestationDigest : undefined;
    const expectedGuardRoot = guardRecord !== undefined && isSha256Hex(guardRecord.root) ? guardRecord.root : undefined;
    let expectedReceiptDigest: string | undefined;
    try {
      expectedReceiptDigest = receiptDigest(pack.receipt as never);
    } catch {
      expectedReceiptDigest = undefined;
    }
    witnessSummary = { threshold: witnessThreshold, distinct: 0, keyIds: [] };
    if (!Array.isArray(pack.witnesses) || pack.witnesses.length === 0) {
      add('evidence-witness-quorum-failed', 'witnesses must be a non-empty array of evidence witness statements (a witness quorum is required for evidenceVersion 2)', 'witnesses');
    } else if (expectedEvidenceId === undefined || expectedSupplyDigest === undefined || expectedGuardRoot === undefined || expectedReceiptDigest === undefined) {
      add('evidence-witness-quorum-failed', 'witness quorum cannot be evaluated: pack evidenceId, supply.attestationDigest, guard.root or receiptDigest is missing or malformed', 'witnesses');
    } else {
      let quorumResult: EvidenceWitnessQuorumResult | undefined;
      try {
        quorumResult = await verifyEvidenceWitnessQuorum(pack.witnesses, {
          witnessKeys,
          threshold: witnessThreshold,
          expectedEvidenceId,
          expectedSupplyDigest,
          expectedGuardRoot,
          expectedReceiptDigest,
          ...(options.now !== undefined ? { now: options.now } : {}),
        });
      } catch {
        add('evidence-witness-quorum-failed', 'witness quorum verification failed unexpectedly', 'witnesses');
      }
      if (quorumResult !== undefined) {
        witnessSummary = {
          threshold: quorumResult.quorum.threshold,
          distinct: quorumResult.quorum.distinct,
          keyIds: quorumResult.quorum.keyIds,
        };
        checks.witnessQuorum = quorumResult.ok;
        for (const issue of quorumResult.errors) {
          const base = issue.statementIndex !== undefined ? `witnesses[${issue.statementIndex}]` : 'witnesses';
          const path = issue.path !== undefined ? `${base}.${issue.path}` : base;
          add('evidence-witness-quorum-failed', `[${issue.code}] ${issue.message}`, path);
        }
      }
    }

    // ---------- (g) optional timestamp evidence ----------
    if (pack.timestamp === undefined) {
      checks.timestamp = true;
      checks.timestampPresent = false;
    } else {
      checks.timestampPresent = true;
      if (tsaKey === undefined) {
        checks.timestamp = false;
        add('tsa-key-missing', 'tsaPublicKeyJwk is required to verify pack.timestamp (timestamp evidence is present)', 'tsaPublicKeyJwk');
      } else {
        try {
          const timestampResult = await verifyReceiptTimestamp(pack.receipt, pack.timestamp, {
            tsaPublicKeyJwk: tsaKey,
            ...(options.now !== undefined ? { now: options.now } : {}),
          });
          checks.timestamp = timestampResult.ok;
          for (const issue of timestampResult.errors) {
            add('timestamp-invalid', `[${issue.code}] ${issue.message}`, issue.path !== undefined ? `timestamp.${issue.path}` : 'timestamp');
          }
        } catch {
          checks.timestamp = false;
          add('timestamp-invalid', 'timestamp evidence verification failed unexpectedly', 'timestamp');
        }
      }
    }

    return finish();
  } catch {
    add('internal-error', 'evidence pack verification failed unexpectedly');
    return finish();
  }
}
