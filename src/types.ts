/**
 * Shared types and closed value sets for omni-receipt 0.1 (Agent Action Receipts).
 * Everything that crosses a trust boundary is plain JSON; names and rules mirror SPEC.md.
 */

export const RECEIPT_VERSION = 1 as const;
export const APPROVAL_VERSION = 1 as const;
export const SIGNATURE_ALG = 'ES256' as const;

/** Omni's low/medium/high vocabulary, plus `unknown` for honest gaps. */
export const RISK_LEVELS = ['low', 'medium', 'high', 'unknown'] as const;
export type RiskLevel = (typeof RISK_LEVELS)[number];

/** Omni's reversibility vocabulary, plus `unknown`. */
export const REVERSIBILITIES = ['reversible', 'compensable', 'irreversible', 'unknown'] as const;
export type Reversibility = (typeof REVERSIBILITIES)[number];

export const DECISIONS = ['approved', 'auto-approved', 'denied', 'not-required'] as const;
export type PolicyDecision = (typeof DECISIONS)[number];

export const OUTCOME_STATUSES = ['succeeded', 'failed', 'blocked', 'cancelled'] as const;
export type OutcomeStatus = (typeof OUTCOME_STATUSES)[number];

export const ACTOR_TYPES = ['agent', 'human', 'service'] as const;
export type ActorType = (typeof ACTOR_TYPES)[number];

/** Any moment accepted by issuing helpers; stored as a canonical UTC timestamp. */
export type TimeInput = number | string | Date;

/** Public P-256 JWK as exported by WebCrypto (extra JWK members are allowed). */
export interface PublicKeyJwk {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
  [member: string]: unknown;
}
/** Private P-256 JWK. Callers are responsible for keeping `d` secret. */
export interface PrivateKeyJwk extends PublicKeyJwk {
  d: string;
}

/** ES256 envelope: unpadded base64url of the 64-byte IEEE-P1363 r||s value. */
export interface Signature {
  alg: typeof SIGNATURE_ALG;
  value: string;
}

export interface IssuerInfo {
  /** Label for the issuer's signing key. A label, not a trust anchor. */
  keyId: string;
  id?: string;
  name?: string;
}
export interface Actor {
  type: ActorType;
  id: string;
  name?: string;
}
export interface ActionInfo {
  service: string;
  action: string;
  resource: string;
  /** SHA-256 hex of canonical JSON of the raw parameters. Never the parameters. */
  paramsFingerprint: string;
}
export interface DecisionInfo {
  decision: PolicyDecision;
  risk: RiskLevel;
  reversibility: Reversibility;
  policyId?: string;
}
export interface OutcomeInfo {
  status: OutcomeStatus;
  startedAt: string;
  finishedAt: string;
  errorCode?: string;
  resultSummary?: string;
}
export interface ChainLink {
  chainId: string;
  /** 1-based position in the chain. */
  seq: number;
  /** Digest of the previous receipt body, or null for seq 1. */
  prevReceipt: string | null;
}
/**
 * Optional issuer display data. Covered by the receipt signature, but NOT derived
 * from paramsFingerprint: treat it as the issuer's signed statement only.
 */
export interface DisplayInfo {
  summary?: string;
  redactedParams?: unknown;
}
export interface ApproverInfo {
  id: string;
  keyId: string;
  name?: string;
}

/**
 * The approval payload an approver signs. `actor` is the receipt actor's id and
 * service/action/resource/paramsFingerprint must equal the receipt's values.
 */
export interface ApprovalPayload {
  version: typeof APPROVAL_VERSION;
  approvalId: string;
  approver: ApproverInfo;
  actor: string;
  service: string;
  action: string;
  resource: string;
  paramsFingerprint: string;
  approvedAt: string;
  expiresAt: string;
  note?: string;
}
/** Countersigned approval embedded in a receipt: payload plus the approver's signature. */
export interface ApprovalAttestation {
  payload: ApprovalPayload;
  signature: Signature;
}

/** The signed part of a receipt; receiptDigest(body) hashes its canonical JSON. */
export interface ReceiptBody {
  version: typeof RECEIPT_VERSION;
  id: string;
  issuedAt: string;
  issuer: IssuerInfo;
  actor: Actor;
  action: ActionInfo;
  decision: DecisionInfo;
  outcome: OutcomeInfo;
  approval?: ApprovalAttestation;
  chain?: ChainLink;
  /** SHA-256 hex of the host's last audit event or audit chain root, when one exists. */
  auditAnchor?: string;
  display?: DisplayInfo;
}
/** A portable receipt: signed body plus the issuer's ES256 signature over its digest. */
export interface Receipt {
  body: ReceiptBody;
  signature: Signature;
}

/** Closed error vocabulary for verification (SPEC.md §6.3). */
export type VerificationErrorCode =
  | 'invalid-receipt' | 'unsupported-version' | 'invalid-body' | 'invalid-signature' | 'invalid-options'
  | 'issuer-key-invalid' | 'signature-invalid' | 'issuer-key-id-mismatch' | 'outcome-time-order' | 'params-mismatch'
  | 'approval-missing' | 'approval-malformed' | 'approval-signature-invalid' | 'approver-key-missing'
  | 'approver-key-invalid' | 'approver-key-id-mismatch' | 'approval-actor-mismatch' | 'approval-service-mismatch'
  | 'approval-action-mismatch' | 'approval-resource-mismatch' | 'approval-params-mismatch' | 'approval-window-invalid'
  | 'approval-expired' | 'approval-expired-at-execution' | 'approval-after-execution'
  | 'invalid-chain' | 'chain-start-invalid' | 'chain-start-unanchored' | 'chain-missing' | 'chain-seq-mismatch'
  | 'chain-id-mismatch' | 'chain-prev-mismatch' | 'internal-error';

export interface VerificationIssue {
  code: VerificationErrorCode;
  message: string;
  /** Dotted path, e.g. `outcome.startedAt` or `approval.payload.approvedAt`. */
  path?: string;
}

/**
 * Per-check outcome of verifyReceipt. `params` / `issuerKeyId` are present whenever
 * the corresponding option was supplied. `approval` is true when an embedded
 * approval verified, or when there is none and none is required. Checks that could
 * not be reached after a failure stay false; rely on `ok` and `errors`.
 */
export interface ReceiptChecks {
  structure: boolean;
  digest: boolean;
  signature: boolean;
  timestamps: boolean;
  approval: boolean;
  approvalPresent: boolean;
  params?: boolean;
  issuerKeyId?: boolean;
}

export interface VerifyReceiptResult {
  ok: boolean;
  /** Lowercase hex SHA-256 of the canonical body, when computable. */
  digest?: string;
  checks: ReceiptChecks;
  errors: VerificationIssue[];
}

export interface VerifyReceiptOptions {
  /** Pinned issuer public key. Trust comes from this key, never from issuer.keyId. */
  issuerPublicKeyJwk: PublicKeyJwk;
  /** Pinned approver public key; required whenever the receipt embeds an approval. */
  approverPublicKeyJwk?: PublicKeyJwk;
  /** Evaluation time for approval freshness (`now < expiresAt`). Defaults to the current clock. */
  now?: TimeInput;
  /** When true, a receipt without an embedded approval is rejected. Defaults to false. */
  requireApproval?: boolean;
  /** If supplied, receipt.body.issuer.keyId must equal it. */
  expectedIssuerKeyId?: string;
  /** If supplied and an approval is present, approval.payload.approver.keyId must equal it. */
  expectedApproverKeyId?: string;
  /** If the property is present, its canonical fingerprint must equal action.paramsFingerprint. */
  expectedParams?: unknown;
}

export interface ApprovalChecks {
  structure: boolean;
  signature: boolean;
  /** approvedAt < expiresAt. */
  timestamps: boolean;
  /** now < expiresAt at the evaluation time. */
  expiry: boolean;
  approverKeyId?: boolean;
}
export interface VerifyApprovalOptions {
  /** Pinned approver public key. Missing or invalid keys fail closed. */
  approverPublicKeyJwk?: PublicKeyJwk;
  /** Evaluation time for freshness. Defaults to the current clock. */
  now?: TimeInput;
  /** If supplied, approval.payload.approver.keyId must equal it. */
  expectedApproverKeyId?: string;
}
export interface VerifyApprovalResult {
  ok: boolean;
  digest?: string;
  checks: ApprovalChecks;
  errors: VerificationIssue[];
}

export interface VerifyReceiptChainOptions extends Omit<VerifyReceiptOptions, 'expectedParams'> {
  /** Expected seq of the first receipt in the slice. Defaults to 1. */
  start?: number;
  /** Digest of the receipt immediately before the first one; required when start > 1. */
  prevDigest?: string | null;
}
export interface ReceiptChainIssue extends VerificationIssue {
  /** Index into the receipts array; -1 marks a chain-level option/structure error. */
  index: number;
  /** Chain seq carried by the failing receipt, when readable. */
  seq?: number;
}
export interface VerifyReceiptChainResult {
  ok: boolean;
  /** Receipts fully verified before any failure (or all of them on success). */
  checked: number;
  errors: ReceiptChainIssue[];
}
