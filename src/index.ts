/**
 * omni-receipt — Agent Action Receipts (v0.2, proposed primitive; format version 1).
 *
 * A receipt is a portable, offline-verifiable, dual-signed JSON record of what an
 * AI agent was authorised to do and what it did. Zero runtime dependencies;
 * WebCrypto ECDSA P-256 (ES256) and SHA-256; runs on Node >= 22.18 / 24, in
 * browsers and in edge workers. The CLI (`omni-receipt`) is the only Node-only
 * entry point and is not exported from this browser-safe module graph.
 */
export * from './types.ts';

export {
  SHA256_HEX_PATTERN,
  canonicalJson,
  fingerprint,
  isSha256Hex,
  paramsFingerprint,
  sha256Bytes,
  sha256Hex,
  toHex,
  utf8Bytes,
} from './hash.ts';

export { generateKeyPair, keyIdFromPublicKeyJwk, signMessage, verifyMessage } from './keys.ts';
export type { KeyPair, VerifyMessageResult } from './keys.ts';

export {
  APPROVAL_SIGNATURE_PREFIX,
  DEFAULT_APPROVAL_TTL_MS,
  approvalDigest,
  approvalSigningMessage,
  createApprovalPayload,
  issueApprovalAttestation,
  signApproval,
  verifyApproval,
} from './approval.ts';
export type { CreateApprovalPayloadInput, IssueApprovalInput } from './approval.ts';

export {
  RECEIPT_SIGNATURE_PREFIX,
  issueReceipt,
  nextChainLink,
  receiptBodyDigest,
  receiptDigest,
  receiptSigningMessage,
  verifyReceipt,
  verifyReceiptChain,
} from './receipt.ts';
export type { IssueReceiptInput, OutcomeInput } from './receipt.ts';

export * from './bundle.ts';

export {
  CHECKPOINT_SIGNATURE_PREFIX,
  CHECKPOINT_VERSION,
  checkpointDigest,
  checkpointSigningMessage,
  createChainCheckpoint,
  validateChainCheckpoint,
  verifyChainAgainstCheckpoint,
  verifyChainCheckpoint,
} from './checkpoint.ts';
export type {
  ChainCheckpoint,
  CheckpointBody,
  CheckpointChecks,
  CheckpointErrorCode,
  CheckpointIssue,
  CheckpointSigner,
  CreateChainCheckpointInput,
  VerifyChainAgainstCheckpointOptions,
  VerifyChainAgainstCheckpointResult,
  VerifyCheckpointOptions,
  VerifyCheckpointResult,
} from './checkpoint.ts';

export {
  ROTATION_SIGNATURE_PREFIX,
  ROTATION_VERSION,
  createKeyRotation,
  resolveRotatedKey,
  rotationDigest,
  rotationSigningMessage,
  validateKeyRotation,
  verifyKeyRotation,
  verifyKeyRotationChain,
} from './rotation.ts';
export type {
  CreateKeyRotationInput,
  KeyRotationBody,
  KeyRotationStatement,
  ResolveRotatedKeyInput,
  ResolveRotatedKeyResult,
  ResolvedKeyState,
  RotationChecks,
  RotationErrorCode,
  RotationIssue,
  RotationKeyRef,
  ValidateKeyRotationResult,
  VerifyKeyRotationOptions,
  VerifyKeyRotationResult,
} from './rotation.ts';

export {
  REVOCATION_SIGNATURE_PREFIX,
  REVOCATION_VERSION,
  checkRevocation,
  createRevocationList,
  isRevoked,
  revocationListDigest,
  revocationSigningMessage,
  validateRevocationList,
  verifyRevocationList,
} from './revocation.ts';
export type {
  CheckRevocationResult,
  CreateRevocationListInput,
  RevocationEntry,
  RevocationEntryKind,
  RevocationErrorCode,
  RevocationIssue,
  RevocationIssuer,
  RevocationList,
  RevocationListBody,
  RevocationListChecks,
  RevocationMatch,
  RevocationSubject,
  VerifyRevocationListOptions,
  VerifyRevocationListResult,
} from './revocation.ts';

export {
  DEFAULT_REPLAY_KEY_PREFIX,
  checkFreshness,
  createReplayGuard,
  isFresh,
  receiptReplayKeys,
} from './replay.ts';
export type {
  FreshnessBasis,
  FreshnessErrorCode,
  FreshnessIssue,
  FreshnessOptions,
  FreshnessResult,
  ReplayCheck,
  ReplayErrorCode,
  ReplayGuard,
  ReplayGuardOptions,
  ReplayIssue,
  ReplayStore,
} from './replay.ts';

export {
  OMNI_BRIDGE_APPROVAL_TTL_MS,
  OMNI_TASK_SCHEMA,
  bundleFromOmniTaskExport,
  receiptsFromOmniTaskExport,
  validateOmniTaskExport,
} from './omni-task.ts';
export type {
  OmniBridgeErrorCode,
  OmniBridgeIssue,
  OmniBridgeSkippedStep,
  OmniTaskBridgeOptions,
  OmniTaskBridgeResult,
  OmniTaskBridgeSummary,
} from './omni-task.ts';

export {
  MERKLE_EMPTY_ROOT,
  chainMerkleRoot,
  merkleConsistencyProof,
  merkleHexToBytes,
  merkleInclusionProof,
  merkleLeafBytes,
  merkleRoot,
  receiptMerkleLeaves,
  verifyMerkleConsistency,
  verifyMerkleInclusion,
} from './merkle.ts';
export type { MerkleConsistencyProof, MerkleInclusionProof, MerkleLeaf } from './merkle.ts';

export {
  WITNESS_SIGNATURE_PREFIX,
  WITNESS_VERSION,
  createWitnessStatement,
  findWitnessEquivocations,
  validateWitnessStatement,
  verifyWitnessConsistency,
  verifyWitnessQuorum,
  verifyWitnessStatement,
  witnessDigest,
  witnessSigningMessage,
} from './witness.ts';
export type {
  CreateWitnessStatementInput,
  VerifyWitnessOptions,
  VerifyWitnessResult,
  WitnessChecks,
  WitnessConsistencyResult,
  WitnessEquivocation,
  WitnessErrorCode,
  WitnessInfo,
  WitnessIssue,
  WitnessQuorumChecks,
  WitnessQuorumOptions,
  WitnessQuorumResult,
  WitnessStatement,
  WitnessStatementBody,
} from './witness.ts';

export {
  APPROVAL_QUORUM_VERSION,
  createApprovalQuorum,
  validateApprovalQuorum,
  verifyApprovalQuorum,
  verifyReceiptWithApprovalQuorum,
} from './approval-quorum.ts';
export type {
  ApprovalQuorum,
  ApprovalQuorumChecks,
  ApprovalQuorumErrorCode,
  ApprovalQuorumIssue,
  ApprovalQuorumPayload,
  CreateApprovalQuorumInput,
  CreateApprovalQuorumSigner,
  ValidateApprovalQuorumResult,
  VerifyApprovalQuorumOptions,
  VerifyApprovalQuorumResult,
  VerifyReceiptWithApprovalQuorumOptions,
  VerifyReceiptWithApprovalQuorumResult,
  VerifyReceiptWithQuorumChecks,
  VerifyReceiptWithQuorumIssue,
} from './approval-quorum.ts';

export {
  TIMESTAMP_HASH_ALGORITHM_OID,
  TIMESTAMP_VERSION,
  base64Decode,
  base64Encode,
  createReceiptTimestampRequest,
  createTimestampEvidence,
  createTimestampRequest,
  isTimestampPublicKeyJwk,
  parseTimestampToken,
  timestampImprint,
  verifyReceiptTimestamp,
  verifyTimestampToken,
} from './timestamp.ts';
export type {
  CreateTimestampRequestInput,
  ParsedTimestampToken,
  TimestampChecks,
  TimestampErrorCode,
  TimestampEvidence,
  TimestampIssue,
  TimestampPublicKeyJwk,
  TimestampRequestResult,
  TimestampSignatureAlgorithm,
  VerifyReceiptTimestampOptions,
  VerifyReceiptTimestampResult,
  VerifyTimestampTokenChecks,
  VerifyTimestampTokenOptions,
  VerifyTimestampTokenResult,
} from './timestamp.ts';

export {
  EVIDENCE_ERROR_CODES,
  EVIDENCE_VERSION,
  EVIDENCE_VERSIONS,
  SUPPLY_ATTESTATION_KIND,
  SUPPLY_ATTESTATION_SIGNATURE_ALG,
  SUPPLY_ATTESTATION_SIGNATURE_PREFIX,
  computeEvidenceId,
  verifyEvidencePack,
} from './evidence-chain.ts';
export type {
  Ed25519PublicKeyJwk,
  EvidenceAssurance,
  EvidenceChecks,
  EvidenceErrorCode,
  EvidenceIdInput,
  EvidenceIssue,
  EvidencePackV2Checks,
  EvidenceVersion,
  VerifyEvidencePackOptions,
  VerifyEvidencePackResult,
} from './evidence-chain.ts';

export {
  GUARD_ANCHOR_SIGNATURE_PREFIX,
  GUARD_ANCHOR_VERSION,
  createGuardAuditAnchor,
  guardAnchorDigest,
  guardAnchorSigningMessage,
  validateGuardAuditAnchor,
  verifyGuardAuditAnchor,
} from './guard-anchor.ts';
export type {
  CreateGuardAuditAnchorInput,
  GuardAnchorChecks,
  GuardAnchorErrorCode,
  GuardAnchorIssue,
  GuardAnchorSigner,
  GuardAuditAnchor,
  GuardAuditAnchorBody,
  VerifyGuardAuditAnchorOptions,
  VerifyGuardAuditAnchorResult,
} from './guard-anchor.ts';

export {
  EVIDENCE_WITNESS_KIND,
  EVIDENCE_WITNESS_SIGNATURE_PREFIX,
  EVIDENCE_WITNESS_VERSION,
  createEvidenceWitnessStatement,
  evidenceWitnessDigest,
  evidenceWitnessSigningMessage,
  isEvidenceWitnessKeyMap,
  validateEvidenceWitnessStatement,
  verifyEvidenceWitnessQuorum,
  verifyEvidenceWitnessStatement,
} from './evidence-witness.ts';
export type {
  CreateEvidenceWitnessStatementInput,
  EvidenceWitnessChecks,
  EvidenceWitnessErrorCode,
  EvidenceWitnessInfo,
  EvidenceWitnessIssue,
  EvidenceWitnessKeyMap,
  EvidenceWitnessQuorumChecks,
  EvidenceWitnessQuorumResult,
  EvidenceWitnessStatement,
  EvidenceWitnessStatementBody,
  VerifyEvidenceWitnessOptions,
  VerifyEvidenceWitnessQuorumOptions,
  VerifyEvidenceWitnessResult,
} from './evidence-witness.ts';

export {
  GUARD_AUDIT_ERROR_CODES,
  GUARD_AUDIT_EVENT_KEYS,
  GUARD_GENESIS_HASH,
  guardEventHash,
  verifyGuardAuditChain,
} from './guard-audit.ts';
export type {
  GuardAuditChainIssue,
  GuardAuditChainOptions,
  GuardAuditErrorCode,
  GuardAuditEvent,
  GuardAuditFailureReason,
  VerifyGuardAuditChainResult,
} from './guard-audit.ts';

export {
  CONFORMANCE_LEVELS,
  referenceCheckpointConformanceImplementation,
  referenceConformanceImplementation,
  runAllConformanceSuites,
  runCheckpointConformanceVectors,
  runConformanceVectors,
} from './conformance.ts';
export type {
  AllConformanceOptions,
  AllConformanceReport,
  CheckpointConformanceImplementation,
  CheckpointConformanceVectors,
  ConformanceCase,
  ConformanceCaseKind,
  ConformanceCaseReport,
  ConformanceExpect,
  ConformanceImplementation,
  ConformanceKeyEntry,
  ConformanceLevel,
  ConformanceLevelReport,
  ConformanceManifest,
  ConformanceReport,
  ConformanceSuiteName,
  ConformanceSuiteResult,
  ConformanceSuiteSelection,
  ConformanceVectors,
  RunCheckpointConformanceOptions,
  RunConformanceOptions,
} from './conformance.ts';
