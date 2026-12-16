/**
 * omni-receipt — Agent Action Receipts (v0.1, proposed primitive).
 *
 * A receipt is a portable, offline-verifiable, dual-signed JSON record of what an
 * AI agent was authorised to do and what it did. Zero runtime dependencies;
 * WebCrypto ECDSA P-256 (ES256) and SHA-256; runs on Node >= 22.18 / 24, in
 * browsers and in edge workers.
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
  receiptDigest,
  receiptSigningMessage,
  verifyReceipt,
  verifyReceiptChain,
} from './receipt.ts';
export type { IssueReceiptInput, OutcomeInput } from './receipt.ts';
