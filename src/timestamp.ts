/**
 * RFC 3161 timestamp anchoring: real DER TimeStampReq creation, minimal
 * DER/CMS SignedData parsing and signature verification over WebCrypto, and
 * the timestamp evidence artefact (timestampVersion 1) that binds a receipt
 * digest to a TimeStampToken.
 *
 * Evidence shape (timestampVersion 1):
 *
 *   {
 *     timestampVersion: 1,
 *     receiptDigest,   // 64-hex receiptDigest(receipt) = SHA-256(canonicalJson(body))
 *     token            // standard base64 of the DER TimeStampToken (CMS ContentInfo)
 *   }
 *
 * EXACT BINDING (SPEC §25): the TSTInfo.messageImprint.hashedMessage of the
 * token MUST equal SHA-256(UTF-8(receiptDigest)), i.e. the SHA-256 of the
 * 64-character lowercase hexadecimal receipt digest string. The hash algorithm
 * in messageImprint is SHA-256 (OID 2.16.840.1.101.3.4.2.1). The token's
 * signedAttrs.messageDigest must equal SHA-256(eContent) where eContent is the
 * DER TSTInfo, and signedAttrs.contentType must be id-ct-TSTInfo.
 *
 * What a verified timestamp evidence proves, and what it does NOT:
 * - With a pinned TSA public key it proves that the holder of that key signed
 *   a TimeStampToken whose TSTInfo carries the given message imprint (binding
 *   the receipt digest) and a genTime. Trust comes from the pinned TSA key you
 *   supply, never from any TSA name or policy OID inside the token.
 * - NO X.509 certificate, chain, validity, name or CRL/OCSP validation is
 *   performed. The token is checked as raw CMS SignedData with its own
 *   signature; certificates embedded in a token (if any) are ignored, and no
 *   certificate is required. A real TSA key pin would normally be established
 *   out of band (e.g. from a trusted TSA certificate you validated yourself).
 * - NO public TSA was contacted by this package or its tests. The committed
 *   fixture was produced by the TEST-ONLY local TSA in `tools/local-tsa.ts`
 *   with a committed test-only key. It is not a qualified/trusted timestamp
 *   and does not demonstrate interoperability with any production TSA.
 * - genTime is the TSA's signed assertion, not an independently observed
 *   time. Freshness (`now`, `maxAgeMs`) and "not in the future" checks bound
 *   how old/new the assertion may be; a TSA key holder can assert any time
 *   (and a TSA that backdates is not detectable from the token alone).
 * - The signedData version 3, one SignerInfo with SHA-256 or RSA PKCS#1 v1.5
 *   SHA-256 / ECDSA P-256 SHA-256 are supported. Other algorithms (e.g. SHA-1,
 *   RSA-PSS) are rejected as unsupported rather than accepted unverified.
 * - Malformed DER never throws from the verify APIs: issues are returned.
 *
 * Browser-safe: WebCrypto (`globalThis.crypto.subtle`) and local DER helpers;
 * no node:* imports, no Buffer. Zero runtime dependencies.
 */
import {
  DerError, derBoolean, derChildren, derContentBytes, derGeneralizedTimeValue,
  derIntegerFromBigInt, derIntegerFromNumber, derIntegerSmall, derIntegerUnsignedBytes, derNodeBytes, derNull,
  derOctetBytes, derOctetString, derOid, derOidValue, derRead, derSequence, derTlv,
} from './der.ts';
import type { DerNode } from './der.ts';
import { isSha256Hex, sha256Bytes, sha256Hex, toHex } from './hash.ts';
import { receiptDigest } from './receipt.ts';
import { resolveNow } from './time.ts';
import type { Receipt, ReceiptBody, TimeInput } from './types.ts';

export const TIMESTAMP_VERSION = 1 as const;
/** OID of the receipt-TSTInfo message imprint hash algorithm: SHA-256. */
export const TIMESTAMP_HASH_ALGORITHM_OID = '2.16.840.1.101.3.4.2.1';
/** Hard upper bound on a DER timestamp token accepted by the parser/verifiers (1 MiB). */
export const MAX_TIMESTAMP_TOKEN_BYTES = 1024 * 1024;

const OID_SHA256 = '2.16.840.1.101.3.4.2.1';
const OID_SIGNED_DATA = '1.2.840.113549.1.7.2';
const OID_TST_INFO = '1.2.840.113549.1.9.16.1.4';
const OID_ATTR_CONTENT_TYPE = '1.2.840.113549.1.9.3';
const OID_ATTR_MESSAGE_DIGEST = '1.2.840.113549.1.9.4';
const OID_ECDSA_WITH_SHA256 = '1.2.840.10045.4.3.2';
const OID_RSA_SHA256 = '1.2.840.113549.1.1.11';

export type TimestampSignatureAlgorithm = 'ecdsa-with-SHA256' | 'sha256WithRSAEncryption';

/** Public key accepted as a pinned TSA key: P-256 EC (ES256) or RSA (RSASSA-PKCS1-v1_5 SHA-256). */
export type TimestampPublicKeyJwk =
  | { kty: 'EC'; crv: 'P-256'; x: string; y: string; [member: string]: unknown }
  | { kty: 'RSA'; n: string; e: string; [member: string]: unknown };

export type TimestampErrorCode =
  | 'invalid-timestamp-evidence'
  | 'timestamp-unsupported-version'
  | 'timestamp-malformed'
  | 'timestamp-invalid-options'
  | 'timestamp-key-missing'
  | 'timestamp-key-invalid'
  | 'timestamp-receipt-invalid'
  | 'timestamp-receipt-digest-mismatch'
  | 'timestamp-token-malformed'
  | 'timestamp-unsupported-algorithm'
  | 'timestamp-content-type-invalid'
  | 'timestamp-tstinfo-invalid'
  | 'timestamp-signed-attributes-invalid'
  | 'timestamp-imprint-mismatch'
  | 'timestamp-signature-invalid'
  | 'timestamp-gen-time-in-future'
  | 'timestamp-too-old'
  | 'timestamp-internal-error';

export interface TimestampIssue {
  code: TimestampErrorCode;
  message: string;
  path?: string;
}

/** Parsed TSTInfo / token metadata (public view). */
export interface ParsedTimestampToken {
  /** TSTInfo version (must be 1). */
  version: 1;
  /** TSA policy OID from TSTInfo.policy. */
  policy: string;
  /** Hash algorithm OID of messageImprint (SHA-256). */
  hashAlgorithmOid: string;
  /** TSTInfo.messageImprint.hashedMessage as 64-char lowercase hex. */
  hashedMessage: string;
  /** TSTInfo.serialNumber as minimal lowercase hex (no leading zero bytes). */
  serialNumber: string;
  /** TSTInfo.genTime parsed to a canonical UTC timestamp (millisecond precision). */
  genTime: string;
  /** Raw GeneralizedTime text from the token. */
  genTimeRaw: string;
  /** Signature algorithm OID from SignerInfo.signatureAlgorithm. */
  signatureAlgorithmOid: string;
  /** Friendly signature algorithm name. */
  signatureAlgorithm: TimestampSignatureAlgorithm;
  /** True when SignerInfo.signedAttrs was present (required by RFC 3161; supported when absent too). */
  signedAttributesPresent: boolean;
  /** signedAttrs messageDigest (hex); equals SHA-256(eContent). Present when signedAttrs are present. */
  messageDigest?: string;
  /** signedAttrs contentType OID; id-ct-TSTInfo when signedAttrs are present. */
  contentTypeOid?: string;
  /** SHA-256 hex of the DER TSTInfo (eContent octets). */
  eContentSha256: string;
}

interface ParsedTokenDetail {
  parsed: ParsedTimestampToken;
  signatureBytes: Uint8Array;
  /** Bytes the signature is computed over: DER SET OF signedAttrs (tag 0x31) or eContent when absent. */
  signedBytes: Uint8Array;
}

class TokenProblem extends Error {
  readonly code: TimestampErrorCode;
  readonly path: string | undefined;
  constructor(code: TimestampErrorCode, message: string, path?: string) {
    super(message);
    this.name = 'TokenProblem';
    this.code = code;
    this.path = path;
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0;
const hasOwn = (v: object, key: string): boolean => Object.prototype.hasOwnProperty.call(v, key);

/**
 * Keys accepted by each options object. Unknown option names are rejected
 * (`timestamp-invalid-options`) so a typo such as `maxAge` instead of
 * `maxAgeMs` cannot silently disable a freshness check.
 */
const VERIFY_TIMESTAMP_TOKEN_OPTION_KEYS = ['tsaPublicKeyJwk', 'expectedHashedMessage'] as const;
const VERIFY_RECEIPT_TIMESTAMP_OPTION_KEYS = ['tsaPublicKeyJwk', 'now', 'maxAgeMs'] as const;

// ---------------------------------------------------------------------------
// Standard base64 (strict)
// ---------------------------------------------------------------------------
const B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_DECODE = new Int16Array(128).fill(-1);
for (let i = 0; i < B64_ALPHABET.length; i += 1) B64_DECODE[B64_ALPHABET.charCodeAt(i)] = i;

/** Standard base64 with padding (RFC 4648 §4). */
export function base64Encode(bytes: Uint8Array): string {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('base64Encode: expected a Uint8Array');
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i] as number;
    const has1 = i + 1 < bytes.length;
    const has2 = i + 2 < bytes.length;
    const b1 = has1 ? (bytes[i + 1] as number) : 0;
    const b2 = has2 ? (bytes[i + 2] as number) : 0;
    out += B64_ALPHABET[b0 >> 2];
    out += B64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
    out += has1 ? B64_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)] : '=';
    out += has2 ? B64_ALPHABET[b2 & 0x3f] : '=';
  }
  return out;
}

/** Strict standard base64 decode: canonical padding, zero trailing bits, no whitespace. Returns null on malformed input. */
export function base64Decode(text: string): Uint8Array | null {
  if (typeof text !== 'string' || text.length % 4 !== 0) return null;
  if (text.length === 0) return new Uint8Array(0);
  const padding = text.endsWith('==') ? 2 : text.endsWith('=') ? 1 : 0;
  const body = padding === 0 ? text : text.slice(0, -padding);
  if (body.includes('=')) return null;
  const out = new Uint8Array((text.length / 4) * 3 - padding);
  let buffer = 0;
  let bits = 0;
  let offset = 0;
  for (let i = 0; i < body.length; i += 1) {
    const code = body.charCodeAt(i);
    const value = code < 128 ? B64_DECODE[code] : undefined;
    if (value === undefined || value < 0) return null;
    buffer = ((buffer << 6) | value) & 0xffffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[offset] = (buffer >> bits) & 0xff;
      offset += 1;
    }
  }
  if (bits > 0 && (buffer & ((1 << bits) - 1)) !== 0) return null;
  return out;
}

// ---------------------------------------------------------------------------
// Receipt digest → message imprint binding
// ---------------------------------------------------------------------------

/**
 * The message imprint bound to a receipt digest: SHA-256 of the UTF-8 bytes of
 * the 64-char lowercase hex receiptDigest string, as 64-char lowercase hex.
 * Throws TypeError unless receiptDigest is 64-hex.
 */
export function timestampImprint(receiptDigestValue: string): string {
  if (!isSha256Hex(receiptDigestValue)) {
    throw new TypeError('timestampImprint: receiptDigest must be 64 lowercase hex characters');
  }
  return sha256Hex(receiptDigestValue);
}

// ---------------------------------------------------------------------------
// TimeStampReq creation (RFC 3161)
// ---------------------------------------------------------------------------
export interface CreateTimestampRequestInput {
  /** SHA-256 digest to be timestamped: 64-char lowercase hex, or its 32 raw bytes. */
  digest: string | Uint8Array;
  /** Optional nonce (non-negative integer) echoed by the TSA in TSTInfo. */
  nonce?: string | number | bigint;
  /** Request that the TSA include its certificate (certReq TRUE). Defaults to false (omitted). */
  certReq?: boolean;
}

export interface TimestampRequestResult {
  requestVersion: 1;
  hashAlgorithm: 'sha256';
  hashAlgorithmOid: string;
  /** 64-char lowercase hex of the digest being timestamped. */
  hashedMessage: string;
  nonce?: string;
  /** DER TimeStampReq. */
  der: Uint8Array;
  /** Standard base64 of `der`. */
  base64: string;
}

function normalizeNonce(value: unknown, label: string): bigint | undefined {
  if (value === undefined) return undefined;
  if (typeof value === 'bigint') {
    if (value < 0n) throw new RangeError(`${label}: nonce must be non-negative`);
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) throw new RangeError(`${label}: nonce must be a non-negative safe integer`);
    return BigInt(value);
  }
  if (typeof value === 'string') {
    if (!/^\d+$/.test(value)) throw new TypeError(`${label}: nonce string must be decimal digits`);
    return BigInt(value);
  }
  throw new TypeError(`${label}: nonce must be a decimal string, non-negative safe integer or bigint`);
}

function normalizeDigestBytes(digest: string | Uint8Array, label: string): Uint8Array {
  if (digest instanceof Uint8Array) {
    if (digest.length !== 32) throw new RangeError(`${label}: digest must be exactly 32 bytes (SHA-256)`);
    return digest;
  }
  if (typeof digest === 'string' && isSha256Hex(digest)) {
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) out[i] = parseInt(digest.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  throw new TypeError(`${label}: digest must be 64 lowercase hex characters or 32 bytes`);
}

function messageImprintDer(digest: Uint8Array): Uint8Array {
  return derSequence([
    derSequence([derOid(OID_SHA256), derNull()]),
    derOctetString(digest),
  ]);
}

/** Build a real DER-encoded RFC 3161 TimeStampReq for a SHA-256 message digest. */
export function createTimestampRequest(input: CreateTimestampRequestInput): TimestampRequestResult {
  if (!isRecord(input)) throw new TypeError('createTimestampRequest: input is required');
  const digest = normalizeDigestBytes(input.digest, 'createTimestampRequest');
  const nonce = normalizeNonce(input.nonce, 'createTimestampRequest');
  if (input.certReq !== undefined && typeof input.certReq !== 'boolean') {
    throw new TypeError('createTimestampRequest: certReq must be a boolean');
  }
  const parts: Uint8Array[] = [derIntegerFromNumber(1), messageImprintDer(digest)];
  if (nonce !== undefined) parts.push(derIntegerFromBigInt(nonce));
  if (input.certReq === true) parts.push(derBoolean(true));
  const der = derSequence(parts);
  return {
    requestVersion: 1,
    hashAlgorithm: 'sha256',
    hashAlgorithmOid: OID_SHA256,
    hashedMessage: toHex(digest),
    ...(nonce !== undefined ? { nonce: nonce.toString() } : {}),
    der,
    base64: base64Encode(der),
  };
}

/**
 * Build a TimeStampReq for a receipt: the digest sent to the TSA is the
 * receipt's message imprint, `timestampImprint(receiptDigest(receipt))`.
 */
export function createReceiptTimestampRequest(
  receipt: Receipt | ReceiptBody,
  options: { nonce?: string | number | bigint; certReq?: boolean } = {},
): TimestampRequestResult & { receiptDigest: string; imprint: string } {
  let digestValue: string;
  try {
    digestValue = receiptDigest(receipt);
  } catch {
    throw new TypeError('createReceiptTimestampRequest: receipt must be canonicalizable receipt or receipt-body JSON');
  }
  const imprint = timestampImprint(digestValue);
  return {
    ...createTimestampRequest({ digest: imprint, ...(options.nonce !== undefined ? { nonce: options.nonce } : {}), ...(options.certReq !== undefined ? { certReq: options.certReq } : {}) }),
    receiptDigest: digestValue,
    imprint,
  };
}

// ---------------------------------------------------------------------------
// TimeStampToken parsing (minimal DER / CMS SignedData)
// ---------------------------------------------------------------------------
function asProblem(error: unknown): never {
  if (error instanceof TokenProblem) throw error;
  if (error instanceof DerError) throw new TokenProblem('timestamp-token-malformed', `malformed DER: ${error.message}`);
  throw error;
}

function bytesCompare(a: Uint8Array, b: Uint8Array): number {
  const length = Math.min(a.length, b.length);
  for (let i = 0; i < length; i += 1) {
    const av = a[i] as number;
    const bv = b[i] as number;
    if (av !== bv) return av < bv ? -1 : 1;
  }
  return a.length - b.length;
}

function parseTokenOrThrow(tokenDer: Uint8Array): ParsedTokenDetail {
  const p = (code: TimestampErrorCode, message: string, path?: string): never => {
    throw new TokenProblem(code, message, path);
  };
  if (!(tokenDer instanceof Uint8Array) || tokenDer.length === 0) {
    p('timestamp-token-malformed', 'timestamp token must be a non-empty Uint8Array of DER bytes');
  }
  if (tokenDer.length > MAX_TIMESTAMP_TOKEN_BYTES) {
    p('timestamp-token-malformed', `timestamp token is too large (${tokenDer.length} bytes; maximum ${MAX_TIMESTAMP_TOKEN_BYTES})`);
  }
  try {
    // --- ContentInfo ---
    const top = derRead(tokenDer, 0, tokenDer.length);
    if (top.tag !== 0x30) p('timestamp-token-malformed', 'ContentInfo must be a SEQUENCE');
    if (top.end !== tokenDer.length) p('timestamp-token-malformed', 'trailing bytes after ContentInfo');
    const contentInfo = derChildren(tokenDer, top);
    if (contentInfo.length !== 2) p('timestamp-token-malformed', 'ContentInfo must have exactly contentType and content');
    const contentType = derOidValue(tokenDer, contentInfo[0] as DerNode);
    if (contentType !== OID_SIGNED_DATA) {
      p('timestamp-content-type-invalid', `ContentInfo.contentType must be id-signedData (${OID_SIGNED_DATA}), got ${contentType}`);
    }
    const contentWrapper = contentInfo[1] as DerNode;
    if (contentWrapper.tag !== 0xa0) p('timestamp-token-malformed', 'ContentInfo.content must be [0] EXPLICIT');
    const contentChildren = derChildren(tokenDer, contentWrapper);
    if (contentChildren.length !== 1) p('timestamp-token-malformed', 'ContentInfo.content must wrap exactly one SignedData');
    // --- SignedData ---
    const signedDataNode = contentChildren[0] as DerNode;
    if (signedDataNode.tag !== 0x30) p('timestamp-token-malformed', 'SignedData must be a SEQUENCE');
    const sd = derChildren(tokenDer, signedDataNode);
    if (sd.length < 4) p('timestamp-token-malformed', 'SignedData is missing required fields');
    const sdVersion = derIntegerSmall(tokenDer, sd[0] as DerNode);
    if (sdVersion !== 3) p('timestamp-token-malformed', 'SignedData.version must be 3 for a timestamp token (eContentType is not id-data)', 'signedData.version');
    const digestAlgorithmsNode = sd[1] as DerNode;
    if (digestAlgorithmsNode.tag !== 0x31) p('timestamp-token-malformed', 'SignedData.digestAlgorithms must be a SET');
    const digestAlgorithms = derChildren(tokenDer, digestAlgorithmsNode);
    if (digestAlgorithms.length === 0) p('timestamp-token-malformed', 'SignedData.digestAlgorithms must not be empty');
    const digestOids: string[] = [];
    for (const alg of digestAlgorithms) {
      if (alg.tag !== 0x30) p('timestamp-token-malformed', 'digestAlgorithms entries must be AlgorithmIdentifiers');
      const algParts = derChildren(tokenDer, alg);
      if (algParts.length < 1 || algParts.length > 2) p('timestamp-token-malformed', 'malformed AlgorithmIdentifier in digestAlgorithms');
      const oid = derOidValue(tokenDer, algParts[0] as DerNode);
      if (algParts[1] !== undefined && algParts[1].tag !== 0x05) p('timestamp-token-malformed', 'AlgorithmIdentifier parameters must be absent or NULL');
      digestOids.push(oid);
    }
    const encapNode = sd[2] as DerNode;
    if (encapNode.tag !== 0x30) p('timestamp-token-malformed', 'EncapsulatedContentInfo must be a SEQUENCE');
    const encap = derChildren(tokenDer, encapNode);
    if (encap.length !== 2) p('timestamp-token-malformed', 'EncapsulatedContentInfo must have eContentType and eContent');
    const eContentType = derOidValue(tokenDer, encap[0] as DerNode);
    if (eContentType !== OID_TST_INFO) {
      p('timestamp-content-type-invalid', `EncapsulatedContentInfo.eContentType must be id-ct-TSTInfo (${OID_TST_INFO}), got ${eContentType}`);
    }
    const eContentWrapper = encap[1] as DerNode;
    if (eContentWrapper.tag !== 0xa0) p('timestamp-token-malformed', 'EncapsulatedContentInfo.eContent must be [0] EXPLICIT');
    const eContentChildren = derChildren(tokenDer, eContentWrapper);
    if (eContentChildren.length !== 1 || eContentChildren[0]?.tag !== 0x04) {
      p('timestamp-token-malformed', 'eContent must wrap exactly one OCTET STRING');
    }
    const eContent = derContentBytes(tokenDer, eContentChildren[0] as DerNode);
    if (eContent.length === 0) p('timestamp-token-malformed', 'eContent (DER TSTInfo) must not be empty');

    // Optional certificates [0] and crls [1] are tolerated and ignored (no X.509 validation is performed).
    let cursor = 3;
    while (cursor < sd.length && ((sd[cursor] as DerNode).tag === 0xa0 || (sd[cursor] as DerNode).tag === 0xa1)) cursor += 1;
    if (cursor !== sd.length - 1) p('timestamp-token-malformed', 'SignedData must contain signerInfos after the optional certificates/crls');
    const signerInfosNode = sd[cursor] as DerNode;
    if (signerInfosNode.tag !== 0x31) p('timestamp-token-malformed', 'SignedData.signerInfos must be a SET');
    const signerInfos = derChildren(tokenDer, signerInfosNode);
    if (signerInfos.length !== 1) p('timestamp-token-malformed', `exactly one SignerInfo is supported, found ${signerInfos.length}`);

    // --- SignerInfo ---
    const signerInfo = signerInfos[0] as DerNode;
    if (signerInfo.tag !== 0x30) p('timestamp-token-malformed', 'SignerInfo must be a SEQUENCE');
    const si = derChildren(tokenDer, signerInfo);
    if (si.length < 5) p('timestamp-token-malformed', 'SignerInfo is missing required fields');
    const siVersion = derIntegerSmall(tokenDer, si[0] as DerNode);
    if (siVersion !== 1 && siVersion !== 3) p('timestamp-token-malformed', 'SignerInfo.version must be 1 or 3');
    const sidNode = si[1] as DerNode;
    if (sidNode.tag !== 0x30 && sidNode.tag !== 0x80) p('timestamp-token-malformed', 'unsupported SignerIdentifier (expected issuerAndSerialNumber or subjectKeyIdentifier)');
    const signerDigestNode = si[2] as DerNode;
    if (signerDigestNode.tag !== 0x30) p('timestamp-token-malformed', 'SignerInfo.digestAlgorithm must be a SEQUENCE');
    const signerDigestParts = derChildren(tokenDer, signerDigestNode);
    if (signerDigestParts.length < 1 || signerDigestParts.length > 2) p('timestamp-token-malformed', 'malformed SignerInfo.digestAlgorithm');
    const signerDigestOid = derOidValue(tokenDer, signerDigestParts[0] as DerNode);
    if (signerDigestOid !== OID_SHA256) p('timestamp-unsupported-algorithm', `SignerInfo.digestAlgorithm must be SHA-256, got ${signerDigestOid}`);
    if (signerDigestParts[1] !== undefined && signerDigestParts[1].tag !== 0x05) p('timestamp-token-malformed', 'digestAlgorithm parameters must be absent or NULL');
    if (!digestOids.includes(signerDigestOid)) {
      p('timestamp-token-malformed', 'SignedData.digestAlgorithms does not include the SignerInfo digest algorithm');
    }
    let siCursor = 3;
    let signedAttrsNode: DerNode | undefined;
    if ((si[siCursor] as DerNode | undefined)?.tag === 0xa0) {
      signedAttrsNode = si[siCursor] as DerNode;
      siCursor += 1;
    }
    if (si.length < siCursor + 2) p('timestamp-token-malformed', 'SignerInfo is missing signatureAlgorithm or signature');
    const signatureAlgorithmNode = si[siCursor] as DerNode;
    const signatureNode = si[siCursor + 1] as DerNode;
    siCursor += 2;
    if (siCursor < si.length) {
      // Only unsignedAttrs [1] IMPLICIT is allowed as the trailing optional field.
      if (si.length !== siCursor + 1 || (si[siCursor] as DerNode).tag !== 0xa1) {
        p('timestamp-token-malformed', 'unexpected trailing field in SignerInfo');
      }
    }
    if (signatureAlgorithmNode.tag !== 0x30) p('timestamp-token-malformed', 'SignerInfo.signatureAlgorithm must be a SEQUENCE');
    const sigAlgParts = derChildren(tokenDer, signatureAlgorithmNode);
    if (sigAlgParts.length < 1 || sigAlgParts.length > 2) p('timestamp-token-malformed', 'malformed SignerInfo.signatureAlgorithm');
    const signatureAlgorithmOid = derOidValue(tokenDer, sigAlgParts[0] as DerNode);
    let signatureAlgorithm: TimestampSignatureAlgorithm;
    if (signatureAlgorithmOid === OID_ECDSA_WITH_SHA256) {
      if (sigAlgParts[1] !== undefined) p('timestamp-token-malformed', 'ecdsa-with-SHA256 AlgorithmIdentifier must not carry parameters');
      signatureAlgorithm = 'ecdsa-with-SHA256';
    } else if (signatureAlgorithmOid === OID_RSA_SHA256) {
      if (sigAlgParts[1] !== undefined && sigAlgParts[1].tag !== 0x05) p('timestamp-token-malformed', 'sha256WithRSAEncryption parameters must be absent or NULL');
      signatureAlgorithm = 'sha256WithRSAEncryption';
    } else {
      p('timestamp-unsupported-algorithm', `unsupported signature algorithm OID ${signatureAlgorithmOid} (supported: ecdsa-with-SHA256, sha256WithRSAEncryption)`);
      signatureAlgorithm = 'ecdsa-with-SHA256'; // unreachable
    }
    if (signatureNode.tag !== 0x04) p('timestamp-token-malformed', 'SignerInfo.signature must be an OCTET STRING');
    const signatureBytes = derContentBytes(tokenDer, signatureNode);
    if (signatureBytes.length === 0) p('timestamp-token-malformed', 'SignerInfo.signature is empty');

    // --- eContent digest and signed attributes ---
    const eContentSha256 = toHex(sha256Bytes(eContent));
    let signedBytes: Uint8Array;
    let signedAttributesPresent = false;
    let messageDigest: string | undefined;
    let contentTypeOid: string | undefined;
    if (signedAttrsNode !== undefined) {
      signedAttributesPresent = true;
      const attrs = derChildren(tokenDer, signedAttrsNode);
      if (attrs.length === 0) p('timestamp-signed-attributes-invalid', 'signedAttrs must contain at least one attribute');
      for (let i = 1; i < attrs.length; i += 1) {
        if (bytesCompare(derNodeBytes(tokenDer, attrs[i - 1] as DerNode), derNodeBytes(tokenDer, attrs[i] as DerNode)) > 0) {
          p('timestamp-signed-attributes-invalid', 'signedAttrs is not in DER SET OF order');
        }
      }
      let messageDigestCount = 0;
      let contentTypeCount = 0;
      for (const attr of attrs) {
        if (attr.tag !== 0x30) p('timestamp-signed-attributes-invalid', 'signedAttrs entries must be Attribute SEQUENCEs');
        const parts = derChildren(tokenDer, attr);
        if (parts.length !== 2) p('timestamp-signed-attributes-invalid', 'Attribute must have attrType and attrValues');
        const attrType = derOidValue(tokenDer, parts[0] as DerNode);
        const valuesNode = parts[1] as DerNode;
        if (valuesNode.tag !== 0x31) p('timestamp-signed-attributes-invalid', `Attribute ${attrType} values must be a SET`);
        const values = derChildren(tokenDer, valuesNode);
        if (values.length !== 1) p('timestamp-signed-attributes-invalid', `Attribute ${attrType} must have exactly one value`);
        const valueNode = values[0] as DerNode;
        if (attrType === OID_ATTR_CONTENT_TYPE) {
          contentTypeCount += 1;
          const oid = derOidValue(tokenDer, valueNode);
          if (oid !== OID_TST_INFO) p('timestamp-signed-attributes-invalid', `signedAttrs contentType must be id-ct-TSTInfo, got ${oid}`);
          contentTypeOid = oid;
        } else if (attrType === OID_ATTR_MESSAGE_DIGEST) {
          messageDigestCount += 1;
          const digestHex = toHex(derOctetBytes(tokenDer, valueNode));
          if (digestHex !== eContentSha256) p('timestamp-signed-attributes-invalid', 'signedAttrs messageDigest does not equal SHA-256(eContent)');
          messageDigest = digestHex;
        }
      }
      if (contentTypeCount !== 1) p('timestamp-signed-attributes-invalid', 'signedAttrs must contain exactly one contentType attribute');
      if (messageDigestCount !== 1) p('timestamp-signed-attributes-invalid', 'signedAttrs must contain exactly one messageDigest attribute');
      // The signature is over the DER SET OF signedAttrs (tag 0x31), not the [0] IMPLICIT tag.
      signedBytes = derTlv(0x31, derContentBytes(tokenDer, signedAttrsNode));
    } else {
      signedBytes = eContent;
    }

    // --- TSTInfo ---
    const tstInfoNode = derRead(eContent, 0, eContent.length);
    if (tstInfoNode.tag !== 0x30) p('timestamp-tstinfo-invalid', 'TSTInfo must be a SEQUENCE');
    if (tstInfoNode.end !== eContent.length) p('timestamp-tstinfo-invalid', 'trailing bytes after TSTInfo');
    const tst = derChildren(eContent, tstInfoNode);
    if (tst.length < 5) p('timestamp-tstinfo-invalid', 'TSTInfo is missing required fields');
    const tstVersion = derIntegerSmall(eContent, tst[0] as DerNode);
    if (tstVersion !== 1) p('timestamp-tstinfo-invalid', `TSTInfo.version must be 1, got ${tstVersion}`);
    const policy = derOidValue(eContent, tst[1] as DerNode);
    const imprintNode = tst[2] as DerNode;
    if (imprintNode.tag !== 0x30) p('timestamp-tstinfo-invalid', 'TSTInfo.messageImprint must be a SEQUENCE');
    const imprintParts = derChildren(eContent, imprintNode);
    if (imprintParts.length !== 2) p('timestamp-tstinfo-invalid', 'TSTInfo.messageImprint must have hashAlgorithm and hashedMessage');
    const imprintAlgNode = imprintParts[0] as DerNode;
    if (imprintAlgNode.tag !== 0x30) p('timestamp-tstinfo-invalid', 'TSTInfo.messageImprint.hashAlgorithm must be a SEQUENCE');
    const imprintAlgParts = derChildren(eContent, imprintAlgNode);
    if (imprintAlgParts.length < 1 || imprintAlgParts.length > 2) p('timestamp-tstinfo-invalid', 'malformed messageImprint hashAlgorithm');
    const hashAlgorithmOid = derOidValue(eContent, imprintAlgParts[0] as DerNode);
    if (hashAlgorithmOid !== OID_SHA256) {
      p('timestamp-unsupported-algorithm', `messageImprint hashAlgorithm must be SHA-256, got ${hashAlgorithmOid}`);
    }
    if (imprintAlgParts[1] !== undefined && imprintAlgParts[1].tag !== 0x05) p('timestamp-tstinfo-invalid', 'messageImprint hashAlgorithm parameters must be absent or NULL');
    const hashedMessageBytes = derOctetBytes(eContent, imprintParts[1] as DerNode);
    if (hashedMessageBytes.length !== 32) p('timestamp-tstinfo-invalid', 'messageImprint.hashedMessage must be 32 bytes for SHA-256');
    const serialBytes = derIntegerUnsignedBytes(eContent, tst[3] as DerNode);
    if (serialBytes.length === 0 || serialBytes.every((byte) => byte === 0)) {
      p('timestamp-tstinfo-invalid', 'TSTInfo.serialNumber must be a positive integer');
    }
    if ((tst[4] as DerNode).tag !== 0x18) p('timestamp-tstinfo-invalid', 'TSTInfo.genTime must be a GeneralizedTime');
    const gen = derGeneralizedTimeValue(eContent, tst[4] as DerNode);

    const parsed: ParsedTimestampToken = {
      version: 1,
      policy,
      hashAlgorithmOid,
      hashedMessage: toHex(hashedMessageBytes),
      serialNumber: toHex(serialBytes),
      genTime: gen.iso,
      genTimeRaw: gen.raw,
      signatureAlgorithmOid,
      signatureAlgorithm,
      signedAttributesPresent,
      ...(messageDigest !== undefined ? { messageDigest } : {}),
      ...(contentTypeOid !== undefined ? { contentTypeOid } : {}),
      eContentSha256,
    };
    return { parsed, signatureBytes, signedBytes };
  } catch (error) {
    return asProblem(error);
  }
}

/**
 * Parse a DER TimeStampToken (CMS ContentInfo with SignedData wrapping a
 * TSTInfo) into its TSTInfo fields and signature metadata. Verifies structural
 * rules (ContentInfo/eContent OIDs, TSTInfo version 1, messageImprint,
 * genTime/serialNumber, signedAttrs messageDigest and contentType) but NOT the
 * signature — use `verifyTimestampToken` for that. Throws Error on malformed or
 * unsupported tokens.
 */
export function parseTimestampToken(tokenDer: Uint8Array): ParsedTimestampToken {
  try {
    return parseTokenOrThrow(tokenDer).parsed;
  } catch (error) {
    if (error instanceof TokenProblem || error instanceof DerError) throw new Error(error.message);
    throw error;
  }
}

// ---------------------------------------------------------------------------
// Signature verification (WebCrypto)
// ---------------------------------------------------------------------------

/** A pinned TSA public key usable for verification: EC P-256 or RSA, never private material. */
export function isTimestampPublicKeyJwk(value: unknown): value is TimestampPublicKeyJwk {
  if (!isRecord(value) || hasOwn(value, 'd')) return false;
  if (value.kty === 'EC') return value.crv === 'P-256' && nonEmpty(value.x) && nonEmpty(value.y);
  if (value.kty === 'RSA') return nonEmpty(value.n) && nonEmpty(value.e);
  return false;
}

function ecJwkOf(jwk: TimestampPublicKeyJwk): Record<string, string> | null {
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !nonEmpty(jwk.x) || !nonEmpty(jwk.y)) return null;
  return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
}

function rsaJwkOf(jwk: TimestampPublicKeyJwk): Record<string, string> | null {
  if (jwk.kty !== 'RSA' || !nonEmpty(jwk.n) || !nonEmpty(jwk.e)) return null;
  return { kty: 'RSA', n: jwk.n, e: jwk.e };
}

/** Convert a DER ECDSA-Sig-Value (SEQUENCE { r INTEGER, s INTEGER }) to IEEE-P1363 r||s (64 bytes for P-256). */
function derEcdsaSignatureToRaw(signature: Uint8Array): Uint8Array | null {
  try {
    const node = derRead(signature, 0, signature.length);
    if (node.tag !== 0x30 || node.end !== signature.length) return null;
    const parts = derChildren(signature, node);
    if (parts.length !== 2) return null;
    const r = derIntegerUnsignedBytes(signature, parts[0] as DerNode);
    const s = derIntegerUnsignedBytes(signature, parts[1] as DerNode);
    if (r.length > 32 || s.length > 32) return null;
    if (r.every((byte) => byte === 0) || s.every((byte) => byte === 0)) return null;
    const raw = new Uint8Array(64);
    raw.set(r, 32 - r.length);
    raw.set(s, 64 - s.length);
    return raw;
  } catch {
    return null;
  }
}

type SignatureVerifyResult = { ok: true } | { ok: false; reason: 'key-invalid' | 'signature-invalid' };
async function verifyTokenSignature(detail: ParsedTokenDetail, jwk: unknown): Promise<SignatureVerifyResult> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('omni-receipt: WebCrypto (globalThis.crypto.subtle) is not available in this runtime');
  if (!isTimestampPublicKeyJwk(jwk)) return { ok: false, reason: 'key-invalid' };
  const token = detail.parsed;
  try {
    if (token.signatureAlgorithm === 'ecdsa-with-SHA256') {
      const ec = ecJwkOf(jwk);
      if (!ec) return { ok: false, reason: 'key-invalid' };
      const raw = derEcdsaSignatureToRaw(detail.signatureBytes);
      if (!raw) return { ok: false, reason: 'signature-invalid' };
      const key = await subtle.importKey('jwk', ec as unknown as JsonWebKey, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
      const valid = await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, raw as BufferSource, detail.signedBytes as BufferSource);
      return valid ? { ok: true } : { ok: false, reason: 'signature-invalid' };
    }
    const rsa = rsaJwkOf(jwk);
    if (!rsa) return { ok: false, reason: 'key-invalid' };
    const key = await subtle.importKey('jwk', rsa as unknown as JsonWebKey, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    const valid = await subtle.verify({ name: 'RSASSA-PKCS1-v1_5' }, key, detail.signatureBytes as BufferSource, detail.signedBytes as BufferSource);
    return valid ? { ok: true } : { ok: false, reason: 'signature-invalid' };
  } catch {
    return { ok: false, reason: 'key-invalid' };
  }
}

export interface VerifyTimestampTokenOptions {
  /** Pinned TSA public key (EC P-256 or RSA). Trust comes from this key, not from the token. */
  tsaPublicKeyJwk: TimestampPublicKeyJwk;
  /** Optional expected message imprint hash (64-char lowercase hex) to compare with TSTInfo.messageImprint. */
  expectedHashedMessage?: string;
}

export interface VerifyTimestampTokenChecks {
  structure: boolean;
  signature: boolean;
  /** Present only when expectedHashedMessage was supplied. */
  imprint?: boolean;
}

export interface VerifyTimestampTokenResult {
  ok: boolean;
  checks: VerifyTimestampTokenChecks;
  errors: TimestampIssue[];
  /** Parsed TSTInfo metadata, present when the token structure was valid. */
  tstInfo?: ParsedTimestampToken;
}

/**
 * Verify an RFC 3161 TimeStampToken as raw CMS SignedData against a pinned TSA
 * public key: CMS/TSTInfo structure, messageImprint matching an optional
 * expected value, and the signature over DER SET OF signedAttrs (tag 0x31) or
 * over eContent when signedAttrs are absent. No X.509 validation is done.
 * Never throws for malformed input.
 */
export async function verifyTimestampToken(tokenDer: Uint8Array, options: VerifyTimestampTokenOptions): Promise<VerifyTimestampTokenResult> {
  const checks: VerifyTimestampTokenChecks = { structure: false, signature: false };
  const errors: TimestampIssue[] = [];
  const opts: Partial<VerifyTimestampTokenOptions> = isRecord(options) ? (options as Partial<VerifyTimestampTokenOptions>) : {};
  const result = (extra: Partial<VerifyTimestampTokenResult> = {}): VerifyTimestampTokenResult => ({
    ok: errors.length === 0,
    checks,
    errors,
    ...extra,
  });
  try {
    if (isRecord(options)) {
      for (const key of Object.keys(options)) {
        if (!(VERIFY_TIMESTAMP_TOKEN_OPTION_KEYS as readonly string[]).includes(key)) {
          errors.push({ code: 'timestamp-invalid-options', path: key, message: `unknown option "${key}"` });
        }
      }
      if (errors.length > 0) return result();
    }
    if (!(tokenDer instanceof Uint8Array)) {
      errors.push({ code: 'timestamp-token-malformed', message: 'timestamp token must be a Uint8Array of DER bytes' });
      return result();
    }
    let detail: ParsedTokenDetail;
    try {
      detail = parseTokenOrThrow(tokenDer);
    } catch (error) {
      if (error instanceof TokenProblem) {
        errors.push({ code: error.code, message: error.message, ...(error.path !== undefined ? { path: error.path } : {}) });
      } else if (error instanceof DerError) {
        errors.push({ code: 'timestamp-token-malformed', message: `malformed DER: ${error.message}` });
      } else {
        errors.push({ code: 'timestamp-token-malformed', message: 'timestamp token could not be parsed' });
      }
      return result();
    }
    checks.structure = true;
    const info = detail.parsed;
    if (opts.expectedHashedMessage !== undefined) {
      if (!isSha256Hex(opts.expectedHashedMessage)) {
        errors.push({ code: 'timestamp-invalid-options', path: 'expectedHashedMessage', message: 'expectedHashedMessage must be 64 lowercase hex characters' });
      } else {
        checks.imprint = info.hashedMessage === opts.expectedHashedMessage;
        if (!checks.imprint) {
          errors.push({ code: 'timestamp-imprint-mismatch', path: 'tstInfo.messageImprint.hashedMessage', message: 'token messageImprint does not match the expected digest' });
        }
      }
    }
    if (opts.tsaPublicKeyJwk === undefined) {
      errors.push({ code: 'timestamp-key-missing', path: 'tsaPublicKeyJwk', message: 'a pinned TSA public key is required to verify a timestamp token' });
      return result({ tstInfo: info });
    }
    if (!isTimestampPublicKeyJwk(opts.tsaPublicKeyJwk)) {
      errors.push({ code: 'timestamp-key-invalid', path: 'tsaPublicKeyJwk', message: 'TSA public key is not a usable P-256 EC or RSA public JWK (private material is rejected)' });
      return result({ tstInfo: info });
    }
    const verified = await verifyTokenSignature(detail, opts.tsaPublicKeyJwk);
    if (!verified.ok) {
      errors.push(
        verified.reason === 'key-invalid'
          ? { code: 'timestamp-key-invalid', path: 'tsaPublicKeyJwk', message: 'TSA public key does not match the token signature algorithm or is not usable' }
          : { code: 'timestamp-signature-invalid', path: 'signature', message: 'timestamp token signature did not verify with the pinned TSA key' },
      );
      return result({ tstInfo: info });
    }
    checks.signature = true;
    return result({ tstInfo: info });
  } catch {
    errors.push({ code: 'timestamp-internal-error', message: 'timestamp token verification failed unexpectedly' });
    return result();
  }
}

// ---------------------------------------------------------------------------
// Timestamp evidence artefact
// ---------------------------------------------------------------------------
export interface TimestampEvidence {
  timestampVersion: typeof TIMESTAMP_VERSION;
  /** receiptDigest(receipt): 64-char lowercase hex SHA-256 of the canonical receipt body. */
  receiptDigest: string;
  /** Standard base64 of the DER TimeStampToken. */
  token: string;
}

export interface VerifyReceiptTimestampOptions {
  /** Pinned TSA public key (EC P-256 or RSA). Trust comes from this key only. */
  tsaPublicKeyJwk: TimestampPublicKeyJwk;
  /** Evaluation time for genTime sanity/freshness. Defaults to the current clock. */
  now?: TimeInput;
  /** Maximum allowed age (now - genTime) in milliseconds. */
  maxAgeMs?: number;
}

export interface TimestampChecks {
  /** Evidence object shape and base64 token decoded. */
  evidence: boolean;
  /** Evidence.receiptDigest equals receiptDigest(receipt). */
  digest: boolean;
  /** Token (CMS SignedData + TSTInfo + signedAttrs) parsed and structurally valid. */
  token: boolean;
  /** Token signature verified with the pinned TSA key. */
  signature: boolean;
  /** Token messageImprint equals timestampImprint(evidence.receiptDigest). */
  imprint: boolean;
  /** genTime is a valid time not in the future relative to now. */
  genTime: boolean;
  /** genTime is within maxAgeMs (or merely not in the future when maxAgeMs is omitted). */
  freshness: boolean;
}

export interface VerifyReceiptTimestampResult {
  ok: boolean;
  /** receiptDigest(receipt) when it could be computed. */
  receiptDigest?: string;
  /** TSA-asserted generation time (canonical UTC) when the token parsed. */
  genTime?: string;
  serialNumber?: string;
  policy?: string;
  checks: TimestampChecks;
  errors: TimestampIssue[];
}

/**
 * Build timestamp evidence binding a receipt digest to a TimeStampToken.
 * `token` may be the DER bytes or their standard base64. The imprint inside
 * the token is not checked here; use `verifyReceiptTimestamp` after creating
 * it. Throws TypeError for invalid input.
 */
export function createTimestampEvidence(receipt: Receipt | ReceiptBody, token: Uint8Array | string): TimestampEvidence {
  let digestValue: string;
  try {
    digestValue = receiptDigest(receipt);
  } catch {
    throw new TypeError('createTimestampEvidence: receipt must be canonicalizable receipt or receipt-body JSON');
  }
  let bytes: Uint8Array;
  if (token instanceof Uint8Array) bytes = token;
  else if (typeof token === 'string') {
    const decoded = base64Decode(token);
    if (!decoded) throw new TypeError('createTimestampEvidence: token must be standard base64 DER or a Uint8Array');
    bytes = decoded;
  } else {
    throw new TypeError('createTimestampEvidence: token must be standard base64 DER or a Uint8Array');
  }
  if (bytes.length === 0) throw new TypeError('createTimestampEvidence: token must not be empty');
  return { timestampVersion: TIMESTAMP_VERSION, receiptDigest: digestValue, token: base64Encode(bytes) };
}

/**
 * Verify timestamp evidence for a receipt against a pinned TSA public key.
 * Checks the evidence shape, that evidence.receiptDigest equals
 * receiptDigest(receipt), that the token parses, its signature verifies, its
 * messageImprint equals timestampImprint(evidence.receiptDigest) (=
 * SHA-256(UTF-8(receiptDigest))), and genTime sanity/freshness.
 *
 * This does NOT verify the receipt itself, and does NOT validate X.509
 * chains/CRLs/names. A verified token proves only that the pinned TSA key
 * signed that imprint with that asserted genTime. Never throws for malformed
 * input.
 */
export async function verifyReceiptTimestamp(
  receipt: unknown,
  evidence: unknown,
  options: VerifyReceiptTimestampOptions,
): Promise<VerifyReceiptTimestampResult> {
  const checks: TimestampChecks = { evidence: false, digest: false, token: false, signature: false, imprint: false, genTime: false, freshness: false };
  const errors: TimestampIssue[] = [];
  const opts: Partial<VerifyReceiptTimestampOptions> = isRecord(options) ? (options as Partial<VerifyReceiptTimestampOptions>) : {};
  let computedDigest: string | undefined;
  let genTime: string | undefined;
  let serialNumber: string | undefined;
  let policy: string | undefined;
  const result = (): VerifyReceiptTimestampResult => ({
    ok: errors.length === 0,
    ...(computedDigest !== undefined ? { receiptDigest: computedDigest } : {}),
    ...(genTime !== undefined ? { genTime } : {}),
    ...(serialNumber !== undefined ? { serialNumber } : {}),
    ...(policy !== undefined ? { policy } : {}),
    checks,
    errors,
  });
  try {
    if (isRecord(options)) {
      for (const key of Object.keys(options)) {
        if (!(VERIFY_RECEIPT_TIMESTAMP_OPTION_KEYS as readonly string[]).includes(key)) {
          errors.push({ code: 'timestamp-invalid-options', path: key, message: `unknown option "${key}"` });
        }
      }
      if (errors.length > 0) return result();
    }
    if (opts.tsaPublicKeyJwk === undefined) {
      errors.push({ code: 'timestamp-key-missing', path: 'tsaPublicKeyJwk', message: 'a pinned TSA public key is required to verify timestamp evidence' });
    } else if (!isTimestampPublicKeyJwk(opts.tsaPublicKeyJwk)) {
      errors.push({ code: 'timestamp-key-invalid', path: 'tsaPublicKeyJwk', message: 'TSA public key is not a usable P-256 EC or RSA public JWK (private material is rejected)' });
    }
    if (opts.maxAgeMs !== undefined && (typeof opts.maxAgeMs !== 'number' || !Number.isFinite(opts.maxAgeMs) || opts.maxAgeMs < 0)) {
      errors.push({ code: 'timestamp-invalid-options', path: 'maxAgeMs', message: 'maxAgeMs must be a non-negative finite number' });
    }
    let nowMs: number | undefined;
    try {
      nowMs = resolveNow(opts.now);
    } catch {
      errors.push({ code: 'timestamp-invalid-options', path: 'now', message: 'now must be a valid time' });
    }
    // Evidence shape.
    let tokenBytes: Uint8Array | undefined;
    let evidenceDigest: string | undefined;
    const errorsBeforeEvidence = errors.length;
    if (!isRecord(evidence)) {
      errors.push({ code: 'invalid-timestamp-evidence', message: 'timestamp evidence must be an object' });
    } else {
      if (evidence.timestampVersion !== TIMESTAMP_VERSION) {
        errors.push({ code: 'timestamp-unsupported-version', path: 'timestampVersion', message: `unsupported timestamp evidence version (this verifier implements ${TIMESTAMP_VERSION})` });
      }
      if (!isSha256Hex(evidence.receiptDigest)) {
        errors.push({ code: 'timestamp-malformed', path: 'receiptDigest', message: 'receiptDigest must be 64 lowercase hex characters' });
      } else {
        evidenceDigest = evidence.receiptDigest;
      }
      if (typeof evidence.token !== 'string') {
        errors.push({ code: 'timestamp-malformed', path: 'token', message: 'token must be standard base64 of the DER TimeStampToken' });
      } else {
        const decoded = base64Decode(evidence.token);
        if (!decoded || decoded.length === 0) {
          errors.push({ code: 'timestamp-malformed', path: 'token', message: 'token must be non-empty standard base64' });
        } else {
          tokenBytes = decoded;
        }
      }
    }
    checks.evidence = errors.length === errorsBeforeEvidence;

    // Receipt digest and its binding to evidence.receiptDigest.
    if (!isRecord(receipt)) {
      errors.push({ code: 'timestamp-receipt-invalid', path: 'receipt', message: 'receipt must be a receipt or receipt-body object' });
    } else {
      try {
        computedDigest = receiptDigest(receipt as unknown as Receipt);
      } catch {
        computedDigest = undefined;
        errors.push({ code: 'timestamp-receipt-invalid', path: 'receipt', message: 'receipt is not canonicalizable JSON data' });
      }
    }
    if (computedDigest !== undefined && evidenceDigest !== undefined) {
      checks.digest = computedDigest === evidenceDigest;
      if (!checks.digest) {
        errors.push({ code: 'timestamp-receipt-digest-mismatch', path: 'receiptDigest', message: 'evidence.receiptDigest does not equal receiptDigest(receipt)' });
      }
    }

    // Token structure, signature and imprint.
    const canCheckKey = opts.tsaPublicKeyJwk !== undefined && isTimestampPublicKeyJwk(opts.tsaPublicKeyJwk);
    if (tokenBytes !== undefined) {
      const expectedImprint = evidenceDigest !== undefined ? timestampImprint(evidenceDigest) : undefined;
      const tokenOptions: VerifyTimestampTokenOptions = {
        tsaPublicKeyJwk: (opts.tsaPublicKeyJwk ?? ({} as TimestampPublicKeyJwk)) as TimestampPublicKeyJwk,
        ...(expectedImprint !== undefined ? { expectedHashedMessage: expectedImprint } : {}),
      };
      // Only run the token verifier when a usable key was supplied; otherwise structure can still be checked
      // by calling it with a deliberately unusable key would misreport, so parse separately via verifyTimestampToken
      // only when the key is usable, and use parseTimestampToken for structure otherwise.
      if (canCheckKey) {
        const tokenResult = await verifyTimestampToken(tokenBytes, tokenOptions);
        checks.token = tokenResult.checks.structure;
        checks.signature = tokenResult.checks.signature;
        checks.imprint = tokenResult.checks.imprint === true;
        if (tokenResult.tstInfo !== undefined) {
          genTime = tokenResult.tstInfo.genTime;
          serialNumber = tokenResult.tstInfo.serialNumber;
          policy = tokenResult.tstInfo.policy;
        }
        for (const issue of tokenResult.errors) errors.push(issue);
      } else {
        try {
          const info = parseTimestampToken(tokenBytes);
          checks.token = true;
          genTime = info.genTime;
          serialNumber = info.serialNumber;
          policy = info.policy;
          // Only compare/report the imprint when the expected imprint is actually computable
          // (evidence.receiptDigest must be valid 64-hex); otherwise checks.imprint stays false
          // without a spurious mismatch error.
          if (expectedImprint !== undefined) {
            checks.imprint = info.hashedMessage === expectedImprint;
            if (!checks.imprint) {
              errors.push({ code: 'timestamp-imprint-mismatch', path: 'tstInfo.messageImprint.hashedMessage', message: 'token messageImprint does not match SHA-256(UTF-8(receiptDigest))' });
            }
          }
        } catch (error) {
          errors.push({ code: 'timestamp-token-malformed', message: error instanceof Error ? error.message : 'timestamp token could not be parsed' });
        }
      }
    }

    // genTime sanity and freshness.
    if (genTime !== undefined && nowMs !== undefined) {
      const genMs = Date.parse(genTime);
      if (!Number.isFinite(genMs)) {
        checks.genTime = false;
        errors.push({ code: 'timestamp-tstinfo-invalid', path: 'tstInfo.genTime', message: 'genTime could not be parsed as a time' });
      } else if (genMs > nowMs) {
        checks.genTime = false;
        errors.push({ code: 'timestamp-gen-time-in-future', path: 'tstInfo.genTime', message: 'token genTime is in the future relative to the evaluation time' });
      } else {
        checks.genTime = true;
        const maxAgeMs = opts.maxAgeMs;
        if (maxAgeMs !== undefined && typeof maxAgeMs === 'number' && Number.isFinite(maxAgeMs) && maxAgeMs >= 0) {
          if (nowMs - genMs > maxAgeMs) {
            checks.freshness = false;
            errors.push({ code: 'timestamp-too-old', path: 'tstInfo.genTime', message: 'token genTime is older than maxAgeMs at the evaluation time' });
          } else {
            checks.freshness = true;
          }
        } else if (maxAgeMs === undefined) {
          checks.freshness = true;
        }
      }
    }
    return result();
  } catch {
    errors.push({ code: 'timestamp-internal-error', message: 'timestamp verification failed unexpectedly' });
    return result();
  }
}
