/**
 * TEST-ONLY local RFC 3161 TSA builder.
 *
 * !!! NOT A TIMESTAMP AUTHORITY. NOT FOR PRODUCTION. !!!
 *
 * This helper signs a real DER-encoded RFC 3161 TimeStampToken (CMS
 * SignedData wrapping a TSTInfo) with a test key held in this repository. It
 * exists so the library's token parsing and signature verification can be
 * exercised against genuine DER/CMS structures without contacting any public
 * TSA and without OpenSSL (which is not installed in the build environment).
 *
 * It does NOT issue X.509 certificates, does NOT implement TSA policy or
 * certificate-chain requirements, and is NOT tested for interoperability with
 * any production TSA or validator. The fixture token and keys under
 * `vectors/timestamp-v1/` are test-only and must never be used to make trust
 * decisions. `tools/local-tsa.ts` is NOT exported from the library and is not
 * shipped as a signing service.
 *
 * The token it builds:
 *   ContentInfo { contentType id-signedData, content [0] SignedData {
 *     version 3,
 *     digestAlgorithms { sha256 },
 *     encapContentInfo { id-ct-TSTInfo, eContent [0] OCTET STRING(DER TSTInfo) },
 *     signerInfos { SignerInfo {
 *       version 1, issuerAndSerialNumber, digestAlgorithm sha256,
 *       signedAttrs [0] { contentType id-ct-TSTInfo, messageDigest
 *                         SHA-256(eContent) } (omitted only for lab tests),
 *       signatureAlgorithm ecdsa-with-SHA256 | sha256WithRSAEncryption,
 *       signature OCTET STRING
 *     } }
 *   } }
 * with TSTInfo { version 1, policy, messageImprint { sha256, OCTET STRING },
 *                serialNumber, genTime GeneralizedTime, nonce optional }.
 *
 * Browser-safe WebCrypto only (Node >= 22.18 / 24 provides globalThis.crypto);
 * no node:* imports, no Buffer, no dependencies.
 */
import {
  derContext, derExplicit, derGeneralizedTime, derIntegerFromBigInt, derIntegerFromNumber, derIntegerFromUnsignedBytes,
  derNull, derOctetString, derOid, derRead, derSequence, derSet, derUtf8String,
} from '../src/der.ts';
import { isSha256Hex, sha256Bytes, toHex } from '../src/hash.ts';
import { timeToMs } from '../src/time.ts';
import type { TimeInput } from '../src/types.ts';

/** A clearly non-production TSA policy OID used by the test-only local TSA. */
export const LOCAL_TSA_POLICY_OID = '1.2.3.4.1';
export const LOCAL_TSA_TEST_ONLY_WARNING = 'TEST ONLY: produced by tools/local-tsa.ts with a committed test key. Not a trusted timestamp; never use in production.';

const OID_SHA256 = '2.16.840.1.101.3.4.2.1';
const OID_SIGNED_DATA = '1.2.840.113549.1.7.2';
const OID_TST_INFO = '1.2.840.113549.1.9.16.1.4';
const OID_ATTR_CONTENT_TYPE = '1.2.840.113549.1.9.3';
const OID_ATTR_MESSAGE_DIGEST = '1.2.840.113549.1.9.4';
const OID_ECDSA_WITH_SHA256 = '1.2.840.10045.4.3.2';
const OID_RSA_SHA256 = '1.2.840.113549.1.1.11';
const OID_COMMON_NAME = '2.5.4.3';

export type LocalTsaAlgorithm = 'ES256' | 'RS256';

export interface LocalTsaKeyPair {
  algorithm: LocalTsaAlgorithm;
  publicKeyJwk: Record<string, unknown>;
  privateKeyJwk: Record<string, unknown>;
  testOnly: true;
  warning: string;
}

function subtle(): SubtleCrypto {
  const webcrypto = globalThis.crypto;
  if (!webcrypto || !webcrypto.subtle) throw new Error('local-tsa: WebCrypto (globalThis.crypto.subtle) is not available in this runtime');
  return webcrypto.subtle;
}

/** Generate a TEST-ONLY local TSA key pair (P-256 for ES256, RSA-2048 for RS256). */
export async function generateLocalTsaKey(algorithm: LocalTsaAlgorithm = 'ES256'): Promise<LocalTsaKeyPair> {
  if (algorithm === 'ES256') {
    const pair = (await subtle().generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    return {
      algorithm,
      publicKeyJwk: (await subtle().exportKey('jwk', pair.publicKey)) as unknown as Record<string, unknown>,
      privateKeyJwk: (await subtle().exportKey('jwk', pair.privateKey)) as unknown as Record<string, unknown>,
      testOnly: true,
      warning: LOCAL_TSA_TEST_ONLY_WARNING,
    };
  }
  if (algorithm === 'RS256') {
    const pair = (await subtle().generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([0x01, 0x00, 0x01]), hash: 'SHA-256' },
      true, ['sign', 'verify'],
    )) as CryptoKeyPair;
    return {
      algorithm,
      publicKeyJwk: (await subtle().exportKey('jwk', pair.publicKey)) as unknown as Record<string, unknown>,
      privateKeyJwk: (await subtle().exportKey('jwk', pair.privateKey)) as unknown as Record<string, unknown>,
      testOnly: true,
      warning: LOCAL_TSA_TEST_ONLY_WARNING,
    };
  }
  throw new TypeError(`generateLocalTsaKey: unsupported algorithm ${String(algorithm)} (expected ES256 or RS256)`);
}

function normalizeInteger(value: unknown, label: string, allowZero: boolean): bigint {
  let result: bigint;
  if (typeof value === 'bigint') result = value;
  else if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new RangeError(`local-tsa: ${label} must be a safe integer`);
    result = BigInt(value);
  } else if (typeof value === 'string') {
    if (!/^\d+$/.test(value)) throw new TypeError(`local-tsa: ${label} string must be decimal digits`);
    result = BigInt(value);
  } else {
    throw new TypeError(`local-tsa: ${label} must be a decimal string, safe integer or bigint`);
  }
  if (result < 0n || (!allowZero && result === 0n)) throw new RangeError(`local-tsa: ${label} must be ${allowZero ? 'non-negative' : 'positive'}`);
  return result;
}

function contentOf(tlv: Uint8Array): Uint8Array {
  // Only used on TLVs produced by der.ts in this file; parse the length safely.
  const node = derRead(tlv, 0, tlv.length);
  return tlv.subarray(node.contentStart, node.contentEnd);
}

/** Convert IEEE-P1363 r||s (64 bytes for P-256) to DER ECDSA-Sig-Value SEQUENCE { r INTEGER, s INTEGER }. */
function rawEcdsaToDer(raw: Uint8Array): Uint8Array {
  if (raw.length !== 64) throw new Error('local-tsa: ECDSA signature must be 64 bytes (IEEE-P1363)');
  return derSequence([derIntegerFromUnsignedBytes(raw.subarray(0, 32)), derIntegerFromUnsignedBytes(raw.subarray(32, 64))]);
}

export interface CreateLocalTimestampTokenInput {
  /** SHA-256 digest to timestamp (messageImprint.hashedMessage): 64-char lowercase hex or 32 bytes. */
  hashedMessage: string | Uint8Array;
  /** TEST-ONLY TSA private key JWK (EC P-256 or RSA). Never use a production key here. */
  privateKeyJwk: Record<string, unknown>;
  /** Defaults to ES256 for EC keys and RS256 for RSA keys. */
  algorithm?: LocalTsaAlgorithm;
  /** TSTInfo.serialNumber (positive integer); defaults to 1. */
  serialNumber?: string | number | bigint;
  /** LAB ONLY: allow serialNumber 0 to build a malformed token for negative tests. Defaults to false. */
  allowZeroSerial?: boolean;
  /** LAB ONLY: TSTInfo.version to encode (default 1). Non-1 values build malformed tokens for negative tests. */
  tstInfoVersion?: number;
  /** TSTInfo.genTime; defaults to the current time. */
  genTime?: TimeInput;
  /** TSA policy OID; defaults to LOCAL_TSA_POLICY_OID. */
  policy?: string;
  /** Optional nonce echoed in TSTInfo. */
  nonce?: string | number | bigint;
  /**
   * Include the contentType + messageDigest signedAttrs (RFC 3161 requires
   * them). Defaults to true. Setting false is for lab tests of the
   * no-signedAttrs verification path only; such a token is not RFC 3161
   * conformant.
   */
  includeSignedAttrs?: boolean;
}

export interface LocalTimestampTokenResult {
  /** DER TimeStampToken (CMS ContentInfo). */
  tokenDer: Uint8Array;
  tokenBase64: string;
  /** DER TSTInfo (the eContent octets). */
  tstInfoDer: Uint8Array;
  tstInfo: {
    version: number;
    policy: string;
    hashAlgorithm: 'sha256';
    hashedMessage: string;
    serialNumber: string;
    genTime: string;
    nonce?: string;
  };
  signatureAlgorithm: LocalTsaAlgorithm;
  signedAttributesPresent: boolean;
  testOnly: true;
  warning: string;
}

function base64Of(bytes: Uint8Array): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i] as number;
    const has1 = i + 1 < bytes.length;
    const has2 = i + 2 < bytes.length;
    const b1 = has1 ? (bytes[i + 1] as number) : 0;
    const b2 = has2 ? (bytes[i + 2] as number) : 0;
    out += alphabet[b0 >> 2];
    out += alphabet[((b0 & 0x03) << 4) | (b1 >> 4)];
    out += has1 ? alphabet[((b1 & 0x0f) << 2) | (b2 >> 6)] : '=';
    out += has2 ? alphabet[b2 & 0x3f] : '=';
  }
  return out;
}

/**
 * Build and sign a TEST-ONLY RFC 3161-style TimeStampToken with a test key.
 * This is a lab helper, not a TSA: no certificate is issued or included, no
 * policy is enforced, and no interoperability with production validators is
 * claimed. Throws TypeError/RangeError for invalid input.
 */
export async function createLocalTimestampToken(input: CreateLocalTimestampTokenInput): Promise<LocalTimestampTokenResult> {
  if (typeof input !== 'object' || input === null) throw new TypeError('createLocalTimestampToken: input is required');
  let hashBytes: Uint8Array;
  if (input.hashedMessage instanceof Uint8Array) {
    if (input.hashedMessage.length !== 32) throw new RangeError('createLocalTimestampToken: hashedMessage must be 32 bytes (SHA-256)');
    hashBytes = input.hashedMessage;
  } else if (typeof input.hashedMessage === 'string' && isSha256Hex(input.hashedMessage)) {
    hashBytes = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) hashBytes[i] = parseInt(input.hashedMessage.slice(i * 2, i * 2 + 2), 16);
  } else {
    throw new TypeError('createLocalTimestampToken: hashedMessage must be 64 lowercase hex characters or 32 bytes');
  }
  const privateKeyJwk = input.privateKeyJwk;
  if (typeof privateKeyJwk !== 'object' || privateKeyJwk === null || typeof privateKeyJwk.d !== 'string') {
    throw new TypeError('createLocalTimestampToken: privateKeyJwk must be a private JWK');
  }
  const algorithm: LocalTsaAlgorithm = input.algorithm ?? (privateKeyJwk.kty === 'RSA' ? 'RS256' : 'ES256');
  if (algorithm !== 'ES256' && algorithm !== 'RS256') throw new TypeError('createLocalTimestampToken: algorithm must be ES256 or RS256');
  if (algorithm === 'ES256' && (privateKeyJwk.kty !== 'EC' || privateKeyJwk.crv !== 'P-256')) {
    throw new TypeError('createLocalTimestampToken: ES256 requires a P-256 EC private JWK');
  }
  if (algorithm === 'RS256' && privateKeyJwk.kty !== 'RSA') {
    throw new TypeError('createLocalTimestampToken: RS256 requires an RSA private JWK');
  }
  const policy = input.policy ?? LOCAL_TSA_POLICY_OID;
  if (!/^\d+(?:\.\d+)+$/.test(policy)) throw new TypeError('createLocalTimestampToken: policy must be a dotted-decimal OID');
  const serial = normalizeInteger(input.serialNumber ?? 1, 'serialNumber', input.allowZeroSerial === true);
  const tstInfoVersion = input.tstInfoVersion ?? 1;
  if (!Number.isSafeInteger(tstInfoVersion) || tstInfoVersion < 0) throw new RangeError('createLocalTimestampToken: tstInfoVersion must be a non-negative safe integer');
  const nonce = input.nonce !== undefined ? normalizeInteger(input.nonce, 'nonce', true) : undefined;
  const genMs = input.genTime !== undefined ? timeToMs(input.genTime, 'genTime') : Date.now();
  const genTimeIso = new Date(genMs).toISOString();
  const includeSignedAttrs = input.includeSignedAttrs !== false;
  if (input.includeSignedAttrs !== undefined && typeof input.includeSignedAttrs !== 'boolean') {
    throw new TypeError('createLocalTimestampToken: includeSignedAttrs must be a boolean');
  }

  // --- TSTInfo ---
  const tstParts: Uint8Array[] = [
    derIntegerFromNumber(tstInfoVersion),
    derOid(policy),
    derSequence([derSequence([derOid(OID_SHA256), derNull()]), derOctetString(hashBytes)]),
    derIntegerFromBigInt(serial),
    derGeneralizedTime(genMs),
  ];
  if (nonce !== undefined) tstParts.push(derIntegerFromBigInt(nonce));
  const tstInfoDer = derSequence(tstParts);
  const eContent = derOctetString(tstInfoDer);
  const eContentSha256 = sha256Bytes(tstInfoDer);

  // --- signedAttrs ---
  const contentTypeAttr = derSequence([derOid(OID_ATTR_CONTENT_TYPE), derSet([derOid(OID_TST_INFO)])]);
  const messageDigestAttr = derSequence([derOid(OID_ATTR_MESSAGE_DIGEST), derSet([derOctetString(eContentSha256)])]);
  const signedAttrsSet = derSet([contentTypeAttr, messageDigestAttr]);
  const signatureInput = includeSignedAttrs ? signedAttrsSet : tstInfoDer;

  // --- signature over DER SET OF signedAttrs (or over eContent when omitted) ---
  const webcrypto = subtle();
  let signatureBytes: Uint8Array;
  let signatureAlgorithmDer: Uint8Array;
  if (algorithm === 'ES256') {
    const key = await webcrypto.importKey('jwk', privateKeyJwk as unknown as JsonWebKey, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const raw = new Uint8Array(await webcrypto.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, signatureInput as BufferSource));
    signatureBytes = rawEcdsaToDer(raw);
    signatureAlgorithmDer = derSequence([derOid(OID_ECDSA_WITH_SHA256)]);
  } else {
    const key = await webcrypto.importKey('jwk', privateKeyJwk as unknown as JsonWebKey, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
    signatureBytes = new Uint8Array(await webcrypto.sign({ name: 'RSASSA-PKCS1-v1_5' }, key, signatureInput as BufferSource));
    signatureAlgorithmDer = derSequence([derOid(OID_RSA_SHA256), derNull()]);
  }

  // --- SignerInfo (issuerAndSerialNumber with a self-asserted test Name; no certificate is included) ---
  const issuerName = derSequence([derSet([derSequence([derOid(OID_COMMON_NAME), derUtf8String('omni-receipt local test TSA (TEST ONLY)')])])]);
  const sid = derSequence([issuerName, derIntegerFromNumber(1)]);
  const digestAlgorithm = derSequence([derOid(OID_SHA256), derNull()]);
  const signerInfoParts: Uint8Array[] = [derIntegerFromNumber(1), sid, digestAlgorithm];
  if (includeSignedAttrs) signerInfoParts.push(derContext(0, true, contentOf(signedAttrsSet)));
  signerInfoParts.push(signatureAlgorithmDer, derOctetString(signatureBytes));
  const signerInfo = derSequence(signerInfoParts);

  // --- SignedData / ContentInfo ---
  const encapContentInfo = derSequence([derOid(OID_TST_INFO), derExplicit(0, eContent)]);
  const signedData = derSequence([
    derIntegerFromNumber(3),
    derSet([digestAlgorithm]),
    encapContentInfo,
    derSet([signerInfo]),
  ]);
  const contentInfo = derSequence([derOid(OID_SIGNED_DATA), derExplicit(0, signedData)]);
  // Sanity: the token must parse as one element with no trailing bytes.
  const top = derRead(contentInfo, 0, contentInfo.length);
  if (top.end !== contentInfo.length) throw new Error('local-tsa: internal error building the token');

  return {
    tokenDer: contentInfo,
    tokenBase64: base64Of(contentInfo),
    tstInfoDer,
    tstInfo: {
      version: tstInfoVersion,
      policy,
      hashAlgorithm: 'sha256',
      hashedMessage: toHex(hashBytes),
      serialNumber: serial.toString(16),
      genTime: genTimeIso,
      ...(nonce !== undefined ? { nonce: nonce.toString() } : {}),
    },
    signatureAlgorithm: algorithm,
    signedAttributesPresent: includeSignedAttrs,
    testOnly: true,
    warning: LOCAL_TSA_TEST_ONLY_WARNING,
  };
}

/** Convenience for tests/tools: the DER bytes of the minimal issuer name used in the test token. */
export function testTsaIssuerNameDer(): Uint8Array {
  return derSequence([derSet([derSequence([derOid(OID_COMMON_NAME), derUtf8String('omni-receipt local test TSA (TEST ONLY)')])])]);
}
