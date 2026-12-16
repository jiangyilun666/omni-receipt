/**
 * P-256 key generation, JWK handling and the ES256 signature primitive.
 *
 * All cryptography uses WebCrypto (`globalThis.crypto.subtle`): no `node:crypto`,
 * no Buffer, no native addon, so the same module runs in browsers, edge workers
 * and Node >= 22.18 / 24. WebCrypto ECDSA P-256 signatures are IEEE-P1363 raw
 * r||s (64 bytes); JSON carries them as unpadded base64url. ECDSA uses a random
 * nonce, so signatures are deliberately not deterministic — never compare
 * signature bytes, verify them.
 */
import { base64UrlDecode, base64UrlEncode } from './encoding.ts';
import { fingerprint, utf8Bytes } from './hash.ts';
import { SIGNATURE_ALG } from './types.ts';
import type { PrivateKeyJwk, PublicKeyJwk, Signature } from './types.ts';

export interface KeyPair {
  publicKeyJwk: PublicKeyJwk;
  privateKeyJwk: PrivateKeyJwk;
  /**
   * SHA-256 hex of the canonical essential public-key fields {crv, kty, x, y}.
   * A default label for issuer.keyId / approver.keyId — never a trust anchor.
   */
  keyId: string;
}

const ES256_PARAMS = { name: 'ECDSA', hash: 'SHA-256' } as const;
const IMPORT_PARAMS = { name: 'ECDSA', namedCurve: 'P-256' } as const;
const SIGNATURE_BYTES = 64;

function subtle(): SubtleCrypto {
  const webcrypto = globalThis.crypto;
  if (!webcrypto || !webcrypto.subtle) {
    throw new Error('omni-receipt: WebCrypto (globalThis.crypto.subtle) is not available in this runtime');
  }
  return webcrypto.subtle;
}

/** Derive the default key id: SHA-256 hex of canonical {crv, kty, x, y}. */
export function keyIdFromPublicKeyJwk(jwk: PublicKeyJwk): string {
  if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    throw new TypeError('keyIdFromPublicKeyJwk: expected a P-256 EC public JWK');
  }
  return fingerprint({ crv: 'P-256', kty: 'EC', x: jwk.x, y: jwk.y });
}

/** Generate a fresh extractable P-256 key pair and export both halves as JWK. */
export async function generateKeyPair(): Promise<KeyPair> {
  const pair = (await subtle().generateKey(IMPORT_PARAMS, true, ['sign', 'verify'])) as CryptoKeyPair;
  const publicKeyJwk = (await subtle().exportKey('jwk', pair.publicKey)) as PublicKeyJwk;
  const privateKeyJwk = (await subtle().exportKey('jwk', pair.privateKey)) as PrivateKeyJwk;
  return { publicKeyJwk, privateKeyJwk, keyId: keyIdFromPublicKeyJwk(publicKeyJwk) };
}

/** Sign a UTF-8 message with ES256; returns the 64-byte r||s signature as unpadded base64url. */
export async function signMessage(message: Uint8Array | string, privateKeyJwk: PrivateKeyJwk): Promise<string> {
  const key = await subtle().importKey('jwk', privateKeyJwk as unknown as JsonWebKey, IMPORT_PARAMS, false, ['sign']);
  const data = typeof message === 'string' ? utf8Bytes(message) : message;
  return base64UrlEncode(new Uint8Array(await subtle().sign(ES256_PARAMS, key, data as BufferSource)));
}

export type VerifyMessageResult = { ok: true } | { ok: false; reason: 'key-invalid' | 'signature-invalid' };

/** Verify an ES256 signature. Never throws: malformed keys or signatures return `{ ok: false }`. */
export async function verifyMessage(
  message: Uint8Array | string,
  signatureBase64Url: string,
  publicKeyJwk: PublicKeyJwk,
): Promise<VerifyMessageResult> {
  const signature = typeof signatureBase64Url === 'string' ? base64UrlDecode(signatureBase64Url) : null;
  if (!signature || signature.length !== SIGNATURE_BYTES) return { ok: false, reason: 'signature-invalid' };
  let key: CryptoKey;
  try {
    key = await subtle().importKey('jwk', publicKeyJwk as unknown as JsonWebKey, IMPORT_PARAMS, false, ['verify']);
  } catch {
    return { ok: false, reason: 'key-invalid' };
  }
  try {
    const data = typeof message === 'string' ? utf8Bytes(message) : message;
    const valid = await subtle().verify(ES256_PARAMS, key, signature as BufferSource, data as BufferSource);
    return valid ? { ok: true } : { ok: false, reason: 'signature-invalid' };
  } catch {
    return { ok: false, reason: 'signature-invalid' };
  }
}

/** Human-readable problem with a `{alg, value}` signature envelope, or null when well-formed. */
export function signatureEnvelopeProblem(signature: unknown): string | null {
  if (!signature || typeof signature !== 'object' || Array.isArray(signature)) return 'signature must be an object';
  const envelope = signature as Partial<Signature>;
  if (envelope.alg !== SIGNATURE_ALG) return `signature.alg must be "${SIGNATURE_ALG}"`;
  if (typeof envelope.value !== 'string') return 'signature.value must be an unpadded base64url string';
  const bytes = base64UrlDecode(envelope.value);
  if (!bytes || bytes.length !== SIGNATURE_BYTES) {
    return `signature.value must encode exactly ${SIGNATURE_BYTES} bytes (IEEE-P1363 r||s)`;
  }
  return null;
}
