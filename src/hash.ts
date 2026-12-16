/**
 * Canonical JSON, SHA-256 and the parameter fingerprint.
 *
 * Hashing here is synchronous and dependency-free so fingerprints and receipt
 * digests can be computed without awaiting WebCrypto. For JSON data the SHA-256
 * implementation and canonicalization produce the same output as Omni's
 * `src/core/lib/hash.ts` and the copies in omni-connector-contract / omni-trust;
 * `fingerprint` is therefore the same approval fingerprint Omni uses for
 * `snapshot.hash = fingerprint(step.input)`.
 *
 * Deliberate difference: this canonicalizer FAILS CLOSED on values that are not
 * unambiguous JSON data (undefined, NaN/Infinity, functions, bigint, non-plain
 * objects, cycles) instead of coercing them to null or omitting them. Receipts,
 * approvals and parameters are specified over JSON data only, so every value the
 * Omni copies accept hashes identically here.
 */

// SHA-256 round constants. The compression loop and padding are the standard
// FIPS 180-4 construction; the same code is used by Omni and its sibling packages.
const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const rotr = (x: number, n: number): number => (x >>> n) | (x << (32 - n));

/** UTF-8 encode a string (the byte encoding every hash in this package is defined over). */
export function utf8Bytes(input: string): Uint8Array {
  return new TextEncoder().encode(input);
}

/** SHA-256 over raw bytes. Synchronous and dependency-free. */
export function sha256Bytes(data: Uint8Array): Uint8Array {
  const H = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);

  const bitLen = data.length * 8;
  const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
  const msg = new Uint8Array(paddedLen);
  msg.set(data);
  msg[data.length] = 0x80;
  const view = new DataView(msg.buffer, msg.byteOffset, msg.byteLength);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) w[i] = view.getUint32(offset + i * 4, false);
    for (let i = 16; i < 64; i += 1) {
      const w15 = w[i - 15] as number;
      const w2 = w[i - 2] as number;
      const s0 = rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >>> 3);
      const s1 = rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >>> 10);
      w[i] = ((w[i - 16] as number) + s0 + (w[i - 7] as number) + s1) >>> 0;
    }

    let a = H[0] as number;
    let b = H[1] as number;
    let c = H[2] as number;
    let d = H[3] as number;
    let e = H[4] as number;
    let f = H[5] as number;
    let g = H[6] as number;
    let h = H[7] as number;
    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + (K[i] as number) + (w[i] as number)) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + t1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) >>> 0;
    }
    H[0] = ((H[0] as number) + a) >>> 0;
    H[1] = ((H[1] as number) + b) >>> 0;
    H[2] = ((H[2] as number) + c) >>> 0;
    H[3] = ((H[3] as number) + d) >>> 0;
    H[4] = ((H[4] as number) + e) >>> 0;
    H[5] = ((H[5] as number) + f) >>> 0;
    H[6] = ((H[6] as number) + g) >>> 0;
    H[7] = ((H[7] as number) + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i += 1) outView.setUint32(i * 4, H[i] as number, false);
  return out;
}

/** Lowercase hex encoding of a byte array. */
export function toHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) hex += (bytes[i] as number).toString(16).padStart(2, '0');
  return hex;
}

/** Lowercase hex SHA-256 of the UTF-8 bytes of a string. */
export function sha256Hex(input: string): string {
  return toHex(sha256Bytes(utf8Bytes(input)));
}

/** Lowercase 64-hex SHA-256 digest pattern. */
export const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;

/** True when `value` is exactly 64 lowercase hex characters. */
export function isSha256Hex(value: unknown): value is string {
  return typeof value === 'string' && SHA256_HEX_PATTERN.test(value);
}

function serialize(value: unknown, path: string): string {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'string':
      return JSON.stringify(value);
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(value)) throw new TypeError(`canonicalJson: non-finite number at ${path}`);
      return JSON.stringify(value);
    case 'object': {
      if (Array.isArray(value)) {
        const items: string[] = [];
        for (let i = 0; i < value.length; i += 1) items.push(serialize(value[i], `${path}[${i}]`));
        return `[${items.join(',')}]`;
      }
      const prototype = Object.getPrototypeOf(value);
      if (prototype !== Object.prototype && prototype !== null) {
        throw new TypeError(`canonicalJson: non-plain object at ${path}`);
      }
      if (Object.getOwnPropertySymbols(value).length > 0) {
        throw new TypeError(`canonicalJson: symbol-keyed property at ${path}`);
      }
      const record = value as Record<string, unknown>;
      const parts: string[] = [];
      for (const key of Object.keys(record).sort()) {
        const item = record[key];
        if (item === undefined) throw new TypeError(`canonicalJson: undefined value at ${path}.${key}`);
        parts.push(`${JSON.stringify(key)}:${serialize(item, `${path}.${key}`)}`);
      }
      return `{${parts.join(',')}}`;
    }
    default:
      throw new TypeError(`canonicalJson: unsupported value of type ${typeof value} at ${path}`);
  }
}

/**
 * Deterministic JSON for JSON data: object keys sorted recursively by UTF-16 code
 * unit (JavaScript `sort`), array order preserved, no insignificant whitespace.
 * Throws TypeError for anything that is not unambiguous JSON data.
 */
export function canonicalJson(value: unknown): string {
  return serialize(value, '$');
}

/** SHA-256 (lowercase hex) of canonicalJson(value). Same value Omni calls a fingerprint. */
export function fingerprint(value: unknown): string {
  return sha256Hex(canonicalJson(value));
}

/** Fingerprint of an action's parameters: SHA-256 over canonical JSON. */
export function paramsFingerprint(params: unknown): string {
  return fingerprint(params);
}
