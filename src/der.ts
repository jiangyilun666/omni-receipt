/**
 * Minimal DER (ASN.1 Distinguished Encoding Rules) encoder and decoder used by
 * the RFC 3161 timestamp support (`src/timestamp.ts`) and the test-only local
 * TSA (`tools/local-tsa.ts`). No crypto, no node:* imports, no Buffer.
 *
 * Encoding: definite minimal lengths, single-byte tags only, minimal INTEGERs,
 * DER order for SET OF (children sorted by their encodings).
 *
 * Decoding is deliberately strict and bounded: indefinite lengths, non-minimal
 * lengths, high-tag-number forms, truncated elements, trailing bytes where the
 * caller requires exhaustion, leading-zero/non-minimal INTEGERs, negative
 * INTEGERs (where unsigned is expected), malformed OIDs and nesting deeper
 * than MAX_DEPTH are rejected with a `DerError`. This is not a general ASN.1
 * library: it implements only what the timestamp code needs, and it is
 * same-author code — it has not been audited or cross-checked against OpenSSL
 * (which is not available in the build environment).
 */

export class DerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DerError';
  }
}

const MAX_DEPTH = 32;
const MAX_CHILDREN = 4096;
const MAX_LENGTH_BYTES = 4;

/** DER length octets for a content length (minimal form). */
export function derLength(length: number): Uint8Array {
  if (!Number.isInteger(length) || length < 0 || length > 0x7fffffff) throw new DerError('derLength: unsupported length');
  if (length < 0x80) return new Uint8Array([length]);
  const bytes: number[] = [];
  let remaining = length;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining = Math.floor(remaining / 256);
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function concat(parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) total += part.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/** Encode one TLV with a single-byte tag. */
export function derTlv(tag: number, content: Uint8Array): Uint8Array {
  if (!Number.isInteger(tag) || tag < 0 || tag > 0xfe || (tag & 0x1f) === 0x1f) {
    throw new DerError('derTlv: only single-byte tags without the high-tag-number form are supported');
  }
  return concat([new Uint8Array([tag]), derLength(content.length), content]);
}

/** Concatenate already-encoded DER elements (for building SEQUENCE contents). */
export function derConcat(parts: Uint8Array[]): Uint8Array {
  return concat(parts);
}

/** SEQUENCE (constructed, tag 0x30) of already-encoded children. */
export function derSequence(children: Uint8Array[]): Uint8Array {
  return derTlv(0x30, concat(children));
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

/** DER SET OF (tag 0x31): children sorted by their encodings, as DER requires. */
export function derSet(children: Uint8Array[]): Uint8Array {
  const sorted = [...children].sort(bytesCompare);
  return derTlv(0x31, concat(sorted));
}

/** [n] IMPLICIT context-specific tag (constructed or primitive) wrapping raw content. */
export function derContext(tagNumber: number, constructed: boolean, content: Uint8Array): Uint8Array {
  if (!Number.isInteger(tagNumber) || tagNumber < 0 || tagNumber > 30) throw new DerError('derContext: tag number out of range');
  return derTlv(0x80 | (constructed ? 0x20 : 0x00) | tagNumber, content);
}

/** [n] EXPLICIT context-specific tag: constructed, wrapping one encoded child. */
export function derExplicit(tagNumber: number, child: Uint8Array): Uint8Array {
  return derContext(tagNumber, true, child);
}

/** Minimal unsigned INTEGER from big-endian bytes (leading zeros stripped; 0x00 prefix if high bit set). */
export function derIntegerFromUnsignedBytes(bytes: Uint8Array): Uint8Array {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) start += 1;
  let value = bytes.subarray(start);
  if (value.length === 0) value = new Uint8Array([0]);
  if (((value[0] as number) & 0x80) !== 0) {
    const padded = new Uint8Array(value.length + 1);
    padded.set(value, 1);
    return derTlv(0x02, padded);
  }
  return derTlv(0x02, value);
}

/** Minimal non-negative INTEGER from a bigint. */
export function derIntegerFromBigInt(value: bigint): Uint8Array {
  if (typeof value !== 'bigint' || value < 0n) throw new DerError('derIntegerFromBigInt: value must be a non-negative bigint');
  if (value === 0n) return derTlv(0x02, new Uint8Array([0]));
  let hex = value.toString(16);
  if (hex.length % 2 === 1) hex = `0${hex}`;
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return derIntegerFromUnsignedBytes(bytes);
}

/** Minimal non-negative INTEGER from a safe non-negative integer. */
export function derIntegerFromNumber(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0) throw new DerError('derIntegerFromNumber: value must be a non-negative safe integer');
  return derIntegerFromBigInt(BigInt(value));
}

/** OBJECT IDENTIFIER from dotted-decimal notation (validated, minimal base-128 arcs). */
export function derOid(oid: string): Uint8Array {
  if (typeof oid !== 'string' || !/^\d+(?:\.\d+)+$/.test(oid)) throw new DerError('derOid: expected dotted-decimal OID');
  const arcs = oid.split('.').map((part) => {
    if (part.length > 1 && part.startsWith('0')) throw new DerError('derOid: arc has a leading zero');
    return BigInt(part);
  });
  if (arcs.length < 2) throw new DerError('derOid: at least two arcs are required');
  const first = arcs[0] as bigint;
  const second = arcs[1] as bigint;
  if (first > 2n || (first < 2n && second >= 40n)) throw new DerError('derOid: invalid first two arcs');
  const values: bigint[] = [first * 40n + second, ...arcs.slice(2)];
  const out: number[] = [];
  for (const value of values) {
    if (value < 0n) throw new DerError('derOid: negative arc');
    const groups: number[] = [Number(value & 0x7fn)];
    let rest = value >> 7n;
    while (rest > 0n) {
      groups.unshift(Number(rest & 0x7fn) | 0x80);
      rest >>= 7n;
    }
    out.push(...groups);
  }
  return derTlv(0x06, new Uint8Array(out));
}

/** OCTET STRING (tag 0x04). */
export function derOctetString(bytes: Uint8Array): Uint8Array {
  return derTlv(0x04, bytes);
}

/** DER NULL (tag 0x05, empty). */
export function derNull(): Uint8Array {
  return new Uint8Array([0x05, 0x00]);
}

/** DER BOOLEAN (tag 0x01, 0xFF for true, 0x00 for false). */
export function derBoolean(value: boolean): Uint8Array {
  return new Uint8Array([0x01, 0x01, value ? 0xff : 0x00]);
}

/** DER UTF8String (tag 0x0c) from a JS string (UTF-8). */
export function derUtf8String(value: string): Uint8Array {
  return derTlv(0x0c, new TextEncoder().encode(value));
}

/**
 * DER GeneralizedTime for a UTC instant: `YYYYMMDDHHMMSS[.fraction]Z`, using
 * fractional digits only when the millisecond part is non-zero and stripping
 * trailing zeros, as DER requires.
 */
export function derGeneralizedTime(ms: number): Uint8Array {
  if (!Number.isFinite(ms)) throw new DerError('derGeneralizedTime: invalid time');
  const date = new Date(ms);
  const year = date.getUTCFullYear();
  if (year < 0 || year > 9999) throw new DerError('derGeneralizedTime: year out of range');
  const pad = (value: number, width = 2): string => String(value).padStart(width, '0');
  let text = `${pad(year, 4)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}`;
  const fraction = date.getUTCMilliseconds();
  if (fraction !== 0) {
    const digits = pad(fraction, 3).replace(/0+$/, '');
    text += `.${digits}`;
  }
  text += 'Z';
  return derTlv(0x18, new TextEncoder().encode(text));
}

export interface DerNode {
  /** Single-byte tag as read from the wire. */
  tag: number;
  /** Offset of the first tag byte. */
  start: number;
  /** Offset of the first content byte. */
  contentStart: number;
  /** Offset one past the last content byte. */
  contentEnd: number;
  /** Offset one past the element (contentEnd for definite lengths). */
  end: number;
}

/**
 * Read one DER element at `offset`. Throws DerError for truncated input,
 * indefinite or non-minimal lengths, high-tag-number forms, invalid tags and
 * content extending past `limit`.
 */
export function derRead(input: Uint8Array, offset: number, limit: number = input.length, depth = 0): DerNode {
  if (!(input instanceof Uint8Array)) throw new DerError('derRead: input must be a Uint8Array');
  if (depth > MAX_DEPTH) throw new DerError('derRead: nesting is too deep');
  if (!Number.isInteger(offset) || offset < 0 || limit > input.length || offset >= limit) {
    throw new DerError('derRead: unexpected end of input');
  }
  const tag = input[offset] as number;
  if (tag === 0x00 || (tag & 0x1f) === 0x1f) throw new DerError('derRead: unsupported tag (zero or high-tag-number form)');
  if (offset + 1 >= limit) throw new DerError('derRead: truncated length');
  const firstLength = input[offset + 1] as number;
  let headerLength: number;
  let length: number;
  if (firstLength < 0x80) {
    headerLength = 2;
    length = firstLength;
  } else {
    const count = firstLength & 0x7f;
    if (count === 0) throw new DerError('derRead: indefinite length is not DER');
    if (count > MAX_LENGTH_BYTES) throw new DerError('derRead: length field is too long');
    if (offset + 2 + count > limit) throw new DerError('derRead: truncated length');
    if (input[offset + 2] === 0x00) throw new DerError('derRead: non-minimal length (leading zero)');
    length = 0;
    for (let i = 0; i < count; i += 1) length = length * 256 + (input[offset + 2 + i] as number);
    if (length < 0x80) throw new DerError('derRead: non-minimal length (long form for a short length)');
    headerLength = 2 + count;
  }
  const contentStart = offset + headerLength;
  const contentEnd = contentStart + length;
  if (contentEnd > limit) throw new DerError('derRead: element content extends past the end of the input');
  // Structural check: the content of a constructed element must be a sequence of complete DER elements.
  // (Tag constructed bit is bit 5 of the first tag byte.)
  if ((tag & 0x20) !== 0) {
    let cursor = contentStart;
    let count = 0;
    while (cursor < contentEnd) {
      const child = derRead(input, cursor, contentEnd, depth + 1);
      cursor = child.end;
      count += 1;
      if (count > MAX_CHILDREN) throw new DerError('derRead: too many child elements');
    }
    if (cursor !== contentEnd) throw new DerError('derRead: constructed element has trailing bytes');
  }
  return { tag, start: offset, contentStart, contentEnd, end: contentEnd };
}

/** Raw encoded bytes of a node. */
export function derNodeBytes(input: Uint8Array, node: DerNode): Uint8Array {
  return input.subarray(node.start, node.end);
}

/** Content bytes of a node. */
export function derContentBytes(input: Uint8Array, node: DerNode): Uint8Array {
  return input.subarray(node.contentStart, node.contentEnd);
}

/** Parse the direct children of a constructed element; requires the content to be fully consumed. */
export function derChildren(input: Uint8Array, node: DerNode, maxChildren = MAX_CHILDREN): DerNode[] {
  const children: DerNode[] = [];
  let cursor = node.contentStart;
  while (cursor < node.contentEnd) {
    if (children.length >= maxChildren) throw new DerError('derChildren: too many children');
    const child = derRead(input, cursor, node.contentEnd);
    children.push(child);
    cursor = child.end;
  }
  if (cursor !== node.contentEnd) throw new DerError('derChildren: content is not a sequence of complete DER elements');
  return children;
}

/** Require the node to have exactly `tag`, throwing DerError otherwise. */
export function derExpect(node: DerNode, tag: number, label: string): DerNode {
  if (node.tag !== tag) throw new DerError(`${label}: unexpected tag 0x${node.tag.toString(16)} (expected 0x${tag.toString(16)})`);
  return node;
}

/** Decode an OBJECT IDENTIFIER node to dotted-decimal. Strict: rejects non-minimal base-128 arcs. */
export function derOidValue(input: Uint8Array, node: DerNode): string {
  derExpect(node, 0x06, 'OBJECT IDENTIFIER');
  const content = derContentBytes(input, node);
  if (content.length === 0) throw new DerError('OBJECT IDENTIFIER: empty');
  const values: bigint[] = [];
  let current = 0n;
  let inArc = false;
  for (let i = 0; i < content.length; i += 1) {
    const byte = content[i] as number;
    if (!inArc && byte === 0x80) throw new DerError('OBJECT IDENTIFIER: non-minimal base-128 arc');
    current = (current << 7n) | BigInt(byte & 0x7f);
    if ((byte & 0x80) === 0) {
      values.push(current);
      current = 0n;
      inArc = false;
    } else {
      inArc = true;
    }
    if (values.length > 64) throw new DerError('OBJECT IDENTIFIER: too many arcs');
  }
  if (inArc) throw new DerError('OBJECT IDENTIFIER: truncated arc');
  const firstArc = values[0] as bigint;
  let first: bigint;
  let second: bigint;
  if (firstArc < 40n) {
    first = 0n;
    second = firstArc;
  } else if (firstArc < 80n) {
    first = 1n;
    second = firstArc - 40n;
  } else {
    first = 2n;
    second = firstArc - 80n;
  }
  return [first, second, ...values.slice(1)].map((arc) => arc.toString()).join('.');
}

/**
 * Decode an unsigned DER INTEGER node to minimal big-endian bytes (no leading
 * zero sign byte). Rejects negative values and non-minimal encodings.
 */
export function derIntegerUnsignedBytes(input: Uint8Array, node: DerNode): Uint8Array {
  derExpect(node, 0x02, 'INTEGER');
  const content = derContentBytes(input, node);
  if (content.length === 0) throw new DerError('INTEGER: empty content');
  if (((content[0] as number) & 0x80) !== 0) throw new DerError('INTEGER: negative value where a non-negative integer is required');
  if (content.length > 1) {
    if (content[0] === 0 && ((content[1] as number) & 0x80) === 0) throw new DerError('INTEGER: non-minimal encoding (leading zero)');
  }
  if (content.length > 1 && content[0] === 0) return content.subarray(1);
  return content;
}

/** Decode an unsigned DER INTEGER node that must fit in a JS safe integer. */
export function derIntegerSmall(input: Uint8Array, node: DerNode): number {
  const bytes = derIntegerUnsignedBytes(input, node);
  if (bytes.length > 6) throw new DerError('INTEGER: value is too large');
  let value = 0;
  for (let i = 0; i < bytes.length; i += 1) value = value * 256 + (bytes[i] as number);
  if (!Number.isSafeInteger(value)) throw new DerError('INTEGER: value is too large');
  return value;
}

/** Decode an OCTET STRING node's content bytes. */
export function derOctetBytes(input: Uint8Array, node: DerNode): Uint8Array {
  derExpect(node, 0x04, 'OCTET STRING');
  return derContentBytes(input, node);
}

export interface DerGeneralizedTimeValue {
  /** Raw ASCII value. */
  raw: string;
  /** UTC instant in epoch milliseconds (fraction truncated to millisecond precision). */
  ms: number;
  /** Canonical ISO string of `ms`. */
  iso: string;
}

/**
 * Decode a DER GeneralizedTime: `YYYYMMDDHHMMSS[.fraction]Z`. UTC only, seconds
 * required, no trailing zeros in the fraction, valid calendar date, no leap
 * seconds. Fraction is truncated to millisecond precision in `ms`.
 */
export function derGeneralizedTimeValue(input: Uint8Array, node: DerNode): DerGeneralizedTimeValue {
  derExpect(node, 0x18, 'GeneralizedTime');
  const raw = new TextDecoder('utf-8', { fatal: true }).decode(derContentBytes(input, node));
  const match = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$/.exec(raw);
  if (!match) throw new DerError('GeneralizedTime: expected YYYYMMDDHHMMSS[.fraction]Z in UTC');
  const fraction = match[7];
  if (fraction !== undefined && (fraction.endsWith('0') || fraction.length > 9)) {
    throw new DerError('GeneralizedTime: fractional seconds must be minimal and at most 9 digits');
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
    throw new DerError('GeneralizedTime: calendar field out of range');
  }
  const base = Date.UTC(year, month - 1, day, hour, minute, second);
  const check = new Date(base);
  if (check.getUTCFullYear() !== year || check.getUTCMonth() !== month - 1 || check.getUTCDate() !== day
    || check.getUTCHours() !== hour || check.getUTCMinutes() !== minute || check.getUTCSeconds() !== second) {
    throw new DerError('GeneralizedTime: invalid calendar date');
  }
  const millis = fraction === undefined ? 0 : Number(fraction.slice(0, 3).padEnd(3, '0'));
  const ms = base + millis;
  return { raw, ms, iso: new Date(ms).toISOString() };
}
