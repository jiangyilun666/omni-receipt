import test from 'node:test';
import assert from 'node:assert/strict';
import { canonicalJson, fingerprint, paramsFingerprint, sha256Hex, toHex } from '../src/index.ts';
import { base64UrlDecode, base64UrlEncode } from '../src/encoding.ts';

async function webSha256(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return toHex(new Uint8Array(digest));
}

test('sha256Hex matches FIPS 180-4 vectors and WebCrypto across padding boundaries', async () => {
  assert.equal(sha256Hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  const samples = ['', 'abc', 'omni-receipt', 'héllo 🔐 中文', 'x'.repeat(55), 'x'.repeat(56), 'x'.repeat(64), 'y'.repeat(1000)];
  for (const text of samples) assert.equal(sha256Hex(text), await webSha256(text));
});

test('canonicalJson sorts object keys recursively and preserves array order', () => {
  assert.equal(
    canonicalJson({ b: 1, a: { d: [3, { z: 1, y: 2 }], c: true } }),
    '{"a":{"c":true,"d":[3,{"y":2,"z":1}]},"b":1}',
  );
  assert.equal(canonicalJson([2, 1, { b: 'x', a: 'y' }]), '[2,1,{"a":"y","b":"x"}]');
  assert.equal(canonicalJson({ 2: 'two', 10: 'ten', 1: 'one' }), '{"1":"one","10":"ten","2":"two"}');
  assert.equal(canonicalJson(null), 'null');
  assert.equal(canonicalJson(1.5), '1.5');
  assert.equal(canonicalJson(-0), '0');
  assert.equal(canonicalJson('a"b\\c\n\t'), '"a\\"b\\\\c\\n\\t"');
  assert.equal(canonicalJson({ a: [] }), '{"a":[]}');
});

test('canonicalJson fails closed on values that are not unambiguous JSON data', () => {
  class Box {
    x = 1;
  }
  assert.throws(() => canonicalJson({ a: undefined }), /undefined value/);
  assert.throws(() => canonicalJson([undefined]), /unsupported value/);
  assert.throws(() => canonicalJson(Number.NaN), /non-finite/);
  assert.throws(() => canonicalJson(Number.POSITIVE_INFINITY), /non-finite/);
  assert.throws(() => canonicalJson(1n), /unsupported value/);
  assert.throws(() => canonicalJson(() => 1), /unsupported value/);
  assert.throws(() => canonicalJson(new Date()), /non-plain object/);
  assert.throws(() => canonicalJson(new Box()), /non-plain object/);
  assert.throws(() => canonicalJson(Symbol('x')), /unsupported value/);
  const cyclic: Record<string, unknown> = {};
  cyclic.self = cyclic;
  assert.throws(() => canonicalJson(cyclic), RangeError);
});

test('fingerprint is SHA-256 of canonical JSON: key-order independent, Unicode-exact', async () => {
  const params = { repo: 'acme/web', number: 73, options: { labels: ['approval', 'risk'], draft: true, note: 'héllo 🔐 中文' } };
  const reordered = { options: { note: 'héllo 🔐 中文', draft: true, labels: ['approval', 'risk'] }, number: 73, repo: 'acme/web' };
  assert.equal(fingerprint(params), await webSha256(canonicalJson(params)));
  assert.equal(paramsFingerprint(params), fingerprint(params));
  assert.equal(fingerprint(params), fingerprint(reordered));
  assert.notEqual(fingerprint({ text: '\u00e9' }), fingerprint({ text: 'e\u0301' }));
  assert.notEqual(fingerprint({ labels: ['a', 'b'] }), fingerprint({ labels: ['b', 'a'] }));
  assert.notEqual(fingerprint({ amount: 1 }), fingerprint({ amount: '1' }));
  assert.match(fingerprint(params), /^[0-9a-f]{64}$/);
});

test('base64url round-trips arbitrary bytes and rejects non-canonical input', () => {
  for (let length = 0; length <= 8; length += 1) {
    const bytes = Uint8Array.from({ length }, (_, i) => (i * 53 + 7) & 0xff);
    const encoded = base64UrlEncode(bytes);
    assert.match(encoded, /^[A-Za-z0-9_-]*$/);
    assert.deepEqual(base64UrlDecode(encoded), bytes);
  }
  assert.equal(base64UrlEncode(Uint8Array.from([0xfb, 0xff, 0xbf])), '-_-_');
  assert.equal(base64UrlEncode(new Uint8Array()), '');
  assert.deepEqual(base64UrlDecode(''), new Uint8Array());
  assert.deepEqual(base64UrlDecode('AA'), new Uint8Array([0]));
  for (const bad of ['a', 'ab=', 'a+b', '/w', 'AB', '!!!!', 'A A']) {
    assert.equal(base64UrlDecode(bad), null, bad);
  }
});
