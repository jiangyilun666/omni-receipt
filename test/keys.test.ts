import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, sign as nodeSign, verify as nodeVerify } from 'node:crypto';
import {
  canonicalJson,
  generateKeyPair,
  keyIdFromPublicKeyJwk,
  sha256Hex,
  signMessage,
  verifyMessage,
} from '../src/index.ts';
import { base64UrlDecode, base64UrlEncode } from '../src/encoding.ts';

test('generateKeyPair exports a P-256 JWK pair with a derived keyId', async () => {
  const pair = await generateKeyPair();
  const { publicKeyJwk: pub, privateKeyJwk: priv, keyId } = pair;
  assert.equal(pub.kty, 'EC');
  assert.equal(pub.crv, 'P-256');
  assert.equal(typeof pub.x, 'string');
  assert.equal(typeof pub.y, 'string');
  assert.equal(pub.d, undefined);
  assert.equal(typeof priv.d, 'string');
  assert.equal(priv.x, pub.x);
  assert.equal(priv.y, pub.y);
  assert.equal(keyId, keyIdFromPublicKeyJwk(pub));
  assert.equal(keyId, sha256Hex(canonicalJson({ crv: 'P-256', kty: 'EC', x: pub.x, y: pub.y })));
  assert.match(keyId, /^[0-9a-f]{64}$/);
  // Extra JWK metadata is ignored when deriving the label.
  assert.equal(keyIdFromPublicKeyJwk({ ...pub, alg: 'ES256', key_ops: ['verify'], ext: true }), keyId);
  const second = await generateKeyPair();
  assert.notEqual(second.keyId, keyId);
  assert.throws(() => keyIdFromPublicKeyJwk({ ...pub, crv: 'P-384' } as never), /P-256/);
});

test('signMessage emits a raw 64-byte ES256 signature, verifies, and is randomized', async () => {
  const signer = await generateKeyPair();
  const other = await generateKeyPair();
  const message = `omni-receipt-v1:receipt:${'a'.repeat(64)}`;
  const signature = await signMessage(message, signer.privateKeyJwk);
  assert.match(signature, /^[A-Za-z0-9_-]+$/);
  assert.equal(base64UrlDecode(signature)?.length, 64);
  assert.deepEqual(await verifyMessage(message, signature, signer.publicKeyJwk), { ok: true });
  assert.deepEqual(await verifyMessage(`${message}x`, signature, signer.publicKeyJwk), { ok: false, reason: 'signature-invalid' });
  assert.deepEqual(await verifyMessage(message, signature, other.publicKeyJwk), { ok: false, reason: 'signature-invalid' });
  const again = await signMessage(message, signer.privateKeyJwk);
  assert.notEqual(again, signature);
  assert.deepEqual(await verifyMessage(message, again, signer.publicKeyJwk), { ok: true });
});

test('verifyMessage fails closed without throwing on malformed keys and signatures', async () => {
  const signer = await generateKeyPair();
  const message = 'hello';
  const signature = await signMessage(message, signer.privateKeyJwk);
  assert.deepEqual(await verifyMessage(message, base64UrlEncode(new Uint8Array(63)), signer.publicKeyJwk), { ok: false, reason: 'signature-invalid' });
  assert.deepEqual(await verifyMessage(message, 'not base64url!', signer.publicKeyJwk), { ok: false, reason: 'signature-invalid' });
  assert.deepEqual(await verifyMessage(message, 'AB', signer.publicKeyJwk), { ok: false, reason: 'signature-invalid' });
  const badKeys: unknown[] = [
    undefined,
    null,
    {},
    { ...signer.publicKeyJwk, kty: 'RSA' },
    { ...signer.publicKeyJwk, crv: 'P-384' },
    { ...signer.publicKeyJwk, x: undefined },
  ];
  for (const key of badKeys) {
    assert.deepEqual(await verifyMessage(message, signature, key as never), { ok: false, reason: 'key-invalid' });
  }
  for (const sig of [undefined, null, 42, {}, '', '!!!!', 'AAAA']) {
    const verdict = await verifyMessage(message, sig as never, signer.publicKeyJwk);
    assert.equal(verdict.ok, false);
  }
  const raw = base64UrlDecode(signature) as Uint8Array;
  const tampered = new Uint8Array(raw);
  tampered[10] = (tampered[10] as number) ^ 0x01;
  assert.deepEqual(await verifyMessage(message, base64UrlEncode(tampered), signer.publicKeyJwk), { ok: false, reason: 'signature-invalid' });
});

test('ES256 signatures interoperate with OpenSSL via node:crypto in IEEE-P1363 form', async () => {
  const pair = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const publicJwk = pair.publicKey.export({ format: 'jwk' }) as never;
  const privateJwk = pair.privateKey.export({ format: 'jwk' }) as never;
  const message = `omni-receipt-v1:receipt:${'b'.repeat(64)}`;
  const nodeSignature = nodeSign('sha256', Buffer.from(message, 'utf8'), { key: pair.privateKey, dsaEncoding: 'ieee-p1363' });
  assert.equal(nodeSignature.length, 64);
  assert.deepEqual(await verifyMessage(message, base64UrlEncode(new Uint8Array(nodeSignature)), publicJwk), { ok: true });
  const ourSignature = await signMessage(message, privateJwk);
  const raw = base64UrlDecode(ourSignature) as Uint8Array;
  assert.equal(raw.length, 64);
  const key = createPublicKey({ key: publicJwk, format: 'jwk' } as never);
  assert.equal(nodeVerify('sha256', Buffer.from(message, 'utf8'), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(raw)), true);
});
