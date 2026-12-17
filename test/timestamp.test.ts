/**
 * RFC 3161 timestamp tests.
 *
 * The tokens used here are built by the TEST-ONLY local TSA in
 * tools/local-tsa.ts (no public TSA is contacted). As an independent check of
 * the CMS signature construction, the tests also verify the token signatures
 * with node:crypto's `verify` over the DER SET OF signedAttrs bytes located by
 * a separate test-side walker.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, verify as nodeVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  TIMESTAMP_HASH_ALGORITHM_OID, TIMESTAMP_VERSION, base64Decode, base64Encode, createReceiptTimestampRequest, createTimestampEvidence,
  createTimestampRequest, generateKeyPair, issueReceipt, parseTimestampToken, receiptDigest, sha256Hex, timestampImprint,
  verifyReceipt, verifyReceiptTimestamp, verifyTimestampToken,
} from '../src/index.ts';
import type { IssueReceiptInput, Receipt, TimestampEvidence, TimestampPublicKeyJwk } from '../src/index.ts';
import {
  derChildren, derContentBytes, derOid, derOidValue, derRead, derTlv,
} from '../src/der.ts';
import { MAX_TIMESTAMP_TOKEN_BYTES } from '../src/timestamp.ts';
import { createLocalTimestampToken, generateLocalTsaKey, LOCAL_TSA_POLICY_OID } from '../tools/local-tsa.ts';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const FIXTURE = join(REPO, 'vectors', 'timestamp-v1');
const readJson = (path: string): any => JSON.parse(readFileSync(path, 'utf8'));
const fixtureReceipt = readJson(join(FIXTURE, 'receipt.json')) as Receipt;
const fixtureRequest = readJson(join(FIXTURE, 'request.json'));
const fixtureEvidenceEc = readJson(join(FIXTURE, 'evidence-es256.json')) as TimestampEvidence;
const fixtureEvidenceRsa = readJson(join(FIXTURE, 'evidence-rs256.json')) as TimestampEvidence;
const fixtureManifest = readJson(join(FIXTURE, 'manifest.json'));
const fixtureTsaEcPublic = readJson(join(FIXTURE, 'tsa-keys', 'test-tsa-es256.public.json'));
const fixtureTsaRsaPublic = readJson(join(FIXTURE, 'tsa-keys', 'test-tsa-rs256.public.json'));
const fixtureIssuerPublic = readJson(join(REPO, 'vectors', 'receipt-v1', 'keys', 'test-issuer-key.public.json'));
const GEN_TIME = '2026-12-17T10:00:05.000Z';
const NOW = '2026-12-17T10:01:00.000Z';
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

const ec: { publicKeyJwk: TimestampPublicKeyJwk; privateKeyJwk: any; algorithm: 'ES256' } = await generateLocalTsaKey('ES256') as any;
const rsa: { publicKeyJwk: TimestampPublicKeyJwk; privateKeyJwk: any; algorithm: 'RS256' } = await generateLocalTsaKey('RS256') as any;
const otherEc = await generateLocalTsaKey('ES256');

function indexOfSubarray(haystack: Uint8Array, needle: Uint8Array, from = 0): number {
  outer: for (let i = from; i <= haystack.length - needle.length; i += 1) {
    for (let j = 0; j < needle.length; j += 1) if (haystack[i + j] !== needle[j]) continue outer;
    return i;
  }
  return -1;
}
function flip(bytes: Uint8Array, index: number, mask = 0x01): Uint8Array {
  const out = new Uint8Array(bytes);
  out[index] = (out[index] as number) ^ mask;
  return out;
}
function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

interface WalkedToken {
  signedBytes: Uint8Array;
  signatureDer: Uint8Array;
  signatureNode: ReturnType<typeof derRead>;
  eContent: Uint8Array;
  signedAttrsNode: ReturnType<typeof derRead> | undefined;
}
/** Test-side CMS walker (separate from the library parser) used to locate signed bytes and signature. */
function walkToken(token: Uint8Array): WalkedToken {
  const top = derRead(token, 0, token.length);
  const contentInfo = derChildren(token, top);
  const [signedDataNode] = derChildren(token, contentInfo[1]!);
  const sd = derChildren(token, signedDataNode!);
  const encapParts = derChildren(token, sd[2]!);
  const [eContentOctet] = derChildren(token, encapParts[1]!);
  const eContent = derContentBytes(token, eContentOctet!);
  let cursor = 3;
  while (sd[cursor] && (sd[cursor]!.tag === 0xa0 || sd[cursor]!.tag === 0xa1)) cursor += 1;
  const [signerInfo] = derChildren(token, sd[cursor]!);
  const si = derChildren(token, signerInfo!);
  let i = 3;
  let signedAttrsNode: ReturnType<typeof derRead> | undefined;
  if (si[i]!.tag === 0xa0) {
    signedAttrsNode = si[i];
    i += 1;
  }
  const signatureNode = si[i + 1]!;
  const signatureDer = derContentBytes(token, signatureNode);
  const signedBytes = signedAttrsNode ? derTlv(0x31, derContentBytes(token, signedAttrsNode)) : eContent;
  return { signedBytes, signatureDer, signatureNode, eContent, signedAttrsNode };
}

function verifyDetached(publicJwk: Record<string, unknown>, data: Uint8Array, signature: Uint8Array, algorithm: 'ES256' | 'RS256'): boolean {
  const key = createPublicKey({ key: publicJwk as any, format: 'jwk' });
  if (algorithm === 'ES256') return nodeVerify('sha256', data, { key, dsaEncoding: 'der' }, signature);
  return nodeVerify('sha256', data, key, signature);
}

const receiptKey = await generateKeyPair();
function makeReceipt(overrides: Record<string, unknown> = {}): Promise<Receipt> {
  const input: IssueReceiptInput = {
    privateKeyJwk: receiptKey.privateKeyJwk, issuerKeyId: receiptKey.keyId, issuer: { id: 'host-1' },
    actor: { type: 'agent', id: 'agent-ada' }, action: { service: 'demo', action: 'demo.run', resource: 'r-1' }, params: { n: 1 },
    decision: { decision: 'auto-approved', risk: 'low', reversibility: 'reversible' },
    outcome: { status: 'succeeded', startedAt: '2026-12-17T09:59:00.000Z', finishedAt: '2026-12-17T09:59:30.000Z' },
    issuedAt: '2026-12-17T10:00:00.000Z', ...overrides,
  } as IssueReceiptInput;
  return issueReceipt(input);
}

const tokenFor = async (overrides: Record<string, unknown> = {}) => createLocalTimestampToken({
  hashedMessage: fixtureManifest.imprint, privateKeyJwk: ec.privateKeyJwk, genTime: GEN_TIME, serialNumber: '1', ...overrides,
} as never);

test('createTimestampRequest builds a parseable DER RFC 3161 TimeStampReq', () => {
  assert.equal(TIMESTAMP_HASH_ALGORITHM_OID, '2.16.840.1.101.3.4.2.1');
  const digest = 'ab'.repeat(32);
  const request = createTimestampRequest({ digest });
  assert.equal(request.requestVersion, 1);
  assert.equal(request.hashAlgorithm, 'sha256');
  assert.equal(request.hashedMessage, digest);
  assert.equal(request.nonce, undefined);
  assert.equal(base64Encode(request.der), request.base64);
  assert.deepEqual(base64Decode(request.base64), request.der);
  const top = derRead(request.der, 0, request.der.length);
  assert.equal(top.tag, 0x30);
  assert.equal(top.end, request.der.length, 'no trailing bytes');
  const parts = derChildren(request.der, top);
  assert.equal(parts.length, 2, 'version + messageImprint (no nonce, no certReq)');
  assert.equal(parts[0]!.tag, 0x02);
  assert.deepEqual(Array.from(derContentBytes(request.der, parts[0]!)), [1], 'version INTEGER 1');
  assert.equal(parts[1]!.tag, 0x30);
  const imprint = derChildren(request.der, parts[1]!);
  assert.equal(imprint.length, 2);
  const alg = derChildren(request.der, imprint[0]!);
  assert.equal(alg.length, 2);
  assert.equal(derOidValue(request.der, alg[0]!), '2.16.840.1.101.3.4.2.1', 'hashAlgorithm OID id-sha256');
  assert.equal(alg[1]!.tag, 0x05, 'SHA-256 AlgorithmIdentifier parameters are NULL');
  assert.equal(imprint[1]!.tag, 0x04);
  assert.equal(derContentBytes(request.der, imprint[1]!).length, 32);
  assert.equal(Buffer.from(derContentBytes(request.der, imprint[1]!)).toString('hex'), digest);

  // Nonce and certReq are appended in RFC 3161 order.
  const withNonce = createTimestampRequest({ digest, nonce: 12345678901234567890n, certReq: true });
  const nonceParts = derChildren(withNonce.der, derRead(withNonce.der, 0, withNonce.der.length));
  assert.equal(nonceParts.length, 4);
  assert.equal(nonceParts[2]!.tag, 0x02);
  assert.equal(nonceParts[3]!.tag, 0x01);
  assert.equal(derContentBytes(withNonce.der, nonceParts[3]!)[0], 0xff, 'BOOLEAN TRUE is 0xFF in DER');
  assert.equal(withNonce.nonce, '12345678901234567890');
  // Deterministic for the same inputs.
  assert.deepEqual(createTimestampRequest({ digest, nonce: '12345678901234567890', certReq: true }).der, withNonce.der);
  assert.equal(createTimestampRequest({ digest: new Uint8Array(32).fill(0xab) }).base64, request.base64, 'bytes and hex digest agree');

  for (const bad of [null, undefined, {}, { digest: 'not-hex' }, { digest: 'AB'.repeat(32) }, { digest: 'ab'.repeat(31) }, { digest: new Uint8Array(31) }, { digest, nonce: -1 }, { digest, nonce: '12x' }, { digest, certReq: 'yes' }]) {
    assert.throws(() => createTimestampRequest(bad as never));
  }
});

test('the message imprint binding is SHA-256(UTF-8(receiptDigest)) and drives the request', () => {
  const digest = fixtureManifest.receiptDigest;
  assert.equal(timestampImprint(digest), fixtureManifest.imprint);
  assert.equal(timestampImprint(digest), sha256Hex(digest), 'imprint is the SHA-256 of the 64-hex digest string');
  assert.equal(fixtureRequest.receiptDigest, digest);
  assert.equal(fixtureRequest.imprint, fixtureManifest.imprint);
  assert.equal(fixtureRequest.hashedMessage, fixtureManifest.imprint);
  assert.equal(fixtureRequest.nonce, '20261217');
  assert.equal(fixtureRequest.hashAlgorithmOid, TIMESTAMP_HASH_ALGORITHM_OID);
  assert.throws(() => timestampImprint('not-hex'), /64 lowercase hex/);
  assert.throws(() => timestampImprint('AB'.repeat(32)), /64 lowercase hex/);

  // The committed fixture request can be reproduced byte-for-byte from the receipt and nonce.
  const reconstructed = createReceiptTimestampRequest(fixtureReceipt, { nonce: '20261217' });
  assert.equal(reconstructed.receiptDigest, digest);
  assert.equal(reconstructed.imprint, fixtureManifest.imprint);
  assert.equal(reconstructed.base64, fixtureRequest.requestBase64);
  // The committed receipt is a genuine receipt signed with the committed test-only issuer key.
  assert.equal(receiptDigest(fixtureReceipt), digest);
  assert.equal(fixtureReceipt.body.id, '7b2e4e1a-6a1e-4a5e-9a11-2f2f6f0a0001');
  assert.equal(fixtureManifest.testOnly, true);
});

test('fixture tokens parse: TSTInfo fields, signedAttrs messageDigest/contentType and signature algorithm', async () => {
  const ecToken = base64Decode(fixtureEvidenceEc.token)!;
  const rsaToken = base64Decode(fixtureEvidenceRsa.token)!;
  const parsedEc = parseTimestampToken(ecToken);
  assert.equal(parsedEc.version, 1);
  assert.equal(parsedEc.policy, LOCAL_TSA_POLICY_OID);
  assert.equal(parsedEc.hashAlgorithmOid, '2.16.840.1.101.3.4.2.1');
  assert.equal(parsedEc.hashedMessage, fixtureManifest.imprint);
  assert.equal(parsedEc.serialNumber, '01');
  assert.equal(parsedEc.genTime, GEN_TIME);
  assert.equal(parsedEc.genTimeRaw, '20261217100005Z');
  assert.equal(parsedEc.signatureAlgorithm, 'ecdsa-with-SHA256');
  assert.equal(parsedEc.signatureAlgorithmOid, '1.2.840.10045.4.3.2');
  assert.equal(parsedEc.signedAttributesPresent, true);
  assert.equal(parsedEc.contentTypeOid, '1.2.840.113549.1.9.16.1.4');
  assert.equal(parsedEc.messageDigest, parsedEc.eContentSha256);
  assert.equal(Array.from(parsedEc.messageDigest!).length, 64);
  const parsedRsa = parseTimestampToken(rsaToken);
  assert.equal(parsedRsa.signatureAlgorithm, 'sha256WithRSAEncryption');
  assert.equal(parsedRsa.signatureAlgorithmOid, '1.2.840.113549.1.1.11');
  assert.equal(parsedRsa.serialNumber, '02');
  assert.equal(parsedRsa.hashedMessage, fixtureManifest.imprint);
  assert.equal(parsedRsa.genTime, GEN_TIME);
  // The two tokens differ (algorithm, serial, signature) but carry the same TSTInfo digest input.
  assert.notEqual(parsedEc.signatureAlgorithm, parsedRsa.signatureAlgorithm);

  // A token without signedAttrs is accepted by the parser (signature then covers eContent).
  const noSa = await tokenFor({ includeSignedAttrs: false });
  const parsedNoSa = parseTimestampToken(noSa.tokenDer);
  assert.equal(parsedNoSa.signedAttributesPresent, false);
  assert.equal(parsedNoSa.messageDigest, undefined);
  assert.equal(parsedNoSa.contentTypeOid, undefined);
  assert.equal(parsedNoSa.genTime, GEN_TIME);

  // parseTimestampToken throws on malformed or truncated DER.
  for (const k of [0, 1, 2, 10, ecToken.length - 1]) {
    assert.throws(() => parseTimestampToken(ecToken.slice(0, k)));
  }
  assert.throws(() => parseTimestampToken(concat(ecToken, new Uint8Array([0x00]))));
  assert.throws(() => parseTimestampToken(null as never));
});

test('the token signature is over the DER SET OF signedAttrs (or eContent), cross-checked with node:crypto', async () => {
  for (const [evidence, publicKey, algorithm] of [
    [fixtureEvidenceEc, fixtureTsaEcPublic.publicKeyJwk, 'ES256'],
    [fixtureEvidenceRsa, fixtureTsaRsaPublic.publicKeyJwk, 'RS256'],
  ] as const) {
    const token = base64Decode(evidence.token)!;
    const walked = walkToken(token);
    assert.ok(walked.signedAttrsNode !== undefined);
    assert.equal(verifyDetached(publicKey, walked.signedBytes, walked.signatureDer, algorithm), true, `${algorithm}: node:crypto verifies over 0x31 SET OF signedAttrs`);
    // signedAttrs were passed to the signer as [0] IMPLICIT; signing the 0xA0-tagged bytes instead must fail.
    const implicitTagged = derTlv(0xa0, derContentBytes(token, walked.signedAttrsNode!));
    assert.equal(verifyDetached(publicKey, implicitTagged, walked.signatureDer, algorithm), false, `${algorithm}: the [0] IMPLICIT tag is not what is signed`);
    // The signature does not verify over eContent when signedAttrs are present.
    assert.equal(verifyDetached(publicKey, walked.eContent, walked.signatureDer, algorithm), false, `${algorithm}: not over eContent when signedAttrs exist`);
    // Matching verification through the library.
    const result = await verifyTimestampToken(token, { tsaPublicKeyJwk: publicKey, expectedHashedMessage: fixtureManifest.imprint });
    assert.equal(result.ok, true, JSON.stringify(result.errors));
    assert.deepEqual(result.checks, { structure: true, signature: true, imprint: true });
    assert.equal(result.tstInfo?.genTime, GEN_TIME);
  }
  // No signedAttrs: signature is over the eContent OCTET STRING contents (the DER TSTInfo).
  const noSa = await tokenFor({ includeSignedAttrs: false });
  const walked = walkToken(noSa.tokenDer);
  assert.equal(walked.signedAttrsNode, undefined);
  assert.equal(verifyDetached(ec.publicKeyJwk as any, walked.signedBytes, walked.signatureDer, 'ES256'), true);
  assert.equal(verifyDetached(ec.publicKeyJwk as any, derTlv(0x04, walked.eContent), walked.signatureDer, 'ES256'), false, 'the OCTET STRING wrapper is not signed, only its content');
  const result = await verifyTimestampToken(noSa.tokenDer, { tsaPublicKeyJwk: ec.publicKeyJwk, expectedHashedMessage: fixtureManifest.imprint });
  assert.equal(result.ok, true, JSON.stringify(result.errors));
});

test('verifyTimestampToken: wrong keys, wrong imprint, tampered signature and unsupported algorithms', async () => {
  const token = base64Decode(fixtureEvidenceEc.token)!;
  const rsaToken = base64Decode(fixtureEvidenceRsa.token)!;
  const ok = await verifyTimestampToken(token, { tsaPublicKeyJwk: fixtureTsaEcPublic.publicKeyJwk, expectedHashedMessage: fixtureManifest.imprint });
  assert.equal(ok.ok, true);

  const wrongImprint = await verifyTimestampToken(token, { tsaPublicKeyJwk: fixtureTsaEcPublic.publicKeyJwk, expectedHashedMessage: '00'.repeat(32) });
  assert.equal(wrongImprint.ok, false);
  assert.ok(wrongImprint.errors.some((e) => e.code === 'timestamp-imprint-mismatch'));
  assert.deepEqual(wrongImprint.checks, { structure: true, signature: true, imprint: false });

  const wrongKey = await verifyTimestampToken(token, { tsaPublicKeyJwk: otherEc.publicKeyJwk });
  assert.equal(wrongKey.ok, false);
  assert.ok(wrongKey.errors.some((e) => e.code === 'timestamp-signature-invalid'));
  assert.equal(wrongKey.checks.signature, false);

  // Key type must match the token's signature algorithm.
  const ecKeyForRsa = await verifyTimestampToken(rsaToken, { tsaPublicKeyJwk: fixtureTsaEcPublic.publicKeyJwk });
  assert.ok(ecKeyForRsa.errors.some((e) => e.code === 'timestamp-key-invalid'));
  const rsaKeyForEc = await verifyTimestampToken(token, { tsaPublicKeyJwk: fixtureTsaRsaPublic.publicKeyJwk });
  assert.ok(rsaKeyForEc.errors.some((e) => e.code === 'timestamp-key-invalid'));
  // Unknown option names are rejected (fail closed) before the token is parsed.
  for (const typo of ['expectedHash', 'expectedHashed', 'maxAgeMs', 'key']) {
    const typoResult = await verifyTimestampToken(token, { tsaPublicKeyJwk: fixtureTsaEcPublic.publicKeyJwk, [typo]: 'x' } as never);
    assert.equal(typoResult.ok, false, `unknown option ${typo}`);
    assert.ok(typoResult.errors.some((e) => e.code === 'timestamp-invalid-options' && e.path === typo), JSON.stringify(typoResult.errors));
    assert.deepEqual(typoResult.checks, { structure: false, signature: false });
  }
  // Missing pin, private material in the pin position, bad options.
  assert.ok((await verifyTimestampToken(token, {} as never)).errors.some((e) => e.code === 'timestamp-key-missing'));
  assert.ok((await verifyTimestampToken(token, { tsaPublicKeyJwk: { ...fixtureTsaEcPublic.publicKeyJwk, d: 'secret' } } as never)).errors.some((e) => e.code === 'timestamp-key-invalid'));
  assert.ok((await verifyTimestampToken(token, null as never)).errors.some((e) => e.code === 'timestamp-key-missing'));
  assert.ok((await verifyTimestampToken(rsaToken, { tsaPublicKeyJwk: fixtureTsaRsaPublic.publicKeyJwk })).ok);

  // Tampered signature bytes (located with the independent walker): flip the last content byte of the signature OCTET STRING.
  const walked = walkToken(token);
  const tampered = flip(token, walked.signatureNode.contentEnd - 1);
  const tamperedResult = await verifyTimestampToken(tampered, { tsaPublicKeyJwk: fixtureTsaEcPublic.publicKeyJwk });
  assert.equal(tamperedResult.ok, false);
  assert.ok(tamperedResult.errors.some((e) => e.code === 'timestamp-signature-invalid'));
  // Same last-byte flip on the RSA token.
  const rsaWalked = walkToken(rsaToken);
  const rsaTampered = await verifyTimestampToken(flip(rsaToken, rsaWalked.signatureNode.contentEnd - 1), { tsaPublicKeyJwk: fixtureTsaRsaPublic.publicKeyJwk });
  assert.ok(rsaTampered.errors.some((e) => e.code === 'timestamp-signature-invalid'));

  // Wrong ContentInfo contentType OID (signedData → another OID of the same length).
  const signedDataOid = derOid('1.2.840.113549.1.7.2');
  const sdIndex = indexOfSubarray(token, signedDataOid);
  assert.ok(sdIndex > 0);
  const badContentType = flip(token, sdIndex + signedDataOid.length - 1);
  const badContentTypeResult = await verifyTimestampToken(badContentType, { tsaPublicKeyJwk: fixtureTsaEcPublic.publicKeyJwk });
  assert.ok(badContentTypeResult.errors.some((e) => e.code === 'timestamp-content-type-invalid'), JSON.stringify(badContentTypeResult.errors));

  // Wrong signature algorithm OID (ecdsa-with-SHA256 → an unsupported OID of the same length).
  const ecdsaOid = derOid('1.2.840.10045.4.3.2');
  const ecdsaIndex = indexOfSubarray(token, ecdsaOid);
  assert.ok(ecdsaIndex > 0);
  const badAlg = await verifyTimestampToken(flip(token, ecdsaIndex + ecdsaOid.length - 1), { tsaPublicKeyJwk: fixtureTsaEcPublic.publicKeyJwk });
  assert.ok(badAlg.errors.some((e) => e.code === 'timestamp-unsupported-algorithm'), JSON.stringify(badAlg.errors));

  // Wrong eContentType OID (id-ct-TSTInfo → same-length OID); the first occurrence is eContentType, the second signedAttrs.
  const tstInfoOid = derOid('1.2.840.113549.1.9.16.1.4');
  const firstTstInfo = indexOfSubarray(token, tstInfoOid);
  const secondTstInfo = indexOfSubarray(token, tstInfoOid, firstTstInfo + 1);
  assert.ok(firstTstInfo > 0 && secondTstInfo > firstTstInfo);
  const badEContentType = await verifyTimestampToken(flip(token, firstTstInfo + tstInfoOid.length - 1), { tsaPublicKeyJwk: fixtureTsaEcPublic.publicKeyJwk });
  assert.ok(badEContentType.errors.some((e) => e.code === 'timestamp-content-type-invalid'), JSON.stringify(badEContentType.errors));
  const badAttrContentType = await verifyTimestampToken(flip(token, secondTstInfo + tstInfoOid.length - 1), { tsaPublicKeyJwk: fixtureTsaEcPublic.publicKeyJwk });
  assert.ok(badAttrContentType.errors.some((e) => e.code === 'timestamp-signed-attributes-invalid'), JSON.stringify(badAttrContentType.errors));
});

test('TSTInfo tampering (version, serialNumber, genTime, eContent) is rejected without throwing', async () => {
  const token = base64Decode(fixtureEvidenceEc.token)!;
  // Correctly signed tokens whose TSTInfo is invalid: verify must reject the TSTInfo itself.
  const versionTwo = await tokenFor({ tstInfoVersion: 2 });
  const versionResult = await verifyTimestampToken(versionTwo.tokenDer, { tsaPublicKeyJwk: ec.publicKeyJwk });
  assert.equal(versionResult.ok, false);
  assert.ok(versionResult.errors.some((e) => e.code === 'timestamp-tstinfo-invalid'), JSON.stringify(versionResult.errors));
  const zeroSerial = await tokenFor({ serialNumber: '0', allowZeroSerial: true });
  const serialResult = await verifyTimestampToken(zeroSerial.tokenDer, { tsaPublicKeyJwk: ec.publicKeyJwk });
  assert.equal(serialResult.ok, false);
  assert.ok(serialResult.errors.some((e) => e.code === 'timestamp-tstinfo-invalid'), JSON.stringify(serialResult.errors));

  // Tampering eContent bytes after signing breaks the signedAttrs messageDigest check (checked before TSTInfo fields).
  const { tokenDer, tstInfoDer } = await tokenFor({ genTime: GEN_TIME, serialNumber: '7' });
  const tstIndex = indexOfSubarray(tokenDer, tstInfoDer);
  assert.ok(tstIndex > 0);
  const tstNode = derRead(tstInfoDer, 0, tstInfoDer.length);
  const tst = derChildren(tstInfoDer, tstNode);
  const versionAt = tstIndex + tst[0]!.contentStart;
  const badVersion = flip(tokenDer, versionAt);
  const badVersionResult = await verifyTimestampToken(badVersion, { tsaPublicKeyJwk: ec.publicKeyJwk });
  assert.equal(badVersionResult.ok, false);
  assert.ok(badVersionResult.errors.some((e) => e.code === 'timestamp-signed-attributes-invalid'), JSON.stringify(badVersionResult.errors));
  // Tampered policy OID inside the TSTInfo.
  const policyAt = tstIndex + tst[1]!.contentEnd - 1;
  const badPolicy = await verifyTimestampToken(flip(tokenDer, policyAt), { tsaPublicKeyJwk: ec.publicKeyJwk });
  assert.equal(badPolicy.ok, false);
  assert.ok(badPolicy.errors.some((e) => e.code === 'timestamp-signed-attributes-invalid'));
  // genTime whose ASCII digit is flipped is rejected (either by the digest check or by GeneralizedTime parsing).
  const genTimeAt = tstIndex + tst[4]!.contentStart;
  const badGen = await verifyTimestampToken(flip(tokenDer, genTimeAt, 0x01), { tsaPublicKeyJwk: ec.publicKeyJwk });
  assert.equal(badGen.ok, false);
  assert.equal(badGen.checks.signature, false);

  // Every truncation and trailing garbage fails without throwing.
  for (const k of [0, 1, 2, 3, 4, 8, 16, 32, Math.floor(token.length / 2), token.length - 1]) {
    const result = await verifyTimestampToken(token.slice(0, k), { tsaPublicKeyJwk: fixtureTsaEcPublic.publicKeyJwk });
    assert.equal(result.ok, false, `truncation at ${k}`);
    const evidenceResult = await verifyReceiptTimestamp(fixtureReceipt, { timestampVersion: 1, receiptDigest: fixtureManifest.receiptDigest, token: base64Encode(token.slice(0, k)) }, { tsaPublicKeyJwk: fixtureTsaEcPublic.publicKeyJwk, now: NOW });
    assert.equal(evidenceResult.ok, false);
  }
  const trailing = await verifyTimestampToken(concat(token, new Uint8Array([0x00])), { tsaPublicKeyJwk: fixtureTsaEcPublic.publicKeyJwk });
  assert.equal(trailing.ok, false);
  for (const bad of [null, undefined, 42, 'token', []]) {
    const result = await verifyTimestampToken(bad as never, { tsaPublicKeyJwk: fixtureTsaEcPublic.publicKeyJwk });
    assert.equal(result.ok, false);
  }
});

test('verifyReceiptTimestamp verifies the committed ES256 and RSA fixtures and binds the receipt digest', async () => {
  assert.equal(TIMESTAMP_VERSION, 1);
  assert.equal(fixtureManifest.testOnly, true);
  // The receipt itself verifies against the committed test-only issuer key.
  const receiptResult = await verifyReceipt(fixtureReceipt, { issuerPublicKeyJwk: fixtureIssuerPublic.publicKeyJwk, now: Date.parse('2026-12-17T10:01:00.000Z') });
  assert.equal(receiptResult.ok, true, JSON.stringify(receiptResult.errors));
  assert.equal(receiptResult.digest, fixtureManifest.receiptDigest);

  for (const [evidence, publicKey, expectedSerial] of [
    [fixtureEvidenceEc, fixtureTsaEcPublic.publicKeyJwk, '01'],
    [fixtureEvidenceRsa, fixtureTsaRsaPublic.publicKeyJwk, '02'],
  ] as const) {
    assert.equal(evidence.timestampVersion, 1);
    assert.equal(evidence.receiptDigest, fixtureManifest.receiptDigest);
    assert.equal(timestampImprint(evidence.receiptDigest), fixtureManifest.imprint);
    const result = await verifyReceiptTimestamp(fixtureReceipt, evidence, {
      tsaPublicKeyJwk: publicKey as TimestampPublicKeyJwk, now: fixtureManifest.verifyAt.now, maxAgeMs: fixtureManifest.verifyAt.maxAgeMs,
    });
    assert.equal(result.ok, true, JSON.stringify(result.errors));
    assert.deepEqual(result.errors, []);
    assert.deepEqual(result.checks, { evidence: true, digest: true, token: true, signature: true, imprint: true, genTime: true, freshness: true });
    assert.equal(result.receiptDigest, fixtureManifest.receiptDigest);
    assert.equal(result.genTime, GEN_TIME);
    assert.equal(result.serialNumber, expectedSerial);
    assert.equal(result.policy, LOCAL_TSA_POLICY_OID);
  }
  // Without maxAgeMs, freshness is just "not in the future".
  const noAge = await verifyReceiptTimestamp(fixtureReceipt, fixtureEvidenceEc, { tsaPublicKeyJwk: fixtureTsaEcPublic.publicKeyJwk, now: NOW });
  assert.equal(noAge.ok, true);
  assert.equal(noAge.checks.freshness, true);
});

test('verifyReceiptTimestamp rejects stale/future times, wrong receipts, tampered evidence and bad keys', async () => {
  const options = { tsaPublicKeyJwk: fixtureTsaEcPublic.publicKeyJwk as TimestampPublicKeyJwk, now: NOW, maxAgeMs: 600000 };
  const genMs = Date.parse(GEN_TIME);
  // Boundary: exactly maxAge old is accepted; one ms older is stale.
  assert.equal((await verifyReceiptTimestamp(fixtureReceipt, fixtureEvidenceEc, { ...options, now: genMs + 600000 })).ok, true);
  const stale = await verifyReceiptTimestamp(fixtureReceipt, fixtureEvidenceEc, { ...options, now: genMs + 600001 });
  assert.equal(stale.ok, false);
  assert.ok(stale.errors.some((e) => e.code === 'timestamp-too-old'));
  assert.equal(stale.checks.freshness, false);
  assert.equal(stale.checks.genTime, true);
  // genTime in the future (relative to now) is rejected.
  const future = await verifyReceiptTimestamp(fixtureReceipt, fixtureEvidenceEc, { ...options, now: genMs - 1 });
  assert.equal(future.ok, false);
  assert.ok(future.errors.some((e) => e.code === 'timestamp-gen-time-in-future'));
  assert.equal(future.checks.genTime, false);
  assert.equal(future.checks.freshness, false);

  // A different receipt does not match the evidence digest.
  const otherReceipt = await makeReceipt({ params: { n: 2 } });
  const mismatch = await verifyReceiptTimestamp(otherReceipt, fixtureEvidenceEc, options);
  assert.equal(mismatch.ok, false);
  assert.ok(mismatch.errors.some((e) => e.code === 'timestamp-receipt-digest-mismatch'));
  assert.equal(mismatch.checks.digest, false);
  assert.equal(mismatch.checks.token, true);
  assert.equal(mismatch.checks.signature, true);
  assert.equal(mismatch.checks.imprint, true, 'the token still matches the evidence digest; the evidence does not match this receipt');

  // Tampering evidence.receiptDigest breaks both the receipt binding and the imprint check.
  const tamperedDigest: TimestampEvidence = { ...fixtureEvidenceEc, receiptDigest: '00'.repeat(32) };
  const tamperedDigestResult = await verifyReceiptTimestamp(fixtureReceipt, tamperedDigest, options);
  assert.equal(tamperedDigestResult.ok, false);
  assert.ok(tamperedDigestResult.errors.some((e) => e.code === 'timestamp-receipt-digest-mismatch'));
  assert.ok(tamperedDigestResult.errors.some((e) => e.code === 'timestamp-imprint-mismatch'));
  assert.equal(tamperedDigestResult.checks.imprint, false);

  // A token issued for a different digest (another receipt) fails the imprint check.
  const otherRequest = createReceiptTimestampRequest(otherReceipt);
  const otherToken = await createLocalTimestampToken({ hashedMessage: otherRequest.imprint, privateKeyJwk: ec.privateKeyJwk, genTime: GEN_TIME });
  const swappedEvidence = createTimestampEvidence(fixtureReceipt, otherToken.tokenDer);
  const swapped = await verifyReceiptTimestamp(fixtureReceipt, swappedEvidence, { ...options, tsaPublicKeyJwk: ec.publicKeyJwk });
  assert.equal(swapped.ok, false);
  assert.ok(swapped.errors.some((e) => e.code === 'timestamp-imprint-mismatch'));
  assert.equal(swapped.checks.signature, true, 'the token signature verifies with the key that signed it; only the imprint is wrong');

  // Tampered token bytes (invalid base64, truncated, bad signature) never throw and never verify.
  const tamperedToken = await verifyReceiptTimestamp(fixtureReceipt, { ...fixtureEvidenceEc, token: '!!!not-base64!!!' }, options);
  assert.equal(tamperedToken.ok, false);
  assert.ok(tamperedToken.errors.some((e) => e.code === 'timestamp-malformed'));
  const truncated = await verifyReceiptTimestamp(fixtureReceipt, { ...fixtureEvidenceEc, token: fixtureEvidenceEc.token.slice(0, 60) }, options);
  assert.equal(truncated.ok, false);
  const tokenBytes = base64Decode(fixtureEvidenceEc.token)!;
  const walked = walkToken(tokenBytes);
  const badSig = { ...fixtureEvidenceEc, token: base64Encode(flip(tokenBytes, walked.signatureNode.contentEnd - 1)) };
  const badSigResult = await verifyReceiptTimestamp(fixtureReceipt, badSig, options);
  assert.equal(badSigResult.ok, false);
  assert.ok(badSigResult.errors.some((e) => e.code === 'timestamp-signature-invalid'));
  // Evidence shape: wrong version, null, missing/invalid fields.
  for (const badEvidence of [
    null, undefined, 42, {}, { ...fixtureEvidenceEc, timestampVersion: 2 }, { ...fixtureEvidenceEc, timestampVersion: 1, receiptDigest: 'xyz' },
    { ...fixtureEvidenceEc, token: 42 }, { ...fixtureEvidenceEc, token: '' },
  ]) {
    const result = await verifyReceiptTimestamp(fixtureReceipt, badEvidence, options);
    assert.equal(result.ok, false, JSON.stringify(badEvidence));
  }
  // Keys and options.
  const noKey = await verifyReceiptTimestamp(fixtureReceipt, fixtureEvidenceEc, { now: NOW } as never);
  assert.equal(noKey.ok, false);
  assert.ok(noKey.errors.some((e) => e.code === 'timestamp-key-missing'));
  assert.equal(noKey.checks.evidence, true, 'evidence shape is valid even though the key is missing');
  assert.equal(noKey.checks.token, true, 'token structure is still checked/parsed');
  assert.equal(noKey.checks.signature, false, 'no signature check is possible without a pinned key');
  // Oversized tokens are rejected without parsing (bounded input).
  const huge = await verifyTimestampToken(new Uint8Array(MAX_TIMESTAMP_TOKEN_BYTES + 1), { tsaPublicKeyJwk: fixtureTsaEcPublic.publicKeyJwk });
  assert.equal(huge.ok, false);
  assert.ok(huge.errors.some((e) => e.code === 'timestamp-token-malformed' && /too large/.test(e.message)));
  const privatePin = await verifyReceiptTimestamp(fixtureReceipt, fixtureEvidenceEc, { ...options, tsaPublicKeyJwk: { ...(fixtureTsaEcPublic.publicKeyJwk as object), d: 'secret' } as never });
  assert.equal(privatePin.ok, false);
  assert.ok(privatePin.errors.some((e) => e.code === 'timestamp-key-invalid'));
  const wrongKey = await verifyReceiptTimestamp(fixtureReceipt, fixtureEvidenceEc, { ...options, tsaPublicKeyJwk: otherEc.publicKeyJwk });
  assert.equal(wrongKey.ok, false);
  assert.ok(wrongKey.errors.some((e) => e.code === 'timestamp-signature-invalid'));
  const badNow = await verifyReceiptTimestamp(fixtureReceipt, fixtureEvidenceEc, { ...options, now: 'not a time' });
  assert.equal(badNow.ok, false);
  assert.ok(badNow.errors.some((e) => e.code === 'timestamp-invalid-options'));
  const badAge = await verifyReceiptTimestamp(fixtureReceipt, fixtureEvidenceEc, { ...options, maxAgeMs: -1 });
  assert.equal(badAge.ok, false);
  assert.ok(badAge.errors.some((e) => e.code === 'timestamp-invalid-options'));
  // Unknown option names are rejected (fail closed): a typo cannot silently disable freshness or the key pin.
  for (const typo of ['maxAge', 'nowMs', 'key', 'expectedRoot']) {
    const typoResult = await verifyReceiptTimestamp(fixtureReceipt, fixtureEvidenceEc, { ...options, [typo]: 1000 } as never);
    assert.equal(typoResult.ok, false, `unknown option ${typo}`);
    assert.ok(typoResult.errors.some((e) => e.code === 'timestamp-invalid-options' && e.path === typo), JSON.stringify(typoResult.errors));
    assert.equal(typoResult.checks.evidence, false, 'unknown options fail before any check runs');
    assert.equal(typoResult.checks.signature, false);
  }
  // Malformed evidence.receiptDigest with no usable TSA key: only the real errors are reported (no spurious
  // timestamp-imprint-mismatch, because the expected imprint is not computable).
  const badDigestEvidence = { ...fixtureEvidenceEc, receiptDigest: 'not-hex' };
  const noKeyBadDigest = await verifyReceiptTimestamp(fixtureReceipt, badDigestEvidence, { now: NOW } as never);
  assert.equal(noKeyBadDigest.ok, false);
  assert.ok(noKeyBadDigest.errors.some((e) => e.code === 'timestamp-malformed' && e.path === 'receiptDigest'));
  assert.ok(noKeyBadDigest.errors.some((e) => e.code === 'timestamp-key-missing'));
  assert.equal(noKeyBadDigest.errors.some((e) => e.code === 'timestamp-imprint-mismatch'), false, 'no spurious imprint-mismatch when expectedImprint is not computable');
  assert.equal(noKeyBadDigest.checks.imprint, false);
  assert.equal(noKeyBadDigest.checks.token, true, 'the token structure is still parsed');
  const keyBadDigest = await verifyReceiptTimestamp(fixtureReceipt, badDigestEvidence, options);
  assert.equal(keyBadDigest.ok, false);
  assert.equal(keyBadDigest.errors.some((e) => e.code === 'timestamp-imprint-mismatch'), false);
  assert.equal(keyBadDigest.checks.imprint, false);
  assert.equal(keyBadDigest.checks.token, true);
  assert.equal(keyBadDigest.checks.signature, true);
  // Malformed receipt objects never throw.
  for (const badReceipt of [null, 42, 'receipt']) {
    const result = await verifyReceiptTimestamp(badReceipt, fixtureEvidenceEc, options);
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((e) => e.code === 'timestamp-receipt-invalid'));
  }
  const noOptions = await verifyReceiptTimestamp(fixtureReceipt, fixtureEvidenceEc, null as never);
  assert.equal(noOptions.ok, false);
});

test('timestamp evidence covers a no-signedAttrs test token, and base64 handling is strict', async () => {
  const receipt = await makeReceipt();
  const request = createReceiptTimestampRequest(receipt, { nonce: '99' });
  const noSa = await createLocalTimestampToken({ hashedMessage: request.imprint, privateKeyJwk: ec.privateKeyJwk, genTime: GEN_TIME, serialNumber: '3', includeSignedAttrs: false });
  const evidence = createTimestampEvidence(receipt, noSa.tokenDer);
  assert.equal(evidence.timestampVersion, 1);
  assert.equal(evidence.receiptDigest, receiptDigest(receipt));
  assert.equal(evidence.token, base64Encode(noSa.tokenDer));
  const result = await verifyReceiptTimestamp(receipt, evidence, { tsaPublicKeyJwk: ec.publicKeyJwk, now: NOW });
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  assert.equal(result.serialNumber, '03');
  // Tampering eContent in the no-signedAttrs token now breaks the signature directly (it is the signed data).
  const walked = walkToken(noSa.tokenDer);
  assert.equal(walked.signedAttrsNode, undefined);
  const tampered = flip(noSa.tokenDer, walked.signatureNode.contentEnd - 1);
  const tamperedResult = await verifyReceiptTimestamp(receipt, { ...evidence, token: base64Encode(tampered) }, { tsaPublicKeyJwk: ec.publicKeyJwk, now: NOW });
  assert.equal(tamperedResult.ok, false);
  // createTimestampEvidence accepts a base64 token string too; rejects malformed tokens/receipts.
  assert.deepEqual(createTimestampEvidence(receipt, base64Encode(noSa.tokenDer)), evidence);
  assert.throws(() => createTimestampEvidence(receipt, '!!!'), /base64/);
  assert.throws(() => createTimestampEvidence(receipt, ''));
  assert.throws(() => createTimestampEvidence({ bad: 10n } as never, noSa.tokenDer));

  // Strict standard base64.
  for (const bytes of [new Uint8Array(0), new Uint8Array([0]), new Uint8Array([0, 1]), new Uint8Array([0, 1, 2]), new Uint8Array(64).fill(255)]) {
    assert.deepEqual(base64Decode(base64Encode(bytes)), bytes);
  }
  assert.equal(base64Encode(new Uint8Array([0x68, 0x69])), 'aGk=');
  assert.equal(base64Encode(new Uint8Array([0xff, 0xff, 0xff])), '////');
  for (const bad of ['a', 'abc', 'ab=c', 'a===', 'ab==', 'aGk= ', ' aGk=', 'aGk=\n', 'aG\nk=', 'aGl=', '====', 'ab!d']) {
    assert.equal(base64Decode(bad), null, JSON.stringify(bad));
  }
  assert.equal(base64Decode('aGk=')?.length, 2);
  assert.throws(() => base64Encode('nope' as never));
});
