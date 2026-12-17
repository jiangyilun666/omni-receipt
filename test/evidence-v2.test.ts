/**
 * Evidence Pack v2 verification tests. The packs here are built in-test from the
 * committed evidence-v1 artefacts plus fresh test-only keys (Ed25519 supply key
 * from the contract's test vector B, guard anchor key, three witness keys, local
 * test TSA). The committed `vectors/evidence-v2/` fixture is checked separately
 * in `test/evidence-v2-fixture.test.ts`.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  EVIDENCE_ERROR_CODES, EVIDENCE_VERSION, EVIDENCE_VERSIONS, createEvidenceWitnessStatement, createGuardAuditAnchor,
  createReceiptTimestampRequest, createTimestampEvidence, generateKeyPair, receiptDigest, verifyEvidencePack,
  verifyGuardAuditChain,
} from '../src/index.ts';
import type {
  EvidencePackV2Checks, EvidenceWitnessStatement, GuardAuditAnchor, VerifyEvidencePackOptions, VerifyEvidencePackResult,
} from '../src/index.ts';
import { createLocalTimestampToken, generateLocalTsaKey } from '../tools/local-tsa.ts';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const V1 = join(REPO, 'vectors', 'evidence-v1');
const readJson = (path: string): any => JSON.parse(readFileSync(path, 'utf8'));
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;
const codes = (result: VerifyEvidencePackResult): string[] => result.errors.map((issue) => issue.code);
const hasCode = (result: VerifyEvidencePackResult, code: string): boolean => codes(result).includes(code);
const V2_CHECKS = [
  'structure', 'supply', 'supplySignature', 'evidenceId', 'guardAudit', 'guardRoot', 'guardAnchor', 'guardEvent',
  'receipt', 'receiptAnchor', 'witnessQuorum', 'timestamp', 'timestampPresent',
] as const;
const ALL_CHECKS_V1 = ['supply', 'evidenceId', 'guardAudit', 'guardRoot', 'guardEvent', 'receipt', 'receiptAnchor'] as const;

function assertV2Shape(result: VerifyEvidencePackResult): void {
  assert.equal(result.evidenceVersion, 2);
  assert.deepEqual(Object.keys(result.checks).sort(), [...V2_CHECKS].sort());
  for (const name of V2_CHECKS) assert.equal(typeof (result.checks as unknown as Record<string, unknown>)[name], 'boolean', name);
  const required = V2_CHECKS.filter((name) => name !== 'timestampPresent');
  assert.equal(
    result.ok,
    required.every((name) => (result.checks as unknown as Record<string, boolean>)[name] === true) && result.errors.length === 0,
    'ok must equal (all required v2 checks && no errors)',
  );
  for (const key of ['selfConsistent', 'supplySigned', 'guardAnchored', 'witnessed', 'timestamped'] as const) {
    assert.equal(typeof result.assurance[key], 'boolean', key);
  }
  assert.equal(typeof result.assurance.witnesses, 'object');
  for (const issue of result.errors) {
    assert.ok((EVIDENCE_ERROR_CODES as readonly string[]).includes(issue.code), `unknown evidence code ${issue.code}`);
    assert.equal(typeof issue.message, 'string');
    assert.ok(issue.message.length > 0);
  }
}
async function verifyV2(pack: unknown, options: unknown): Promise<VerifyEvidencePackResult> {
  const result = await verifyEvidencePack(pack as never, options as never);
  assertV2Shape(result);
  return result;
}
function expectV2Checks(result: VerifyEvidencePackResult, expected: Partial<Record<(typeof V2_CHECKS)[number], boolean>>, base = true): void {
  for (const name of V2_CHECKS) {
    assert.equal((result.checks as unknown as Record<string, boolean>)[name], expected[name] ?? base, `checks.${name}`);
  }
}

// ---- test-only Ed25519 supply key: contract vector B (seed/private key fixed, never production) ----
const SUPPLY_SEED_B64 = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8';
const SUPPLY_PUB_B64 = 'A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg';
const SUPPLY_PUBLIC_JWK = { kty: 'OKP' as const, crv: 'Ed25519' as const, x: SUPPLY_PUB_B64 };
const SUPPLY_PRIVATE_JWK = { kty: 'OKP', crv: 'Ed25519', x: SUPPLY_PUB_B64, d: SUPPLY_SEED_B64 };
const VECTOR_B_MESSAGE = 'agent-supply-v1:attestation:e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95';
const VECTOR_B_SIGNATURE = 'BJjebqZOjKWUAKCIFIhgtS9ze3z_9IJSA-ronjwe1OwenLLGIlpmeyZkAmfLHtRfoBzBfx_PBdsNeWQv26PKBg';
const APP_P256 = readJson(join(V1, 'keys', 'test-evidence-issuer-key.public.json')).publicKeyJwk;

async function ed25519Sign(message: string): Promise<string> {
  const subtle = globalThis.crypto.subtle;
  const key = await subtle.importKey('jwk', SUPPLY_PRIVATE_JWK as never, { name: 'Ed25519' }, false, ['sign']);
  const signature = new Uint8Array(await subtle.sign({ name: 'Ed25519' }, key, new TextEncoder().encode(message)));
  return Buffer.from(signature).toString('base64url');
}

// ---- base v2 pack built from the committed v1 fixture artefacts + fresh test-only keys ----
const V1_PACK = readJson(join(V1, 'evidence-pack.json'));
const ISSUER = readJson(join(V1, 'keys', 'test-evidence-issuer-key.public.json')).publicKeyJwk;
const APPROVER = readJson(join(V1, 'keys', 'test-evidence-approver-key.public.json')).publicKeyJwk;
const OTHER_ISSUER = readJson(join(V1, 'keys', 'test-evidence-other-key.public.json')).publicKeyJwk;
const NOW = '2026-12-17T00:01:00.000Z';
const FIXTURE_PARAMS = { to: 'alice@example.com', subject: 'hello' };
const ANCHOR_AT = '2026-12-17T00:00:30.000Z';
const WITNESS_AT = '2026-12-17T00:00:40.000Z';
const GEN_TIME = '2026-12-17T00:00:20.000Z';
const EXPECTED_ID = V1_PACK.evidenceId as string;
const SUPPLY_DIGEST = V1_PACK.supply.attestationDigest as string;
const GUARD_ROOT = V1_PACK.guard.root as string;
const RECEIPT_DIGEST = receiptDigest(V1_PACK.receipt);

const guardKey = await generateKeyPair();
const guardKey2 = await generateKeyPair();
const w1 = await generateKeyPair();
const w2 = await generateKeyPair();
const w3 = await generateKeyPair();
const w4 = await generateKeyPair();
const tsa = await generateLocalTsaKey('ES256');
const tsa2 = await generateLocalTsaKey('ES256');

const supplySigned = { ...clone(V1_PACK.supply), signature: { alg: 'Ed25519', keyId: 'sha256:test-supply-key', value: await ed25519Sign(`agent-supply-v1:attestation:${SUPPLY_DIGEST}`) } };
const anchor = await createGuardAuditAnchor({ auditRoot: GUARD_ROOT, chainLength: V1_PACK.guard.audit.length, signerKeyId: 'test-guard-anchor-key', signer: { id: 'host-1', name: 'Guard Host' }, privateKeyJwk: guardKey.privateKeyJwk, issuedAt: ANCHOR_AT });
const witnessStatements: EvidenceWitnessStatement[] = [
  await createEvidenceWitnessStatement({ evidenceId: EXPECTED_ID, supplyDigest: SUPPLY_DIGEST, guardRoot: GUARD_ROOT, receiptDigest: RECEIPT_DIGEST, witnessKeyId: 'witness-1', witness: { id: 'org-1', name: 'Witness One' }, privateKeyJwk: w1.privateKeyJwk, issuedAt: WITNESS_AT }),
  await createEvidenceWitnessStatement({ evidenceId: EXPECTED_ID, supplyDigest: SUPPLY_DIGEST, guardRoot: GUARD_ROOT, receiptDigest: RECEIPT_DIGEST, witnessKeyId: 'witness-2', witness: { id: 'org-2' }, privateKeyJwk: w2.privateKeyJwk, issuedAt: WITNESS_AT }),
  await createEvidenceWitnessStatement({ evidenceId: EXPECTED_ID, supplyDigest: SUPPLY_DIGEST, guardRoot: GUARD_ROOT, receiptDigest: RECEIPT_DIGEST, witnessKeyId: 'witness-3', privateKeyJwk: w3.privateKeyJwk, issuedAt: WITNESS_AT }),
];
const tsRequest = createReceiptTimestampRequest(V1_PACK.receipt);
const tsToken = await createLocalTimestampToken({ hashedMessage: tsRequest.imprint, privateKeyJwk: tsa.privateKeyJwk, algorithm: 'ES256', genTime: GEN_TIME, serialNumber: '1' });
const timestampEvidence = createTimestampEvidence(V1_PACK.receipt, tsToken.tokenDer);

const basePack = {
  evidenceVersion: 2,
  evidenceId: EXPECTED_ID,
  supply: supplySigned,
  guard: { audit: clone(V1_PACK.guard.audit), root: GUARD_ROOT, anchor },
  receipt: clone(V1_PACK.receipt),
  witnesses: clone(witnessStatements),
  timestamp: timestampEvidence,
};
const witnessKeys = { 'witness-1': w1.publicKeyJwk, 'witness-2': w2.publicKeyJwk, 'witness-3': w3.publicKeyJwk };
const baseOptions: VerifyEvidencePackOptions = {
  issuerPublicKeyJwk: ISSUER, approverPublicKeyJwk: APPROVER, supplyPublicKeyJwk: SUPPLY_PUBLIC_JWK, guardPublicKeyJwk: guardKey.publicKeyJwk,
  witnessKeys, witnessThreshold: 2, tsaPublicKeyJwk: tsa.publicKeyJwk, now: NOW, requireApproval: true, expectedParams: FIXTURE_PARAMS,
};
const clonePack = (): any => clone(basePack);

test('Ed25519 vector B (test-only seed) matches WebCrypto and signs a supply digest that v2 verifies', async () => {
  // Contract vector B: deterministic fixed-seed Ed25519 signature.
  assert.equal(await ed25519Sign(VECTOR_B_MESSAGE), VECTOR_B_SIGNATURE);
  // The base v2 pack's supply signature was produced by that same key; the valid pack verifies.
  assert.equal(supplySigned.signature.alg, 'Ed25519');
  assert.equal(supplySigned.signature.keyId, 'sha256:test-supply-key');
  assert.equal(EVIDENCE_VERSION, 2);
  assert.deepEqual([...EVIDENCE_VERSIONS], [1, 2]);
  const result = await verifyV2(basePack, baseOptions);
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  assert.equal(result.evidenceVersion, 2);
  assert.equal(result.evidenceId, EXPECTED_ID);
  assert.deepEqual(result.checks, {
    structure: true, supply: true, supplySignature: true, evidenceId: true, guardAudit: true, guardRoot: true, guardAnchor: true,
    guardEvent: true, receipt: true, receiptAnchor: true, witnessQuorum: true, timestamp: true, timestampPresent: true,
  });
  assert.deepEqual(result.assurance, {
    selfConsistent: true, supplySigned: true, guardAnchored: true, witnessed: true, timestamped: true,
    witnesses: { threshold: 2, distinct: 3, keyIds: ['witness-1', 'witness-2', 'witness-3'] },
  });
  // The supply digest is unchanged by adding the signature (signature excluded from digest body).
  assert.equal(basePack.supply.attestationDigest, SUPPLY_DIGEST);
  assert.equal(basePack.evidenceId, EXPECTED_ID);
});

test('v2 timestamp: absent keeps ok true; present without a pinned TSA key fails tsa-key-missing', async () => {
  const noTimestamp = clonePack();
  delete noTimestamp.timestamp;
  const options = { ...baseOptions } as Record<string, unknown>;
  delete options.tsaPublicKeyJwk;
  const result = await verifyV2(noTimestamp, options);
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  expectV2Checks(result, { timestamp: true, timestampPresent: false });
  assert.equal(result.assurance.timestamped, false);
  assert.equal(result.assurance.witnessed, true);
  assert.equal(result.assurance.selfConsistent, true);

  // Timestamp present but no tsaPublicKeyJwk option.
  const missing = await verifyV2(basePack, options);
  assert.equal(missing.ok, false);
  expectV2Checks(missing, { timestamp: false, timestampPresent: true });
  assert.equal(missing.assurance.timestamped, false);
  assert.ok(hasCode(missing, 'tsa-key-missing'));

  // Invalid TSA key option fails closed before any check.
  const badKey = await verifyV2(basePack, { ...baseOptions, tsaPublicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'x', y: 'y', d: 'secret' } });
  assert.equal(badKey.ok, false);
  expectV2Checks(badKey, {}, false);
  assert.ok(hasCode(badKey, 'tsa-key-invalid'));
  // Timestamp evidence for a different receipt (valid token over another digest) fails timestamp only.
  const otherReceipt = clone(basePack.receipt);
  otherReceipt.body.id = 'another-receipt';
  const otherEvidence = createTimestampEvidence(otherReceipt, tsToken.tokenDer);
  const wrongTimestamp = clonePack();
  wrongTimestamp.timestamp = otherEvidence;
  const tsResult = await verifyV2(wrongTimestamp, { ...baseOptions, tsaPublicKeyJwk: tsa2.publicKeyJwk });
  assert.equal(tsResult.ok, false);
  expectV2Checks(tsResult, { timestamp: false });
  assert.ok(hasCode(tsResult, 'timestamp-invalid'));
  // Tampered token token/characters fail timestamp-invalid and keep timestampPresent true.
  const tampered = clonePack();
  tampered.timestamp.token = `${tampered.timestamp.token.slice(0, -2)}${tampered.timestamp.token.endsWith('AA') ? 'AB' : 'AA'}`;
  const tamperedResult = await verifyV2(tampered, baseOptions);
  assert.equal(tamperedResult.ok, false);
  assert.equal(tamperedResult.checks.timestamp, false);
  assert.equal(tamperedResult.checks.timestampPresent, true);
  assert.equal(tamperedResult.assurance.timestamped, false);
  assert.ok(hasCode(tamperedResult, 'timestamp-invalid'));
  // Timestamp evidence for the fixture receipt but with the wrong TSA key.
  const wrongTsa = await verifyV2(basePack, { ...baseOptions, tsaPublicKeyJwk: tsa2.publicKeyJwk });
  assert.equal(wrongTsa.ok, false);
  expectV2Checks(wrongTsa, { timestamp: false });
  assert.ok(hasCode(wrongTsa, 'timestamp-invalid'));
  assert.match(wrongTsa.errors.map((e) => e.message).join(' '), /timestamp-signature-invalid/);
});

test('v2 supply signature: tamper, unsigned, wrong key, keyId expectation and body tamper', async () => {
  // Flip one character of signature.value.
  const flipped = clonePack();
  const sig: string = flipped.supply.signature.value;
  flipped.supply.signature.value = `${sig.slice(0, 10)}${sig[10] === 'A' ? 'B' : 'A'}${sig.slice(11)}`;
  const flipResult = await verifyV2(flipped, baseOptions);
  assert.equal(flipResult.ok, false);
  expectV2Checks(flipResult, { supplySignature: false });
  assert.ok(hasCode(flipResult, 'supply-signature-invalid'));
  assert.equal(flipResult.assurance.supplySigned, false);
  assert.equal(flipResult.checks.supply, true, 'supply body/digest still check out; only the signature is wrong');

  // Unsigned supply attestation.
  const unsigned = clonePack();
  delete unsigned.supply.signature;
  const unsignedResult = await verifyV2(unsigned, baseOptions);
  assert.equal(unsignedResult.ok, false);
  expectV2Checks(unsignedResult, { supplySignature: false });
  assert.ok(hasCode(unsignedResult, 'supply-signature-missing'));

  // Signature by a different Ed25519 key (valid shape, wrong signer) under the same pinned key.
  const forged = clonePack();
  const otherPair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']) as CryptoKeyPair;
  const otherPriv = await crypto.subtle.exportKey('jwk', otherPair.privateKey) as JsonWebKey;
  const subtleKey = await crypto.subtle.importKey('jwk', otherPriv, { name: 'Ed25519' }, false, ['sign']);
  const forgedSig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, subtleKey, new TextEncoder().encode(`agent-supply-v1:attestation:${SUPPLY_DIGEST}`)));
  forged.supply.signature.value = Buffer.from(forgedSig).toString('base64url');
  const forgedResult = await verifyV2(forged, baseOptions);
  assert.equal(forgedResult.ok, false);
  expectV2Checks(forgedResult, { supplySignature: false });
  assert.ok(hasCode(forgedResult, 'supply-signature-invalid'));

  // Wrong pinned supply key (valid Ed25519 public JWK of another key).
  const wrongKeyPair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']) as CryptoKeyPair;
  const wrongPub = await crypto.subtle.exportKey('jwk', wrongKeyPair.publicKey) as JsonWebKey;
  const wrongKeyResult = await verifyV2(basePack, { ...baseOptions, supplyPublicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: wrongPub.x } });
  assert.equal(wrongKeyResult.ok, false);
  expectV2Checks(wrongKeyResult, { supplySignature: false });
  assert.ok(hasCode(wrongKeyResult, 'supply-signature-invalid'));

  // keyId expectation and malformed signatures.
  const keyIdMismatch = await verifyV2(basePack, { ...baseOptions, expectedSupplyKeyId: 'sha256:other' });
  assert.equal(keyIdMismatch.ok, false);
  expectV2Checks(keyIdMismatch, { supplySignature: false });
  assert.ok(hasCode(keyIdMismatch, 'supply-key-id-mismatch'));
  for (const [mutate, label] of [
    [(p: any) => { p.supply.signature.alg = 'ES256'; }, 'alg'],
    [(p: any) => { p.supply.signature.extra = 'x'; }, 'extra signature member'],
    [(p: any) => { p.supply.signature.value = 'not-base64!'; }, 'bad base64'],
    [(p: any) => { p.supply.signature.value = 'AAAA'; }, 'short value'],
    [(p: any) => { p.supply.signature = 'nope'; }, 'non-object signature'],
  ] as const) {
    const p = clonePack();
    mutate(p);
    const r = await verifyV2(p, baseOptions);
    assert.equal(r.ok, false, label);
    expectV2Checks(r, { supplySignature: false });
    assert.ok(hasCode(r, 'supply-signature-invalid'), `${label}: ${codes(r).join(',')}`);
  }
  const noKey = clonePack();
  noKey.supply.signature.keyId = '';
  assert.ok(hasCode(await verifyV2(noKey, baseOptions), 'supply-signature-invalid'));

  // Supply body tampered without re-signing: digest mismatch (signature still over the claimed digest).
  const bodyTampered = clonePack();
  bodyTampered.supply.skill.name = 'tampered-skill';
  const bodyResult = await verifyV2(bodyTampered, baseOptions);
  assert.equal(bodyResult.ok, false);
  expectV2Checks(bodyResult, { supply: false });
  assert.ok(hasCode(bodyResult, 'supply-digest-mismatch'));

  // Supply options: missing/invalid key, unsigned v1 pack with v2 options still invalid-options.
  assert.ok(hasCode(await verifyV2(basePack, { ...baseOptions, supplyPublicKeyJwk: undefined }), 'supply-key-missing'));
  const badSupplyKey = await verifyV2(basePack, { ...baseOptions, supplyPublicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: SUPPLY_PUB_B64, d: SUPPLY_SEED_B64 } });
  assert.ok(hasCode(badSupplyKey, 'supply-key-invalid'));
  assert.ok(hasCode(await verifyV2(basePack, { ...baseOptions, supplyPublicKeyJwk: APP_P256 }), 'supply-key-invalid'));
  // v1 pack + v2 option: v1 path rejects the unknown option (v1 behaviour unchanged).
  const v1WithV2Option = await verifyEvidencePack(V1_PACK, { issuerPublicKeyJwk: ISSUER, approverPublicKeyJwk: APPROVER, now: NOW, supplyPublicKeyJwk: SUPPLY_PUBLIC_JWK } as never);
  assert.equal(v1WithV2Option.ok, false);
  assert.equal(v1WithV2Option.evidenceVersion, 1);
  assert.ok(hasCode(v1WithV2Option, 'invalid-options'));
});

test('v2 guard anchor: wrong key, missing, root/length mismatch, signer keyId, future date and unknown members', async () => {
  // Anchor signed by a different guard key (well-formed anchor for the same root/length).
  const otherAnchor = await createGuardAuditAnchor({ auditRoot: GUARD_ROOT, chainLength: basePack.guard.audit.length, signerKeyId: 'test-guard-anchor-key', privateKeyJwk: guardKey2.privateKeyJwk, issuedAt: ANCHOR_AT });
  const wrongSigner = clonePack();
  wrongSigner.guard.anchor = otherAnchor;
  const wrongSignerResult = await verifyV2(wrongSigner, baseOptions);
  assert.equal(wrongSignerResult.ok, false);
  expectV2Checks(wrongSignerResult, { guardAnchor: false });
  assert.ok(hasCode(wrongSignerResult, 'guard-anchor-signature-invalid'));
  assert.equal(wrongSignerResult.assurance.guardAnchored, false);

  // Wrong pinned guard key (valid P-256 key, but not the anchor signer).
  const wrongPin = await verifyV2(basePack, { ...baseOptions, guardPublicKeyJwk: guardKey2.publicKeyJwk });
  assert.equal(wrongPin.ok, false);
  expectV2Checks(wrongPin, { guardAnchor: false });
  assert.ok(hasCode(wrongPin, 'guard-anchor-signature-invalid'));

  // Missing anchor.
  const noAnchor = clonePack();
  delete noAnchor.guard.anchor;
  const noAnchorResult = await verifyV2(noAnchor, baseOptions);
  assert.equal(noAnchorResult.ok, false);
  expectV2Checks(noAnchorResult, { guardAnchor: false });
  assert.ok(hasCode(noAnchorResult, 'guard-anchor-missing'));

  // Anchor binds a different root.
  const otherRoot = await createGuardAuditAnchor({ auditRoot: 'ff'.repeat(32), chainLength: basePack.guard.audit.length, signerKeyId: 'test-guard-anchor-key', privateKeyJwk: guardKey.privateKeyJwk, issuedAt: ANCHOR_AT });
  const rootMismatch = clonePack();
  rootMismatch.guard.anchor = otherRoot;
  const rootResult = await verifyV2(rootMismatch, baseOptions);
  assert.equal(rootResult.ok, false);
  expectV2Checks(rootResult, { guardAnchor: false });
  assert.ok(hasCode(rootResult, 'guard-anchor-root-mismatch'));

  // Anchor binds a different chain length.
  const otherLength = await createGuardAuditAnchor({ auditRoot: GUARD_ROOT, chainLength: basePack.guard.audit.length + 1, signerKeyId: 'test-guard-anchor-key', privateKeyJwk: guardKey.privateKeyJwk, issuedAt: ANCHOR_AT });
  const lengthMismatch = clonePack();
  lengthMismatch.guard.anchor = otherLength;
  const lengthResult = await verifyV2(lengthMismatch, baseOptions);
  assert.equal(lengthResult.ok, false);
  expectV2Checks(lengthResult, { guardAnchor: false });
  assert.ok(hasCode(lengthResult, 'guard-anchor-chain-length-mismatch'));

  // Expected guard signer keyId label.
  const keyId = await verifyV2(basePack, { ...baseOptions, expectedGuardKeyId: 'some-other-signer' });
  assert.equal(keyId.ok, false);
  expectV2Checks(keyId, { guardAnchor: false });
  assert.ok(hasCode(keyId, 'guard-anchor-signer-key-id-mismatch'));
  const goodKeyId = await verifyV2(basePack, { ...baseOptions, expectedGuardKeyId: 'test-guard-anchor-key' });
  assert.equal(goodKeyId.ok, true, JSON.stringify(goodKeyId.errors));

  // Future-dated anchor.
  const futureAnchor = await createGuardAuditAnchor({ auditRoot: GUARD_ROOT, chainLength: basePack.guard.audit.length, signerKeyId: 'test-guard-anchor-key', privateKeyJwk: guardKey.privateKeyJwk, issuedAt: '2026-12-17T00:02:00.000Z' });
  const future = clonePack();
  future.guard.anchor = futureAnchor;
  const futureResult = await verifyV2(future, baseOptions);
  assert.equal(futureResult.ok, false);
  expectV2Checks(futureResult, { guardAnchor: false });
  assert.ok(hasCode(futureResult, 'guard-anchor-issued-in-future'));

  // Unknown anchor member (even if re-signed) and tampered anchor field.
  const extraAnchor = clone(anchor) as unknown as GuardAuditAnchor & { extra?: string };
  (extraAnchor as any).extra = 'x';
  const extra = clonePack();
  extra.guard.anchor = extraAnchor;
  const extraResult = await verifyV2(extra, baseOptions);
  assert.equal(extraResult.ok, false);
  expectV2Checks(extraResult, { guardAnchor: false });
  assert.ok(hasCode(extraResult, 'guard-anchor-invalid'));
  const tampered = clonePack();
  tampered.guard.anchor.chainLength = 99;
  const tamperedResult = await verifyV2(tampered, baseOptions);
  assert.equal(tamperedResult.ok, false);
  expectV2Checks(tamperedResult, { guardAnchor: false });
  assert.ok(hasCode(tamperedResult, 'guard-anchor-signature-invalid'));
  // Missing/invalid guard key option fails closed before checks.
  assert.ok(hasCode(await verifyV2(basePack, { ...baseOptions, guardPublicKeyJwk: undefined }), 'guard-key-missing'));
  assert.ok(hasCode(await verifyV2(basePack, { ...baseOptions, guardPublicKeyJwk: guardKey.privateKeyJwk }), 'guard-key-invalid'));
});

test('v2 strict guard events: unknown member, id format and in-place edits; v1 path still ignores them', async () => {
  // Unknown event member (hash not recomputed).
  const extra = clonePack();
  extra.guard.audit[0].extra = 'x';
  const extraResult = await verifyV2(extra, baseOptions);
  assert.equal(extraResult.ok, false);
  expectV2Checks(extraResult, { guardAudit: false, guardEvent: false });
  assert.ok(hasCode(extraResult, 'guard-chain-invalid'));
  assert.match(extraResult.errors.map((e) => e.message).join(' '), /\[invalid-event\]/);

  // Renamed display id: hashes still recompute, but v2 requires evt-NNNNNN.
  const renamed = clonePack();
  renamed.guard.audit[renamed.guard.audit.length - 1].id = 'evt-999999';
  const renamedResult = await verifyV2(renamed, baseOptions);
  assert.equal(renamedResult.ok, false);
  expectV2Checks(renamedResult, { guardAudit: false, guardEvent: false });
  const renamedMessage = renamedResult.errors.map((e) => e.message).join(' ');
  assert.ok(hasCode(renamedResult, 'guard-chain-invalid'));
  assert.match(renamedMessage, /\[id-mismatch\]/);

  // Edited event field without rehashing (resource changed): chain hash mismatch; root/anchor still bind the stored hash.
  const edited = clonePack();
  const executed = edited.guard.audit.find((e: any) => e.type === 'executed');
  executed.resource = 'someone-else@example.com';
  const editedResult = await verifyV2(edited, baseOptions);
  assert.equal(editedResult.ok, false);
  expectV2Checks(editedResult, { guardAudit: false, guardEvent: false });
  assert.equal(editedResult.checks.guardRoot, true, 'guard.root still equals the stored last-event hash');
  assert.equal(editedResult.checks.guardAnchor, true, 'anchor still binds guard.root and audit length');
  assert.ok(hasCode(editedResult, 'guard-chain-invalid'));

  // v1 path unchanged: renamed id and unknown event members still verify through evidenceVersion 1.
  const v1Renamed = clone(V1_PACK);
  v1Renamed.guard.audit[v1Renamed.guard.audit.length - 1].id = 'evt-999999';
  const v1Result = await verifyEvidencePack(v1Renamed, { issuerPublicKeyJwk: ISSUER, approverPublicKeyJwk: APPROVER, now: NOW });
  assert.equal(v1Result.ok, true, JSON.stringify(v1Result.errors));
  assert.equal(v1Result.evidenceVersion, 1);
  assert.deepEqual(Object.keys(v1Result.checks).sort(), [...ALL_CHECKS_V1].sort());

  // Guard-audit port unit checks: strict options gate the hardening; defaults keep v1 behaviour.
  const audit = clone(V1_PACK.guard.audit);
  assert.equal(verifyGuardAuditChain(audit).ok, true);
  assert.equal(verifyGuardAuditChain(audit, { strictIds: true, strictMembers: true }).ok, true);
  const badId = clone(audit);
  badId[1].id = 'evt-000099';
  assert.equal(verifyGuardAuditChain(badId).ok, true, 'default (v1) ignores the unhashed id');
  const badIdResult = verifyGuardAuditChain(badId, { strictIds: true });
  assert.equal(badIdResult.ok, false);
  assert.equal(badIdResult.reason, 'id-mismatch');
  assert.equal(badIdResult.errors[0]?.code, 'id-mismatch');
  assert.equal(badIdResult.brokenAtSeq, 2);
  const badMember = clone(audit);
  badMember[0].extra = 1;
  assert.equal(verifyGuardAuditChain(badMember).ok, true, 'default (v1) ignores unknown event members');
  const badMemberResult = verifyGuardAuditChain(badMember, { strictMembers: true });
  assert.equal(badMemberResult.ok, false);
  assert.equal(badMemberResult.errors[0]?.code, 'invalid-event');
  assert.equal(badMemberResult.reason, 'invalid-event');
  assert.equal(verifyGuardAuditChain(badMember, { strictIds: true }).ok, true, 'strictIds alone does not check members');
  // Options validation.
  assert.equal(verifyGuardAuditChain(audit, { strictIds: 'yes' } as never).errors[0]?.code, 'invalid-options');
  assert.equal(verifyGuardAuditChain(audit, { unknown: true } as never).errors[0]?.code, 'invalid-options');
});

test('v2 witness quorum: threshold, duplicate signers, same key under two keyIds, unknown key and head mismatch', async () => {
  // Trim to 1 witness with threshold 2.
  const one = clonePack();
  one.witnesses = [one.witnesses[0]];
  const oneResult = await verifyV2(one, baseOptions);
  assert.equal(oneResult.ok, false);
  expectV2Checks(oneResult, { witnessQuorum: false });
  assert.ok(hasCode(oneResult, 'evidence-witness-quorum-failed'));
  assert.match(oneResult.errors.map((e) => e.message).join(' '), /evidence-witness-quorum-threshold-not-met/);
  assert.equal(oneResult.assurance.witnessed, false);
  assert.equal(oneResult.assurance.witnesses.distinct, 1);

  // Empty / missing witnesses fail closed.
  for (const [mutate, label, structureOk] of [
    [(p: any) => { p.witnesses = []; }, 'empty witnesses', true],
    [(p: any) => { delete p.witnesses; }, 'missing witnesses', false],
    [(p: any) => { p.witnesses = 'nope'; }, 'non-array witnesses', false],
    [(p: any) => { p.witnesses = [null]; }, 'null statement', true],
  ] as const) {
    const p = clonePack();
    mutate(p);
    const r = await verifyV2(p, baseOptions);
    assert.equal(r.ok, false, label);
    expectV2Checks(r, { witnessQuorum: false, ...(structureOk ? {} : { structure: false }) });
    assert.ok(hasCode(r, 'evidence-witness-quorum-failed'), `${label}: ${codes(r).join(',')}`);
  }

  // Duplicate statement (same signer twice).
  const dup = clonePack();
  dup.witnesses = [dup.witnesses[0], dup.witnesses[0], dup.witnesses[1]];
  const dupResult = await verifyV2(dup, baseOptions);
  assert.equal(dupResult.ok, false);
  expectV2Checks(dupResult, { witnessQuorum: false });
  assert.ok(hasCode(dupResult, 'evidence-witness-quorum-failed'));
  assert.match(dupResult.errors.map((e) => e.message).join(' '), /duplicate-signer/);

  // Same key material pinned under two keyIds counts once (rejected as a duplicate).
  const aliasStatement = await createEvidenceWitnessStatement({ evidenceId: EXPECTED_ID, supplyDigest: SUPPLY_DIGEST, guardRoot: GUARD_ROOT, receiptDigest: RECEIPT_DIGEST, witnessKeyId: 'witness-alias', witness: { id: 'org-alias' }, privateKeyJwk: w1.privateKeyJwk, issuedAt: WITNESS_AT });
  const aliasPack = clonePack();
  aliasPack.witnesses = [aliasPack.witnesses[0], aliasStatement];
  const aliasResult = await verifyV2(aliasPack, { ...baseOptions, witnessKeys: { ...witnessKeys, 'witness-alias': w1.publicKeyJwk } });
  assert.equal(aliasResult.ok, false);
  expectV2Checks(aliasResult, { witnessQuorum: false });
  assert.equal(aliasResult.assurance.witnesses.distinct, 1);
  assert.match(aliasResult.errors.map((e) => e.message).join(' '), /duplicate-signer/);
  // With a genuinely distinct second witness the threshold count is reached, but the duplicate still fails the quorum.
  const aliasWithB = clonePack();
  aliasWithB.witnesses = [aliasWithB.witnesses[0], aliasStatement, aliasWithB.witnesses[1]];
  const aliasBResult = await verifyV2(aliasWithB, { ...baseOptions, witnessKeys: { ...witnessKeys, 'witness-alias': w1.publicKeyJwk } });
  assert.equal(aliasBResult.ok, false);
  assert.equal(aliasBResult.assurance.witnesses.distinct, 2);
  assert.ok(hasCode(aliasBResult, 'evidence-witness-quorum-failed'));

  // Unknown witness keyId (statement was signed with a key not in the pinned map).
  const unknown = clonePack();
  unknown.witnesses[2] = await createEvidenceWitnessStatement({ evidenceId: EXPECTED_ID, supplyDigest: SUPPLY_DIGEST, guardRoot: GUARD_ROOT, receiptDigest: RECEIPT_DIGEST, witnessKeyId: 'witness-x', privateKeyJwk: w4.privateKeyJwk, issuedAt: WITNESS_AT });
  const unknownResult = await verifyV2(unknown, baseOptions);
  assert.equal(unknownResult.ok, false);
  expectV2Checks(unknownResult, { witnessQuorum: false });
  assert.match(unknownResult.errors.map((e) => e.message).join(' '), /evidence-witness-key-missing/);

  // Wrong pinned key for witness-1.
  const wrongPin = await verifyV2(basePack, { ...baseOptions, witnessKeys: { ...witnessKeys, 'witness-1': w4.publicKeyJwk } });
  assert.equal(wrongPin.ok, false);
  expectV2Checks(wrongPin, { witnessQuorum: false });
  assert.match(wrongPin.errors.map((e) => e.message).join(' '), /evidence-witness-signature-invalid/);

  // Future-dated witness statement.
  const futureStatement = await createEvidenceWitnessStatement({ evidenceId: EXPECTED_ID, supplyDigest: SUPPLY_DIGEST, guardRoot: GUARD_ROOT, receiptDigest: RECEIPT_DIGEST, witnessKeyId: 'witness-3', privateKeyJwk: w3.privateKeyJwk, now: '2026-12-17T01:00:00.000Z' });
  const future = clonePack();
  future.witnesses[2] = futureStatement;
  assert.equal((await verifyV2(future, baseOptions)).ok, false);

  // Witness option errors fail closed before checks.
  assert.ok(hasCode(await verifyV2(basePack, { ...baseOptions, witnessKeys: undefined }), 'witness-keys-missing'));
  assert.ok(hasCode(await verifyV2(basePack, { ...baseOptions, witnessThreshold: 0 }), 'witness-threshold-invalid'));
  assert.ok(hasCode(await verifyV2(basePack, { ...baseOptions, witnessThreshold: undefined }), 'witness-threshold-invalid'));
  assert.ok(hasCode(await verifyV2(basePack, { ...baseOptions, witnessKeys: { ...witnessKeys, 'witness-9': w4.privateKeyJwk } }), 'witness-key-invalid'));
  assert.equal((await verifyV2(basePack, { ...baseOptions, witnessKeys: [] })).ok, false);
});

test('v2 evidenceId and receipt tampering: every affected check is reported', async () => {
  // evidenceId only: recomputation mismatch + witnesses bind the original id.
  const idTampered = clonePack();
  idTampered.evidenceId = '00'.repeat(32);
  const idResult = await verifyV2(idTampered, baseOptions);
  assert.equal(idResult.ok, false);
  // guardEvent matches guard events against pack.evidenceId, so a changed evidenceId also breaks that match.
  expectV2Checks(idResult, { evidenceId: false, guardEvent: false, witnessQuorum: false });
  assert.ok(hasCode(idResult, 'evidence-id-mismatch'));
  assert.ok(hasCode(idResult, 'guard-event-missing'));
  assert.ok(hasCode(idResult, 'evidence-witness-quorum-failed'));
  assert.equal(idResult.evidenceId, undefined);

  // receipt action.paramsFingerprint edited (no re-sign): receipt, evidenceId, guardEvent and witness quorum fail.
  const paramsTampered = clonePack();
  paramsTampered.receipt.body.action.paramsFingerprint = 'ff'.repeat(32);
  const paramsResult = await verifyV2(paramsTampered, baseOptions);
  assert.equal(paramsResult.ok, false);
  // The witness quorum and the timestamp evidence bind receiptDigest(receipt), so editing the receipt also breaks both.
  expectV2Checks(paramsResult, { receipt: false, evidenceId: false, guardEvent: false, witnessQuorum: false, timestamp: false });
  assert.ok(hasCode(paramsResult, 'receipt-invalid'));
  assert.ok(hasCode(paramsResult, 'evidence-id-mismatch'));
  assert.ok(hasCode(paramsResult, 'guard-event-missing'));
  assert.ok(hasCode(paramsResult, 'evidence-witness-quorum-failed'));
  assert.ok(hasCode(paramsResult, 'timestamp-invalid'));
  assert.match(paramsResult.errors.map((e) => e.message).join(' '), /\[signature-invalid\]/);
  assert.equal(paramsResult.checks.receiptAnchor, true);
  assert.equal(paramsResult.checks.guardAnchor, true);

  // receipt resultSummary edited (no re-sign): receipt + witness quorum (receiptDigest changed).
  const summaryTampered = clonePack();
  summaryTampered.receipt.body.outcome.resultSummary = 'tampered summary';
  const summaryResult = await verifyV2(summaryTampered, baseOptions);
  assert.equal(summaryResult.ok, false);
  expectV2Checks(summaryResult, { receipt: false, witnessQuorum: false, timestamp: false });
  assert.ok(hasCode(summaryResult, 'receipt-invalid'));
  assert.ok(hasCode(summaryResult, 'evidence-witness-quorum-failed'));
  assert.ok(hasCode(summaryResult, 'timestamp-invalid'));

  // receipt.auditAnchor edited: receipt signature fails; anchor mismatch against guard.root.
  const anchorTampered = clonePack();
  anchorTampered.receipt.body.auditAnchor = 'ff'.repeat(32);
  const anchorResult = await verifyV2(anchorTampered, baseOptions);
  assert.equal(anchorResult.ok, false);
  expectV2Checks(anchorResult, { receipt: false, receiptAnchor: false, witnessQuorum: false, timestamp: false });
  assert.ok(hasCode(anchorResult, 'receipt-anchor-mismatch'));

  // Receipt signed by a different issuer key: receipt fails only (digests unchanged).
  const wrongIssuer = await verifyV2(basePack, { ...baseOptions, issuerPublicKeyJwk: OTHER_ISSUER });
  assert.equal(wrongIssuer.ok, false);
  expectV2Checks(wrongIssuer, { receipt: false });
  assert.ok(hasCode(wrongIssuer, 'receipt-invalid'));
});

test('v2 options: unknown keys rejected; missing/invalid keys fail closed; malformed packs never throw', async () => {
  // Unknown option names (fail closed).
  for (const typo of ['supplyKey', 'guardAnchorKey', 'witnessThresholds', 'tsaKey', 'expectedWitnessIds']) {
    const r = await verifyV2(basePack, { ...baseOptions, [typo]: 'x' });
    assert.equal(r.ok, false, typo);
    assert.ok(r.errors.some((e) => e.code === 'invalid-options' && e.path === typo), typo);
    expectV2Checks(r, {}, false);
  }
  // Missing v2 options.
  const noOptions = await verifyV2(basePack, { issuerPublicKeyJwk: ISSUER });
  assert.equal(noOptions.ok, false);
  for (const code of ['supply-key-missing', 'guard-key-missing', 'witness-keys-missing', 'witness-threshold-invalid']) {
    assert.ok(hasCode(noOptions, code), code);
  }
  // Invalid threshold / key maps.
  assert.ok(hasCode(await verifyV2(basePack, { ...baseOptions, witnessThreshold: 1.5 }), 'witness-threshold-invalid'));
  assert.ok(hasCode(await verifyV2(basePack, { ...baseOptions, witnessKeys: 'nope' }), 'invalid-options'));

  // Packs that do not even declare evidenceVersion 2 are rejected by the dispatcher (no v2 checks/assurance):
  // never throw, ok false, known code, closed vocabulary.
  for (const [label, pack] of [['null', null], ['undefined', undefined], ['number', 42], ['string', 'pack'], ['array', []], ['empty object', {}]] as const) {
    const result = await verifyEvidencePack(pack as never, baseOptions as never);
    assert.equal(result.ok, false, label);
    assert.equal(result.evidenceVersion, undefined, label);
    assert.ok(result.errors.length > 0, label);
    for (const issue of result.errors) assert.ok((EVIDENCE_ERROR_CODES as readonly string[]).includes(issue.code));
  }
  // Malformed packs that declare evidenceVersion 2 never throw and keep the v2 result shape.
  const malformed: Array<[string, unknown]> = [
    ['version 2 with no v2 keys', { ...clone(V1_PACK), evidenceVersion: 2 }],
    ['version 2 null supply', { ...clonePack(), supply: null }],
    ['version 2 array supply', { ...clonePack(), supply: [] }],
    ['version 2 guard null', { ...clonePack(), guard: null }],
    ['version 2 guard audit null', (() => { const p = clonePack(); p.guard.audit = null; return p; })()],
    ['version 2 guard root missing', (() => { const p = clonePack(); delete p.guard.root; return p; })()],
    ['version 2 receipt null', { ...clonePack(), receipt: null }],
    ['version 2 timestamp null', { ...clonePack(), timestamp: null }],
    ['version 2 unknown top-level member', { ...clonePack(), extra: true }],
    ['version 2 evidenceId not hex', { ...clonePack(), evidenceId: 'xyz' }],
    ['version 2 missing evidenceId', (() => { const p = clonePack(); delete p.evidenceId; return p; })()],
    ['version 2 missing receipt', (() => { const p = clonePack(); delete p.receipt; return p; })()],
  ];
  for (const [label, pack] of malformed) {
    let result: VerifyEvidencePackResult | undefined;
    await assert.doesNotReject(async () => { result = await verifyV2(pack, baseOptions); }, label);
    assert.ok(result !== undefined, label);
    assert.equal(result.ok, false, `${label}: ${JSON.stringify(result.errors)}`);
    assert.ok(result.errors.length > 0, label);
  }
  // Cyclic supply: fail closed, no throw.
  const cyclic = clonePack();
  cyclic.supply.self = cyclic.supply;
  const cyclicResult = await verifyV2(cyclic, baseOptions);
  assert.equal(cyclicResult.ok, false);

  // Structural tampering: unknown top-level member and non-hex evidenceId both set structure false.
  assert.equal((await verifyV2({ ...clonePack(), extra: true }, baseOptions)).checks.structure, false);
  const badId = clonePack();
  badId.evidenceId = 'xyz';
  const badIdResult = await verifyV2(badId, baseOptions);
  assert.equal(badIdResult.checks.structure, false);
  assert.ok(hasCode(badIdResult, 'evidence-id-invalid'));
});
