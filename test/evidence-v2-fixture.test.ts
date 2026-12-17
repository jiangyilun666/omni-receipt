/**
 * Committed real evidence-v2 fixture: verifies the pack generated from real
 * agent-supply 5.1.0 (signed supply attestation), omni-guard 0.3.0 (audit chain)
 * and omni-receipt 0.6.0 (anchor, receipt, approval, witnesses, local-TSA
 * timestamp), plus tamper cases, the v2 CLI end-to-end and schema agreement.
 * All keys in vectors/evidence-v2/keys are TEST-ONLY.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  EVIDENCE_VERSION, EVIDENCE_VERSIONS, canonicalJson, computeEvidenceId, createGuardAuditAnchor, generateKeyPair,
  receiptDigest, sha256Hex, verifyEvidencePack,
} from '../src/index.ts';
import type { VerifyEvidencePackResult } from '../src/index.ts';
import { loadSchemas } from '../tools/load-suite.ts';
import { validateSchema } from '../tools/schema-validator.ts';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const V2 = join(REPO, 'vectors', 'evidence-v2');
const V1 = join(REPO, 'vectors', 'evidence-v1');
const CLI = join(REPO, 'src', 'cli.ts');
const readJson = (...parts: string[]): any => JSON.parse(readFileSync(join(...parts), 'utf8'));
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;
const codes = (result: VerifyEvidencePackResult): string[] => result.errors.map((issue) => issue.code);
const hasCode = (result: VerifyEvidencePackResult, code: string): boolean => codes(result).includes(code);

const PACK = readJson(V2, 'evidence-pack.json');
const MANIFEST = readJson(V2, 'manifest.json');
const PARAMS = readJson(V2, 'demo-params.json');
const ISSUER = readJson(V2, 'keys', 'test-evidence-v2-issuer-key.public.json').publicKeyJwk;
const APPROVER = readJson(V2, 'keys', 'test-evidence-v2-approver-key.public.json').publicKeyJwk;
const GUARD_KEY = readJson(V2, 'keys', 'test-evidence-v2-guard-anchor-key.public.json').publicKeyJwk;
const TSA_KEY = readJson(V2, 'keys', 'test-evidence-v2-tsa-key.public.json').publicKeyJwk;
const SUPPLY_KEY = MANIFEST.verificationInputs.supplyPublicKeyJwk;
const WITNESS_KEYS = {
  'test-evidence-v2-witness-1': readJson(V2, 'keys', 'test-evidence-v2-witness-1.public.json').publicKeyJwk,
  'test-evidence-v2-witness-2': readJson(V2, 'keys', 'test-evidence-v2-witness-2.public.json').publicKeyJwk,
  'test-evidence-v2-witness-3': readJson(V2, 'keys', 'test-evidence-v2-witness-3.public.json').publicKeyJwk,
};
const NOW = MANIFEST.verifyAt.now as string;
const OPTIONS = {
  issuerPublicKeyJwk: ISSUER, approverPublicKeyJwk: APPROVER, supplyPublicKeyJwk: SUPPLY_KEY, guardPublicKeyJwk: GUARD_KEY,
  witnessKeys: WITNESS_KEYS, witnessThreshold: 2, tsaPublicKeyJwk: TSA_KEY, now: NOW, requireApproval: true, expectedParams: PARAMS,
};
const V2_CHECK_KEYS = [
  'structure', 'supply', 'supplySignature', 'evidenceId', 'guardAudit', 'guardRoot', 'guardAnchor', 'guardEvent',
  'receipt', 'receiptAnchor', 'witnessQuorum', 'timestamp', 'timestampPresent',
] as const;

const SCHEMAS = loadSchemas(join(REPO, 'schema'));
const SCHEMA_CONTEXT = { schemas: SCHEMAS };

function assertV2Result(result: VerifyEvidencePackResult): void {
  assert.equal(result.evidenceVersion, 2);
  assert.deepEqual(Object.keys(result.checks).sort(), [...V2_CHECK_KEYS].sort());
  for (const key of ['selfConsistent', 'supplySigned', 'guardAnchored', 'witnessed', 'timestamped'] as const) {
    assert.equal(typeof result.assurance[key], 'boolean', key);
  }
}

test('committed evidence-v2 fixture verifies: real signed supply, guard anchor, witness quorum and timestamp', async () => {
  assert.equal(EVIDENCE_VERSION, 2);
  assert.deepEqual([...EVIDENCE_VERSIONS], [1, 2]);
  assert.equal(MANIFEST.evidenceVersion, 2);
  assert.equal(MANIFEST.testOnly, true);
  assert.equal(PACK.evidenceVersion, 2);
  assert.equal(MANIFEST.siblingCommits.agentSupply.commit, '87e90ff');
  assert.equal(MANIFEST.siblingCommits.agentSupply.dirty, false);
  assert.equal(MANIFEST.siblingCommits.omniGuard.commit, 'b831882');
  assert.equal(MANIFEST.siblingCommits.omniGuard.dirty, false);

  const result = await verifyEvidencePack(PACK, OPTIONS);
  assertV2Result(result);
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  for (const key of V2_CHECK_KEYS) assert.equal((result.checks as unknown as Record<string, boolean>)[key], true, `checks.${key}`);
  assert.deepEqual(result.assurance, {
    selfConsistent: true, supplySigned: true, guardAnchored: true, witnessed: true, timestamped: true,
    witnesses: { threshold: 2, distinct: 3, keyIds: ['test-evidence-v2-witness-1', 'test-evidence-v2-witness-2', 'test-evidence-v2-witness-3'] },
  });
  assert.equal(result.evidenceId, MANIFEST.expected.evidenceId);
  assert.equal(result.evidenceId, computeEvidenceId({
    action: PACK.receipt.body.action.action,
    paramsFingerprint: PACK.receipt.body.action.paramsFingerprint,
    supplyDigest: PACK.supply.attestationDigest,
  }));
  // Without requireApproval/expectedParams the pack still verifies.
  const minimal = await verifyEvidencePack(PACK, {
    issuerPublicKeyJwk: ISSUER, approverPublicKeyJwk: APPROVER, supplyPublicKeyJwk: SUPPLY_KEY, guardPublicKeyJwk: GUARD_KEY,
    witnessKeys: WITNESS_KEYS, witnessThreshold: 2, tsaPublicKeyJwk: TSA_KEY, now: NOW,
  });
  assert.equal(minimal.ok, true, JSON.stringify(minimal.errors));

  // The fixture README's regeneration record and the manifest's expected block must not drift from the committed pack.
  const readmeText = readFileSync(join(V2, 'README.md'), 'utf8');
  for (const value of [
    MANIFEST.expected.evidenceId, MANIFEST.expected.supplyDigest, MANIFEST.expected.guardRoot,
    MANIFEST.expected.receiptDigest, MANIFEST.expected.approvalId, MANIFEST.expected.supplyKeyId,
  ]) {
    assert.ok(readmeText.includes(value), `vectors/evidence-v2/README.md must record ${value}`);
  }
  // Manifest expectations match the recomputed values.
  assert.equal(PACK.supply.attestationDigest, MANIFEST.expected.supplyDigest);
  assert.equal(PACK.guard.root, MANIFEST.expected.guardRoot);
  assert.equal(PACK.guard.audit.length, MANIFEST.expected.guardChainLength);
  assert.equal(receiptDigest(PACK.receipt), MANIFEST.expected.receiptDigest);
  assert.equal(PACK.guard.anchor.auditRoot, PACK.guard.root);
  assert.equal(PACK.guard.anchor.chainLength, PACK.guard.audit.length);
  assert.equal(PACK.guard.anchor.signer.keyId, MANIFEST.expected.guardSignerKeyId);
  assert.equal(PACK.receipt.body.id, MANIFEST.expected.receiptId);
  assert.equal(PACK.receipt.body.approval.payload.approvalId, MANIFEST.expected.approvalId);
  assert.equal(PACK.timestamp.timestampVersion, 1);
  assert.equal(PACK.timestamp.receiptDigest, MANIFEST.expected.receiptDigest);
  assert.equal(MANIFEST.expected.timestampGenTime, '2026-12-17T00:00:25.000Z');
  // The supply digest is recomputed over the body WITHOUT attestationDigest AND signature (real agent-supply rule).
  const body: Record<string, unknown> = {};
  for (const key of Object.keys(PACK.supply)) {
    if (key === 'attestationDigest' || key === 'signature') continue;
    body[key] = PACK.supply[key];
  }
  assert.equal(sha256Hex(canonicalJson(body)), PACK.supply.attestationDigest);
  // The Ed25519 signature's keyId is the agent-supply key_id from the committed .pub key file.
  const supplyPub = readJson(V2, 'keys', 'test-supply-signing.pub');
  assert.equal(PACK.supply.signature.alg, 'Ed25519');
  assert.equal(PACK.supply.signature.keyId, supplyPub.key_id);
  assert.equal(PACK.supply.signature.keyId, MANIFEST.expected.supplyKeyId);
  assert.deepEqual(SUPPLY_KEY, { kty: 'OKP', crv: 'Ed25519', x: supplyPub.public_key });
  // The guard audit is the real approval flow with strict ids (a real omni-guard 0.3.0 chain).
  assert.deepEqual(PACK.guard.audit.map((event: any) => `${event.id}:${event.type}/${event.result}`), [
    'evt-000001:approval_requested/pending', 'evt-000002:approval_approved/approved', 'evt-000003:executed/success',
  ]);
  const executed = PACK.guard.audit[2];
  assert.equal(executed.evidenceId, PACK.evidenceId);
  assert.equal(executed.fingerprint, PACK.receipt.body.action.paramsFingerprint);
  assert.equal(executed.approvalId, PACK.receipt.body.approval.payload.approvalId);
  // Witness statements carry the exact head values and are signed with the fixture witness keyIds.
  for (const statement of PACK.witnesses) {
    assert.equal(statement.evidenceWitnessVersion, 1);
    assert.equal(statement.evidenceId, PACK.evidenceId);
    assert.equal(statement.supplyDigest, PACK.supply.attestationDigest);
    assert.equal(statement.guardRoot, PACK.guard.root);
    assert.equal(statement.receiptDigest, MANIFEST.expected.receiptDigest);
    assert.ok(Object.hasOwn(WITNESS_KEYS, statement.witness.keyId));
  }

  // Schemas: the v2 pack validates against evidence-pack-v2.schema.json (which references the anchor, witness,
  // timestamp and receipt schemas); the embedded anchor and witnesses validate against their own schemas too.
  assert.deepEqual(validateSchema(PACK, 'evidence-pack-v2.schema.json', SCHEMA_CONTEXT), []);
  for (const anchor of [PACK.guard.anchor]) {
    assert.deepEqual(validateSchema(anchor, 'guard-audit-anchor.schema.json', SCHEMA_CONTEXT), []);
  }
  for (const statement of PACK.witnesses) {
    assert.deepEqual(validateSchema(statement, 'evidence-witness.schema.json', SCHEMA_CONTEXT), []);
  }
  // The v1 pack does not fit the v2 schema and vice versa.
  const v1Pack = readJson(V1, 'evidence-pack.json');
  assert.ok(validateSchema(v1Pack, 'evidence-pack-v2.schema.json', SCHEMA_CONTEXT).length > 0);
  assert.ok(validateSchema(PACK, 'evidence-pack.schema.json', SCHEMA_CONTEXT).length > 0);
});

test('evidence-v2 fixture tampering: each independent attestation fails closed with the expected codes', async () => {
  // 1. Flipped supply signature character -> supply-signature-invalid; only supplySignature fails.
  const flipped = clone(PACK);
  const value: string = flipped.supply.signature.value;
  flipped.supply.signature.value = `${value.slice(0, 12)}${value[12] === 'A' ? 'B' : 'A'}${value.slice(13)}`;
  const flipResult = await verifyEvidencePack(flipped, OPTIONS);
  assertV2Result(flipResult);
  assert.equal(flipResult.ok, false);
  assert.equal(flipResult.checks.supplySignature, false);
  assert.equal(flipResult.checks.supply, true);
  assert.ok(hasCode(flipResult, 'supply-signature-invalid'));
  assert.equal(flipResult.assurance.supplySigned, false);

  // 2. Guard event edited in place (resource) without rehashing -> guard-chain-invalid; guardEvent also false.
  const edited = clone(PACK);
  edited.guard.audit[1].resource = 'mallory@example.com';
  const editResult = await verifyEvidencePack(edited, OPTIONS);
  assertV2Result(editResult);
  assert.equal(editResult.ok, false);
  assert.equal(editResult.checks.guardAudit, false);
  assert.equal(editResult.checks.guardEvent, false);
  assert.equal(editResult.checks.guardRoot, true);
  assert.equal(editResult.checks.guardAnchor, true);
  assert.ok(hasCode(editResult, 'guard-chain-invalid'));

  // 3. Receipt edited (paramsFingerprint) without re-signing: receipt, evidenceId, guardEvent, witness quorum and
  //    timestamp (which binds receiptDigest) all fail; the receipt anchor still matches guard.root.
  const receiptEdited = clone(PACK);
  receiptEdited.receipt.body.action.paramsFingerprint = 'ff'.repeat(32);
  const receiptResult = await verifyEvidencePack(receiptEdited, OPTIONS);
  assertV2Result(receiptResult);
  assert.equal(receiptResult.ok, false);
  for (const key of ['receipt', 'evidenceId', 'guardEvent', 'witnessQuorum', 'timestamp'] as const) {
    assert.equal((receiptResult.checks as unknown as Record<string, boolean>)[key], false, key);
  }
  assert.equal(receiptResult.checks.receiptAnchor, true);
  for (const code of ['receipt-invalid', 'evidence-id-mismatch', 'guard-event-missing', 'evidence-witness-quorum-failed', 'timestamp-invalid']) {
    assert.ok(hasCode(receiptResult, code), code);
  }

  // 4. Witnesses trimmed to 1 with threshold 2 -> evidence-witness-quorum-failed; only witnessQuorum fails.
  const trimmed = clone(PACK);
  trimmed.witnesses = [trimmed.witnesses[0]];
  const trimResult = await verifyEvidencePack(trimmed, OPTIONS);
  assertV2Result(trimResult);
  assert.equal(trimResult.ok, false);
  assert.deepEqual(Object.entries(trimResult.checks).filter(([, ok]) => ok === false).map(([name]) => name), ['witnessQuorum']);
  assert.ok(hasCode(trimResult, 'evidence-witness-quorum-failed'));
  assert.equal(trimResult.assurance.witnessed, false);
  assert.equal(trimResult.assurance.witnesses.distinct, 1);

  // 5. Guard anchor signed by a different key: guard-anchor-signature-invalid; only guardAnchor fails.
  const attacker = await generateKeyPair();
  const otherAnchor = await createGuardAuditAnchor({
    auditRoot: PACK.guard.root, chainLength: PACK.guard.audit.length, signerKeyId: PACK.guard.anchor.signer.keyId,
    privateKeyJwk: attacker.privateKeyJwk, issuedAt: PACK.guard.anchor.issuedAt,
  });
  const anchorSwapped = clone(PACK);
  anchorSwapped.guard.anchor = otherAnchor;
  const anchorResult = await verifyEvidencePack(anchorSwapped, OPTIONS);
  assertV2Result(anchorResult);
  assert.equal(anchorResult.ok, false);
  assert.equal(anchorResult.checks.guardAnchor, false);
  assert.equal(anchorResult.checks.guardRoot, true);
  assert.ok(hasCode(anchorResult, 'guard-anchor-signature-invalid'));
  assert.equal(anchorResult.assurance.guardAnchored, false);

  // 6. Timestamp token tampered -> timestamp-invalid; timestampPresent stays true.
  const tsTampered = clone(PACK);
  const token: string = tsTampered.timestamp.token;
  tsTampered.timestamp.token = `${token.slice(0, -4)}${token.endsWith('AAAA') ? 'BBBB' : 'AAAA'}`;
  const tsResult = await verifyEvidencePack(tsTampered, OPTIONS);
  assertV2Result(tsResult);
  assert.equal(tsResult.ok, false);
  assert.equal(tsResult.checks.timestamp, false);
  assert.equal(tsResult.checks.timestampPresent, true);
  assert.ok(hasCode(tsResult, 'timestamp-invalid'));
  assert.equal(tsResult.assurance.timestamped, false);

  // 7. Timestamp removed and no TSA key: still ok, timestamp true, timestampPresent false, timestamped false.
  const noTs = clone(PACK);
  delete noTs.timestamp;
  const noTsOptions = { ...OPTIONS } as Record<string, unknown>;
  delete noTsOptions.tsaPublicKeyJwk;
  const noTsResult = await verifyEvidencePack(noTs, noTsOptions);
  assertV2Result(noTsResult);
  assert.equal(noTsResult.ok, true, JSON.stringify(noTsResult.errors));
  assert.equal(noTsResult.checks.timestamp, true);
  assert.equal(noTsResult.checks.timestampPresent, false);
  assert.equal(noTsResult.assurance.timestamped, false);
  assert.equal(noTsResult.assurance.selfConsistent, true);
  // Timestamp present without a TSA key fails closed.
  const noTsa = await verifyEvidencePack(PACK, noTsOptions);
  assert.equal(noTsa.ok, false);
  assert.ok(hasCode(noTsa, 'tsa-key-missing'));
  assert.equal(noTsa.checks.timestamp, false);
});

test('CLI evidence verify end-to-end on the evidence-v2 fixture (v2 flags, success and failures)', () => {
  const run = (args: string[]) => {
    const result = spawnSync(process.execPath, [CLI, 'evidence', 'verify', ...args], { cwd: REPO, encoding: 'utf8', timeout: 90_000 });
    return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
  };
  const baseArgs = [
    join(V2, 'evidence-pack.json'),
    '--issuer-key', join(V2, 'keys', 'test-evidence-v2-issuer-key.public.json'),
    '--approver-key', join(V2, 'keys', 'test-evidence-v2-approver-key.public.json'),
    '--supply-key', join(V2, 'keys', 'test-supply-signing.public.jwk.json'),
    '--guard-key', join(V2, 'keys', 'test-evidence-v2-guard-anchor-key.public.json'),
    '--witness-key', `test-evidence-v2-witness-1=${join(V2, 'keys', 'test-evidence-v2-witness-1.public.json')}`,
    '--witness-key', `test-evidence-v2-witness-2=${join(V2, 'keys', 'test-evidence-v2-witness-2.public.json')}`,
    '--witness-key', `test-evidence-v2-witness-3=${join(V2, 'keys', 'test-evidence-v2-witness-3.public.json')}`,
    '--witness-threshold', '2',
    '--tsa-key', join(V2, 'keys', 'test-evidence-v2-tsa-key.public.json'),
    '--now', NOW, '--require-approval', '--expected-params', join(V2, 'demo-params.json'), '--json',
  ];
  const ok = run(baseArgs);
  assert.equal(ok.status, 0, ok.stderr + ok.stdout);
  const okJson = JSON.parse(ok.stdout);
  assert.equal(okJson.ok, true);
  assert.equal(okJson.evidenceVersion, 2);
  assert.equal(okJson.evidenceId, MANIFEST.expected.evidenceId);
  for (const key of V2_CHECK_KEYS) assert.equal(okJson.checks[key], true, `checks.${key}`);
  assert.equal(okJson.assurance.supplySigned, true);
  assert.equal(okJson.assurance.guardAnchored, true);
  assert.equal(okJson.assurance.witnessed, true);
  assert.equal(okJson.assurance.timestamped, true);
  assert.deepEqual(okJson.assurance.witnesses, { threshold: 2, distinct: 3, keyIds: ['test-evidence-v2-witness-1', 'test-evidence-v2-witness-2', 'test-evidence-v2-witness-3'] });
  assert.equal(ok.stderr, '');

  const without = (flag: string): string[] => {
    const out: string[] = [];
    for (let i = 0; i < baseArgs.length; i += 1) {
      if (baseArgs[i] === flag) {
        if (flag === '--require-approval') continue;
        i += 1; // skip value too
        continue;
      }
      out.push(baseArgs[i] as string);
    }
    return out;
  };
  // Wrong pinned witness key for witness-1 -> exit 1, evidence-witness-quorum-failed.
  const wrongWitness = baseArgs.map((arg) => (arg.includes('test-evidence-v2-witness-1=') ? `test-evidence-v2-witness-1=${join(V2, 'keys', 'test-evidence-v2-witness-2.public.json')}` : arg));
  const wrongWitnessResult = run(wrongWitness);
  assert.equal(wrongWitnessResult.status, 1);
  assert.ok(JSON.parse(wrongWitnessResult.stdout).errors.some((e: any) => e.code === 'evidence-witness-quorum-failed'));

  // Missing --supply-key -> exit 1, supply-key-missing.
  const noSupply = run(without('--supply-key'));
  assert.equal(noSupply.status, 1);
  const noSupplyJson = JSON.parse(noSupply.stdout);
  assert.ok(noSupplyJson.errors.some((e: any) => e.code === 'supply-key-missing'));
  assert.equal(noSupplyJson.checks.supplySignature, false);
  // Missing --guard-key -> guard-key-missing; missing --tsa-key -> tsa-key-missing.
  assert.ok(JSON.parse(run(without('--guard-key')).stdout).errors.some((e: any) => e.code === 'guard-key-missing'));
  assert.ok(JSON.parse(run(without('--tsa-key')).stdout).errors.some((e: any) => e.code === 'tsa-key-missing'));
  // Threshold above the witness count -> exit 1.
  const highThreshold = [...baseArgs];
  highThreshold[highThreshold.indexOf('--witness-threshold') + 1] = '4';
  assert.equal(run(highThreshold).status, 1);
  // Wrong expected params -> exit 1 (receipt-invalid with params-mismatch + witness/timestamp fail).
  const wrongParams = baseArgs.map((arg) => (arg === join(V2, 'demo-params.json') ? join(V1, 'keys', 'test-evidence-issuer-key.public.json') : arg));
  assert.equal(run(wrongParams).status, 1);
  // Malformed --witness-key (no keyId=) and duplicate keyId are usage errors (exit 2).
  assert.equal(run([...baseArgs, '--witness-key', 'nope']).status, 2);
  assert.equal(run([...baseArgs, '--witness-key', `test-evidence-v2-witness-1=${join(V2, 'keys', 'test-evidence-v2-witness-1.public.json')}`]).status, 2);
  // A v1 pack with v2-only flags is rejected by the v1 path (unknown option -> invalid-options, exit 1).
  const v1WithV2Flags = run([
    join(V1, 'evidence-pack.json'), '--issuer-key', join(V1, 'keys', 'test-evidence-issuer-key.public.json'),
    '--approver-key', join(V1, 'keys', 'test-evidence-approver-key.public.json'), '--now', '2026-12-17T00:01:00.000Z',
    '--supply-key', join(V2, 'keys', 'test-supply-signing.public.jwk.json'), '--json',
  ]);
  assert.equal(v1WithV2Flags.status, 1);
  const v1Json = JSON.parse(v1WithV2Flags.stdout);
  assert.equal(v1Json.evidenceVersion, 1);
  assert.ok(v1Json.errors.some((e: any) => e.code === 'invalid-options'));
});

test('evidence-v1 fixture is untouched and still verifies through the v1 path', async () => {
  const v1Pack = readJson(V1, 'evidence-pack.json');
  const v1Auto = readJson(V1, 'evidence-pack-auto.json');
  const v1Issuer = readJson(V1, 'keys', 'test-evidence-issuer-key.public.json').publicKeyJwk;
  const v1Approver = readJson(V1, 'keys', 'test-evidence-approver-key.public.json').publicKeyJwk;
  assert.equal(v1Pack.evidenceVersion, 1);
  assert.equal(v1Pack.supply.signature, undefined, 'the v1 fixture supply stays unsigned');
  const result = await verifyEvidencePack(v1Pack, { issuerPublicKeyJwk: v1Issuer, approverPublicKeyJwk: v1Approver, now: '2026-12-17T00:01:00.000Z' });
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  assert.equal(result.evidenceVersion, 1);
  // v1 result keeps exactly the seven v1 checks and the v1-shaped assurance (all independent assurances false).
  assert.deepEqual(Object.keys(result.checks).sort(), ['evidenceId', 'guardAudit', 'guardEvent', 'guardRoot', 'receipt', 'receiptAnchor', 'supply']);
  assert.deepEqual(result.assurance, { selfConsistent: true, supplySigned: false, guardAnchored: false, witnessed: false, timestamped: false });
  const autoResult = await verifyEvidencePack(v1Auto, { issuerPublicKeyJwk: v1Issuer, now: '2026-12-17T00:01:00.000Z' });
  assert.equal(autoResult.ok, true, JSON.stringify(autoResult.errors));
  assert.equal(autoResult.evidenceVersion, 1);
});
