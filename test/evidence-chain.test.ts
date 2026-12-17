import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  approvalSigningMessage,
  canonicalJson,
  generateKeyPair,
  issueApprovalAttestation,
  paramsFingerprint,
  receiptBodyDigest,
  receiptSigningMessage,
  sha256Hex,
  signMessage,
} from '../src/index.ts';
import {
  EVIDENCE_ERROR_CODES,
  EVIDENCE_VERSION,
  EVIDENCE_VERSIONS,
  computeEvidenceId,
  verifyEvidencePack,
} from '../src/evidence-chain.ts';
import type {
  EvidenceErrorCode,
  EvidenceIdInput,
  VerifyEvidencePackOptions,
  VerifyEvidencePackResult,
} from '../src/evidence-chain.ts';
import {
  GUARD_GENESIS_HASH,
  GUARD_AUDIT_ERROR_CODES,
  guardEventHash,
  verifyGuardAuditChain,
} from '../src/guard-audit.ts';
import { loadSchemas } from '../tools/load-suite.ts';
import { validateSchema } from '../tools/schema-validator.ts';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const VECTORS = join(REPO, 'vectors', 'evidence-v1');
const readJson = (relative: string): any => JSON.parse(readFileSync(join(VECTORS, relative), 'utf8'));

// ---- committed fixture (test-only keys; see vectors/evidence-v1/README.md) ----
const issuer = readJson('keys/test-evidence-issuer-key.public.json').publicKeyJwk;
const issuerPrivate = readJson('keys/test-evidence-issuer-key.private.json').privateKeyJwk;
const approver = readJson('keys/test-evidence-approver-key.public.json').publicKeyJwk;
const approverPrivate = readJson('keys/test-evidence-approver-key.private.json').privateKeyJwk;
const other = readJson('keys/test-evidence-other-key.public.json').publicKeyJwk;
const PACK: any = readJson('evidence-pack.json');
const AUTO_PACK: any = readJson('evidence-pack-auto.json');
const FIXTURE_EVIDENCE_ID: string = PACK.evidenceId;
const FIXTURE_PARAMS = { to: 'alice@example.com', subject: 'hello' };
const NOW = '2026-12-17T00:01:00.000Z';
const FIXTURE_OPTIONS: VerifyEvidencePackOptions = {
  issuerPublicKeyJwk: issuer, approverPublicKeyJwk: approver, now: NOW,
};

const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;
const codes = (result: VerifyEvidencePackResult): EvidenceErrorCode[] => result.errors.map((entry) => entry.code);
const hasCode = (result: VerifyEvidencePackResult, code: EvidenceErrorCode): boolean => codes(result).includes(code);
const ALL_CHECKS = ['evidenceId', 'guardAudit', 'guardEvent', 'guardRoot', 'receipt', 'receiptAnchor', 'supply'] as const;
const ALL_V2_CHECKS = [
  ...ALL_CHECKS, 'structure', 'supplySignature', 'guardAnchor', 'witnessQuorum', 'timestamp', 'timestampPresent',
] as const;

/** Shape/consistency invariants every result must satisfy (v1: 7 checks; v2: 13 checks + assurance). */
function assertResultShape(result: VerifyEvidencePackResult): void {
  const v2 = result.evidenceVersion === 2;
  const names = v2 ? ALL_V2_CHECKS : ALL_CHECKS;
  assert.deepEqual(Object.keys(result.checks).sort(), [...names].sort());
  for (const name of names) assert.equal(typeof (result.checks as Record<string, unknown>)[name], 'boolean', `checks.${name}`);
  const required = v2 ? ALL_V2_CHECKS.filter((name) => name !== 'timestampPresent') : ALL_CHECKS;
  assert.equal(
    result.ok,
    required.every((name) => (result.checks as Record<string, unknown>)[name] === true) && result.errors.length === 0,
    'ok must equal (all required checks && no errors)',
  );
  assert.equal(typeof result.assurance, 'object');
  for (const key of ['selfConsistent', 'supplySigned', 'guardAnchored', 'witnessed', 'timestamped'] as const) {
    assert.equal(typeof result.assurance[key], 'boolean', `assurance.${key}`);
  }
  if (!v2) {
    assert.deepEqual(result.assurance, { selfConsistent: result.ok, supplySigned: false, guardAnchored: false, witnessed: false, timestamped: false });
  } else {
    assert.equal(typeof result.assurance.witnesses, 'object');
  }
  for (const issue of result.errors) {
    assert.ok((EVIDENCE_ERROR_CODES as readonly string[]).includes(issue.code), `unknown error code ${String(issue.code)}`);
    assert.equal(typeof issue.message, 'string');
    assert.ok(issue.message.length > 0);
    if (issue.path !== undefined) assert.equal(typeof issue.path, 'string');
  }
  if (result.evidenceId !== undefined) {
    assert.match(result.evidenceId, /^[0-9a-f]{64}$/);
    assert.equal(result.checks.evidenceId, true, 'evidenceId is only reported when the identity check passed');
  }
}

const verify = (pack: unknown, options: Partial<VerifyEvidencePackOptions> = {}): Promise<VerifyEvidencePackResult> =>
  verifyEvidencePack(pack, { issuerPublicKeyJwk: issuer, ...options } as VerifyEvidencePackOptions);

async function run(pack: unknown, options: Partial<VerifyEvidencePackOptions> = {}): Promise<VerifyEvidencePackResult> {
  const result = await verify(pack, options);
  assertResultShape(result);
  return result;
}

/** Assert exactly which checks passed/failed; unnamed checks must equal `base`. */
function expectChecks(result: VerifyEvidencePackResult, expected: Partial<Record<(typeof ALL_CHECKS)[number], boolean>>, base = true): void {
  for (const name of ALL_CHECKS) {
    assert.equal(result.checks[name], expected[name] ?? base, `checks.${name}`);
  }
}

// ---- fixture helpers (test-side only; ECDSA signatures are randomized, verification is not) ----

/** Recompute every event hash and prevHash link in order, then update guard.root. */
function rechain(pack: any): void {
  let previous = GUARD_GENESIS_HASH;
  pack.guard.audit.forEach((event: any, index: number) => {
    event.seq = index + 1;
    event.prevHash = previous;
    event.hash = guardEventHash(event);
    previous = event.hash;
  });
  pack.guard.root = previous;
}

async function resignReceipt(pack: any): Promise<void> {
  const digest = receiptBodyDigest(pack.receipt.body);
  pack.receipt.signature = { alg: 'ES256', value: await signMessage(receiptSigningMessage(digest), issuerPrivate) };
}

/** Make the pack internally consistent again after editing guard events. */
async function reseal(pack: any): Promise<any> {
  rechain(pack);
  pack.receipt.body.auditAnchor = pack.guard.root;
  await resignReceipt(pack);
  return pack;
}

const executedEvents = (pack: any): any[] => pack.guard.audit.filter((event: any) => event.type === 'executed' && event.result === 'success');

/** Build an approval-less (auto-allowed) pack from the fixture: single executed event, no approval. */
async function makeAutoPack(): Promise<any> {
  const pack = clone(PACK);
  delete pack.receipt.body.approval;
  pack.receipt.body.decision.decision = 'auto-approved';
  const autoEvent = clone(executedEvents(pack)[0]);
  delete autoEvent.approvalId;
  delete autoEvent.approver;
  autoEvent.id = 'evt-000001';
  autoEvent.verdict = 'allow';
  autoEvent.reasonKeys = ['reason.autoApproved'];
  pack.guard.audit = [autoEvent];
  return reseal(pack);
}

/**
 * Rebuild the pack around an edited supply attestation: recompute its digest, the
 * evidenceId, update evidenceIds in the guard chain, re-chain, re-anchor the
 * receipt and re-sign it. The result is fully self-consistent.
 */
async function withSupply(pack: any, mutate: (supply: any) => void): Promise<any> {
  const copy = clone(pack);
  mutate(copy.supply);
  const { attestationDigest: _oldDigest, ...body } = copy.supply;
  copy.supply.attestationDigest = sha256Hex(canonicalJson(body));
  const newEvidenceId = computeEvidenceId({
    action: copy.receipt.body.action.action,
    paramsFingerprint: copy.receipt.body.action.paramsFingerprint,
    supplyDigest: copy.supply.attestationDigest,
  });
  copy.evidenceId = newEvidenceId;
  for (const event of copy.guard.audit) if (event.evidenceId !== undefined) event.evidenceId = newEvidenceId;
  return reseal(copy);
}

// ============================================================================
// Evidence identity (contract §1, test vector A)
// ============================================================================

test('test vector A: paramsFingerprint, supplyDigest and evidenceId match the independently computed constants', () => {
  // Independently computed in Node and Python by the lead/evidence owner (they agree).
  const EXPECTED_PARAMS_FINGERPRINT = '245994f028e1c68dd5102a28099721227e01326cedbb20d10686fb610c3ceb83';
  const EXPECTED_SUPPLY_DIGEST = 'e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95';
  const EXPECTED_EVIDENCE_ID = '60cf4258bd00e11c0cc790117b6f89eb9cd0410703ac509f0dca2428aa4177b9';
  // Supply body exactly as in contract §1 (no attestationDigest member).
  const supplyBody = {
    attestationVersion: 1,
    kind: 'agent-supply.skill-audit',
    issuedAt: '2026-12-17T00:00:00.000Z',
    skill: { files: [], name: 'demo-skill', version: '0.1.0' },
    verdict: 'pass',
    summary: { errors: 0, info: 0, warnings: 0 },
    findings: [],
  };
  const fingerprintValue = paramsFingerprint(FIXTURE_PARAMS);
  const supplyDigest = sha256Hex(canonicalJson(supplyBody));
  assert.equal(fingerprintValue, EXPECTED_PARAMS_FINGERPRINT);
  assert.equal(supplyDigest, EXPECTED_SUPPLY_DIGEST);

  // Extra independence: hash the canonical preimage with node:crypto (tests may use it; library may not).
  const preimage = canonicalJson({ action: 'email.send', paramsFingerprint: fingerprintValue, supplyDigest });
  assert.equal(preimage, '{"action":"email.send","paramsFingerprint":"245994f028e1c68dd5102a28099721227e01326cedbb20d10686fb610c3ceb83","supplyDigest":"e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95"}');
  const viaNodeCrypto = createHash('sha256').update(preimage, 'utf8').digest('hex');
  const computed = computeEvidenceId({ action: 'email.send', paramsFingerprint: fingerprintValue, supplyDigest });
  assert.equal(computed, viaNodeCrypto);
  assert.equal(computed, EXPECTED_EVIDENCE_ID);
});

test('computeEvidenceId is a pure canonical-JSON hash of exactly the three members and validates string inputs', () => {
  const base = { action: 'email.send', paramsFingerprint: 'a'.repeat(64), supplyDigest: 'b'.repeat(64) };
  const expected = createHash('sha256').update(canonicalJson(base), 'utf8').digest('hex');
  assert.equal(computeEvidenceId(base), expected);
  assert.equal(computeEvidenceId({ ...base, extra: 'ignored' } as unknown as EvidenceIdInput), expected, 'extra members are ignored');
  assert.equal(computeEvidenceId({ supplyDigest: base.supplyDigest, action: base.action, paramsFingerprint: base.paramsFingerprint }), expected);
  // Only strings are required: a different (non-64-hex) scheme is a reproducible id, matching omni-guard's helper.
  assert.equal(computeEvidenceId({ action: 'a', paramsFingerprint: 'fp', supplyDigest: 'sd' }), sha256Hex('{"action":"a","paramsFingerprint":"fp","supplyDigest":"sd"}'));
  for (const bad of [null, undefined, 'x', 42, [], {}, { action: 'a', paramsFingerprint: 'b' }, { action: 1, paramsFingerprint: 'b', supplyDigest: 'c' }, { action: 'a', paramsFingerprint: null, supplyDigest: 'c' }]) {
    assert.throws(() => computeEvidenceId(bad as never), TypeError);
  }
});

// ============================================================================
// Committed fixture
// ============================================================================

test('committed evidence-pack fixture verifies; all checks pass and the recomputed evidenceId is returned', async () => {
  // 0.6.0: the verifier implements versions 1 and 2; the committed v1 fixture stays evidenceVersion 1 and
  // verifies through the unchanged v1 path.
  assert.equal(EVIDENCE_VERSION, 2);
  assert.deepEqual([...EVIDENCE_VERSIONS], [1, 2]);
  assert.equal(PACK.evidenceVersion, 1);
  assert.equal(PACK.evidenceId, FIXTURE_EVIDENCE_ID);
  assert.equal(PACK.receipt.body.action.action, 'email.send');
  assert.equal(PACK.receipt.body.action.service, 'email');
  assert.deepEqual(PACK.receipt.body.action.paramsFingerprint, paramsFingerprint(FIXTURE_PARAMS));
  assert.ok(PACK.receipt.body.approval, 'the committed pack is the approval-bearing variant');
  assert.equal(PACK.supply.verdict, 'pass');

  const result = await run(PACK, FIXTURE_OPTIONS);
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  expectChecks(result, {});
  assert.deepEqual(result.errors, []);
  assert.equal(result.evidenceId, FIXTURE_EVIDENCE_ID);
  // The evidenceId really is recomputed from the receipt action and the supply digest.
  assert.equal(result.evidenceId, computeEvidenceId({
    action: PACK.receipt.body.action.action,
    paramsFingerprint: PACK.receipt.body.action.paramsFingerprint,
    supplyDigest: PACK.supply.attestationDigest,
  }));
  // The fixture guard chain is verified independently by the ported chain checker.
  const chain = verifyGuardAuditChain(PACK.guard.audit, { expectedRoot: PACK.guard.root });
  assert.equal(chain.ok, true, JSON.stringify(chain.errors));
  assert.equal(chain.checked, PACK.guard.audit.length);
  assert.equal(chain.root, PACK.guard.root);
});

test('committed fixture: evidenceId and supply/guard/receipt linkage are real cross-artefact links', () => {
  // Guard events carry the pack evidenceId; executed event carries fingerprint and approvalId.
  const executed = executedEvents(PACK);
  assert.equal(executed.length, 1);
  assert.equal(executed[0].evidenceId, PACK.evidenceId);
  assert.equal(executed[0].fingerprint, PACK.receipt.body.action.paramsFingerprint);
  assert.equal(executed[0].approvalId, PACK.receipt.body.approval.payload.approvalId);
  assert.equal(PACK.receipt.body.auditAnchor, PACK.guard.root);
  // The approval_requested event from the same call also carries the evidenceId; approval_approved does not.
  const requested = PACK.guard.audit.find((event: any) => event.type === 'approval_requested');
  assert.equal(requested.evidenceId, PACK.evidenceId);
  const approved = PACK.guard.audit.find((event: any) => event.type === 'approval_approved');
  assert.equal('evidenceId' in approved, false);
  // Every fixture event's stored hash equals the ported guardEventHash, and hashes are chained.
  let previous = GUARD_GENESIS_HASH;
  for (const event of PACK.guard.audit) {
    assert.equal(event.prevHash, previous);
    assert.equal(event.hash, guardEventHash(event));
    previous = event.hash;
  }
  assert.equal(previous, PACK.guard.root);
});

test('committed auto-approved (approval-less) fixture: a real allow-path executed event verifies without an approver key', async () => {
  assert.equal('approval' in AUTO_PACK.receipt.body, false);
  assert.equal(AUTO_PACK.receipt.body.decision.decision, 'auto-approved');
  assert.equal(AUTO_PACK.receipt.body.action.action, 'file.read');
  assert.equal(AUTO_PACK.supply.attestationDigest, PACK.supply.attestationDigest, 'both fixtures embed the same supply attestation');
  assert.notEqual(AUTO_PACK.evidenceId, PACK.evidenceId, 'a different action/params gives a different evidenceId');
  const executed = executedEvents(AUTO_PACK);
  assert.equal(executed.length, 1);
  assert.equal('approvalId' in executed[0], false, 'an auto-allowed executed event carries no approvalId');
  assert.equal(executed[0].fingerprint, AUTO_PACK.receipt.body.action.paramsFingerprint, 'allow-path executed events carry the params fingerprint');
  assert.equal(executed[0].evidenceId, AUTO_PACK.evidenceId);
  assert.equal(AUTO_PACK.receipt.body.auditAnchor, AUTO_PACK.guard.root);

  const result = await verifyEvidencePack(AUTO_PACK, { issuerPublicKeyJwk: issuer, now: NOW });
  assertResultShape(result);
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  expectChecks(result, {});
  assert.equal(result.evidenceId, AUTO_PACK.evidenceId);

  const withApprover = await verifyEvidencePack(AUTO_PACK, { issuerPublicKeyJwk: issuer, approverPublicKeyJwk: approver, now: NOW });
  assertResultShape(withApprover);
  assert.equal(withApprover.ok, true, JSON.stringify(withApprover.errors));

  const required = await verifyEvidencePack(AUTO_PACK, { issuerPublicKeyJwk: issuer, now: NOW, requireApproval: true });
  assertResultShape(required);
  assert.equal(required.ok, false);
  expectChecks(required, { receipt: false });
  assert.ok(hasCode(required, 'receipt-invalid'));
  assert.match(required.errors.find((entry) => entry.code === 'receipt-invalid')?.message ?? '', /\[approval-missing\]/);
});

test('approval-less (auto-allowed) pack verifies without an approver key; requireApproval rejects it', async () => {
  const auto = await makeAutoPack();
  assert.deepEqual(executedEvents(auto).length, 1);
  assert.equal('approval' in auto.receipt.body, false);
  assert.equal('approvalId' in executedEvents(auto)[0], false);
  const result = await run(auto, { now: NOW });
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  expectChecks(result, {});
  assert.equal(result.evidenceId, FIXTURE_EVIDENCE_ID);

  const required = await run(auto, { now: NOW, requireApproval: true });
  assert.equal(required.ok, false);
  expectChecks(required, { receipt: false });
  assert.ok(hasCode(required, 'receipt-invalid'));
  assert.match(required.errors.find((entry) => entry.code === 'receipt-invalid')?.message ?? '', /\[approval-missing\]/);
});

// ============================================================================
// Supply attestation tampering
// ============================================================================

test('tampered supply: edited verdict without re-digesting fails digest and verdict; re-digested fail still fails the default verdict rule', async () => {
  // 1) edit verdict in place: digest no longer matches and the default verdict rule rejects "fail".
  const edited = clone(PACK);
  edited.supply.verdict = 'fail';
  const editedResult = await run(edited, FIXTURE_OPTIONS);
  assert.equal(editedResult.ok, false);
  expectChecks(editedResult, { supply: false });
  assert.ok(hasCode(editedResult, 'supply-digest-mismatch'));
  assert.ok(hasCode(editedResult, 'supply-verdict'));

  // 2) a consistent "fail" pack (digest, evidenceId, guard event, chain, anchor and receipt recomputed):
  //    it is accepted only with requireSupplyVerdict "any"; the default "pass" rejects just the verdict.
  const failing = await withSupply(PACK, (supply) => {
    supply.verdict = 'fail';
    supply.summary.errors = 1;
    supply.findings = [{ severity: 'error', code: 'fixture-error', message: 'demo failing finding', field: '' }];
  });
  assert.equal(failing.supply.verdict, 'fail');
  const strict = await run(failing, FIXTURE_OPTIONS);
  assert.equal(strict.ok, false);
  expectChecks(strict, { supply: false });
  assert.deepEqual(codes(strict), ['supply-verdict']);
  const relaxed = await run(failing, { ...FIXTURE_OPTIONS, requireSupplyVerdict: 'any' });
  assert.equal(relaxed.ok, true, JSON.stringify(relaxed.errors));
  expectChecks(relaxed, {});
});

test('tampered supply digest or content: supply fails; digest changes also break the evidenceId link', async () => {
  // Supply content edit (digest untouched): only the supply check fails.
  const content = clone(PACK);
  content.supply.findings[0].message += ' (tampered)';
  const contentResult = await run(content, FIXTURE_OPTIONS);
  assert.equal(contentResult.ok, false);
  expectChecks(contentResult, { supply: false });
  assert.ok(hasCode(contentResult, 'supply-digest-mismatch'));
  assert.equal(contentResult.evidenceId, FIXTURE_EVIDENCE_ID, 'evidenceId is computed from the stored digest, which is unchanged');

  // Digest edit: supply fails and the recomputed evidenceId no longer equals pack.evidenceId.
  const digest = clone(PACK);
  digest.supply.attestationDigest = 'a'.repeat(64);
  const digestResult = await run(digest, FIXTURE_OPTIONS);
  assert.equal(digestResult.ok, false);
  expectChecks(digestResult, { supply: false, evidenceId: false });
  assert.ok(hasCode(digestResult, 'supply-digest-mismatch'));
  assert.ok(hasCode(digestResult, 'evidence-id-mismatch'));
  assert.equal(digestResult.evidenceId, undefined);

  // Structural supply edits inside the same digest: structure is still validated before trust.
  for (const mutate of [
    (supply: any) => { supply.kind = 'something.else'; },
    (supply: any) => { supply.attestationVersion = 2; },
    (supply: any) => { supply.verdict = 'maybe'; },
    (supply: any) => { supply.summary.errors = -1; },
    (supply: any) => { supply.summary.note = 'extra'; },
    (supply: any) => { supply.skill.files[0].sha256 = 'xyz'; },
    (supply: any) => { supply.findings[0].severity = 'critical'; },
    (supply: any) => { supply.notes = 'unknown top-level member'; },
    (supply: any) => { delete supply.issuedAt; },
    (supply: any) => { supply.issuedAt = '2026-12-17 00:00:00'; },
    (supply: any) => { supply.findings[0].code = ''; },
  ]) {
    const broken = await withSupply(PACK, mutate); // digest and evidenceId recomputed, so only structure/verdict can fail
    const result = await run(broken, { ...FIXTURE_OPTIONS, requireSupplyVerdict: 'any' });
    assert.equal(result.ok, false);
    assert.equal(result.checks.supply, false);
    assert.ok(codes(result).includes('supply-invalid') || codes(result).includes('supply-verdict'), JSON.stringify(result.errors));
  }
});

// ============================================================================
// evidenceId tampering
// ============================================================================

test('wrong recomputed evidenceId fails the identity check and the guard-event lookup', async () => {
  const pack = clone(PACK);
  pack.evidenceId = 'b'.repeat(64);
  const result = await run(pack, FIXTURE_OPTIONS);
  assert.equal(result.ok, false);
  expectChecks(result, { evidenceId: false, guardEvent: false });
  assert.ok(hasCode(result, 'evidence-id-mismatch'));
  assert.ok(hasCode(result, 'guard-event-missing'));
  assert.equal(result.evidenceId, undefined);

  const malformed = clone(PACK);
  malformed.evidenceId = 'NOT-A-DIGEST';
  const malformedResult = await run(malformed, FIXTURE_OPTIONS);
  assert.equal(malformedResult.ok, false);
  expectChecks(malformedResult, { evidenceId: false, guardEvent: false });
  assert.ok(hasCode(malformedResult, 'evidence-id-invalid'));
  assert.equal(malformedResult.evidenceId, undefined);

  const missing = clone(PACK);
  delete missing.evidenceId;
  const missingResult = await run(missing, FIXTURE_OPTIONS);
  assert.equal(missingResult.ok, false);
  expectChecks(missingResult, { evidenceId: false, guardEvent: false });
  assert.ok(hasCode(missingResult, 'evidence-id-invalid'));
});

// ============================================================================
// Guard audit chain tampering
// ============================================================================

test('guard event tampering: every hashed field of a guard event breaks the chain', async () => {
  // Fields that participate in guardEventHash (requestId/errorCode/approvalId/approver/fingerprint/note
  // contribute '' when absent, so injecting any of them also changes the hash).
  const stringFields = ['prevHash', 'type', 'actor', 'agent', 'action', 'service', 'resource', 'riskLevel', 'verdict', 'result', 'requestId', 'errorCode', 'approvalId', 'approver', 'fingerprint', 'note', 'evidenceId'] as const;
  const mutations: Array<{ field: string; mutate: (event: any) => void }> = [
    { field: 'seq', mutate: (event) => { event.seq += 1; } },
    { field: 'ts', mutate: (event) => { event.ts += 1; } },
    { field: 'paramsMasked', mutate: (event) => { event.paramsMasked = { ...event.paramsMasked, injected: 'tamper' }; } },
    { field: 'reasonKeys', mutate: (event) => { event.reasonKeys = [...event.reasonKeys, 'reason.injected']; } },
    ...stringFields.map((field) => ({
      field,
      mutate: (event: any) => {
        if (field === 'prevHash' || field === 'evidenceId') event[field] = 'c'.repeat(64);
        else if (event[field] !== undefined) event[field] = `${String(event[field])}-tampered`;
        else event[field] = 'tampered';
      },
    })),
  ];
  // Run against both the first and the last event: the first tests per-event hashing; the last also changes the root.
  for (const position of [0, PACK.guard.audit.length - 1]) {
    for (const { field, mutate } of mutations) {
      const pack = clone(PACK);
      mutate(pack.guard.audit[position]);
      const result = await run(pack, FIXTURE_OPTIONS);
      assert.equal(result.ok, false, `field ${field} at position ${position}`);
      assert.equal(result.checks.guardAudit, false, `field ${field} at position ${position} must break guardAudit`);
      assert.ok(hasCode(result, 'guard-chain-invalid'), `field ${field} at position ${position}`);
    }
  }
});

test('guard chain structure: dropped, reordered, extra or malformed events fail the chain check', async () => {
  // Drop the middle event: the following prevHash no longer matches.
  const droppedMiddle = clone(PACK);
  droppedMiddle.guard.audit.splice(1, 1);
  const droppedMiddleResult = await run(droppedMiddle, FIXTURE_OPTIONS);
  assert.equal(droppedMiddleResult.ok, false);
  assert.equal(droppedMiddleResult.checks.guardAudit, false);
  assert.ok(hasCode(droppedMiddleResult, 'guard-chain-invalid'));
  assert.deepEqual(verifyGuardAuditChain(droppedMiddle.guard.audit).reason, 'sequence-gap');

  // Reorder two events: seq/prevHash break.
  const reordered = clone(PACK);
  [reordered.guard.audit[0], reordered.guard.audit[1]] = [reordered.guard.audit[1], reordered.guard.audit[0]];
  const reorderedResult = await run(reordered, FIXTURE_OPTIONS);
  assert.equal(reorderedResult.ok, false);
  assert.equal(reorderedResult.checks.guardAudit, false);
  assert.equal(verifyGuardAuditChain(reordered.guard.audit).ok, false);

  // Drop the first event: seq starts at 2 -> sequence-gap.
  const droppedFirst = clone(PACK);
  droppedFirst.guard.audit.shift();
  assert.equal(verifyGuardAuditChain(droppedFirst.guard.audit).reason, 'sequence-gap');
  const droppedFirstResult = await run(droppedFirst, FIXTURE_OPTIONS);
  assert.equal(droppedFirstResult.ok, false);
  expectChecks(droppedFirstResult, { guardAudit: false, guardEvent: true });

  // Drop the last (executed) event: the remaining prefix is a valid chain, but root and executed event break.
  const droppedLast = clone(PACK);
  droppedLast.guard.audit.pop();
  const droppedLastResult = await run(droppedLast, FIXTURE_OPTIONS);
  assert.equal(droppedLastResult.ok, false);
  expectChecks(droppedLastResult, { guardRoot: false, guardEvent: false });
  assert.equal(droppedLastResult.checks.guardAudit, true, 'a prefix of a valid chain is itself a valid chain');
  assert.ok(hasCode(droppedLastResult, 'guard-root-mismatch'));
  assert.ok(hasCode(droppedLastResult, 'guard-event-missing'));

  // Extra event appended with a valid hash: chain and root can be made valid, but the receipt anchor and event
  // link then fail until the receipt is re-signed (the issuer committed to the old root).
  const appended = clone(PACK);
  const extra = clone(appended.guard.audit[appended.guard.audit.length - 1]);
  extra.seq += 1;
  extra.prevHash = appended.guard.audit[appended.guard.audit.length - 1].hash;
  extra.type = 'approval_requested';
  extra.result = 'pending';
  extra.hash = guardEventHash(extra);
  appended.guard.audit.push(extra);
  appended.guard.root = extra.hash;
  const appendedResult = await run(appended, FIXTURE_OPTIONS);
  assert.equal(appendedResult.ok, false);
  expectChecks(appendedResult, { receiptAnchor: false });
  assert.ok(hasCode(appendedResult, 'receipt-anchor-mismatch'));

  // Malformed event / non-array audit / unknown guard member.
  const nonObject = clone(PACK);
  nonObject.guard.audit[1] = 'not-an-event';
  const nonObjectResult = await run(nonObject, FIXTURE_OPTIONS);
  assert.equal(nonObjectResult.ok, false);
  assert.equal(nonObjectResult.checks.guardAudit, false);
  assert.ok(hasCode(nonObjectResult, 'guard-chain-invalid'));

  const notArray = clone(PACK);
  notArray.guard.audit = { 0: PACK.guard.audit[0] };
  const notArrayResult = await run(notArray, FIXTURE_OPTIONS);
  assert.equal(notArrayResult.ok, false);
  expectChecks(notArrayResult, { guardAudit: false, guardRoot: false, guardEvent: false });
  assert.ok(hasCode(notArrayResult, 'guard-invalid'));

  const unknownGuardMember = clone(PACK);
  unknownGuardMember.guard.note = 'unexpected';
  const unknownResult = await run(unknownGuardMember, FIXTURE_OPTIONS);
  assert.equal(unknownResult.ok, false);
  assert.ok(hasCode(unknownResult, 'guard-invalid'));
});

test('guard event hashing: id and unknown extras are outside the hash (omni-guard port), evidenceId is inside only when present', async () => {
  const event = clone(PACK.guard.audit[PACK.guard.audit.length - 1]);
  const baseline = guardEventHash(event);
  assert.equal(baseline, event.hash);

  // `id` is a display label, not hashed by omni-guard, and unknown extras are ignored by the port.
  const withExtras = { ...clone(event), id: 'evt-999999', extra: 'ignored' };
  assert.equal(guardEventHash(withExtras), baseline);
  const renamed = clone(PACK);
  renamed.guard.audit[renamed.guard.audit.length - 1].id = 'evt-999999';
  assert.equal(verifyGuardAuditChain(renamed.guard.audit).ok, true, 'renaming the unhashed id does not break chain validity');
  // Documented limitation of the omni-guard hash port: the display id is outside the hash, so the
  // evidence verifier does not catch a renamed id on its own (the chain is still internally consistent).
  const renamedResult = await run(renamed, FIXTURE_OPTIONS);
  assert.equal(renamedResult.ok, true, 'the unhashed display id is not an integrity field in omni-guard 0.2.0');

  // evidenceId is included only when present: removing it changes the hash, adding it changes the hash.
  const withoutEvidenceId = clone(event);
  delete withoutEvidenceId.evidenceId;
  assert.notEqual(guardEventHash(withoutEvidenceId), baseline);
  // An explicit `undefined` member is the same as absent (not hashed).
  assert.equal(guardEventHash({ ...withoutEvidenceId, evidenceId: undefined }), guardEventHash(withoutEvidenceId));
  // Events without evidenceId (e.g. approval_approved) hash without the key; adding one changes the hash.
  const approved = clone(PACK.guard.audit.find((entry: any) => entry.type === 'approval_approved'));
  assert.equal('evidenceId' in approved, false);
  const approvedHash = guardEventHash(approved);
  assert.equal(approvedHash, approved.hash);
  assert.notEqual(guardEventHash({ ...approved, evidenceId: 'e'.repeat(64) }), approvedHash);
  // Absent optional string fields contribute '' (so an explicit undefined hashes the same as absent).
  assert.equal(guardEventHash({ ...clone(event), note: undefined, errorCode: undefined }), baseline);
  // Non-JSON values in hashed members fail closed instead of being coerced.
  assert.throws(() => guardEventHash({ ...clone(event), ts: Number.NaN }), TypeError);
  assert.throws(() => guardEventHash({ ...clone(event), ts: undefined }), TypeError);
  assert.throws(() => guardEventHash({ ...clone(event), paramsMasked: undefined }), TypeError);
  assert.throws(() => guardEventHash({ ...clone(event), reasonKeys: undefined }), TypeError);
  assert.throws(() => guardEventHash('not-an-object'), TypeError);
});

test('verifyGuardAuditChain matches omni-guard semantics: genesis, empty chain, expectedRoot, malformed input', () => {
  const chain = verifyGuardAuditChain(PACK.guard.audit);
  assert.equal(chain.ok, true);
  assert.equal(chain.checked, PACK.guard.audit.length);
  assert.equal(chain.root, PACK.guard.root);
  assert.deepEqual(chain.errors, []);

  const wrongRoot = verifyGuardAuditChain(PACK.guard.audit, { expectedRoot: 'f'.repeat(64) });
  assert.equal(wrongRoot.ok, false);
  assert.equal(wrongRoot.reason, 'root-mismatch');
  assert.equal(wrongRoot.root, PACK.guard.root);
  assert.equal(wrongRoot.checked, PACK.guard.audit.length);
  assert.ok(wrongRoot.errors.every((issue) => (GUARD_AUDIT_ERROR_CODES as readonly string[]).includes(issue.code)));

  const badExpectedRoot = verifyGuardAuditChain(PACK.guard.audit, { expectedRoot: 'nope' });
  assert.equal(badExpectedRoot.ok, false);
  assert.equal(badExpectedRoot.reason, 'invalid-options');
  assert.equal(verifyGuardAuditChain(PACK.guard.audit, { bogus: true } as never).ok, false);
  assert.equal(verifyGuardAuditChain(PACK.guard.audit, 'nope' as never).ok, false);

  const empty = verifyGuardAuditChain([]);
  assert.deepEqual(empty, { ok: true, checked: 0, root: GUARD_GENESIS_HASH, errors: [] });
  assert.equal(verifyGuardAuditChain([], { expectedRoot: GUARD_GENESIS_HASH }).ok, true);
  assert.equal(verifyGuardAuditChain([], { expectedRoot: PACK.guard.root }).ok, false);

  for (const malformed of [null, undefined, 'chain', 42, {}, [null], [{}], [{ ...clone(PACK.guard.audit[0]), hash: 'x' }]]) {
    const result = verifyGuardAuditChain(malformed);
    assert.equal(result.ok, false, JSON.stringify(malformed));
    assert.equal(typeof result.root, 'string');
    assert.ok(result.errors.length > 0);
  }
  // A non-JSON member on an otherwise valid event fails closed as a hash mismatch.
  const nanEvent = { ...clone(PACK.guard.audit[0]), paramsMasked: { x: Number.NaN } };
  const nanChain = verifyGuardAuditChain([nanEvent]);
  assert.equal(nanChain.ok, false);
  assert.equal(nanChain.reason, 'hash-mismatch');
});

test('guard root tampering: chain still valid, root and receipt anchor fail; re-anchoring restores them', async () => {
  const pack = clone(PACK);
  pack.guard.root = 'd'.repeat(64);
  const result = await run(pack, FIXTURE_OPTIONS);
  assert.equal(result.ok, false);
  expectChecks(result, { guardRoot: false, receiptAnchor: false });
  assert.ok(hasCode(result, 'guard-root-mismatch'));
  assert.ok(hasCode(result, 'receipt-anchor-mismatch'));
  assert.equal(result.checks.guardEvent, true);

  // A tampered root that also matches a re-signed auditAnchor is still rejected: root must equal the last event hash.
  const both = clone(PACK);
  both.guard.root = 'd'.repeat(64);
  both.receipt.body.auditAnchor = 'd'.repeat(64);
  await resignReceipt(both);
  const bothResult = await run(both, FIXTURE_OPTIONS);
  assert.equal(bothResult.ok, false);
  expectChecks(bothResult, { guardRoot: false });

  // Root that is not 64-hex: guard-invalid.
  const bad = clone(PACK);
  bad.guard.root = 'not-a-digest';
  const badResult = await run(bad, FIXTURE_OPTIONS);
  assert.equal(badResult.ok, false);
  expectChecks(badResult, { guardRoot: false, receiptAnchor: false });
  assert.ok(hasCode(badResult, 'guard-invalid'));
});

// ============================================================================
// Executed event matching and approval link
// ============================================================================

test('missing executed event, wrong action/service/fingerprint: chain and receipt can stay valid while guardEvent fails', async () => {
  // Executed event relabelled as blocked (chain re-hashed, root re-anchored, receipt re-signed): no executed success event.
  const blocked = clone(PACK);
  executedEvents(blocked)[0].type = 'blocked';
  await reseal(blocked);
  const blockedResult = await run(blocked, FIXTURE_OPTIONS);
  assert.equal(blockedResult.ok, false);
  expectChecks(blockedResult, { guardEvent: false });
  assert.deepEqual(codes(blockedResult), ['guard-event-missing']);

  // Result failure instead of success.
  const failed = clone(PACK);
  executedEvents(failed)[0].result = 'failure';
  await reseal(failed);
  const failedResult = await run(failed, FIXTURE_OPTIONS);
  assert.equal(failedResult.ok, false);
  expectChecks(failedResult, { guardEvent: false });
  assert.ok(hasCode(failedResult, 'guard-event-missing'));

  // Wrong action / service / fingerprint on the executed event.
  for (const [field, value] of [
    ['action', 'email.broadcast'],
    ['service', 'sms'],
    ['fingerprint', 'f'.repeat(64)],
    ['evidenceId', 'e'.repeat(64)],
  ] as const) {
    const pack = clone(PACK);
    executedEvents(pack)[0][field] = value;
    await reseal(pack);
    const result = await run(pack, FIXTURE_OPTIONS);
    assert.equal(result.ok, false, field);
    expectChecks(result, { guardEvent: false }, true);
    assert.ok(hasCode(result, 'guard-event-missing'), field);
    assert.equal(result.checks.guardAudit, true, field);
    assert.equal(result.checks.receipt, true, field);
  }

  // Empty audit chain: valid empty chain with genesis root, but no executed event exists and the schema requires >= 1.
  const empty = clone(PACK);
  empty.guard.audit = [];
  empty.guard.root = GUARD_GENESIS_HASH;
  empty.receipt.body.auditAnchor = GUARD_GENESIS_HASH;
  await resignReceipt(empty);
  const emptyResult = await run(empty, FIXTURE_OPTIONS);
  assert.equal(emptyResult.ok, false);
  expectChecks(emptyResult, { guardAudit: true, guardRoot: true, guardEvent: false });
  assert.ok(hasCode(emptyResult, 'guard-event-missing'));
});

test('approval link: event approvalId must equal the embedded approval; approval-less receipts require an absent event approvalId', async () => {
  // Event approvalId changed (chain rebuilt, root re-anchored, receipt re-signed): everything else stays valid.
  const changed = clone(PACK);
  executedEvents(changed)[0].approvalId = 'apr-someone-else';
  await reseal(changed);
  const changedResult = await run(changed, FIXTURE_OPTIONS);
  assert.equal(changedResult.ok, false);
  expectChecks(changedResult, { guardEvent: false });
  assert.deepEqual(codes(changedResult), ['approval-link-mismatch']);

  // Event approvalId removed while the receipt still embeds an approval.
  const removed = clone(PACK);
  delete executedEvents(removed)[0].approvalId;
  await reseal(removed);
  const removedResult = await run(removed, FIXTURE_OPTIONS);
  assert.equal(removedResult.ok, false);
  expectChecks(removedResult, { guardEvent: false });
  assert.deepEqual(codes(removedResult), ['approval-link-mismatch']);

  // Receipt approval swapped for a properly signed approval with a different approvalId: the receipt verifies
  // (approver signature + binding are valid) but the guard event still names the original approval.
  const swapped = clone(PACK);
  const payload = clone(swapped.receipt.body.approval.payload);
  payload.approvalId = 'apr-evidence-other';
  const signature = await signMessage(approvalSigningMessage(payload), approverPrivate);
  swapped.receipt.body.approval = { payload, signature: { alg: 'ES256', value: signature } };
  await resignReceipt(swapped);
  const swappedResult = await run(swapped, FIXTURE_OPTIONS);
  assert.equal(swappedResult.ok, false);
  expectChecks(swappedResult, { guardEvent: false });
  assert.equal(swappedResult.checks.receipt, true, 'the replaced approval is validly signed and binds the same action');
  assert.deepEqual(codes(swappedResult), ['approval-link-mismatch']);

  // Approval-less receipt whose executed event suddenly carries an approvalId: rejected as an unexpected link.
  const auto = await makeAutoPack();
  executedEvents(auto)[0].approvalId = 'apr-unexpected';
  await reseal(auto);
  const unexpectedResult = await run(auto, { now: NOW });
  assert.equal(unexpectedResult.ok, false);
  expectChecks(unexpectedResult, { guardEvent: false });
  assert.deepEqual(codes(unexpectedResult), ['approval-link-mismatch']);
});

// ============================================================================
// Receipt tampering, keys and options
// ============================================================================

test('receipt tampering: edited receipt fields fail the receipt check; a re-signed inconsistent receipt still fails linkage', async () => {
  const actionTamper = clone(PACK);
  actionTamper.receipt.body.action.action = 'email.delete';
  const actionResult = await run(actionTamper, FIXTURE_OPTIONS);
  assert.equal(actionResult.ok, false);
  expectChecks(actionResult, { receipt: false, evidenceId: false, guardEvent: false });
  assert.ok(hasCode(actionResult, 'receipt-invalid'));

  const paramsTamper = clone(PACK);
  paramsTamper.receipt.body.action.paramsFingerprint = 'f'.repeat(64);
  const paramsResult = await run(paramsTamper, FIXTURE_OPTIONS);
  assert.equal(paramsResult.ok, false);
  expectChecks(paramsResult, { receipt: false, evidenceId: false, guardEvent: false });
  assert.ok(hasCode(paramsResult, 'receipt-invalid'));

  const summaryTamper = clone(PACK);
  summaryTamper.receipt.body.outcome.resultSummary = 'edited after signing';
  const summaryResult = await run(summaryTamper, FIXTURE_OPTIONS);
  assert.equal(summaryResult.ok, false);
  expectChecks(summaryResult, { receipt: false });
  assert.ok(hasCode(summaryResult, 'receipt-invalid'));

  // On the approval-bearing pack, changing the action or params also breaks the approval binding, so the
  // receipt itself no longer verifies even when the issuer re-signs it.
  const forgedApproval = clone(PACK);
  forgedApproval.receipt.body.action.action = 'email.delete';
  await resignReceipt(forgedApproval);
  const forgedApprovalResult = await run(forgedApproval, FIXTURE_OPTIONS);
  assert.equal(forgedApprovalResult.ok, false);
  expectChecks(forgedApprovalResult, { receipt: false, evidenceId: false, guardEvent: false, receiptAnchor: true });
  assert.ok(hasCode(forgedApprovalResult, 'evidence-id-mismatch'));
  assert.ok(hasCode(forgedApprovalResult, 'guard-event-missing'));
  assert.match(forgedApprovalResult.errors.map((entry) => entry.message).join(' '), /approval-action-mismatch/);

  // Attacker with the issuer key (test-only fixture key) re-signs an approval-less receipt for a different
  // action or params: the receipt verifies on its own, but evidenceId and the guard event no longer agree.
  const forged = await makeAutoPack();
  forged.receipt.body.action.action = 'email.delete';
  await resignReceipt(forged);
  const forgedResult = await run(forged, { now: NOW });
  assert.equal(forgedResult.ok, false);
  expectChecks(forgedResult, { receipt: true, evidenceId: false, guardEvent: false, receiptAnchor: true });
  assert.ok(hasCode(forgedResult, 'evidence-id-mismatch'));
  assert.ok(hasCode(forgedResult, 'guard-event-missing'));

  const forgedParams = await makeAutoPack();
  forgedParams.receipt.body.action.paramsFingerprint = 'f'.repeat(64);
  await resignReceipt(forgedParams);
  const forgedParamsResult = await run(forgedParams, { now: NOW });
  assert.equal(forgedParamsResult.ok, false);
  expectChecks(forgedParamsResult, { receipt: true, evidenceId: false, guardEvent: false });
  assert.ok(hasCode(forgedParamsResult, 'evidence-id-mismatch'));
  assert.ok(hasCode(forgedParamsResult, 'guard-event-missing'));
});

test('receipt anchor: auditAnchor differing from guard.root fails receiptAnchor; re-anchoring to the same root passes', async () => {
  const pack = clone(PACK);
  pack.receipt.body.auditAnchor = '1'.repeat(64);
  await resignReceipt(pack);
  const result = await run(pack, FIXTURE_OPTIONS);
  assert.equal(result.ok, false);
  expectChecks(result, { receiptAnchor: false });
  assert.deepEqual(codes(result), ['receipt-anchor-mismatch']);

  // Removing the anchor entirely (re-signed) also fails.
  const absent = clone(PACK);
  delete absent.receipt.body.auditAnchor;
  await resignReceipt(absent);
  const absentResult = await run(absent, FIXTURE_OPTIONS);
  assert.equal(absentResult.ok, false);
  expectChecks(absentResult, { receiptAnchor: false });

  // Anchor tampered without re-signing: both receipt and receiptAnchor fail.
  const unsigned = clone(PACK);
  unsigned.receipt.body.auditAnchor = '2'.repeat(64);
  const unsignedResult = await run(unsigned, FIXTURE_OPTIONS);
  assert.equal(unsignedResult.ok, false);
  expectChecks(unsignedResult, { receipt: false, receiptAnchor: false });
  assert.ok(hasCode(unsignedResult, 'receipt-invalid'));
});

test('wrong keys and key-id expectations: signature and approval checks fail closed against pinned keys', async () => {
  const wrongIssuer = await run(PACK, { issuerPublicKeyJwk: other, approverPublicKeyJwk: approver, now: NOW });
  assert.equal(wrongIssuer.ok, false);
  expectChecks(wrongIssuer, { receipt: false });
  assert.ok(hasCode(wrongIssuer, 'receipt-invalid'));
  assert.match(wrongIssuer.errors.find((entry) => entry.code === 'receipt-invalid')?.message ?? '', /\[signature-invalid\]/);

  const wrongApprover = await run(PACK, { issuerPublicKeyJwk: issuer, approverPublicKeyJwk: other, now: NOW });
  assert.equal(wrongApprover.ok, false);
  expectChecks(wrongApprover, { receipt: false });
  assert.ok(hasCode(wrongApprover, 'receipt-invalid'));

  const noApproverKey = await run(PACK, { now: NOW });
  assert.equal(noApproverKey.ok, false);
  expectChecks(noApproverKey, { receipt: false });
  assert.match(noApproverKey.errors.map((entry) => entry.message).join(' '), /approver-key-missing/);

  const wrongApproverId = await run(PACK, { ...FIXTURE_OPTIONS, expectedApproverKeyId: 'not-the-approver' });
  assert.equal(wrongApproverId.ok, false);
  expectChecks(wrongApproverId, { receipt: false });

  const matchingIds = await run(PACK, {
    ...FIXTURE_OPTIONS,
    expectedIssuerKeyId: PACK.receipt.body.issuer.keyId,
    expectedApproverKeyId: PACK.receipt.body.approval.payload.approver.keyId,
  });
  assert.equal(matchingIds.ok, true, JSON.stringify(matchingIds.errors));

  const wrongIssuerId = await run(PACK, { ...FIXTURE_OPTIONS, expectedIssuerKeyId: 'some-other-key' });
  assert.equal(wrongIssuerId.ok, false);
  expectChecks(wrongIssuerId, { receipt: false });
  assert.match(wrongIssuerId.errors.map((entry) => entry.message).join(' '), /issuer-key-id-mismatch/);
});

test('approval requirements and freshness: requireApproval, expiry, expectedParams', async () => {
  // Expired approval at evaluation time.
  const expired = await run(PACK, { ...FIXTURE_OPTIONS, now: '2026-12-17T00:06:00.000Z' });
  assert.equal(expired.ok, false);
  expectChecks(expired, { receipt: false });
  assert.match(expired.errors.map((entry) => entry.message).join(' '), /approval-expired/);
  // At the exact expiry instant the approval is no longer fresh.
  const atExpiry = await run(PACK, { ...FIXTURE_OPTIONS, now: PACK.receipt.body.approval.payload.expiresAt });
  assert.equal(atExpiry.ok, false);
  expectChecks(atExpiry, { receipt: false });

  // requireApproval is satisfied by the embedded approval.
  const required = await run(PACK, { ...FIXTURE_OPTIONS, requireApproval: true });
  assert.equal(required.ok, true, JSON.stringify(required.errors));

  // expectedParams: matching params pass; different params fail the receipt check only.
  const matching = await run(PACK, { ...FIXTURE_OPTIONS, expectedParams: { to: 'alice@example.com', subject: 'hello' } });
  assert.equal(matching.ok, true, JSON.stringify(matching.errors));
  const mismatch = await run(PACK, { ...FIXTURE_OPTIONS, expectedParams: { to: 'bob@example.com', subject: 'hello' } });
  assert.equal(mismatch.ok, false);
  expectChecks(mismatch, { receipt: false });
  assert.match(mismatch.errors.map((entry) => entry.message).join(' '), /params-mismatch/);
});

test('options validation fails closed: missing or invalid issuer key, bad option values and unknown options', async () => {
  // Missing issuer key.
  for (const [label, options] of [
    ['missing issuer key', {}],
    ['undefined issuer key', { issuerPublicKeyJwk: undefined }],
    ['null issuer key', { issuerPublicKeyJwk: null }],
    ['RSA issuer key', { issuerPublicKeyJwk: { kty: 'RSA', n: 'x', e: 'AQAB' } }],
    ['P-384 issuer key', { issuerPublicKeyJwk: { kty: 'EC', crv: 'P-384', x: 'x', y: 'y' } }],
    ['empty x/y issuer key', { issuerPublicKeyJwk: { kty: 'EC', crv: 'P-256', x: '', y: '' } }],
  ] as const) {
    const result = await verifyEvidencePack(PACK, options as never);
    assertResultShape(result);
    assert.equal(result.ok, false, label);
    expectChecks(result, {}, false);
    assert.deepEqual(result.errors.map((entry) => entry.code).sort(), [label === 'missing issuer key' || label === 'undefined issuer key' ? 'issuer-key-missing' : 'issuer-key-invalid']);
  }
  // Shape-valid key with an off-curve point: WebCrypto import fails, the receipt check fails closed.
  const offCurve = await run(PACK, { issuerPublicKeyJwk: { kty: 'EC', crv: 'P-256', x: 'A'.repeat(43), y: 'A'.repeat(43) } as never });
  assert.equal(offCurve.ok, false);
  expectChecks(offCurve, { receipt: false });
  assert.match(offCurve.errors.map((entry) => entry.message).join(' '), /issuer-key-invalid/);

  // Malformed options object.
  for (const options of [undefined, null, 'options', 42, []]) {
    const result = await verifyEvidencePack(PACK, options as never);
    assertResultShape(result);
    assert.equal(result.ok, false);
    assert.ok(hasCode(result, 'invalid-options'));
    expectChecks(result, {}, false);
  }

  // Bad option values (issuer key is valid, so each failure is attributable to the option named).
  const badOptions: Array<[string, Record<string, unknown>, EvidenceErrorCode]> = [
    ['unknown option name', { requireAprroval: true }, 'invalid-options'],
    ['requireApproval non-boolean', { requireApproval: 'yes' }, 'invalid-options'],
    ['requireSupplyVerdict unknown value', { requireSupplyVerdict: 'maybe' }, 'invalid-options'],
    ['now unparseable', { now: 'not-a-time' }, 'invalid-options'],
    ['now NaN', { now: Number.NaN }, 'invalid-options'],
    ['expectedIssuerKeyId empty', { expectedIssuerKeyId: '' }, 'invalid-options'],
    ['expectedIssuerKeyId non-string', { expectedIssuerKeyId: 7 }, 'invalid-options'],
    ['expectedApproverKeyId non-string', { expectedApproverKeyId: {} }, 'invalid-options'],
    ['expectedParams not JSON', { expectedParams: Number.NaN }, 'invalid-options'],
    ['expectedParams undefined', { expectedParams: undefined }, 'invalid-options'],
    ['approver key malformed', { approverPublicKeyJwk: { kty: 'oct', k: 'x' } }, 'approver-key-invalid'],
  ];
  for (const [label, extra, expectedCode] of badOptions) {
    const result = await run(PACK, { issuerPublicKeyJwk: issuer, ...extra } as never);
    assert.equal(result.ok, false, label);
    expectChecks(result, {}, false);
    assert.ok(hasCode(result, expectedCode), `${label}: expected ${expectedCode}, got ${JSON.stringify(codes(result))}`);
  }
});

// ============================================================================
// Malformed packs and no-throw fuzzing
// ============================================================================

test('malformed packs never throw and always fail closed', async () => {
  const cases: Array<[string, unknown]> = [
    ['undefined', undefined],
    ['null', null],
    ['number', 42],
    ['string', 'evidence-pack'],
    ['boolean', true],
    ['array', []],
    ['empty object', {}],
    ['version 2', { ...clone(PACK), evidenceVersion: 2 }],
    ['version string', { ...clone(PACK), evidenceVersion: '1' }],
    ['version null', { ...clone(PACK), evidenceVersion: null }],
    ['unknown top-level member', { ...clone(PACK), extra: true }],
    ['missing supply', (() => { const p = clone(PACK); delete p.supply; return p; })()],
    ['supply null', { ...clone(PACK), supply: null }],
    ['supply array', { ...clone(PACK), supply: [] }],
    ['missing guard', (() => { const p = clone(PACK); delete p.guard; return p; })()],
    ['guard null', { ...clone(PACK), guard: null }],
    ['guard array', { ...clone(PACK), guard: [] }],
    ['guard root missing', { ...clone(PACK), guard: { audit: PACK.guard.audit } }],
    ['missing receipt', (() => { const p = clone(PACK); delete p.receipt; return p; })()],
    ['receipt null', { ...clone(PACK), receipt: null }],
    ['receipt empty', { ...clone(PACK), receipt: {} }],
    ['receipt body null', { ...clone(PACK), receipt: { body: null, signature: null } }],
    ['receipt version 2', (() => { const p = clone(PACK); p.receipt.body.version = 2; return p; })()],
    ['receipt action missing', (() => { const p = clone(PACK); delete p.receipt.body.action; return p; })()],
    ['receipt body non-object action', (() => { const p = clone(PACK); p.receipt.body.action = 'email.send'; return p; })()],
    ['guard event null', (() => { const p = clone(PACK); p.guard.audit[0] = null; return p; })()],
    ['guard event array', (() => { const p = clone(PACK); p.guard.audit[0] = []; return p; })()],
    ['supply skill null', (() => { const p = clone(PACK); p.supply.skill = null; return p; })()],
    ['supply findings null', (() => { const p = clone(PACK); p.supply.findings = null; return p; })()],
    ['supply digest null', (() => { const p = clone(PACK); p.supply.attestationDigest = null; return p; })()],
  ];
  for (const [label, pack] of cases) {
    let result: VerifyEvidencePackResult | undefined;
    await assert.doesNotReject(async () => { result = await verify(pack as never, FIXTURE_OPTIONS); }, `pack ${label} must not throw`);
    assert.ok(result !== undefined, label);
    assertResultShape(result);
    assert.equal(result.ok, false, `pack ${label} must be rejected`);
    assert.ok(result.errors.length > 0, `pack ${label} must report errors`);
  }

  // A cyclic object is not JSON data: the verifier must still settle and fail closed.
  const cyclic = clone(PACK);
  (cyclic as any).supply.self = cyclic.supply;
  await assert.doesNotReject(async () => {
    const result = await verify(cyclic, FIXTURE_OPTIONS);
    assertResultShape(result);
    assert.equal(result.ok, false);
  });
});

test('no-throw fuzz: junk values in every pack slot and hostile option shapes never throw and keep result invariants', async () => {
  const junk: unknown[] = [
    undefined, null, 0, -1, 1, Number.NaN, Number.POSITIVE_INFINITY, '', 'x', '0'.repeat(64), true, false,
    [], [null], {}, { a: 1, b: [2, 3] }, { evidenceVersion: 1 },
  ];
  const slots: Array<[string, (pack: any, value: unknown) => void]> = [
    ['pack', (_pack, value) => value],
    ['evidenceVersion', (pack, value) => { pack.evidenceVersion = value; return pack; }],
    ['evidenceId', (pack, value) => { pack.evidenceId = value; return pack; }],
    ['supply', (pack, value) => { pack.supply = value; return pack; }],
    ['supply.attestationDigest', (pack, value) => { pack.supply.attestationDigest = value; return pack; }],
    ['supply.verdict', (pack, value) => { pack.supply.verdict = value; return pack; }],
    ['guard', (pack, value) => { pack.guard = value; return pack; }],
    ['guard.audit', (pack, value) => { pack.guard.audit = value; return pack; }],
    ['guard.root', (pack, value) => { pack.guard.root = value; return pack; }],
    ['guard.audit[0]', (pack, value) => { pack.guard.audit[0] = value; return pack; }],
    ['guard.audit[last]', (pack, value) => { pack.guard.audit[pack.guard.audit.length - 1] = value; return pack; }],
    ['receipt', (pack, value) => { pack.receipt = value; return pack; }],
    ['receipt.body', (pack, value) => { pack.receipt.body = value; return pack; }],
    ['receipt.body.action', (pack, value) => { pack.receipt.body.action = value; return pack; }],
    ['receipt.body.approval', (pack, value) => { pack.receipt.body.approval = value; return pack; }],
  ];
  for (const [slot, apply] of slots) {
    for (const value of junk) {
      const candidate = apply(clone(PACK), value);
      if (JSON.stringify(candidate) === JSON.stringify(PACK)) continue; // no-op (e.g. evidenceVersion: 1)
      const result = await verify(candidate, FIXTURE_OPTIONS);
      assertResultShape(result);
      assert.equal(result.ok, false, `slot ${slot} with ${String(value)} must not verify`);
    }
  }
  // Random-ish junk in options alongside a valid pack: never throws, always ok false unless the junk is irrelevant.
  const optionJunk = [undefined, null, 0, 'x', true, [], {}, { issuerPublicKeyJwk: issuer }, { requireSupplyVerdict: 1 }, { expectedParams: [] }];
  for (const extra of optionJunk) {
    await assert.doesNotReject(async () => {
      const result = await verify(PACK, extra as never);
      assertResultShape(result);
    });
  }
  // A real 64-hex evidenceId with a mixed-case/uppercase variant is not accepted (lowercase hex only).
  const upper = clone(PACK);
  upper.evidenceId = upper.evidenceId.toUpperCase();
  const upperResult = await run(upper, FIXTURE_OPTIONS);
  assert.equal(upperResult.ok, false);
  assert.ok(hasCode(upperResult, 'evidence-id-invalid'));
});

// ============================================================================
// Schema (structural aid)
// ============================================================================

test('schema/evidence-pack.schema.json is a strict structural schema: fixture is valid; structural edits are invalid; tampered-but-structural packs still need the verifier', () => {
  const schemaDir = join(REPO, 'schema');
  const schemas = loadSchemas(schemaDir);
  assert.equal((schemas['evidence-pack.schema.json'] as any).$schema, 'https://json-schema.org/draft/2020-12/schema');
  assert.deepEqual(schemas['evidence-pack.schema.json'], JSON.parse(JSON.stringify(schemas['evidence-pack.schema.json'])));
  const context = { schemas };
  const validate = (value: unknown): string[] => validateSchema(value, 'evidence-pack.schema.json', context);

  assert.deepEqual(validate(PACK), [], 'committed fixture must be schema-valid');

  const invalid: Array<[string, (pack: any) => void]> = [
    ['unknown top-level member', (pack) => { pack.extra = true; }],
    ['missing evidenceId', (pack) => { delete pack.evidenceId; }],
    ['evidenceId not 64-hex', (pack) => { pack.evidenceId = 'xyz'; }],
    ['evidenceVersion 2', (pack) => { pack.evidenceVersion = 2; }],
    ['missing supply', (pack) => { delete pack.supply; }],
    ['unknown supply member', (pack) => { pack.supply.notes = 'x'; }],
    ['finding severity unknown', (pack) => { pack.supply.findings[0].severity = 'critical'; }],
    ['guard event missing hash', (pack) => { delete pack.guard.audit[0].hash; }],
    ['guard event unknown member', (pack) => { pack.guard.audit[0].extra = 1; }],
    ['guard audit empty', (pack) => { pack.guard.audit = []; }],
    ['guard root not hex', (pack) => { pack.guard.root = 'xyz'; }],
    ['receipt missing signature', (pack) => { delete pack.receipt.signature; }],
    ['receipt body missing', (pack) => { delete pack.receipt.body; }],
  ];
  for (const [label, mutate] of invalid) {
    const pack = clone(PACK);
    mutate(pack);
    const errors = validate(pack);
    assert.ok(errors.length > 0, `expected schema-invalid: ${label}`);
  }

  // Structural only: a tampered supply verdict with a stale digest and a tampered receipt still fit the schema,
  // and the normative verifier is what rejects them.
  const structuralTamper = clone(PACK);
  structuralTamper.supply.verdict = 'fail';
  structuralTamper.receipt.body.outcome.resultSummary = 'edited';
  assert.deepEqual(validate(structuralTamper), []);
});

// ============================================================================
// Fresh in-test keys: no fixture key material is required for a synthetic valid pack
// ============================================================================

test('a freshly generated key pair can issue and verify an independent pack (sanity check beyond the fixture keys)', async () => {
  const freshIssuer = await generateKeyPair();
  const freshApprover = await generateKeyPair();
  const pack = clone(PACK);
  // Re-sign both the approval and the receipt with fresh keys bound to fresh key ids.
  const payload = clone(pack.receipt.body.approval.payload);
  payload.approver.keyId = freshApprover.keyId;
  payload.approvalId = executedEvents(pack)[0].approvalId;
  pack.receipt.body.issuer.keyId = freshIssuer.keyId;
  pack.receipt.body.approval = {
    payload,
    signature: { alg: 'ES256', value: await signMessage(approvalSigningMessage(payload), freshApprover.privateKeyJwk) },
  };
  await resignReceiptWith(pack, freshIssuer.privateKeyJwk);
  const result = await run(pack, {
    issuerPublicKeyJwk: freshIssuer.publicKeyJwk,
    approverPublicKeyJwk: freshApprover.publicKeyJwk,
    now: NOW,
  });
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  expectChecks(result, {});
  // The fixture keys no longer verify the re-signed pack.
  const withFixtureKeys = await run(pack, FIXTURE_OPTIONS);
  assert.equal(withFixtureKeys.ok, false);
  expectChecks(withFixtureKeys, { receipt: false });
});

async function resignReceiptWith(pack: any, privateKeyJwk: any): Promise<void> {
  const digest = receiptBodyDigest(pack.receipt.body);
  pack.receipt.signature = { alg: 'ES256', value: await signMessage(receiptSigningMessage(digest), privateKeyJwk) };
}
