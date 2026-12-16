/**
 * Generate the committed conformance vectors in vectors/receipt-v1/.
 *
 * Run from the repository root:
 *
 *   node tools/generate-vectors.ts
 *
 * The signing keys are FIXED, TEST-ONLY keys read from vectors/receipt-v1/keys/
 * (created once by tools/init-test-keys.ts). ECDSA signatures are randomized, so
 * re-running this tool rewrites signature bytes and any digest that covers them
 * (e.g. the digest of a receipt that embeds an approval). It also rewrites
 * manifest.json from this file, so:
 *
 * - Edit expectations (expected ok / error codes / trust) HERE, by hand. They are
 *   not derived from the reference implementation at generation time.
 * - Derived values (canonical JSON, hashes, digests, fingerprints, prevReceipt
 *   links) are computed from the fixtures and recorded in the manifest.
 * - After running it, run `node --test` and `node src/cli.ts conformance`; the
 *   reference verifier must agree with every hand-written expectation. If it does
 *   not, investigate before committing: either the fixture or the expectation is
 *   wrong.
 *
 * Adding a case: add the fixture(s) and manifest case here, regenerate, add/adjust
 * the reference tests if the change touches behaviour, update SPEC.md and the
 * vectors README, and run the full suite.
 */
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { base64UrlDecode, base64UrlEncode } from '../src/encoding.ts';
import {
  approvalDigest,
  canonicalJson,
  createReceiptBundle,
  fingerprint,
  issueApprovalAttestation,
  issueReceipt,
  nextChainLink,
  receiptBodyDigest,
  receiptSigningMessage,
  sha256Hex,
  signApproval,
  signMessage,
} from '../src/index.ts';
import type {
  ApprovalAttestation, IssueApprovalInput, IssueReceiptInput, PrivateKeyJwk, PublicKeyJwk, Receipt, ReceiptBody,
} from '../src/index.ts';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const VEC = join(ROOT, 'vectors', 'receipt-v1');

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const hasOwn = (v: object, key: string): boolean => Object.prototype.hasOwnProperty.call(v, key);
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

interface TestKey {
  name: string;
  label: string;
  fingerprint: string;
  publicKeyJwk: PublicKeyJwk;
  privateKeyJwk: PrivateKeyJwk;
  publicFile: string;
  privateFile: string;
}

function loadTestKey(name: string): TestKey {
  const publicFile = `keys/${name}.public.json`;
  const privateFile = `keys/${name}.private.json`;
  const pub = JSON.parse(readFileSync(join(VEC, publicFile), 'utf8')) as Record<string, unknown>;
  const priv = JSON.parse(readFileSync(join(VEC, privateFile), 'utf8')) as Record<string, unknown>;
  if (pub.testOnly !== true || priv.testOnly !== true) throw new Error(`key ${name} is not marked testOnly`);
  if (typeof pub.keyFingerprint !== 'string' || pub.keyFingerprint !== priv.keyFingerprint) {
    throw new Error(`key ${name} has an inconsistent keyFingerprint`);
  }
  const publicKeyJwk = pub.publicKeyJwk as PublicKeyJwk;
  const privateKeyJwk = priv.privateKeyJwk as PrivateKeyJwk;
  if (fingerprint({ crv: 'P-256', kty: 'EC', x: publicKeyJwk.x, y: publicKeyJwk.y }) !== pub.keyFingerprint) {
    throw new Error(`key ${name} fingerprint does not match its public JWK`);
  }
  return {
    name,
    label: name,
    fingerprint: pub.keyFingerprint,
    publicKeyJwk,
    privateKeyJwk,
    publicFile,
    privateFile,
  };
}

const issuer = loadTestKey('test-issuer-key');
const approver = loadTestKey('test-approver-key');
const other = loadTestKey('test-other-key');

const APPROVED_AT = '2026-12-16T10:00:00.000Z';
const EXPIRES_AT = '2026-12-16T10:15:00.000Z';
const STARTED_AT = '2026-12-16T10:00:30.000Z';
const FINISHED_AT = '2026-12-16T10:00:31.000Z';
const ISSUED_AT = '2026-12-16T10:00:32.000Z';
const VERIFY_NOW = '2026-12-16T10:01:00.000Z';
const PARAMS = { repo: 'acme/web', pullNumber: 73, mergeMethod: 'squash' };
const CHAIN_ID = 'chain-acme-2026-12';

// ---------------------------------------------------------------------------
// Fixture collection
// ---------------------------------------------------------------------------

const fixtures = new Map<string, unknown>();
const rawFixtures = new Map<string, string>();
const schemaExpectations = new Map<string, boolean>();

/** Record a fixture under cases/<rel>. `schemaValid` is the hand-checked structural expectation. */
function addFixture(rel: string, value: unknown, schemaValid: boolean): string {
  const path = `cases/${rel}`;
  if (fixtures.has(path) || rawFixtures.has(path)) throw new Error(`duplicate fixture ${path}`);
  fixtures.set(path, value);
  schemaExpectations.set(path, schemaValid);
  return path;
}

function addRawFixture(rel: string, text: string): string {
  const path = `cases/${rel}`;
  if (fixtures.has(path) || rawFixtures.has(path)) throw new Error(`duplicate fixture ${path}`);
  rawFixtures.set(path, text);
  return path;
}

async function signBody(body: unknown, signer: TestKey = issuer): Promise<Receipt> {
  const digest = receiptBodyDigest(body as ReceiptBody);
  return {
    body: body as ReceiptBody,
    signature: { alg: 'ES256', value: await signMessage(receiptSigningMessage(digest), signer.privateKeyJwk) },
  };
}

/** Clone `base`, mutate the body, re-sign with the issuer key (models a malicious or buggy issuer). */
async function forge(base: Receipt, mutate: (body: ReceiptBody) => void, signer: TestKey = issuer): Promise<Receipt> {
  const copy = clone(base);
  mutate(copy.body);
  return signBody(copy.body, signer);
}

// ---------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------

const approvalBase = {
  approver: 'human-maya',
  approverKeyId: approver.label,
  approverName: 'Maya',
  actor: 'agent-ada',
  service: 'github',
  action: 'pr.merge',
  resource: 'acme/web#73',
  params: PARAMS,
  approvedAt: APPROVED_AT,
  expiresAt: EXPIRES_AT,
  approvalId: 'appr-2026-12-16-0001',
  note: 'Reviewed the diff and the merge method.',
};

function makeApproval(overrides: Partial<IssueApprovalInput> = {}): Promise<ApprovalAttestation> {
  return issueApprovalAttestation({ ...approvalBase, privateKeyJwk: approver.privateKeyJwk, ...overrides } as IssueApprovalInput);
}

const approvalValid = await makeApproval();
const approvalValidPath = addFixture('approval/valid.json', approvalValid, true);
const approvalDigestValid = approvalDigest(approvalValid.payload);

const approvalTamperedResource = clone(approvalValid);
approvalTamperedResource.payload.resource = 'acme/web#74';
addFixture('approval/tampered-resource.json', approvalTamperedResource, true);

const approvalWindowInvalid = await signApproval(
  { ...approvalValid.payload, expiresAt: approvalValid.payload.approvedAt },
  approver.privateKeyJwk,
);
addFixture('approval/window-invalid.json', approvalWindowInvalid, true);

const approvalMalformedVersion = clone(approvalValid);
(approvalMalformedVersion.payload as unknown as Record<string, unknown>).version = 2;
addFixture('approval/malformed-version.json', approvalMalformedVersion, false);

const approvalMalformedMissingId = clone(approvalValid);
delete (approvalMalformedMissingId.payload as unknown as Record<string, unknown>).approvalId;
addFixture('approval/malformed-missing-id.json', approvalMalformedMissingId, false);

const approvalMalformedSignature = clone(approvalValid);
approvalMalformedSignature.signature = { alg: 'ES256', value: 'AAAA' };
addFixture('approval/malformed-signature-encoding.json', approvalMalformedSignature, false);

// ---------------------------------------------------------------------------
// Receipts
// ---------------------------------------------------------------------------

const receiptFields = {
  issuer: { id: 'acme-agent-host', name: 'Acme agent host' },
  actor: { type: 'agent', id: 'agent-ada', name: 'Ada' },
  action: { service: 'github', action: 'pr.merge', resource: 'acme/web#73' },
  params: PARAMS,
  decision: { decision: 'approved', risk: 'high', reversibility: 'compensable', policyId: 'policy.pr.merge' },
  outcome: { status: 'succeeded', startedAt: STARTED_AT, finishedAt: FINISHED_AT, resultSummary: 'merged PR #73' },
  id: 'rcpt-2026-12-16-0001',
  issuedAt: ISSUED_AT,
  display: { summary: 'Merge PR #73 (reviewed)', redactedParams: { repo: 'acme/web', pullNumber: 73 } },
};

const validWithApproval = await issueReceipt({
  ...receiptFields,
  privateKeyJwk: issuer.privateKeyJwk,
  issuerKeyId: issuer.label,
  approval: approvalValid,
} as IssueReceiptInput);

const noApprovalFields = {
  issuer: { id: 'acme-agent-host', name: 'Acme agent host' },
  actor: { type: 'agent', id: 'agent-ada', name: 'Ada' },
  action: { service: 'github', action: 'issue.comment', resource: 'acme/web#73' },
  params: { body: 'Looks good to me' },
  decision: { decision: 'auto-approved', risk: 'low', reversibility: 'reversible', policyId: 'policy.issue.comment' },
  outcome: { status: 'succeeded', startedAt: '2026-12-16T10:00:30.000Z', finishedAt: '2026-12-16T10:00:30.500Z', resultSummary: 'posted one comment' },
  id: 'rcpt-2026-12-16-0002',
  issuedAt: '2026-12-16T10:00:32.000Z',
};

const validWithoutApproval = await issueReceipt({
  ...noApprovalFields,
  privateKeyJwk: issuer.privateKeyJwk,
  issuerKeyId: issuer.label,
} as IssueReceiptInput);

const validWithApprovalPath = addFixture('receipt/valid-with-approval.json', validWithApproval, true);
const validWithoutApprovalPath = addFixture('receipt/valid-without-approval.json', validWithoutApproval, true);
const validWithApprovalDigest = receiptBodyDigest(validWithApproval.body);
const validWithoutApprovalDigest = receiptBodyDigest(validWithoutApproval.body);

const tamperedOutcome = clone(validWithApproval);
tamperedOutcome.body.outcome.resultSummary = 'nothing happened';
const tamperedOutcomePath = addFixture('receipt/tampered-outcome.json', tamperedOutcome, true);

const tamperedActor = clone(validWithApproval);
tamperedActor.body.actor.id = 'agent-mallory';
addFixture('receipt/tampered-actor.json', tamperedActor, true);

const tamperedDisplay = clone(validWithApproval);
if (tamperedDisplay.body.display !== undefined) tamperedDisplay.body.display.summary = 'Merge PR #73 (auto)';
addFixture('receipt/tampered-display.json', tamperedDisplay, true);

const tamperedApprovalPayload = clone(validWithApproval);
if (tamperedApprovalPayload.body.approval !== undefined) {
  tamperedApprovalPayload.body.approval.payload.expiresAt = '2026-12-17T00:00:00.000Z';
}
addFixture('receipt/tampered-approval-payload.json', tamperedApprovalPayload, true);

const tamperedSignature = clone(validWithApproval);
{
  const bytes = base64UrlDecode(tamperedSignature.signature.value);
  if (bytes === null) throw new Error('could not decode valid signature');
  bytes[10] = (bytes[10] as number) ^ 0x01;
  tamperedSignature.signature.value = base64UrlEncode(bytes);
}
const tamperedSignaturePath = addFixture('receipt/tampered-signature-bytes.json', tamperedSignature, true);

// A receipt whose embedded approval was signed by a different (wrong) key. issueReceipt checks the
// approval's shape/binding/window but cannot check the approver signature, so this is issuable.
const approvalByOtherKey = await signApproval(approvalValid.payload, other.privateKeyJwk);
const approvalSignatureInvalid = await issueReceipt({
  ...receiptFields,
  privateKeyJwk: issuer.privateKeyJwk,
  issuerKeyId: issuer.label,
  id: 'rcpt-2026-12-16-0003',
  approval: approvalByOtherKey,
} as IssueReceiptInput);
addFixture('receipt/approval-signature-invalid.json', approvalSignatureInvalid, true);

// Approval signed for different parameters; issuer signs the receipt anyway (malicious/buggy issuer).
const mismatchApproval = await makeApproval({ params: { ...PARAMS, mergeMethod: 'rebase' } });
const approvalFingerprintMismatch = await forge(validWithApproval, (body) => {
  body.id = 'rcpt-2026-12-16-0004';
  body.approval = mismatchApproval;
});
addFixture('receipt/approval-fingerprint-mismatch.json', approvalFingerprintMismatch, true);

const actorMismatchApproval = await makeApproval({ actor: 'agent-eve' });
const approvalActorMismatch = await forge(validWithApproval, (body) => {
  body.id = 'rcpt-2026-12-16-0005';
  body.approval = actorMismatchApproval;
});
addFixture('receipt/approval-actor-mismatch.json', approvalActorMismatch, true);

const afterExecutionApproval = await makeApproval({
  approvalId: 'appr-2026-12-16-0002',
  approvedAt: '2026-12-16T10:00:31.000Z',
  expiresAt: EXPIRES_AT,
});
const approvalAfterExecution = await forge(validWithApproval, (body) => {
  body.id = 'rcpt-2026-12-16-0006';
  body.approval = afterExecutionApproval;
});
addFixture('receipt/approval-after-execution.json', approvalAfterExecution, true);

const expiredAtExecutionApproval = await makeApproval({
  approvalId: 'appr-2026-12-16-0003',
  approvedAt: '2026-12-16T09:59:00.000Z',
  expiresAt: '2026-12-16T10:00:00.000Z',
});
const approvalExpiredAtExecution = await forge(validWithApproval, (body) => {
  body.id = 'rcpt-2026-12-16-0007';
  body.approval = expiredAtExecutionApproval;
});
addFixture('receipt/approval-expired-at-execution.json', approvalExpiredAtExecution, true);

const approvalMalformedEmbedded = await forge(validWithApproval, (body) => {
  body.id = 'rcpt-2026-12-16-0008';
  if (body.approval !== undefined) delete (body.approval.payload as unknown as Record<string, unknown>).approvalId;
});
addFixture('receipt/approval-malformed.json', approvalMalformedEmbedded, false);

const invalidMissingActor = clone(validWithoutApproval);
delete (invalidMissingActor.body as unknown as Record<string, unknown>).actor;
addFixture('receipt/invalid-missing-actor.json', invalidMissingActor, false);

const invalidRisk = clone(validWithoutApproval);
(invalidRisk.body.decision as unknown as Record<string, unknown>).risk = 'severe';
addFixture('receipt/invalid-bad-risk.json', invalidRisk, false);

const invalidFingerprint = clone(validWithoutApproval);
invalidFingerprint.body.action.paramsFingerprint = 'not-a-sha256';
addFixture('receipt/invalid-bad-fingerprint.json', invalidFingerprint, false);

const invalidVersion = clone(validWithoutApproval);
(invalidVersion.body as unknown as Record<string, unknown>).version = 2;
addFixture('receipt/invalid-version.json', invalidVersion, false);

const invalidSignatureEncoding = clone(validWithApproval);
invalidSignatureEncoding.signature = { alg: 'ES256', value: 'AAAA' };
addFixture('receipt/invalid-signature-encoding.json', invalidSignatureEncoding, false);

const invalidSignatureAlg = clone(validWithApproval);
invalidSignatureAlg.signature = { alg: 'ES384', value: invalidSignatureAlg.signature.value } as never;
addFixture('receipt/invalid-signature-alg.json', invalidSignatureAlg, false);

const invalidSignatureBytes = clone(validWithApproval);
invalidSignatureBytes.signature = { alg: 'ES256', value: 'A'.repeat(86) };
addFixture('receipt/invalid-signature-bytes.json', invalidSignatureBytes, true);

const notAReceiptPath = addFixture('receipt/not-a-receipt.json', { note: 'this is not a receipt' }, false);

const outcomeTimeOrder = await forge(validWithoutApproval, (body) => {
  body.id = 'rcpt-2026-12-16-0009';
  body.outcome.finishedAt = '2026-12-16T10:00:29.000Z';
});
addFixture('receipt/outcome-time-order.json', outcomeTimeOrder, true);

// Extra signed members named `body` and `signature` are legal extra members (SPEC §2). The receipt
// digest MUST cover the whole body; the convenience helper receiptDigest(body) would misread such
// a body as an envelope, so issuance/verification hash the body directly (receiptBodyDigest).
const extraEnvelopeLikeBody = clone(validWithoutApproval.body) as unknown as Record<string, unknown>;
extraEnvelopeLikeBody.body = { note: 'decoy nested body — not the signed body' };
extraEnvelopeLikeBody.signature = { alg: 'ES256', value: 'A'.repeat(86) };
const extraEnvelopeLikeReceipt = await signBody(extraEnvelopeLikeBody);
const extraEnvelopeLikePath = addFixture('receipt/extra-envelope-like-members.json', extraEnvelopeLikeReceipt, true);

// ---------------------------------------------------------------------------
// Chain receipts
// ---------------------------------------------------------------------------

function chainInput(step: number): IssueReceiptInput {
  const stamp = new Date(Date.parse('2026-12-16T10:00:00.000Z') + step * 1000).toISOString();
  return {
    privateKeyJwk: issuer.privateKeyJwk,
    issuerKeyId: issuer.label,
    issuer: { id: 'acme-agent-host', name: 'Acme agent host' },
    actor: { type: 'agent', id: 'agent-ada', name: 'Ada' },
    action: { service: 'github', action: 'issue.comment', resource: 'acme/web#73' },
    params: { body: `chain step ${step}` },
    decision: { decision: 'auto-approved', risk: 'low', reversibility: 'reversible', policyId: 'policy.issue.comment' },
    outcome: { status: 'succeeded', startedAt: stamp, finishedAt: stamp, resultSummary: `posted comment ${step}` },
    id: `chain-receipt-${String(step).padStart(4, '0')}`,
    issuedAt: stamp,
  };
}

const chain1 = await issueReceipt({ ...chainInput(1), chain: nextChainLink(null, CHAIN_ID) });
const chain2 = await issueReceipt({ ...chainInput(2), chain: nextChainLink(chain1, CHAIN_ID) });
const chain3 = await issueReceipt({ ...chainInput(3), chain: nextChainLink(chain2, CHAIN_ID) });
const chain1Path = addFixture('chain/receipt-1.json', chain1, true);
const chain2Path = addFixture('chain/receipt-2.json', chain2, true);
const chain3Path = addFixture('chain/receipt-3.json', chain3, true);

const chain2Tampered = clone(chain2);
chain2Tampered.body.outcome.resultSummary = 'altered after signing';
const chain2TamperedPath = addFixture('chain/receipt-2-tampered.json', chain2Tampered, true);

const chainGap = await issueReceipt({
  ...chainInput(3),
  id: 'chain-gap-0003',
  chain: { chainId: CHAIN_ID, seq: 3, prevReceipt: receiptBodyDigest(chain1.body) },
});
addFixture('chain/receipt-seq-gap.json', chainGap, true);

const chainOtherId = await issueReceipt({
  ...chainInput(2),
  id: 'chain-other-0002',
  chain: { chainId: 'chain-acme-other-2026-12', seq: 2, prevReceipt: receiptBodyDigest(chain1.body) },
});
addFixture('chain/receipt-other-chain-id.json', chainOtherId, true);

const chainBadPrev = await issueReceipt({
  ...chainInput(2),
  id: 'chain-badprev-0002',
  chain: { chainId: CHAIN_ID, seq: 2, prevReceipt: receiptBodyDigest(chain3.body) },
});
addFixture('chain/receipt-bad-prev.json', chainBadPrev, true);

// ---------------------------------------------------------------------------
// Bundles
// ---------------------------------------------------------------------------

const validBundle = createReceiptBundle({
  receipts: [validWithApproval],
  issuerKeys: [{ keyId: issuer.label, publicKeyJwk: issuer.publicKeyJwk }],
  approverKeys: [{ keyId: approver.label, publicKeyJwk: approver.publicKeyJwk }],
  createdAt: '2026-12-16T10:05:00.000Z',
  note: 'TEST-ONLY conformance fixture: one receipt with an approval and the keys it references.',
});
const validBundlePath = addFixture('bundle/valid.bundle.json', validBundle, true);

const tamperedBundle = clone(validBundle);
tamperedBundle.receipts[0]!.body.outcome.resultSummary = 'altered inside the bundle';
addFixture('bundle/tampered.bundle.json', tamperedBundle, true);

const unknownIssuerBundle = clone(validBundle);
unknownIssuerBundle.keys.issuers = [{ keyId: 'some-other-issuer', publicKeyJwk: other.publicKeyJwk }];
addFixture('bundle/unknown-issuer.bundle.json', unknownIssuerBundle, true);

addFixture('bundle/empty.bundle.json', {
  bundleVersion: 1,
  receipts: [],
  keys: { issuers: [{ keyId: issuer.label, publicKeyJwk: issuer.publicKeyJwk }] },
}, false);

addFixture('bundle/malformed.bundle.json', {
  bundleVersion: 1,
  receipts: 'not-an-array',
  keys: { issuers: [] },
}, false);

// ---------------------------------------------------------------------------
// Canonicalization / hash fixtures (inline values, plus one raw-JSON fixture
// so that -0 survives manifest JSON serialization)
// ---------------------------------------------------------------------------

const numbersRawRel = 'canonical/numbers.json';
const numbersRawText = '{"negativeZero":-0,"big":1e21,"small":1e-7,"fraction":0.1,"half":1.5}\n';
const numbersRawValue = JSON.parse(numbersRawText) as unknown;
addRawFixture(numbersRawRel, numbersRawText);

function canonicalCase(value: unknown) {
  const canonical = canonicalJson(value);
  return { value, canonicalJson: canonical, sha256Hash: sha256Hex(canonical) };
}

function canonicalInput(caseValue: { value: unknown; canonicalJson: string; sha256Hash: string }): Record<string, unknown> {
  return {
    value: caseValue.value,
    canonicalJson: caseValue.canonicalJson,
    sha256Hex: caseValue.sha256Hash,
  };
}

const canonicalKeyOrder = canonicalCase({ b: 1, a: { d: [3, { z: 1, y: 2 }], c: true } });
const canonicalStrings = canonicalCase({
  s: 'a"b\\c\n\t\r\u0000\u001f',
  unicode: 'héllo 🔐 中文',
  loneSurrogate: '\ud800x',
  slash: 'a/b',
});
const canonicalUnicodeKeys = canonicalCase({ z: 1, 'é': 2, '😀': 3, '\ue000': 4, a: 5 });
const canonicalArrays = canonicalCase([{ b: 1, a: 2 }, [3, 1, 2], 'x']);
const canonicalEmpty = canonicalCase({ a: [], b: {}, c: null, d: true, e: false });
const canonicalParams = canonicalCase({
  repo: 'acme/web', pullNumber: 73, options: { labels: ['approval', 'risk'], draft: true, note: 'héllo 🔐 中文' },
});
void numbersRawValue;

// ---------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------

type Level = 'L1' | 'L2' | 'L3' | 'L4' | 'L5';

interface CaseDef {
  id: string;
  kind: 'canonical' | 'receipt' | 'approval' | 'chain' | 'bundle' | 'issue-receipt' | 'issue-approval';
  description: string;
  levels: Level[];
  input: unknown;
  options?: Record<string, unknown>;
  expect?: Record<string, unknown>;
}

const cases: CaseDef[] = [];
const addCase = (def: CaseDef): void => {
  if (cases.some((existing) => existing.id === def.id)) throw new Error(`duplicate case id ${def.id}`);
  cases.push(def);
};

// Canonicalisation / hashing — L1. `expect.ok: true` records that the vector is expected to match
// its canonical/hash expectations; there is no error vocabulary for canonicalisation.
const canonicalExpect = { ok: true, errorCodes: [] };
addCase({ id: 'canonical-key-order', kind: 'canonical', description: 'Object keys sort recursively by UTF-16 code unit; arrays keep order; no whitespace.', levels: ['L1'], input: canonicalInput(canonicalKeyOrder), expect: canonicalExpect });
addCase({ id: 'canonical-string-escapes', kind: 'canonical', description: 'JSON string escaping for quotes, backslashes, control characters, non-ASCII and a lone surrogate.', levels: ['L1'], input: canonicalInput(canonicalStrings), expect: canonicalExpect });
addCase({ id: 'canonical-unicode-key-order', kind: 'canonical', description: 'Key order is by UTF-16 code unit (a < z < é < U+E000 < U+1F600), not by locale or code point.', levels: ['L1'], input: canonicalInput(canonicalUnicodeKeys), expect: canonicalExpect });
addCase({ id: 'canonical-array-order', kind: 'canonical', description: 'Array order is preserved; nested objects are canonicalised.', levels: ['L1'], input: canonicalInput(canonicalArrays), expect: canonicalExpect });
addCase({
  id: 'canonical-numbers-raw',
  kind: 'canonical',
  description: 'ECMAScript number formatting: -0 becomes 0, 1e21 becomes 1e+21, 1e-7 becomes 1e-7 (raw fixture keeps -0).',
  levels: ['L1'],
  input: { valueFile: `cases/${numbersRawRel}`, canonicalJson: canonicalJson(numbersRawValue), sha256Hex: sha256Hex(canonicalJson(numbersRawValue)) },
  expect: canonicalExpect,
});
addCase({ id: 'canonical-empty-containers', kind: 'canonical', description: 'Empty arrays/objects and literals are canonicalised without added whitespace.', levels: ['L1'], input: canonicalInput(canonicalEmpty), expect: canonicalExpect });
addCase({ id: 'fingerprint-params-unicode', kind: 'canonical', description: 'Parameter fingerprint = SHA-256 of canonical JSON, including Unicode and nested options.', levels: ['L1'], input: canonicalInput(canonicalParams), expect: canonicalExpect });

// Receipts — L1 (no approval) / L2 (approval policy).
const withApprovalOptions = { issuerKey: issuer.label, approverKey: approver.label, now: VERIFY_NOW, requireApproval: true };
addCase({
  id: 'receipt-valid-with-approval', kind: 'receipt',
  description: 'Valid receipt carrying a bound, signed, fresh approval; verifies with pinned issuer and approver keys.',
  levels: ['L2'], input: validWithApprovalPath, options: withApprovalOptions,
  expect: { ok: true, errorCodes: [], digest: validWithApprovalDigest },
});
addCase({
  id: 'receipt-valid-without-approval', kind: 'receipt',
  description: 'Valid receipt with no approval and approval not required.',
  levels: ['L1'], input: validWithoutApprovalPath, options: { issuerKey: issuer.label },
  expect: { ok: true, errorCodes: [], digest: validWithoutApprovalDigest },
});
addCase({
  id: 'receipt-approval-missing', kind: 'receipt',
  description: 'requireApproval is set but the receipt has no embedded approval.',
  levels: ['L2'], input: validWithoutApprovalPath, options: { issuerKey: issuer.label, requireApproval: true },
  expect: { ok: false, errorCodes: ['approval-missing'] },
});
addCase({
  id: 'receipt-wrong-issuer-key', kind: 'receipt',
  description: 'Receipt verified against a different pinned issuer key.',
  levels: ['L2'], input: validWithApprovalPath, options: { ...withApprovalOptions, issuerKey: 'test-other-key' },
  expect: { ok: false, errorCodes: ['signature-invalid'] },
});
addCase({
  id: 'receipt-tampered-outcome', kind: 'receipt',
  description: 'Outcome summary changed after signing without re-signing.',
  levels: ['L2'], input: tamperedOutcomePath, options: withApprovalOptions,
  expect: { ok: false, errorCodes: ['signature-invalid'], digest: receiptBodyDigest(tamperedOutcome.body) },
});
addCase({
  id: 'receipt-tampered-actor', kind: 'receipt',
  description: 'Actor id changed after signing without re-signing.',
  levels: ['L2'], input: 'cases/receipt/tampered-actor.json', options: withApprovalOptions,
  expect: { ok: false, errorCodes: ['signature-invalid'] },
});
addCase({
  id: 'receipt-tampered-display', kind: 'receipt',
  description: 'Issuer display summary changed after signing without re-signing.',
  levels: ['L2'], input: 'cases/receipt/tampered-display.json', options: withApprovalOptions,
  expect: { ok: false, errorCodes: ['signature-invalid'] },
});
addCase({
  id: 'receipt-tampered-approval-payload', kind: 'receipt',
  description: 'Embedded approval payload changed after the receipt was signed.',
  levels: ['L2'], input: 'cases/receipt/tampered-approval-payload.json', options: withApprovalOptions,
  expect: { ok: false, errorCodes: ['signature-invalid'] },
});
addCase({
  id: 'receipt-tampered-signature-bytes', kind: 'receipt',
  description: 'Issuer signature bytes altered after signing (otherwise well-formed).',
  levels: ['L2'], input: tamperedSignaturePath, options: withApprovalOptions,
  expect: { ok: false, errorCodes: ['signature-invalid'] },
});
addCase({
  id: 'receipt-approval-signature-invalid', kind: 'receipt',
  description: 'Issuer signature is valid, but the embedded approval was signed by a different key than the pinned approver key.',
  levels: ['L2'], input: 'cases/receipt/approval-signature-invalid.json', options: withApprovalOptions,
  expect: { ok: false, errorCodes: ['approval-signature-invalid'] },
});
addCase({
  id: 'receipt-approval-fingerprint-mismatch', kind: 'receipt',
  description: 'Issuer signature is valid, but the approval signs a different paramsFingerprint than the receipt.',
  levels: ['L2'], input: 'cases/receipt/approval-fingerprint-mismatch.json', options: withApprovalOptions,
  expect: { ok: false, errorCodes: ['approval-params-mismatch'] },
});
addCase({
  id: 'receipt-approval-actor-mismatch', kind: 'receipt',
  description: 'Issuer signature is valid, but the approval names a different actor than the receipt.',
  levels: ['L2'], input: 'cases/receipt/approval-actor-mismatch.json', options: withApprovalOptions,
  expect: { ok: false, errorCodes: ['approval-actor-mismatch'] },
});
addCase({
  id: 'receipt-approval-expired', kind: 'receipt',
  description: 'Approval is valid at execution time but expired at the evaluation time (now = expiresAt).',
  levels: ['L2'], input: validWithApprovalPath, options: { ...withApprovalOptions, now: EXPIRES_AT },
  expect: { ok: false, errorCodes: ['approval-expired'] },
});
addCase({
  id: 'receipt-approval-after-execution', kind: 'receipt',
  description: 'Approval was signed after the outcome started (approvedAt > outcome.startedAt).',
  levels: ['L2'], input: 'cases/receipt/approval-after-execution.json', options: withApprovalOptions,
  expect: { ok: false, errorCodes: ['approval-after-execution'] },
});
addCase({
  id: 'receipt-approval-expired-at-execution', kind: 'receipt',
  description: 'Approval had expired before execution started; now is still before expiresAt so freshness alone passes.',
  levels: ['L2'], input: 'cases/receipt/approval-expired-at-execution.json',
  options: { ...withApprovalOptions, now: '2026-12-16T09:59:30.000Z' },
  expect: { ok: false, errorCodes: ['approval-expired-at-execution'] },
});
addCase({
  id: 'receipt-approval-missing-key', kind: 'receipt',
  description: 'Receipt embeds an approval but no approver public key is supplied.',
  levels: ['L2'], input: validWithApprovalPath,
  options: { issuerKey: issuer.label, now: VERIFY_NOW, requireApproval: true },
  expect: { ok: false, errorCodes: ['approver-key-missing'] },
});
addCase({
  id: 'receipt-approval-wrong-key', kind: 'receipt',
  description: 'Embedded approval verified against a different pinned approver key.',
  levels: ['L2'], input: validWithApprovalPath, options: { ...withApprovalOptions, approverKey: 'test-other-key' },
  expect: { ok: false, errorCodes: ['approval-signature-invalid'] },
});
addCase({
  id: 'receipt-approval-invalid-key', kind: 'receipt',
  description: 'Approver "key" is not a P-256 JWK (P-384 curve label with P-256 coordinates).',
  levels: ['L2'], input: validWithApprovalPath,
  options: { ...withApprovalOptions, approverPublicKeyJwk: { kty: 'EC', crv: 'P-384', x: issuer.publicKeyJwk.x, y: issuer.publicKeyJwk.y } },
  expect: { ok: false, errorCodes: ['approver-key-invalid'] },
});
addCase({
  id: 'receipt-invalid-issuer-key', kind: 'receipt',
  description: 'No issuer public key supplied.',
  levels: ['L2'], input: validWithApprovalPath,
  options: { ...withApprovalOptions, issuerKey: null },
  expect: { ok: false, errorCodes: ['issuer-key-invalid'] },
});
addCase({
  id: 'receipt-expected-issuer-key-id-mismatch', kind: 'receipt',
  description: 'expectedIssuerKeyId differs from the signed issuer.keyId label.',
  levels: ['L2'], input: validWithApprovalPath,
  options: { ...withApprovalOptions, expectedIssuerKeyId: 'not-the-issuer-label' },
  expect: { ok: false, errorCodes: ['issuer-key-id-mismatch'] },
});
addCase({
  id: 'receipt-expected-ids-and-params-match', kind: 'receipt',
  description: 'Expected issuer/approver key ids and expectedParams all match the signed values.',
  levels: ['L2'], input: validWithApprovalPath,
  options: {
    ...withApprovalOptions, expectedIssuerKeyId: issuer.label, expectedApproverKeyId: approver.label, expectedParams: PARAMS,
  },
  expect: { ok: true, errorCodes: [] },
});
addCase({
  id: 'receipt-expected-approver-key-id-mismatch', kind: 'receipt',
  description: 'expectedApproverKeyId differs from the signed approver.keyId label.',
  levels: ['L2'], input: validWithApprovalPath,
  options: { ...withApprovalOptions, expectedApproverKeyId: 'not-the-approver-label' },
  expect: { ok: false, errorCodes: ['approver-key-id-mismatch'] },
});
addCase({
  id: 'receipt-params-mismatch', kind: 'receipt',
  description: 'expectedParams has a different canonical fingerprint than action.paramsFingerprint.',
  levels: ['L2'], input: validWithApprovalPath,
  options: { ...withApprovalOptions, expectedParams: { ...PARAMS, mergeMethod: 'rebase' } },
  expect: { ok: false, errorCodes: ['params-mismatch'] },
});
addCase({
  id: 'receipt-approval-malformed', kind: 'receipt',
  description: 'Receipt signature is valid, but the embedded approval payload is missing approvalId.',
  levels: ['L2'], input: 'cases/receipt/approval-malformed.json', options: withApprovalOptions,
  expect: { ok: false, errorCodes: ['approval-malformed'] },
});
addCase({
  id: 'receipt-invalid-missing-actor', kind: 'receipt',
  description: 'Required body.actor is missing.',
  levels: ['L1'], input: 'cases/receipt/invalid-missing-actor.json', options: { issuerKey: issuer.label },
  expect: { ok: false, errorCodes: ['invalid-body'] },
});
addCase({
  id: 'receipt-invalid-bad-risk', kind: 'receipt',
  description: 'decision.risk is outside the closed value set.',
  levels: ['L1'], input: 'cases/receipt/invalid-bad-risk.json', options: { issuerKey: issuer.label },
  expect: { ok: false, errorCodes: ['invalid-body'] },
});
addCase({
  id: 'receipt-invalid-bad-fingerprint', kind: 'receipt',
  description: 'action.paramsFingerprint is not 64 lowercase hex characters.',
  levels: ['L1'], input: 'cases/receipt/invalid-bad-fingerprint.json', options: { issuerKey: issuer.label },
  expect: { ok: false, errorCodes: ['invalid-body'] },
});
addCase({
  id: 'receipt-unsupported-version', kind: 'receipt',
  description: 'body.version is 2; the verifier must reject before interpreting anything else.',
  levels: ['L1'], input: 'cases/receipt/invalid-version.json', options: { issuerKey: issuer.label },
  expect: { ok: false, errorCodes: ['unsupported-version'] },
});
addCase({
  id: 'receipt-invalid-envelope', kind: 'receipt',
  description: 'Input is not a receipt envelope.',
  levels: ['L1'], input: notAReceiptPath, options: { issuerKey: issuer.label },
  expect: { ok: false, errorCodes: ['invalid-receipt'] },
});
addCase({
  id: 'receipt-invalid-signature-encoding', kind: 'receipt',
  description: 'Signature value does not decode to 64 bytes.',
  levels: ['L2'], input: 'cases/receipt/invalid-signature-encoding.json', options: withApprovalOptions,
  expect: { ok: false, errorCodes: ['invalid-signature'] },
});
addCase({
  id: 'receipt-invalid-signature-alg', kind: 'receipt',
  description: 'Signature alg is not ES256.',
  levels: ['L2'], input: 'cases/receipt/invalid-signature-alg.json', options: withApprovalOptions,
  expect: { ok: false, errorCodes: ['invalid-signature'] },
});
addCase({
  id: 'receipt-invalid-signature-bytes', kind: 'receipt',
  description: 'Signature decodes to 64 bytes but does not verify (all 0x00 bytes).',
  levels: ['L2'], input: 'cases/receipt/invalid-signature-bytes.json', options: withApprovalOptions,
  expect: { ok: false, errorCodes: ['signature-invalid'] },
});
addCase({
  id: 'receipt-outcome-time-order', kind: 'receipt',
  description: 'Validly signed receipt whose outcome.finishedAt is before outcome.startedAt.',
  levels: ['L1'], input: 'cases/receipt/outcome-time-order.json', options: { issuerKey: issuer.label },
  expect: { ok: false, errorCodes: ['outcome-time-order'] },
});
addCase({
  id: 'receipt-extra-envelope-like-members', kind: 'receipt',
  description: 'Valid receipt whose signed body carries extra object members named body and signature. Extra members are allowed and signed; the digest MUST cover the whole body instead of misreading it as an envelope.',
  levels: ['L1'], input: extraEnvelopeLikePath, options: { issuerKey: issuer.label },
  expect: { ok: true, errorCodes: [], digest: receiptBodyDigest(extraEnvelopeLikeReceipt.body) },
});

// Approvals — L2.
addCase({
  id: 'approval-valid', kind: 'approval',
  description: 'Valid approval attestation verified with the pinned approver key and matching expected key id.',
  levels: ['L2'], input: approvalValidPath,
  options: { approverKey: approver.label, now: VERIFY_NOW, expectedApproverKeyId: approver.label },
  expect: { ok: true, errorCodes: [], digest: approvalDigestValid },
});
addCase({
  id: 'approval-wrong-key', kind: 'approval', description: 'Approval verified with a different pinned approver key.',
  levels: ['L2'], input: approvalValidPath, options: { approverKey: 'test-other-key', now: VERIFY_NOW },
  expect: { ok: false, errorCodes: ['approval-signature-invalid'] },
});
addCase({
  id: 'approval-tampered-payload', kind: 'approval', description: 'Approval payload resource changed after signing.',
  levels: ['L2'], input: 'cases/approval/tampered-resource.json', options: { approverKey: approver.label, now: VERIFY_NOW },
  expect: { ok: false, errorCodes: ['approval-signature-invalid'] },
});
addCase({
  id: 'approval-expired', kind: 'approval', description: 'Approval evaluated at now = expiresAt (freshness requires now < expiresAt).',
  levels: ['L2'], input: approvalValidPath, options: { approverKey: approver.label, now: EXPIRES_AT },
  expect: { ok: false, errorCodes: ['approval-expired'] },
});
addCase({
  id: 'approval-missing-key', kind: 'approval', description: 'No approver public key supplied.',
  levels: ['L2'], input: approvalValidPath, options: { now: VERIFY_NOW },
  expect: { ok: false, errorCodes: ['approver-key-missing'] },
});
addCase({
  id: 'approval-invalid-key', kind: 'approval', description: 'Approver key is not a valid P-256 JWK.',
  levels: ['L2'], input: approvalValidPath,
  options: { approverPublicKeyJwk: { kty: 'EC', crv: 'P-384', x: issuer.publicKeyJwk.x, y: issuer.publicKeyJwk.y }, now: VERIFY_NOW },
  expect: { ok: false, errorCodes: ['approver-key-invalid'] },
});
addCase({
  id: 'approval-window-invalid', kind: 'approval', description: 'Signed approval whose expiresAt is not after approvedAt.',
  levels: ['L2'], input: 'cases/approval/window-invalid.json',
  options: { approverKey: approver.label, now: '2026-12-16T09:59:30.000Z' },
  expect: { ok: false, errorCodes: ['approval-window-invalid'] },
});
addCase({
  id: 'approval-malformed-version', kind: 'approval', description: 'Approval payload version is 2.',
  levels: ['L2'], input: 'cases/approval/malformed-version.json', options: { approverKey: approver.label, now: VERIFY_NOW },
  expect: { ok: false, errorCodes: ['approval-malformed'] },
});
addCase({
  id: 'approval-malformed-missing-id', kind: 'approval', description: 'Approval payload has no approvalId.',
  levels: ['L2'], input: 'cases/approval/malformed-missing-id.json', options: { approverKey: approver.label, now: VERIFY_NOW },
  expect: { ok: false, errorCodes: ['approval-malformed'] },
});
addCase({
  id: 'approval-malformed-signature-encoding', kind: 'approval', description: 'Approval signature value is not 64 bytes.',
  levels: ['L2'], input: 'cases/approval/malformed-signature-encoding.json', options: { approverKey: approver.label, now: VERIFY_NOW },
  expect: { ok: false, errorCodes: ['approval-malformed'] },
});
addCase({
  id: 'approval-expected-key-id-mismatch', kind: 'approval', description: 'expectedApproverKeyId differs from the signed approver.keyId.',
  levels: ['L2'], input: approvalValidPath,
  options: { approverKey: approver.label, now: VERIFY_NOW, expectedApproverKeyId: 'not-the-approver-label' },
  expect: { ok: false, errorCodes: ['approver-key-id-mismatch'] },
});

// Chains — L3.
const chainOptionsBase = { issuerKey: issuer.label };
const chainR1Digest = receiptBodyDigest(chain1.body);
addCase({
  id: 'chain-valid', kind: 'chain', description: 'Three receipts form a complete valid chain.',
  levels: ['L3'], input: [chain1Path, chain2Path, chain3Path], options: chainOptionsBase,
  expect: { ok: true, errorCodes: [], checked: 3 },
});
addCase({
  id: 'chain-tampered', kind: 'chain', description: 'Middle receipt was altered after signing.',
  levels: ['L3'], input: [chain1Path, chain2TamperedPath, chain3Path], options: chainOptionsBase,
  expect: { ok: false, errorCodes: ['signature-invalid'], checked: 1, firstErrorIndex: 1, firstErrorSeq: 2 },
});
addCase({
  id: 'chain-removal', kind: 'chain', description: 'Receipt seq 2 removed: seq 3 follows seq 1.',
  levels: ['L3'], input: [chain1Path, chain3Path], options: chainOptionsBase,
  expect: { ok: false, errorCodes: ['chain-seq-mismatch'], checked: 1, firstErrorIndex: 1, firstErrorSeq: 3 },
});
addCase({
  id: 'chain-reorder', kind: 'chain', description: 'Receipts presented out of order (seq 2 first).',
  levels: ['L3'], input: [chain2Path, chain1Path, chain3Path], options: chainOptionsBase,
  expect: { ok: false, errorCodes: ['chain-seq-mismatch'], checked: 0, firstErrorIndex: 0, firstErrorSeq: 2 },
});
addCase({
  id: 'chain-seq-gap', kind: 'chain', description: 'Correctly signed receipt with seq 3 placed after seq 1 (sequence gap).',
  levels: ['L3'], input: [chain1Path, 'cases/chain/receipt-seq-gap.json'], options: chainOptionsBase,
  expect: { ok: false, errorCodes: ['chain-seq-mismatch'], checked: 1, firstErrorIndex: 1, firstErrorSeq: 3 },
});
addCase({
  id: 'chain-id-mismatch', kind: 'chain', description: 'Correctly signed seq 2 receipt with a different chainId.',
  levels: ['L3'], input: [chain1Path, 'cases/chain/receipt-other-chain-id.json'], options: chainOptionsBase,
  expect: { ok: false, errorCodes: ['chain-id-mismatch'], checked: 1, firstErrorIndex: 1, firstErrorSeq: 2 },
});
addCase({
  id: 'chain-prev-mismatch', kind: 'chain', description: 'Correctly signed seq 2 receipt whose prevReceipt does not equal seq 1 digest.',
  levels: ['L3'], input: [chain1Path, 'cases/chain/receipt-bad-prev.json'], options: chainOptionsBase,
  expect: { ok: false, errorCodes: ['chain-prev-mismatch'], checked: 1, firstErrorIndex: 1, firstErrorSeq: 2 },
});
addCase({
  id: 'chain-missing-link', kind: 'chain', description: 'Receipt without a chain link is not accepted as a chain.',
  levels: ['L3'], input: [validWithoutApprovalPath], options: chainOptionsBase,
  expect: { ok: false, errorCodes: ['chain-missing'], checked: 0, firstErrorIndex: 0 },
});
addCase({
  id: 'chain-slice-anchored', kind: 'chain', description: 'Slice [seq 2, seq 3] anchored with start and the digest of seq 1.',
  levels: ['L3'], input: [chain2Path, chain3Path],
  options: { ...chainOptionsBase, start: 2, prevDigest: chainR1Digest },
  expect: { ok: true, errorCodes: [], checked: 2 },
});
addCase({
  id: 'chain-slice-unanchored', kind: 'chain', description: 'Slice starting at seq 2 without an anchoring prevDigest.',
  levels: ['L3'], input: [chain2Path, chain3Path], options: { ...chainOptionsBase, start: 2 },
  expect: { ok: false, errorCodes: ['chain-start-unanchored'], checked: 0, firstErrorIndex: -1 },
});
addCase({
  id: 'chain-bad-anchor', kind: 'chain', description: 'Slice starting at seq 2 anchored with the wrong digest.',
  levels: ['L3'], input: [chain2Path, chain3Path],
  options: { ...chainOptionsBase, start: 2, prevDigest: '0'.repeat(64) },
  expect: { ok: false, errorCodes: ['chain-prev-mismatch'], checked: 0, firstErrorIndex: 0, firstErrorSeq: 2 },
});
addCase({
  id: 'chain-prev-with-start-one', kind: 'chain', description: 'prevDigest supplied with start 1 is a chain-level option error (index -1).',
  levels: ['L3'], input: [chain1Path], options: { ...chainOptionsBase, prevDigest: chainR1Digest },
  expect: { ok: false, errorCodes: ['chain-start-invalid'], checked: 0, firstErrorIndex: -1 },
});
addCase({
  id: 'chain-start-zero', kind: 'chain', description: 'start is not an integer >= 1.',
  levels: ['L3'], input: [chain1Path], options: { ...chainOptionsBase, start: 0 },
  expect: { ok: false, errorCodes: ['chain-start-invalid'], checked: 0, firstErrorIndex: -1 },
});
addCase({
  id: 'chain-wrong-issuer-key', kind: 'chain', description: 'Chain verified against a different pinned issuer key.',
  levels: ['L3'], input: [chain1Path, chain2Path, chain3Path], options: { issuerKey: 'test-other-key' },
  expect: { ok: false, errorCodes: ['signature-invalid'], checked: 0, firstErrorIndex: 0, firstErrorSeq: 1 },
});
addCase({
  id: 'chain-requires-approval', kind: 'chain', description: 'requireApproval applied to every receipt; the chain has no approvals.',
  levels: ['L3'], input: [chain1Path, chain2Path, chain3Path],
  options: { ...chainOptionsBase, requireApproval: true },
  expect: { ok: false, errorCodes: ['approval-missing'], checked: 0, firstErrorIndex: 0, firstErrorSeq: 1 },
});

// Bundles — L4.
const bundleOptionsPinned = {
  trustedIssuerKeys: ['@test-issuer-key'],
  trustedApproverKeys: ['@test-approver-key'],
  now: VERIFY_NOW,
  requireApproval: true,
};
addCase({
  id: 'bundle-valid-pinned', kind: 'bundle', description: 'Bundle verifies against its embedded keys and both signing keys match caller-pinned JWKs.',
  levels: ['L4'], input: validBundlePath, options: bundleOptionsPinned,
  expect: { ok: true, trusted: true, trustReason: 'all-signing-keys-pinned', errorCodes: [] },
});
addCase({
  id: 'bundle-valid-pinned-by-fingerprint', kind: 'bundle', description: 'String pins are key fingerprints (here the default key ids).',
  levels: ['L4'], input: validBundlePath,
  options: { trustedIssuerKeys: [issuer.fingerprint], trustedApproverKeys: [approver.fingerprint], now: VERIFY_NOW, requireApproval: true },
  expect: { ok: true, trusted: true, trustReason: 'all-signing-keys-pinned', errorCodes: [] },
});
addCase({
  id: 'bundle-valid-unpinned', kind: 'bundle', description: 'No pinned keys: the bundle is internally consistent but explicitly NOT trusted.',
  levels: ['L4'], input: validBundlePath, options: { now: VERIFY_NOW, requireApproval: true },
  expect: { ok: true, trusted: false, trustReason: 'no-pinned-keys', errorCodes: [] },
});
addCase({
  id: 'bundle-approver-unpinned', kind: 'bundle', description: 'Issuer key pinned, approver key not pinned.',
  levels: ['L4'], input: validBundlePath,
  options: { trustedIssuerKeys: ['@test-issuer-key'], now: VERIFY_NOW, requireApproval: true },
  expect: { ok: true, trusted: false, trustReason: 'approver-key-unpinned', errorCodes: [] },
});
addCase({
  id: 'bundle-issuer-unpinned', kind: 'bundle', description: 'Approver key pinned, issuer key not pinned.',
  levels: ['L4'], input: validBundlePath,
  options: { trustedApproverKeys: ['@test-approver-key'], now: VERIFY_NOW, requireApproval: true },
  expect: { ok: true, trusted: false, trustReason: 'issuer-key-unpinned', errorCodes: [] },
});
addCase({
  id: 'bundle-wrong-issuer-pin', kind: 'bundle', description: 'Pinned issuer key is a different key than the one that signed the receipt.',
  levels: ['L4'], input: validBundlePath,
  options: { ...bundleOptionsPinned, trustedIssuerKeys: ['@test-other-key'] },
  expect: { ok: true, trusted: false, trustReason: 'issuer-key-unpinned', errorCodes: [] },
});
addCase({
  id: 'bundle-tampered-receipt', kind: 'bundle', description: 'A receipt inside the bundle was altered after signing.',
  levels: ['L4'], input: 'cases/bundle/tampered.bundle.json', options: bundleOptionsPinned,
  expect: { ok: false, trusted: false, trustReason: 'verification-failed', errorCodes: ['signature-invalid'] },
});
addCase({
  id: 'bundle-unknown-issuer-key', kind: 'bundle', description: 'No embedded issuer key carries the keyId the receipt names.',
  levels: ['L4'], input: 'cases/bundle/unknown-issuer.bundle.json', options: { now: VERIFY_NOW, requireApproval: true },
  expect: { ok: false, trusted: false, trustReason: 'verification-failed', errorCodes: ['issuer-key-unknown'] },
});
addCase({
  id: 'bundle-empty', kind: 'bundle', description: 'A bundle with no receipts proves nothing and is rejected.',
  levels: ['L4'], input: 'cases/bundle/empty.bundle.json', options: {},
  expect: { ok: false, trusted: false, trustReason: 'verification-failed', errorCodes: ['bundle-empty'] },
});
addCase({
  id: 'bundle-malformed', kind: 'bundle', description: 'bundle.receipts is not an array.',
  levels: ['L4'], input: 'cases/bundle/malformed.bundle.json', options: {},
  expect: { ok: false, trusted: false, trustReason: 'verification-failed', errorCodes: ['invalid-bundle'] },
});

// Issuance — L5.
addCase({
  id: 'issue-approval', kind: 'issue-approval',
  description: 'Issuing an approval from the fixed fields yields the recorded payload digest and verifies.',
  levels: ['L5'], input: approvalBase, options: { approverKey: approver.label, now: VERIFY_NOW },
  expect: { ok: true, errorCodes: [], digest: approvalDigestValid },
});
addCase({
  id: 'issue-receipt-without-approval', kind: 'issue-receipt',
  description: 'Issuing a receipt from the fixed fields yields the recorded body digest and verifies.',
  levels: ['L5'], input: noApprovalFields, options: { issuerKey: issuer.label },
  expect: { ok: true, errorCodes: [], digest: validWithoutApprovalDigest },
});
addCase({
  id: 'issue-receipt-with-approval', kind: 'issue-receipt',
  description: 'Issuing a receipt with the fixed approval attestation yields the same body as the valid-with-approval fixture.',
  levels: ['L5'], input: { ...receiptFields, approval: approvalValidPath }, options: withApprovalOptions,
  expect: { ok: true, errorCodes: [], digest: validWithApprovalDigest },
});

const manifest = {
  suite: 'omni-receipt-conformance',
  suiteVersion: '1.0.0',
  formatVersion: 1,
  description:
    'Conformance vectors for the omni-receipt v1 wire format: canonical JSON/hashes, receipt and approval verification, chains, portable bundles and issuance. Keys are FIXED TEST-ONLY keys; never use them in production.',
  specification: 'SPEC.md (format version 1) and vectors/receipt-v1/README.md',
  passCriteria:
    'Every case must match its expect block exactly where recorded: ok; the SET of distinct error codes (order ignored); chain checked count and first error index/seq; bundle trusted and trust.reason; recorded digests; canonical JSON and fingerprints. Failure cases must produce at least one error code.',
  keys: [issuer, approver, other].map((key) => ({
    name: key.name,
    role: key.name === 'test-issuer-key' ? 'issuer' : key.name === 'test-approver-key' ? 'approver' : 'issuer-or-approver',
    keyId: key.label,
    keyFingerprint: key.fingerprint,
    publicKey: key.publicFile,
    privateKey: key.privateFile,
    testOnly: true,
    warning: 'TEST ONLY — fixed key for conformance vectors and local demos. Never use it in production.',
  })),
  schemaExpectations: Object.fromEntries(schemaExpectations),
  cases,
};

// ---------------------------------------------------------------------------
// Write
// ---------------------------------------------------------------------------

rmSync(join(VEC, 'cases'), { recursive: true, force: true });
for (const [rel, value] of fixtures) {
  const full = join(VEC, rel);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, `${JSON.stringify(value, null, 2)}\n`);
}
for (const [rel, text] of rawFixtures) {
  const full = join(VEC, rel);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, text);
}
writeFileSync(join(VEC, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);

const kindCounts: Record<string, number> = {};
for (const testCase of cases) kindCounts[testCase.kind] = (kindCounts[testCase.kind] ?? 0) + 1;
console.log(`wrote ${fixtures.size + rawFixtures.size} fixture files and manifest.json with ${cases.length} cases`);
console.log(`cases by kind: ${JSON.stringify(kindCounts)}`);
console.log(`schema expectations: ${[...schemaExpectations.values()].filter(Boolean).length} structurally valid, ${[...schemaExpectations.values()].filter((v) => !v).length} structurally invalid`);
