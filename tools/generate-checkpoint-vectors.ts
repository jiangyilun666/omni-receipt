/**
 * Generate the committed checkpoint-v1 conformance vectors in vectors/checkpoint-v1/.
 *
 * Run from the repository root:
 *
 *   node tools/generate-checkpoint-vectors.ts
 *
 * The signing keys are FIXED, TEST-ONLY keys read from vectors/checkpoint-v1/keys/
 * (created once by tools/init-checkpoint-test-keys.ts). ECDSA signatures are
 * randomized, so re-running this tool rewrites signature bytes and any digest
 * that covers signature bytes. It also rewrites manifest.json from this file, so:
 *
 * - Edit expectations (expected ok / error codes / trusted / error placement)
 *   HERE, by hand. They are not derived from the reference implementation at
 *   generation time.
 * - Derived values (checkpoint body digests, head digests) are computed from the
 *   fixtures and recorded in the manifest.
 * - After running it, run `node --test` and both conformance implementations; the
 *   reference verifier must agree with every hand-written expectation. If it does
 *   not, investigate before committing: either the fixture or the expectation is
 *   wrong.
 */
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { base64UrlDecode, base64UrlEncode } from '../src/encoding.ts';
import {
  checkpointDigest,
  checkpointSigningMessage,
  createChainCheckpoint,
  fingerprint,
  receiptBodyDigest,
  signMessage,
} from '../src/index.ts';
import type {
  ChainCheckpoint, CheckpointBody, PrivateKeyJwk, PublicKeyJwk, Receipt,
} from '../src/index.ts';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const VEC = join(ROOT, 'vectors', 'checkpoint-v1');
const RECEIPT_VEC = join(ROOT, 'vectors', 'receipt-v1');

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

interface TestKey {
  name: string;
  role: string;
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
    role: typeof pub.role === 'string' ? pub.role : '',
    fingerprint: pub.keyFingerprint,
    publicKeyJwk,
    privateKeyJwk,
    publicFile,
    privateFile,
  };
}

const issuer = loadTestKey('test-issuer-key');
const other = loadTestKey('test-other-key');
const checkpointSigner = loadTestKey('test-checkpoint-key');
const checkpointOther = loadTestKey('test-checkpoint-other-key');

const CHAIN_ID = 'chain-acme-2026-12';
const CHAIN_FIXTURES = ['receipt-1', 'receipt-2', 'receipt-3', 'receipt-2-tampered', 'receipt-seq-gap', 'receipt-bad-prev', 'receipt-other-chain-id'] as const;
const CHECKPOINT_ISSUED_AT = '2026-12-16T10:01:00.000Z';
const VERIFY_NOW = '2026-12-16T10:01:30.000Z';
const SIGNER_SERVICE = { id: 'checkpoint-service', name: 'Test checkpoint service' };

// ---------------------------------------------------------------------------
// Fixture collection (keys are left alone; cases/ and manifest.json are rewritten)
// ---------------------------------------------------------------------------

const fixtures = new Map<string, unknown>();
const schemaExpectations = new Map<string, boolean>();

function addFixture(rel: string, value: unknown, schemaValid: boolean): string {
  const path = `cases/${rel}`;
  if (fixtures.has(path)) throw new Error(`duplicate fixture ${path}`);
  fixtures.set(path, value);
  schemaExpectations.set(path, schemaValid);
  return path;
}

// Receipt-chain fixtures are the committed format-v1 chain fixtures from
// vectors/receipt-v1, copied byte-for-byte (never modified). They are signed by
// the fixed test issuer key and carry no approval.
mkdirSync(join(VEC, 'cases', 'chain'), { recursive: true });
for (const name of CHAIN_FIXTURES) {
  const source = JSON.parse(readFileSync(join(RECEIPT_VEC, 'cases', 'chain', `${name}.json`), 'utf8')) as unknown;
  const path = addFixture(`chain/${name}.json`, source, true);
  if (path !== `cases/chain/${name}.json`) throw new Error('unexpected fixture path');
}
const notAReceipt = addFixture('chain/not-a-receipt.json', { note: 'this is not a receipt' }, false);

const receiptPaths = ['receipt-1', 'receipt-2', 'receipt-3'].map((name) => `cases/chain/${name}.json`);
const receipts = receiptPaths.map((path) => fixtures.get(path) as Receipt);
const receipt1 = receipts[0] as Receipt;
const receipt2 = receipts[1] as Receipt;
const receipt3 = receipts[2] as Receipt;
const headDigest = receiptBodyDigest(receipt3.body);

async function signCheckpointBody(body: CheckpointBody, signer: TestKey = checkpointSigner): Promise<ChainCheckpoint> {
  return {
    ...body,
    signature: {
      alg: 'ES256',
      value: await signMessage(checkpointSigningMessage(checkpointDigest(body)), signer.privateKeyJwk),
    },
  };
}

function baseBody(overrides: Partial<CheckpointBody> = {}): CheckpointBody {
  return {
    checkpointVersion: 1,
    chainId: CHAIN_ID,
    seq: 3,
    headDigest,
    headReceiptId: receipt3.body.id,
    issuedAt: CHECKPOINT_ISSUED_AT,
    signer: { keyId: checkpointSigner.name, ...SIGNER_SERVICE },
    ...overrides,
  };
}

// A valid checkpoint over the full chain, created through the library.
const valid = await createChainCheckpoint({
  receipts,
  signerKeyId: checkpointSigner.name,
  signer: SIGNER_SERVICE,
  privateKeyJwk: checkpointSigner.privateKeyJwk,
  issuedAt: CHECKPOINT_ISSUED_AT,
});
const validPath = addFixture('checkpoint/valid.json', valid, true);

// Same body plus an extra (signed) member: still valid, digest changes.
const validWithExtra = await signCheckpointBody({ ...baseBody(), note: 'extra signed member' } as CheckpointBody);
addFixture('checkpoint/valid-with-extra-member.json', validWithExtra, true);

// A checkpoint over seq 2: extra receipts after checkpoint.seq are allowed.
const validSeq2 = await createChainCheckpoint({
  receipts: receipts.slice(0, 2),
  signerKeyId: checkpointSigner.name,
  signer: SIGNER_SERVICE,
  privateKeyJwk: checkpointSigner.privateKeyJwk,
  issuedAt: CHECKPOINT_ISSUED_AT,
});
addFixture('checkpoint/valid-seq2.json', validSeq2, true);

// Same key, different signer.keyId label: the label is not trust; the pinned key is.
const validRelabelled = await signCheckpointBody(baseBody({ signer: { keyId: 'audit-checkpoint-label', id: 'checkpoint-service', name: 'Test checkpoint service' } }));
addFixture('checkpoint/valid-relabelled-signer.json', validRelabelled, true);

// Tampered signed fields / envelope (signature left over from `valid`).
const tamper = (label: string, mutate: (copy: Record<string, any>) => void, schemaValid = true): void => {
  const copy = clone(valid) as unknown as Record<string, any>;
  mutate(copy);
  addFixture(`checkpoint/${label}.json`, copy, schemaValid);
};
tamper('tampered-chain-id', (copy) => { copy.chainId = 'chain-other-2026-12'; });
tamper('tampered-seq', (copy) => { copy.seq = 2; });
tamper('tampered-head-digest', (copy) => { copy.headDigest = 'f'.repeat(64); });
tamper('tampered-head-receipt-id', (copy) => { copy.headReceiptId = 'chain-receipt-9999'; });
tamper('tampered-issued-at', (copy) => { copy.issuedAt = '2026-12-16T10:00:59.000Z'; });
tamper('tampered-signer-key-id', (copy) => { copy.signer.keyId = 'other-signer-label'; });
tamper('tampered-signer-name', (copy) => { copy.signer.name = 'Renamed checkpoint service'; });
tamper('tampered-extra-member', (copy) => { copy.note = 'added after signing'; });
tamper('tampered-signature-bytes', (copy) => {
  const bytes = base64UrlDecode(copy.signature.value) as Uint8Array;
  bytes[0] = ((bytes[0] as number) ^ 0x01) & 0xff;
  copy.signature.value = base64UrlEncode(bytes);
});
tamper('malformed-signature-alg', (copy) => { copy.signature.alg = 'ES384'; }, false);
tamper('malformed-signature-encoding', (copy) => { copy.signature.value = 'not-a-base64url-signature'; }, false);
tamper('unsupported-version', (copy) => { copy.checkpointVersion = 2; }, false);
tamper('malformed-missing-signer', (copy) => { delete copy.signer; }, false);
tamper('malformed-bad-head-digest', (copy) => { copy.headDigest = 'not-a-digest'; }, false);
tamper('malformed-bad-issued-at', (copy) => { copy.issuedAt = '2026-12-16 10:01:00'; }, false);
tamper('malformed-seq-zero', (copy) => { copy.seq = 0; }, false);
tamper('malformed-empty-chain-id', (copy) => { copy.chainId = ''; }, false);
addFixture('checkpoint/not-a-checkpoint.json', { note: 'this is not a checkpoint' }, false);

// Validly signed checkpoints that disagree with the chain (fork / wrong chain / seq beyond).
const forkHeadDigest = await signCheckpointBody(baseBody({ headDigest: receiptBodyDigest(receipt2.body) }));
addFixture('checkpoint/fork-head-digest.json', forkHeadDigest, true);
const forkHeadReceiptId = await signCheckpointBody(baseBody({ headReceiptId: 'not-the-head-receipt-id' }));
addFixture('checkpoint/fork-head-receipt-id.json', forkHeadReceiptId, true);
const chainMismatch = await signCheckpointBody(baseBody({ chainId: 'chain-other-2026-12' }));
addFixture('checkpoint/chain-mismatch.json', chainMismatch, true);
const seqBeyond = await signCheckpointBody(baseBody({ seq: 4, headDigest: 'f'.repeat(64), headReceiptId: 'chain-receipt-0004' }));
addFixture('checkpoint/seq-beyond.json', seqBeyond, true);

// Expected deterministic body digests for issue-checkpoint cases.
const issueDigestValid = checkpointDigest(valid);
const issueDigestSeq2 = checkpointDigest(validSeq2);
const otherLabelBody: CheckpointBody = {
  checkpointVersion: 1,
  chainId: CHAIN_ID,
  seq: 3,
  headDigest,
  headReceiptId: receipt3.body.id,
  issuedAt: CHECKPOINT_ISSUED_AT,
  signer: { keyId: 'other-checkpoint-label', ...SIGNER_SERVICE },
};
const issueDigestOtherLabel = checkpointDigest(otherLabelBody);

// ---------------------------------------------------------------------------
// Manifest cases (hand-written expectations; see vectors/checkpoint-v1/README.md)
// ---------------------------------------------------------------------------

const keyEntries = [
  {
    name: 'test-checkpoint-key',
    role: 'checkpoint-signer',
    keyId: checkpointSigner.name,
    keyFingerprint: checkpointSigner.fingerprint,
    publicKey: checkpointSigner.publicFile,
    privateKey: checkpointSigner.privateFile,
    testOnly: true,
    warning: 'TEST ONLY — fixed key for conformance vectors and local demos. Never use it in production.',
  },
  {
    name: 'test-checkpoint-other-key',
    role: 'checkpoint-signer-wrong',
    keyId: checkpointOther.name,
    keyFingerprint: checkpointOther.fingerprint,
    publicKey: checkpointOther.publicFile,
    privateKey: checkpointOther.privateFile,
    testOnly: true,
    warning: 'TEST ONLY — fixed key for conformance vectors and local demos. Never use it in production.',
  },
  {
    name: 'test-issuer-key',
    role: 'issuer',
    keyId: issuer.name,
    keyFingerprint: issuer.fingerprint,
    publicKey: issuer.publicFile,
    privateKey: issuer.privateFile,
    testOnly: true,
    warning: 'TEST ONLY — fixed key for conformance vectors and local demos. Never use it in production.',
  },
  {
    name: 'test-other-key',
    role: 'wrong-issuer',
    keyId: other.name,
    keyFingerprint: other.fingerprint,
    publicKey: other.publicFile,
    privateKey: other.privateFile,
    testOnly: true,
    warning: 'TEST ONLY — fixed key for conformance vectors and local demos. Never use it in production.',
  },
];

const pinned = { signerKey: 'test-checkpoint-key' } as const;
const chainReceipts = receiptPaths;
const validForkCases: Array<[string, string, string[]]> = [
  ['chain-checkpoint-fork-head-digest', 'cases/checkpoint/fork-head-digest.json', ['checkpoint-fork']],
  ['chain-checkpoint-fork-head-receipt-id', 'cases/checkpoint/fork-head-receipt-id.json', ['checkpoint-fork']],
  ['chain-checkpoint-chain-id-mismatch', 'cases/checkpoint/chain-mismatch.json', ['checkpoint-chain-mismatch']],
];

const cases: unknown[] = [
  // --- checkpoint verification -------------------------------------------------
  {
    id: 'checkpoint-valid',
    kind: 'checkpoint',
    description: 'A valid checkpoint verifies (and is trusted) with the pinned signer key, the expected signer keyId and a passing maxAgeMs freshness policy.',
    input: validPath,
    options: { ...pinned, expectedSignerKeyId: 'test-checkpoint-key', now: VERIFY_NOW, maxAgeMs: 60_000 },
    expect: { ok: true, errorCodes: [], trusted: true, digest: checkpointDigest(valid) },
  },
  {
    id: 'checkpoint-valid-extra-signed-member',
    kind: 'checkpoint',
    description: 'Extra members other than `signature` are covered by the signature: a validly signed checkpoint with an extra member verifies and has a different canonical digest.',
    input: 'cases/checkpoint/valid-with-extra-member.json',
    options: { ...pinned },
    expect: { ok: true, errorCodes: [], trusted: true, digest: checkpointDigest(validWithExtra) },
  },
  {
    id: 'checkpoint-valid-no-age-policy',
    kind: 'checkpoint',
    description: 'Without maxAgeMs no age limit is applied; signer.keyId is a label and trust comes from the pinned key.',
    input: validPath,
    options: { ...pinned, now: '2030-01-01T00:00:00.000Z' },
    expect: { ok: true, errorCodes: [], trusted: true },
  },
  {
    id: 'checkpoint-label-is-not-trust',
    kind: 'checkpoint',
    description: 'A checkpoint whose signer.keyId is a different label but which is signed by the pinned checkpoint key verifies and is trusted by the KEY pin.',
    input: 'cases/checkpoint/valid-relabelled-signer.json',
    options: { ...pinned },
    expect: { ok: true, errorCodes: [], trusted: true },
  },
  {
    id: 'checkpoint-missing-pin',
    kind: 'checkpoint',
    description: 'A checkpoint embeds no key: without a pinned signer key verification fails closed.',
    input: validPath,
    options: { signerKey: null, now: VERIFY_NOW },
    expect: { ok: false, errorCodes: ['checkpoint-signer-key-missing'], trusted: false },
  },
  {
    id: 'checkpoint-wrong-signer-key',
    kind: 'checkpoint',
    description: 'A different (wrong) pinned signer key does not verify the checkpoint signature.',
    input: validPath,
    options: { signerKey: 'test-checkpoint-other-key' },
    expect: { ok: false, errorCodes: ['checkpoint-signature-invalid'], trusted: false },
  },
  {
    id: 'checkpoint-signer-key-id-mismatch',
    kind: 'checkpoint',
    description: 'A supplied expectedSignerKeyId that differs from signer.keyId is rejected.',
    input: validPath,
    options: { ...pinned, expectedSignerKeyId: 'some-other-label' },
    expect: { ok: false, errorCodes: ['checkpoint-signer-key-id-mismatch'], trusted: false },
  },
  {
    id: 'checkpoint-expired',
    kind: 'checkpoint',
    description: 'With maxAgeMs, a checkpoint older than the policy at the evaluation time is expired.',
    input: validPath,
    options: { ...pinned, now: '2026-12-16T10:02:00.001Z', maxAgeMs: 60_000 },
    expect: { ok: false, errorCodes: ['checkpoint-expired'], trusted: false },
  },
  {
    id: 'checkpoint-not-yet-valid',
    kind: 'checkpoint',
    description: 'With maxAgeMs, a checkpoint whose issuedAt is after the evaluation time is not yet valid.',
    input: validPath,
    options: { ...pinned, now: '2026-12-16T10:00:30.000Z', maxAgeMs: 60_000 },
    expect: { ok: false, errorCodes: ['checkpoint-not-yet-valid'], trusted: false },
  },
  {
    id: 'checkpoint-bad-max-age',
    kind: 'checkpoint',
    description: 'A negative maxAgeMs policy is an invalid option.',
    input: validPath,
    options: { ...pinned, now: VERIFY_NOW, maxAgeMs: -1 },
    expect: { ok: false, errorCodes: ['checkpoint-invalid-options'], trusted: false },
  },
  {
    id: 'checkpoint-bad-now',
    kind: 'checkpoint',
    description: 'An unparseable evaluation time is an invalid option.',
    input: validPath,
    options: { ...pinned, now: 'not-a-time', maxAgeMs: 60_000 },
    expect: { ok: false, errorCodes: ['checkpoint-invalid-options'], trusted: false },
  },
  // --- tampered signed fields, signature and envelope --------------------------
  ...[
    ['checkpoint-tamper-chain-id', 'tampered-chain-id'],
    ['checkpoint-tamper-seq', 'tampered-seq'],
    ['checkpoint-tamper-head-digest', 'tampered-head-digest'],
    ['checkpoint-tamper-head-receipt-id', 'tampered-head-receipt-id'],
    ['checkpoint-tamper-issued-at', 'tampered-issued-at'],
    ['checkpoint-tamper-signer-key-id', 'tampered-signer-key-id'],
    ['checkpoint-tamper-signer-name', 'tampered-signer-name'],
    ['checkpoint-tamper-extra-member', 'tampered-extra-member'],
    ['checkpoint-tamper-signature-bytes', 'tampered-signature-bytes'],
  ].map(([id, fixture]) => ({
    id,
    kind: 'checkpoint',
    description: `A checkpoint whose signed field or signature was altered after signing is rejected as a signature failure (${fixture}).`,
    input: `cases/checkpoint/${fixture}.json`,
    options: { ...pinned },
    expect: { ok: false, errorCodes: ['checkpoint-signature-invalid'], trusted: false },
  })),
  {
    id: 'checkpoint-malformed-signature-alg',
    kind: 'checkpoint',
    description: 'A signature envelope with alg other than ES256 is a structure-level checkpoint error.',
    input: 'cases/checkpoint/malformed-signature-alg.json',
    options: { ...pinned },
    expect: { ok: false, errorCodes: ['checkpoint-invalid-signature'], trusted: false },
  },
  {
    id: 'checkpoint-malformed-signature-encoding',
    kind: 'checkpoint',
    description: 'A signature value that is not 64-byte base64url is a structure-level checkpoint error.',
    input: 'cases/checkpoint/malformed-signature-encoding.json',
    options: { ...pinned },
    expect: { ok: false, errorCodes: ['checkpoint-invalid-signature'], trusted: false },
  },
  {
    id: 'checkpoint-unsupported-version',
    kind: 'checkpoint',
    description: 'checkpointVersion other than 1 is rejected before signature verification.',
    input: 'cases/checkpoint/unsupported-version.json',
    options: { ...pinned },
    expect: { ok: false, errorCodes: ['checkpoint-unsupported-version'], trusted: false },
  },
  {
    id: 'checkpoint-malformed-missing-signer',
    kind: 'checkpoint',
    description: 'A checkpoint without a signer object is structurally invalid.',
    input: 'cases/checkpoint/malformed-missing-signer.json',
    options: { ...pinned },
    expect: { ok: false, errorCodes: ['invalid-checkpoint'], trusted: false },
  },
  {
    id: 'checkpoint-malformed-bad-head-digest',
    kind: 'checkpoint',
    description: 'A headDigest that is not 64 lowercase hex characters is structurally invalid.',
    input: 'cases/checkpoint/malformed-bad-head-digest.json',
    options: { ...pinned },
    expect: { ok: false, errorCodes: ['invalid-checkpoint'], trusted: false },
  },
  {
    id: 'checkpoint-malformed-bad-issued-at',
    kind: 'checkpoint',
    description: 'A non-canonical issuedAt is structurally invalid.',
    input: 'cases/checkpoint/malformed-bad-issued-at.json',
    options: { ...pinned },
    expect: { ok: false, errorCodes: ['invalid-checkpoint'], trusted: false },
  },
  {
    id: 'checkpoint-malformed-seq-zero',
    kind: 'checkpoint',
    description: 'seq must be an integer >= 1.',
    input: 'cases/checkpoint/malformed-seq-zero.json',
    options: { ...pinned },
    expect: { ok: false, errorCodes: ['invalid-checkpoint'], trusted: false },
  },
  {
    id: 'checkpoint-malformed-empty-chain-id',
    kind: 'checkpoint',
    description: 'chainId must be a non-empty string.',
    input: 'cases/checkpoint/malformed-empty-chain-id.json',
    options: { ...pinned },
    expect: { ok: false, errorCodes: ['invalid-checkpoint'], trusted: false },
  },
  {
    id: 'checkpoint-not-a-checkpoint',
    kind: 'checkpoint',
    description: 'A non-object / non-checkpoint input is rejected without throwing.',
    input: 'cases/checkpoint/not-a-checkpoint.json',
    options: { ...pinned },
    expect: { ok: false, errorCodes: ['invalid-checkpoint', 'checkpoint-unsupported-version', 'checkpoint-invalid-signature'], trusted: false },
  },
  // --- issuance ----------------------------------------------------------------
  {
    id: 'issue-checkpoint-valid',
    kind: 'issue-checkpoint',
    description: 'Issue a checkpoint from a contiguous 3-receipt chain starting at seq 1 with the test-only checkpoint key; the canonical body digest is deterministic and the issued checkpoint verifies.',
    input: chainReceipts,
    options: {
      signerKey: 'test-checkpoint-key',
      signerKeyId: 'test-checkpoint-key',
      signer: SIGNER_SERVICE,
      issuedAt: CHECKPOINT_ISSUED_AT,
      now: VERIFY_NOW,
      maxAgeMs: 60_000,
      expectedSignerKeyId: 'test-checkpoint-key',
    },
    expect: { ok: true, errorCodes: [], trusted: true, digest: issueDigestValid },
  },
  {
    id: 'issue-checkpoint-seq2',
    kind: 'issue-checkpoint',
    description: 'Issuing over a 2-receipt chain records seq 2 and the digest of the head receipt at seq 2.',
    input: chainReceipts.slice(0, 2),
    options: {
      signerKey: 'test-checkpoint-key',
      signerKeyId: 'test-checkpoint-key',
      signer: SIGNER_SERVICE,
      issuedAt: CHECKPOINT_ISSUED_AT,
      now: VERIFY_NOW,
      maxAgeMs: 60_000,
      expectedSignerKeyId: 'test-checkpoint-key',
    },
    expect: { ok: true, errorCodes: [], trusted: true, digest: issueDigestSeq2 },
  },
  {
    id: 'issue-checkpoint-other-label',
    kind: 'issue-checkpoint',
    description: 'Issuing with the other test-only signer key and a custom signerKeyId produces a checkpoint that verifies with that key.',
    input: chainReceipts,
    options: {
      signerKey: 'test-checkpoint-other-key',
      signerKeyId: 'other-checkpoint-label',
      signer: SIGNER_SERVICE,
      issuedAt: CHECKPOINT_ISSUED_AT,
      now: VERIFY_NOW,
      expectedSignerKeyId: 'other-checkpoint-label',
    },
    expect: { ok: true, errorCodes: [], trusted: true, digest: issueDigestOtherLabel },
  },
  // --- chain + checkpoint ------------------------------------------------------
  {
    id: 'chain-checkpoint-valid',
    kind: 'chain-checkpoint',
    description: 'A full chain verifies and matches a trusted checkpoint over its head at seq 3.',
    input: { receipts: chainReceipts, checkpoint: validPath },
    options: { issuerKey: 'test-issuer-key', ...pinned, expectedSignerKeyId: 'test-checkpoint-key', now: VERIFY_NOW, maxAgeMs: 60_000 },
    expect: { ok: true, errorCodes: [], trusted: true, receiptsChecked: 3, checkpointSeq: 3 },
  },
  {
    id: 'chain-checkpoint-extra-receipts-allowed',
    kind: 'chain-checkpoint',
    description: 'A checkpoint at seq 2 still matches a chain of 3 receipts: receipts after checkpoint.seq are allowed when the prefix matches.',
    input: { receipts: chainReceipts, checkpoint: 'cases/checkpoint/valid-seq2.json' },
    options: { issuerKey: 'test-issuer-key', ...pinned, now: VERIFY_NOW },
    expect: { ok: true, errorCodes: [], trusted: true, receiptsChecked: 3, checkpointSeq: 2 },
  },
  {
    id: 'chain-checkpoint-truncated',
    kind: 'chain-checkpoint',
    description: 'A chain that ends before the trusted checkpoint seq is detected as truncation (chain-behind-checkpoint); the truncated chain still verifies on its own.',
    input: { receipts: chainReceipts.slice(0, 2), checkpoint: validPath },
    options: { issuerKey: 'test-issuer-key', ...pinned },
    expect: {
      ok: false, errorCodes: ['chain-behind-checkpoint'], trusted: false, receiptsChecked: 2,
      checkpointSeq: 3, firstErrorIndex: 2, firstErrorSeq: 3,
    },
  },
  ...validForkCases.map(([id, checkpointPath, codes]) => ({
    id,
    kind: 'chain-checkpoint',
    description: `A validly signed checkpoint that disagrees with the chain is detected (${codes.join(', ')}); the checkpoint itself verifies and the chain verifies.`,
    input: { receipts: chainReceipts, checkpoint: checkpointPath },
    options: { issuerKey: 'test-issuer-key', ...pinned },
    expect: {
      ok: false, errorCodes: codes, trusted: false, receiptsChecked: 3, checkpointSeq: 3,
      ...(codes[0] === 'checkpoint-fork' ? { firstErrorIndex: 2, firstErrorSeq: 3 } : {}),
    },
  })),
  {
    id: 'chain-checkpoint-seq-beyond',
    kind: 'chain-checkpoint',
    description: 'A trusted checkpoint at seq 4 cannot be satisfied by a 3-receipt chain (chain-behind-checkpoint with the checkpoint seq).',
    input: { receipts: chainReceipts, checkpoint: 'cases/checkpoint/seq-beyond.json' },
    options: { issuerKey: 'test-issuer-key', ...pinned },
    expect: {
      ok: false, errorCodes: ['chain-behind-checkpoint'], trusted: false, receiptsChecked: 3,
      checkpointSeq: 4, firstErrorIndex: 3, firstErrorSeq: 4,
    },
  },
  {
    id: 'chain-checkpoint-missing-pin',
    kind: 'chain-checkpoint',
    description: 'Without the checkpoint signer pin the checkpoint step fails closed even though the chain verifies.',
    input: { receipts: chainReceipts, checkpoint: validPath },
    options: { issuerKey: 'test-issuer-key', signerKey: null },
    expect: { ok: false, errorCodes: ['checkpoint-signer-key-missing'], trusted: false, receiptsChecked: 3, checkpointSeq: 3 },
  },
  {
    id: 'chain-checkpoint-wrong-signer',
    kind: 'chain-checkpoint',
    description: 'The wrong checkpoint signer key fails the checkpoint signature check.',
    input: { receipts: chainReceipts, checkpoint: validPath },
    options: { issuerKey: 'test-issuer-key', signerKey: 'test-checkpoint-other-key' },
    expect: { ok: false, errorCodes: ['checkpoint-signature-invalid'], trusted: false, receiptsChecked: 3, checkpointSeq: 3 },
  },
  {
    id: 'chain-checkpoint-expired',
    kind: 'chain-checkpoint',
    description: 'A checkpoint freshness policy failure fails the combined result even though the chain verifies.',
    input: { receipts: chainReceipts, checkpoint: validPath },
    options: { issuerKey: 'test-issuer-key', ...pinned, now: '2026-12-16T10:02:00.001Z', maxAgeMs: 60_000 },
    expect: { ok: false, errorCodes: ['checkpoint-expired'], trusted: false, receiptsChecked: 3, checkpointSeq: 3 },
  },
  {
    id: 'chain-checkpoint-malformed-checkpoint',
    kind: 'chain-checkpoint',
    description: 'A malformed checkpoint fails the checkpoint step; the chain step still verifies.',
    input: { receipts: chainReceipts, checkpoint: 'cases/checkpoint/not-a-checkpoint.json' },
    options: { issuerKey: 'test-issuer-key', ...pinned },
    expect: { ok: false, errorCodes: ['invalid-checkpoint', 'checkpoint-unsupported-version', 'checkpoint-invalid-signature'], trusted: false, receiptsChecked: 3 },
  },
  {
    id: 'chain-checkpoint-tampered-receipt',
    kind: 'chain-checkpoint',
    description: 'A tampered receipt fails the chain step at its index; checkpoint comparison is skipped.',
    input: { receipts: ['cases/chain/receipt-1.json', 'cases/chain/receipt-2-tampered.json', 'cases/chain/receipt-3.json'], checkpoint: validPath },
    options: { issuerKey: 'test-issuer-key', ...pinned },
    expect: {
      ok: false, errorCodes: ['signature-invalid'], trusted: false, receiptsChecked: 1,
      checkpointSeq: 3, firstErrorIndex: 1, firstErrorSeq: 2,
    },
  },
  {
    id: 'chain-checkpoint-receipt-seq-gap',
    kind: 'chain-checkpoint',
    description: 'A seq gap in the receipts fails the chain step (chain-seq-mismatch) at its index.',
    input: { receipts: ['cases/chain/receipt-1.json', 'cases/chain/receipt-seq-gap.json'], checkpoint: validPath },
    options: { issuerKey: 'test-issuer-key', ...pinned },
    expect: {
      ok: false, errorCodes: ['chain-seq-mismatch'], trusted: false, receiptsChecked: 1,
      checkpointSeq: 3, firstErrorIndex: 1, firstErrorSeq: 3,
    },
  },
  {
    id: 'chain-checkpoint-receipt-bad-prev',
    kind: 'chain-checkpoint',
    description: 'A broken prevReceipt link fails the chain step (chain-prev-mismatch) at its index.',
    input: { receipts: ['cases/chain/receipt-1.json', 'cases/chain/receipt-bad-prev.json'], checkpoint: validPath },
    options: { issuerKey: 'test-issuer-key', ...pinned },
    expect: {
      ok: false, errorCodes: ['chain-prev-mismatch'], trusted: false, receiptsChecked: 1,
      checkpointSeq: 3, firstErrorIndex: 1, firstErrorSeq: 2,
    },
  },
  {
    id: 'chain-checkpoint-not-a-receipt',
    kind: 'chain-checkpoint',
    description: 'A non-receipt entry in the receipts array fails the chain step (invalid-receipt) at its index.',
    input: { receipts: ['cases/chain/receipt-1.json', notAReceipt], checkpoint: validPath },
    options: { issuerKey: 'test-issuer-key', ...pinned },
    expect: {
      ok: false, errorCodes: ['invalid-receipt'], trusted: false, receiptsChecked: 1,
      checkpointSeq: 3, firstErrorIndex: 1,
    },
  },
  {
    id: 'chain-checkpoint-malformed-receipts-object',
    kind: 'chain-checkpoint',
    description: 'A non-array receipts input fails the chain step (invalid-chain at index -1).',
    input: { receipts: { note: 'not an array of receipts' }, checkpoint: validPath },
    options: { issuerKey: 'test-issuer-key', ...pinned },
    expect: {
      ok: false, errorCodes: ['invalid-chain'], trusted: false, receiptsChecked: 0,
      checkpointSeq: 3, firstErrorIndex: -1,
    },
  },
  {
    id: 'chain-checkpoint-empty-receipts',
    kind: 'chain-checkpoint',
    description: 'An empty receipt chain cannot contain the checkpointed head (chain-behind-checkpoint).',
    input: { receipts: [], checkpoint: validPath },
    options: { issuerKey: 'test-issuer-key', ...pinned },
    expect: { ok: false, errorCodes: ['chain-behind-checkpoint'], trusted: false, receiptsChecked: 0, checkpointSeq: 3 },
  },
  {
    id: 'chain-checkpoint-wrong-issuer-key',
    kind: 'chain-checkpoint',
    description: 'The wrong pinned issuer key fails the chain step at index 0; checkpoint comparison is skipped.',
    input: { receipts: chainReceipts, checkpoint: validPath },
    options: { issuerKey: 'test-other-key', ...pinned },
    expect: {
      ok: false, errorCodes: ['signature-invalid'], trusted: false, receiptsChecked: 0,
      checkpointSeq: 3, firstErrorIndex: 0, firstErrorSeq: 1,
    },
  },
];

const manifest = {
  suite: 'omni-receipt-checkpoint-conformance',
  suiteVersion: '1.0.0',
  formatVersion: 1,
  checkpointVersion: 1,
  description:
    'Conformance vectors for signed chain checkpoints (checkpointVersion 1) of omni-receipt format v1: checkpoint verification (pinned signer, tampered fields/signature/envelope/version, wrong/missing signer, freshness), checkpoint issuance from a contiguous chain, and verifying a receipt chain against a checkpoint (happy path with extra receipts, truncation, forks, chainId mismatch, malformed inputs). Keys are FIXED TEST-ONLY keys; never use them in production.',
  specification: 'SPEC.md §16 and vectors/checkpoint-v1/README.md',
  passCriteria:
    'Every case must match its expect block exactly where recorded: ok; the SET of distinct error codes (order ignored); trusted; recorded digests; for chain-checkpoint additionally receiptsChecked, checkpointSeq and the first error index/seq. Failure cases must produce at least one error code.',
  keys: keyEntries,
  schemaExpectations: Object.fromEntries(schemaExpectations),
  cases,
};

// ---------------------------------------------------------------------------
// Write files (cases/ and manifest.json only; keys/ is never touched)
// ---------------------------------------------------------------------------

rmSync(join(VEC, 'cases'), { recursive: true, force: true });
for (const [rel, value] of fixtures) {
  const full = join(VEC, rel);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, `${JSON.stringify(value, null, 2)}\n`);
}
writeFileSync(join(VEC, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);

console.log(`wrote ${fixtures.size} checkpoint-v1 fixtures and ${cases.length} cases`);
