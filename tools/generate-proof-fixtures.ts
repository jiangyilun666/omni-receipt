/**
 * Regenerates the Merkle / witness / approval-quorum fixtures in
 * `vectors/proofs-v1/`.
 *
 * TEST-ONLY: every witness key and approval-quorum key generated here is a
 * committed test key, clearly labelled. The receipts are signed with the
 * committed test-only issuer key from `vectors/receipt-v1/`.
 *
 * Run from the repository root: `node tools/generate-proof-fixtures.ts`
 * (ECDSA signatures use fresh random nonces, so re-running changes signature
 * bytes but not the signed content).
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  canonicalJson, chainMerkleRoot, createApprovalQuorum, createWitnessStatement, generateKeyPair, issueReceipt, merkleConsistencyProof,
  merkleInclusionProof, merkleRoot, nextChainLink, paramsFingerprint, receiptBodyDigest, receiptDigest, receiptMerkleLeaves,
} from '../src/index.ts';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const OUT = join(REPO, 'vectors', 'proofs-v1');
const RECEIPT_V1 = join(REPO, 'vectors', 'receipt-v1');

function readJson(path: string): any {
  return JSON.parse(readFileSync(path, 'utf8'));
}
function writeJson(relative: string, value: unknown): void {
  const path = join(OUT, relative);
  mkdirSync(join(path, '..'), { recursive: true });
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`);
}

const issuerPrivate = readJson(join(RECEIPT_V1, 'keys', 'test-issuer-key.private.json'));
const APPROVED_AT = '2026-12-17T09:59:00.000Z';
const EXPIRES_AT = '2026-12-17T10:14:00.000Z';
const STARTED_AT = '2026-12-17T10:00:00.000Z';
const FINISHED_AT = '2026-12-17T10:00:01.000Z';
const ISSUED_AT = '2026-12-17T10:00:02.000Z';
const WITNESS_ISSUED_AT = '2026-12-17T10:00:10.000Z';
const VERIFY_AT = '2026-12-17T10:01:00.000Z';
const CHAIN_ID = 'vector-chain-1';
const PARAMS = { repo: 'acme/web', pullNumber: 73, mergeMethod: 'squash' };

async function makeChain(tag: string): Promise<any[]> {
  const receipts: any[] = [];
  let previous: any = null;
  for (let i = 1; i <= 4; i += 1) {
    const first = i === 1;
    const receipt = await issueReceipt({
      privateKeyJwk: issuerPrivate.privateKeyJwk, issuerKeyId: 'test-issuer-key',
      issuer: { id: 'host-1', name: 'Acme agent host (test fixture)' },
      actor: { type: 'agent', id: 'agent-ada', name: 'Ada' },
      action: first
        ? { service: 'github', action: 'pr.merge', resource: 'acme/web#73' }
        : { service: 'github', action: 'issue.comment', resource: `acme/web#${74 + i}` },
      params: first ? PARAMS : { tag, n: i },
      decision: first
        ? { decision: 'approved', risk: 'high', reversibility: 'compensable', policyId: 'policy.merge' }
        : { decision: 'auto-approved', risk: 'low', reversibility: 'reversible' },
      outcome: { status: 'succeeded', startedAt: STARTED_AT, finishedAt: FINISHED_AT, resultSummary: 'ok' },
      id: `11111111-1111-4111-8111-111111111${tag === 'main' ? '1' : '2'}${i}`,
      issuedAt: ISSUED_AT,
      chain: nextChainLink(previous, CHAIN_ID),
    });
    receipts.push(receipt);
    previous = receipt;
  }
  return receipts;
}

const chain = await makeChain('main');
const fork = await makeChain('fork');
const leaves = receiptMerkleLeaves(chain);
const forkLeaves = receiptMerkleLeaves(fork);
const root4 = chainMerkleRoot(chain);
const forkRoot4 = chainMerkleRoot(fork);
const root2 = chainMerkleRoot(chain.slice(0, 2));
if (root4 === forkRoot4) throw new Error('fixture bug: fork chain has the same root');

const witnessKeys = {
  a: await generateKeyPair(), b: await generateKeyPair(), c: await generateKeyPair(),
};
const quorumKeys = {
  a: await generateKeyPair(), b: await generateKeyPair(), c: await generateKeyPair(),
};
const witnessInfo = (letter: 'a' | 'b' | 'c') => ({ keyId: `test-witness-${letter}`, id: `witness-org-${letter}`, name: `Test Witness ${letter.toUpperCase()}` });

const witnessA = await createWitnessStatement({ receipts: chain, privateKeyJwk: witnessKeys.a.privateKeyJwk, witness: witnessInfo('a'), issuedAt: WITNESS_ISSUED_AT });
const witnessB = await createWitnessStatement({ receipts: chain, privateKeyJwk: witnessKeys.b.privateKeyJwk, witness: witnessInfo('b'), issuedAt: WITNESS_ISSUED_AT });
const witnessC = await createWitnessStatement({ receipts: chain, privateKeyJwk: witnessKeys.c.privateKeyJwk, witness: witnessInfo('c'), issuedAt: WITNESS_ISSUED_AT });
const witnessAPrefix = await createWitnessStatement({ receipts: chain.slice(0, 2), privateKeyJwk: witnessKeys.a.privateKeyJwk, witness: witnessInfo('a'), issuedAt: '2026-12-17T10:00:08.000Z' });
const witnessAFork = await createWitnessStatement({ receipts: fork, privateKeyJwk: witnessKeys.a.privateKeyJwk, witness: witnessInfo('a'), issuedAt: '2026-12-17T10:00:12.000Z' });

const quorum = await createApprovalQuorum({
  actor: 'agent-ada', service: 'github', action: 'pr.merge', resource: 'acme/web#73', params: PARAMS, threshold: 2,
  approvedAt: APPROVED_AT, expiresAt: EXPIRES_AT,
  signers: [
    { approver: 'test-approver-ada', approverKeyId: 'test-quorum-approver-a', approverName: 'Ada (test approver)', privateKeyJwk: quorumKeys.a.privateKeyJwk, approvalId: 'vector-approval-a' },
    { approver: 'test-approver-ben', approverKeyId: 'test-quorum-approver-b', approverName: 'Ben (test approver)', privateKeyJwk: quorumKeys.b.privateKeyJwk, approvalId: 'vector-approval-b' },
    { approver: 'test-approver-cam', approverKeyId: 'test-quorum-approver-c', approverName: 'Cam (test approver)', privateKeyJwk: quorumKeys.c.privateKeyJwk, approvalId: 'vector-approval-c' },
  ],
});

const keyFile = (role: string, name: string, keyId: string, pair: { publicKeyJwk: unknown; privateKeyJwk: unknown }): Record<string, unknown> => ({
  name, role, keyId, testOnly: true,
  warning: 'TEST ONLY — generated for omni-receipt proofs-v1 fixtures. Never use in production.',
  publicKeyJwk: pair.publicKeyJwk,
  ...(role.endsWith('-private') ? { privateKeyJwk: pair.privateKeyJwk } : {}),
});
for (const letter of ['a', 'b', 'c'] as const) {
  writeJson(`keys/test-witness-${letter}.public.json`, keyFile('witness-public', `test-witness-${letter}`, `test-witness-${letter}`, witnessKeys[letter]));
  writeJson(`keys/test-witness-${letter}.private.json`, keyFile('witness-private', `test-witness-${letter}`, `test-witness-${letter}`, witnessKeys[letter]));
  writeJson(`keys/test-quorum-approver-${letter}.public.json`, keyFile('quorum-approver-public', `test-quorum-approver-${letter}`, `test-quorum-approver-${letter}`, quorumKeys[letter]));
  writeJson(`keys/test-quorum-approver-${letter}.private.json`, keyFile('quorum-approver-private', `test-quorum-approver-${letter}`, `test-quorum-approver-${letter}`, quorumKeys[letter]));
}

writeJson('chain/receipts.json', { chainId: CHAIN_ID, receipts: chain });
writeJson('chain-fork/receipts.json', { chainId: CHAIN_ID, receipts: fork });
writeJson('witness-a.json', witnessA);
writeJson('witness-b.json', witnessB);
writeJson('witness-c.json', witnessC);
writeJson('witness-a-prefix.json', witnessAPrefix);
writeJson('witness-a-fork.json', witnessAFork);
writeJson('quorum-2of3.json', quorum);
writeJson('merkle.json', {
  note: 'Leaves are receipt body digests in seq order. Leaf hash = SHA-256(0x00 || leaf bytes); node = SHA-256(0x01 || left || right); split at the largest power of two < n (RFC 6962-style).',
  chainId: CHAIN_ID,
  leaves,
  roots: {
    1: merkleRoot(leaves.slice(0, 1)),
    2: merkleRoot(leaves.slice(0, 2)),
    3: merkleRoot(leaves.slice(0, 3)),
    4: merkleRoot(leaves.slice(0, 4)),
  },
  inclusion: merkleInclusionProof(leaves, 2),
  consistency: merkleConsistencyProof(leaves, 2),
});

const files = [
  'README.md', 'manifest.json', 'merkle.json',
  'chain/receipts.json', 'chain-fork/receipts.json',
  'witness-a.json', 'witness-b.json', 'witness-c.json', 'witness-a-prefix.json', 'witness-a-fork.json',
  'quorum-2of3.json',
];
for (const letter of ['a', 'b', 'c'] as const) {
  files.push(`keys/test-witness-${letter}.public.json`, `keys/test-witness-${letter}.private.json`);
  files.push(`keys/test-quorum-approver-${letter}.public.json`, `keys/test-quorum-approver-${letter}.private.json`);
}
writeJson('manifest.json', {
  suite: 'omni-receipt-proof-fixtures',
  suiteVersion: '1.0.0',
  description: 'Test-only Merkle / witness / approval-quorum fixtures over a 4-receipt chain, a forked chain with the same chainId, witness statements (including an equivocating pair), a Merkle inclusion/consistency proof and a 2-of-3 multi-signature approval quorum.',
  generatedBy: 'tools/generate-proof-fixtures.ts',
  testOnly: true,
  warning: 'TEST ONLY keys and signatures. Never use in production.',
  issuerKey: { file: '../receipt-v1/keys/test-issuer-key.public.json', keyId: 'test-issuer-key' },
  chainId: CHAIN_ID,
  treeSize: 4,
  rootHash: root4,
  prefixTreeSize: 2,
  prefixRootHash: root2,
  forkRootHash: forkRoot4,
  firstReceiptDigest: receiptBodyDigest(chain[0].body),
  firstReceiptDigestViaHelper: receiptDigest(chain[0]),
  paramsFingerprint: paramsFingerprint(PARAMS),
  canonicalParams: canonicalJson(PARAMS),
  verifyAt: { now: VERIFY_AT, maxAgeMs: 600000 },
  witnessQuorum: { threshold: 2, witnessKeyIds: ['test-witness-a', 'test-witness-b', 'test-witness-c'] },
  approvalQuorum: { threshold: 2, approvedAt: APPROVED_AT, expiresAt: EXPIRES_AT, startedAt: STARTED_AT, approverKeyIds: ['test-quorum-approver-a', 'test-quorum-approver-b', 'test-quorum-approver-c'] },
  files,
});
process.stdout.write(`wrote proofs fixtures to ${OUT}\nroot4=${root4}\nforkRoot4=${forkRoot4}\n`);
