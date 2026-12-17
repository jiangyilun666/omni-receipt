/**
 * Committed fixture tests for the 0.5.0 additive artefacts:
 * `vectors/proofs-v1/` (Merkle root/proofs, witness statements, equivocation,
 * approval quorum) and the schema agreement of `vectors/timestamp-v1/`
 * evidence. All keys in these fixture directories are TEST-ONLY.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadSchemas } from '../tools/load-suite.ts';
import { validateSchema } from '../tools/schema-validator.ts';
import {
  chainMerkleRoot, findWitnessEquivocations, merkleConsistencyProof, receiptBodyDigest, receiptMerkleLeaves, verifyApprovalQuorum,
  verifyMerkleConsistency, verifyMerkleInclusion, verifyReceiptChain, verifyReceiptWithApprovalQuorum, verifyWitnessConsistency,
  verifyWitnessQuorum, verifyWitnessStatement,
} from '../src/index.ts';
import type { ApprovalQuorum, MerkleConsistencyProof, MerkleInclusionProof, Receipt, WitnessStatement } from '../src/index.ts';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const PROOFS = join(REPO, 'vectors', 'proofs-v1');
const TIMESTAMP = join(REPO, 'vectors', 'timestamp-v1');
const readJson = (...parts: string[]): any => JSON.parse(readFileSync(join(...parts), 'utf8'));
const schemas = loadSchemas(join(REPO, 'schema'));
const schemaContext = { schemas };

const manifest = readJson(PROOFS, 'manifest.json');
const merkleFixture = readJson(PROOFS, 'merkle.json');
const chain = readJson(PROOFS, 'chain', 'receipts.json').receipts as Receipt[];
const fork = readJson(PROOFS, 'chain-fork', 'receipts.json').receipts as Receipt[];
const witnessA = readJson(PROOFS, 'witness-a.json') as WitnessStatement;
const witnessB = readJson(PROOFS, 'witness-b.json') as WitnessStatement;
const witnessC = readJson(PROOFS, 'witness-c.json') as WitnessStatement;
const witnessAPrefix = readJson(PROOFS, 'witness-a-prefix.json') as WitnessStatement;
const witnessAFork = readJson(PROOFS, 'witness-a-fork.json') as WitnessStatement;
const quorum = readJson(PROOFS, 'quorum-2of3.json') as ApprovalQuorum;
const issuerPublic = readJson(REPO, 'vectors', 'receipt-v1', 'keys', 'test-issuer-key.public.json');
const witnessKeys = {
  'test-witness-a': readJson(PROOFS, 'keys', 'test-witness-a.public.json').publicKeyJwk,
  'test-witness-b': readJson(PROOFS, 'keys', 'test-witness-b.public.json').publicKeyJwk,
  'test-witness-c': readJson(PROOFS, 'keys', 'test-witness-c.public.json').publicKeyJwk,
};
const approverKeys = {
  'test-quorum-approver-a': readJson(PROOFS, 'keys', 'test-quorum-approver-a.public.json').publicKeyJwk,
  'test-quorum-approver-b': readJson(PROOFS, 'keys', 'test-quorum-approver-b.public.json').publicKeyJwk,
  'test-quorum-approver-c': readJson(PROOFS, 'keys', 'test-quorum-approver-c.public.json').publicKeyJwk,
};
const NOW = Date.parse(manifest.verifyAt.now);

test('proofs-v1 fixture files agree with their JSON Schemas', () => {
  for (const [value, schema] of [
    [witnessA, 'witness-statement.schema.json'], [witnessB, 'witness-statement.schema.json'],
    [witnessC, 'witness-statement.schema.json'], [witnessAPrefix, 'witness-statement.schema.json'],
    [witnessAFork, 'witness-statement.schema.json'], [quorum, 'approval-quorum.schema.json'],
    [chain[0], 'receipt.schema.json'], [chain[3], 'receipt.schema.json'],
  ] as const) {
    const errors = validateSchema(value, schema, schemaContext);
    assert.deepEqual(errors, [], `${schema}: ${errors.join('; ')}`);
  }
  // Structural schemas cannot detect a tampered signature (the normative verifier does): a flipped
  // signature byte still fits the witness schema. Documented honesty boundary.
  const tampered = { ...witnessA, signature: { ...witnessA.signature, value: 'A'.repeat(86) } };
  assert.deepEqual(validateSchema(tampered, 'witness-statement.schema.json', schemaContext), []);
  // Missing required members are rejected by the schema.
  const { rootHash: _root, ...missingRoot } = witnessA as unknown as Record<string, unknown>;
  assert.ok(validateSchema(missingRoot, 'witness-statement.schema.json', schemaContext).length > 0);
  const badQuorum = { ...quorum, approvalQuorumVersion: 2 };
  assert.ok(validateSchema(badQuorum, 'approval-quorum.schema.json', schemaContext).length > 0);
  // Timestamp evidence fixtures fit the structural schema.
  for (const name of ['evidence-es256.json', 'evidence-rs256.json']) {
    const errors = validateSchema(readJson(TIMESTAMP, name), 'timestamp-evidence.schema.json', schemaContext);
    assert.deepEqual(errors, [], `${name}: ${errors.join('; ')}`);
  }
  const badEvidence = { ...readJson(TIMESTAMP, 'evidence-es256.json'), token: 'not base64!' };
  assert.ok(validateSchema(badEvidence, 'timestamp-evidence.schema.json', schemaContext).length > 0);
});

test('the fixture receipt chain verifies and its committed Merkle root, inclusion and consistency proofs check out', async () => {
  assert.equal(manifest.testOnly, true);
  assert.equal(chain.length, 4);
  const chainResult = await verifyReceiptChain(chain, { issuerPublicKeyJwk: issuerPublic.publicKeyJwk, now: NOW });
  assert.equal(chainResult.ok, true, JSON.stringify(chainResult.errors));
  assert.equal(chainResult.checked, 4);
  assert.deepEqual(chain.map((r) => r.body.chain?.seq), [1, 2, 3, 4]);
  assert.ok(chain.every((r) => r.body.chain?.chainId === manifest.chainId));

  const leaves = receiptMerkleLeaves(chain);
  assert.deepEqual(leaves, merkleFixture.leaves);
  assert.deepEqual(leaves, chain.map((r) => receiptBodyDigest(r.body)));
  assert.equal(leaves[0], manifest.firstReceiptDigest);
  assert.equal(leaves[0], manifest.firstReceiptDigestViaHelper);
  assert.equal(chainMerkleRoot(chain), manifest.rootHash);
  assert.equal(merkleFixture.roots['4'], manifest.rootHash);
  assert.equal(merkleFixture.roots['2'], manifest.prefixRootHash);
  assert.equal(merkleFixture.roots['2'], chainMerkleRoot(chain.slice(0, 2)));
  assert.notEqual(chainMerkleRoot(fork), manifest.rootHash);
  assert.equal(chainMerkleRoot(fork), manifest.forkRootHash);

  const inclusion = merkleFixture.inclusion as MerkleInclusionProof;
  assert.equal(inclusion.leafIndex, 2);
  assert.equal(inclusion.treeSize, 4);
  assert.equal(inclusion.rootHash, manifest.rootHash);
  assert.equal(verifyMerkleInclusion(leaves[2]!, inclusion, manifest.rootHash), true);
  assert.equal(verifyMerkleInclusion(leaves[3]!, inclusion, manifest.rootHash), false);
  assert.equal(verifyMerkleInclusion(leaves[2]!, { ...inclusion, auditPath: [...inclusion.auditPath].reverse() }, manifest.rootHash), false);

  const consistency = merkleFixture.consistency as MerkleConsistencyProof;
  assert.equal(consistency.oldSize, 2);
  assert.equal(consistency.newSize, 4);
  assert.equal(consistency.oldRoot, manifest.prefixRootHash);
  assert.equal(consistency.newRoot, manifest.rootHash);
  assert.equal(verifyMerkleConsistency(2, 4, consistency.oldRoot, consistency.newRoot, consistency.proof), true);
  assert.equal(verifyMerkleConsistency(2, 4, consistency.oldRoot, consistency.newRoot, consistency.proof.slice(0, -1)), false);
  // Recomputed from the receipts, the proof is identical.
  assert.deepEqual(merkleConsistencyProof(leaves, 2), consistency);
});

test('committed witness statements verify with pinned keys; the quorum and equivocation fixture behave as labelled', async () => {
  const expected = { expectedChainId: manifest.chainId, expectedTreeSize: 4, expectedRootHash: manifest.rootHash, now: NOW, maxAgeMs: 600000 };
  for (const [statement, keyId] of [[witnessA, 'test-witness-a'], [witnessB, 'test-witness-b'], [witnessC, 'test-witness-c']] as const) {
    const pinned = witnessKeys[keyId];
    const result = await verifyWitnessStatement(statement, { witnessPublicKeyJwk: pinned, expectedKeyId: keyId, ...expected });
    assert.equal(result.ok, true, `${keyId}: ${JSON.stringify(result.errors)}`);
    assert.equal(result.checks.rootHash, true);
    // A statement verified with the wrong pinned key fails.
    const wrongKey = keyId === 'test-witness-a' ? witnessKeys['test-witness-b'] : witnessKeys['test-witness-a'];
    assert.equal((await verifyWitnessStatement(statement, { witnessPublicKeyJwk: wrongKey, ...expected })).ok, false);
  }
  // Prefix statement: size 2, prefix root.
  const prefixResult = await verifyWitnessStatement(witnessAPrefix, {
    witnessPublicKeyJwk: witnessKeys['test-witness-a'], expectedTreeSize: 2, expectedRootHash: manifest.prefixRootHash,
    expectedChainId: manifest.chainId, now: NOW,
  });
  assert.equal(prefixResult.ok, true, JSON.stringify(prefixResult.errors));
  // Fork statement: same chainId/size as witnessA but a different root; its signature is still valid.
  const forkResult = await verifyWitnessStatement(witnessAFork, {
    witnessPublicKeyJwk: witnessKeys['test-witness-a'], expectedChainId: manifest.chainId, expectedTreeSize: 4,
    expectedRootHash: manifest.forkRootHash, now: NOW,
  });
  assert.equal(forkResult.ok, true, JSON.stringify(forkResult.errors));
  assert.equal((await verifyWitnessStatement(witnessAFork, { witnessPublicKeyJwk: witnessKeys['test-witness-a'], ...expected })).ok, false);

  // Quorum of 2-of-3 on the same head, including the equivocating witness's original statement.
  const quorumResult = await verifyWitnessQuorum([witnessA, witnessB, witnessC], {
    witnessKeys, threshold: 2, expectedChainId: manifest.chainId, expectedTreeSize: 4, expectedRootHash: manifest.rootHash, now: NOW, maxAgeMs: 600000,
  });
  assert.equal(quorumResult.ok, true, JSON.stringify(quorumResult.errors));
  assert.equal(quorumResult.count, 3);
  assert.equal(quorumResult.rootHash, manifest.rootHash);
  // Adding the fork statement breaks the quorum (heads disagree + duplicate witness key).
  const split = await verifyWitnessQuorum([witnessA, witnessB, witnessC, witnessAFork], {
    witnessKeys, threshold: 2, expectedChainId: manifest.chainId, expectedTreeSize: 4, expectedRootHash: manifest.rootHash, now: NOW,
  });
  assert.equal(split.ok, false);
  // Equivocation: test-witness-a signed two roots for the same chainId+treeSize.
  const equivocations = findWitnessEquivocations([witnessA, witnessB, witnessC, witnessAPrefix, witnessAFork]);
  assert.equal(equivocations.length, 1);
  assert.equal(equivocations[0]!.witnessKeyId, 'test-witness-a');
  assert.equal(equivocations[0]!.chainId, manifest.chainId);
  assert.equal(equivocations[0]!.treeSize, 4);
  assert.deepEqual(equivocations[0]!.rootHashes, [manifest.rootHash, manifest.forkRootHash].sort());
  assert.deepEqual(equivocations[0]!.statementIndexes, [0, 4]);
  // Prefix (size 2) is not equivocation with size 4.
  assert.deepEqual(findWitnessEquivocations([witnessA, witnessAPrefix]), []);

  // Consistency: prefix → full verifies with the committed proof; full vs fork is inconsistent.
  const consistency = verifyWitnessConsistency(witnessAPrefix, witnessA, merkleFixture.consistency);
  assert.equal(consistency.ok, true, JSON.stringify(consistency.errors));
  assert.equal(consistency.oldSize, 2);
  assert.equal(consistency.newSize, 4);
  const forkConsistency = verifyWitnessConsistency(witnessAPrefix, witnessAFork, merkleFixture.consistency);
  assert.equal(forkConsistency.ok, false);
  const sameSizeFork = verifyWitnessConsistency(witnessA, witnessAFork);
  assert.equal(sameSizeFork.ok, false, 'same size, different roots: inconsistent without any proof');
  assert.equal(verifyWitnessConsistency(witnessA, witnessA).ok, true);
  assert.equal(verifyWitnessConsistency(witnessAPrefix, witnessA).ok, false, 'no proof supplied for a larger treeSize');
});

test('the committed 2-of-3 approval quorum is a multi-signature certificate bound to the first receipt', async () => {
  assert.equal(manifest.approvalQuorum.threshold, 2);
  assert.equal(quorum.approvalQuorumVersion, 1);
  assert.equal(quorum.threshold, 2);
  assert.equal(quorum.approvals.length, 3, 'all three signatures travel in the artefact');
  assert.equal(quorum.payload.actor, 'agent-ada');
  assert.equal(quorum.payload.service, 'github');
  assert.equal(quorum.payload.action, 'pr.merge');
  assert.equal(quorum.payload.resource, 'acme/web#73');
  assert.equal(quorum.payload.paramsFingerprint, manifest.paramsFingerprint);
  assert.equal(manifest.paramsFingerprint, chain[0]!.body.action.paramsFingerprint);
  assert.equal(manifest.canonicalParams, '{"mergeMethod":"squash","pullNumber":73,"repo":"acme/web"}');

  const quorumResult = await verifyApprovalQuorum(quorum, {
    approverKeys, threshold: 2,
    expectedActor: 'agent-ada', expectedService: 'github', expectedAction: 'pr.merge', expectedResource: 'acme/web#73',
    expectedParamsFingerprint: manifest.paramsFingerprint,
    now: NOW, startedAt: Date.parse(manifest.approvalQuorum.startedAt),
  });
  assert.equal(quorumResult.ok, true, JSON.stringify(quorumResult.errors));
  assert.equal(quorumResult.count, 3);
  assert.deepEqual(quorumResult.approvalIds, ['vector-approval-a', 'vector-approval-b', 'vector-approval-c']);
  // A 3-approval quorum still passes a 2-of-3 check; a 4-approval requirement is not met.
  assert.equal((await verifyApprovalQuorum(quorum, { approverKeys, threshold: 4, now: NOW })).ok, false);

  // Combined receipt + quorum verification binds the quorum to the receipt's action identity and execution start.
  const combined = await verifyReceiptWithApprovalQuorum(chain[0], quorum, {
    issuerPublicKeyJwk: issuerPublic.publicKeyJwk, approverKeys, threshold: 2, now: NOW,
  });
  assert.equal(combined.ok, true, JSON.stringify(combined.errors));
  assert.deepEqual(combined.checks, { receipt: true, quorum: true, linkage: true });
  assert.equal(combined.quorum?.count, 3);

  // A second receipt in the chain has a different action identity: the same quorum does not bind it.
  const other = await verifyReceiptWithApprovalQuorum(chain[1], quorum, {
    issuerPublicKeyJwk: issuerPublic.publicKeyJwk, approverKeys, threshold: 2, now: NOW,
  });
  assert.equal(other.receipt.ok, true);
  assert.equal(other.quorum?.ok, false);
  assert.equal(other.ok, false);
  assert.ok(other.errors.some((e) => e.code === 'quorum-action-mismatch' && e.source === 'quorum'));

  // Tampering an approval's signed payload invalidates it; threshold 2 still has only 2 valid => error, so fail closed.
  const tampered = JSON.parse(JSON.stringify(quorum)) as ApprovalQuorum;
  tampered.approvals[0]!.payload.note = 'tampered after signing';
  const tamperedResult = await verifyApprovalQuorum(tampered, { approverKeys, threshold: 2, now: NOW });
  assert.equal(tamperedResult.ok, false);
  assert.ok(tamperedResult.errors.some((e) => e.code === 'quorum-approval-signature-invalid'));
});
