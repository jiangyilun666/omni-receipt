# omni-receipt proofs-v1 fixtures (Merkle, witnesses, approval quorum)

This directory holds **test-only fixtures** for the additive 0.5.0 artefacts described in
[`SPEC.md`](../../SPEC.md) §23 (Merkle root/proofs and witness statements) and §24 (m-of-n approval
quorum). The related Evidence Pack (§26) fixtures live in [`../evidence-v1/`](../evidence-v1); this
directory does not contain an evidence pack:

- an RFC 6962-style SHA-256 Merkle tree over the body digests of a 4-receipt chain, with one
  inclusion proof and one consistency proof;
- signed `witnessVersion: 1` statements by three witnesses over that chain (including one witness
  that signs two different roots for the same chain and size, i.e. equivocation evidence);
- a 2-of-3 `approvalQuorumVersion: 1` **multi-signature** approval quorum bound to the first
  receipt's action, actor, service, resource and parameters fingerprint.

These are **fixtures, not a conformance suite**: they are not part of the receipt-v1 or
checkpoint-v1 conformance suites (130 cases, unchanged), they are not run through the independent
Node/OpenSSL implementation, and there is no manifest of pass/fail cases. `test/anchor-vectors.test.ts`
checks them with the reference library and their structural JSON Schemas.

- Manifest: [`manifest.json`](manifest.json) (expected roots, chainId, verification time, key ids)
- Keys: [`keys/`](keys) — six test-only P-256 key pairs (three witness keys, three quorum approver
  keys). Private halves are committed on purpose so the fixtures can be regenerated; each file
  carries `"testOnly": true` and a warning.
- Regeneration: `node tools/generate-proof-fixtures.ts` (ECDSA signatures are randomized, so
  re-running changes signature bytes but not the signed content).

## ⚠ Test-only keys — never use in production

The keys in [`keys/`](keys) are **public, fixed, test-only** P-256 keys. **Never use these keys in
production, never accept value signed by them, never trust them as pinned keys.** The receipts in
`chain/` are signed with the committed test-only issuer key from
[`../receipt-v1/keys/`](../receipt-v1/keys). Key ids (`test-witness-a`, `test-quorum-approver-a`,
...) are labels carried in signed data; trust comes from pinned key material or its fingerprint.

## Files

| Path | What it is |
| --- | --- |
| `manifest.json` | Suite identity (`omni-receipt-proof-fixtures` 1.0.0), `testOnly` flag, expected `chainId`, `treeSize`, roots, params fingerprint, verification time, key ids, file list |
| `chain/receipts.json` | Four real receipts (seq 1–4, chain id `vector-chain-1`) signed with the test-only issuer key; receipt 1 is the `pr.merge` action the approval quorum binds |
| `chain-fork/receipts.json` | A four-receipt fork with the **same** chain id and different content (different Merkle root); used for equivocation and consistency negative tests |
| `merkle.json` | Leaves (receipt body digests in seq order), roots for sizes 1–4, an inclusion proof for leaf index 2 at size 4, and a consistency proof from size 2 to size 4 |
| `witness-a.json`, `witness-b.json`, `witness-c.json` | Witness statements by three different witness keys over the full 4-receipt chain (`treeSize: 4`) |
| `witness-a-prefix.json` | Witness A's statement over the first two receipts (`treeSize: 2`) |
| `witness-a-fork.json` | Witness A's statement over `chain-fork/receipts.json` (`treeSize: 4`, same chain id) — conflicts with `witness-a.json` |
| `quorum-2of3.json` | `approvalQuorumVersion: 1`, `threshold: 2`, three `ApprovalAttestation`s (approver/key/approvalId distinct), all bound to receipt 1's action identity |
| `keys/test-witness-{a,b,c}.{public,private}.json` | Test-only witness keys (keyIds `test-witness-a/b/c`, witness ids `witness-org-a/b/c`) |
| `keys/test-quorum-approver-{a,b,c}.{public,private}.json` | Test-only approval-quorum approver keys (keyIds `test-quorum-approver-a/b/c`) |

## How the fixtures are checked

`test/anchor-vectors.test.ts` verifies:

- the receipt chain with `verifyReceiptChain` against the pinned test-only issuer key (4/4 checked);
- `merkle.json` roots, inclusion proof and consistency proof against the recomputed leaves, plus
  tampering (wrong leaf, reversed audit path, truncated consistency proof);
- each witness statement with `verifyWitnessStatement` against its pinned key and expected
  chainId/treeSize/rootHash/now/maxAgeMs, the prefix statement at size 2, and the fork statement
  at the fork root; the 2-of-3 witness quorum on the full chain; that adding the fork statement
  breaks the quorum; and that `findWitnessEquivocations` reports exactly witness A at
  `treeSize: 4` with the two conflicting roots;
- `verifyWitnessConsistency` links the prefix and full statements with the committed consistency
  proof and rejects the fork; and
- the 2-of-3 approval quorum with `verifyApprovalQuorum` and `verifyReceiptWithApprovalQuorum`
  against the pinned approver keys, expected action identity, `now` and the receipt's execution
  start time; and that tampering a signed approval payload fails.

All of these tests are same-author checks with the reference library; they are not an independent
implementation or an audit.

## What these artefacts do and do not prove

- **Merkle tree / inclusion / consistency:** the proofs show that a leaf is in the tree with root
  `rootHash` at `treeSize`, or that a newer root extends an older one, under the committed tree
  construction. The root itself means nothing until a party you trust signs or publishes it (for
  example a witness statement, or a checkpoint you pinned). Inclusion verification does not bind
  `treeSize` cryptographically on its own; witness statements sign `treeSize` and `rootHash`
  together.
- **Witness statements:** a verified statement means the pinned witness key signed that chain head
  at `issuedAt`. There is **no gossip transport and no public transparency log**; delivering
  statements and detecting conflicting ones is the host's job. A quorum is only as strong as the
  keys you pinned and their independence: a colluding quorum can sign a fork. `findWitnessEquivocations`
  does **not** verify signatures — verify each statement against its pinned key first, or a forged
  statement can manufacture a fake equivocation.
- **Approval quorum:** a verified 2-of-3 quorum means at least two distinct pinned approver keys
  signed approvals for exactly that action identity within their validity windows. This is an
  **m-of-n multi-signature certificate**: every approval signature travels in `approvals[]`, the
  container itself is unsigned, and the threshold is enforced at verification time. It is **not** a
  compact or single aggregated threshold signature (not FROST/BLS/MuSig), and it is not "one
  signature on chain". Trust comes from pinned approver keys, not from `approver.id`/`keyId`
  labels. `createApprovalQuorum` does not guarantee signer independence.
