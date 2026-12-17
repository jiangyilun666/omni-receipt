# tools/ — Node-only conformance implementations and repository helpers

Everything in `tools/` is **Node-only** and outside the browser-safe library graph
(`src/index.ts` never imports from `tools/`). These files are shipped in the package for
reproducibility; they are not part of the runtime API.

| File | Purpose |
| --- | --- |
| `openssl-verifier.ts` | **Independent second implementation** of format v1 and checkpoint-v1 on Node `node:crypto` / OpenSSL, in the conformance adapter shapes. Own canonical JSON, own SHA-256 (`createHash`), own ECDSA P-256 / SHA-256 verify and sign (`createPublicKey`, `verify`, `sign`, IEEE-P1363), own receipt / approval / chain / bundle / issuance logic **and** own checkpoint verify / chain-against-checkpoint / issuance logic. No runtime import from `src/`. Does not implement rotation or revocation. |
| `load-suite.ts` | Load a vectors directory (`vectors/receipt-v1`, `vectors/checkpoint-v1`; manifest + fixtures) and `schema/*.schema.json` for tests. |
| `schema-validator.ts` | Tiny test-only JSON Schema (draft 2020-12 subset) validator used by `test/schema.test.ts`. Not part of the API. |
| `generate-vectors.ts` | Regenerate the committed receipt-v1 conformance vectors with fixed test-only keys. Review the diff; signatures are randomized. |
| `generate-checkpoint-vectors.ts` | Regenerate the committed checkpoint-v1 conformance vectors (checkpoints, chain-against-checkpoint cases, checkpoint issuance cases) with fixed test-only keys. Review the diff; signatures are randomized. |
| `init-test-keys.ts` | One-off generator for the fixed test-only keys under `vectors/receipt-v1/keys/` (refuses to overwrite). |
| `init-checkpoint-test-keys.ts` | One-off generator for the fixed test-only keys under `vectors/checkpoint-v1/keys/` (copies the receipt issuer/other test keys, generates the checkpoint signer keys; refuses to overwrite). |
| `local-tsa.ts` | **TEST-ONLY local RFC 3161 TSA builder.** Signs a real DER TimeStampToken (CMS SignedData + TSTInfo) with a test P-256 key (ES256) or test RSA-2048 key (RS256), using the DER helpers in `src/der.ts` and WebCrypto. No certificate is issued or included, no policy is enforced, and it is **not** a timestamp authority. Used by `test/timestamp.test.ts` and the fixture generator; never exported from the library. |
| `generate-proof-fixtures.ts` | Regenerate the additive Merkle / witness / approval-quorum fixtures in `vectors/proofs-v1/` (test-only witness and quorum approver keys; signatures randomized). |
| `generate-timestamp-fixture.ts` | Regenerate the additive RFC 3161 fixtures in `vectors/timestamp-v1/` with the TEST-ONLY local TSA (test-only TSA keys, test-only issuer key from `vectors/receipt-v1/`). |
| `generate-evidence-vector.ts` | Fixture-maintenance helper for `vectors/evidence-v1/` (unified Evidence Pack v1); see that directory's README for provenance and current fixture status. |
| `generate-evidence-v2-vector.ts` | Fixture-maintenance helper for `vectors/evidence-v2/` (real Evidence Pack v2): runs the sibling checkouts `../agent-supply` (`keygen`, `build_supply_attestation`, `sign_supply_attestation`) and `../omni-guard` (`createGuard` approval flow), then real omni-receipt approval/receipt/anchor/witness/timestamp builders; writes the pack, manifest and TEST-ONLY fixture keys (missing keys generated, never overwritten; pack signatures/approval id randomized). Needs the sibling repositories. See `vectors/evidence-v2/README.md` for provenance and regeneration notes. |

## Two implementation paths, two committed suites

```bash
node src/cli.ts conformance                                      # reference (browser-safe WebCrypto library), all suites
node src/cli.ts conformance --implementation openssl             # independent Node/OpenSSL verifier, all suites
node src/cli.ts conformance --suite receipt-v1 --implementation openssl
node src/cli.ts conformance --suite checkpoint-v1 --implementation openssl
node src/cli.ts conformance --implementation openssl --json
node --test test/openssl-verifier.test.ts                        # both paths over 80 receipt-v1 + 50 checkpoint-v1 vectors + direct cross-checks
```

Both paths run the **same committed suites**: receipt-v1 (`omni-receipt-conformance` 1.0.0,
80 cases, format v1) and checkpoint-v1 (`omni-receipt-checkpoint-conformance` 1.0.0,
`checkpointVersion: 1`, 50 cases). They pass all cases, including the receipt `issue-*` cases (L5)
and the checkpoint `issue-checkpoint` cases. `test/openssl-verifier.test.ts` also compares the
two implementations directly on every receipt, approval, chain and bundle fixture **and** on every
checkpoint and chain-checkpoint vector case (ok flag, error-code set, digest, checked /
receiptsChecked counts, checkpointSeq, first-error placement, trust verdict).

The independent verifier is used only for conformance evidence; the CLI's `verify*`,
`verify-checkpoint`, `rotation`, `revocation` and `check-revocation` commands and the library
still use the reference WebCrypto implementation. The threat model and trust semantics are the
same as the reference (pinned keys are required for trust; embedded bundle keys are
self-declared; the checkpoint signer key and rotation old key and revocation revoker key must be
pinned).

### What this evidence is — and is not

- **It is** cross-crypto-stack, cross-code-path evidence: two independent implementations of the
  canonical JSON, SHA-256 and ES256 paths agree on every committed vector in this repository.
  Both are written and maintained by the same author. A mistake in *both* readings of `SPEC.md`
  would not be caught by this.
- **It is not** an independent third-party implementation, a clean-room reimplementation from the
  spec alone, an external audit, a security review, or evidence of production readiness. No
  third-party implementation, audit or transparency log exists yet (see `ROADMAP.md`).
- **You can change that.** Implement the adapter contracts described in `src/conformance.ts`
  (`ConformanceImplementation`: `canonicalJson`, `fingerprint`, `verifyReceipt`, `verifyApproval`,
  `verifyReceiptChain`, `verifyReceiptBundle`, optional `issueReceipt` /
  `issueApprovalAttestation`; `CheckpointConformanceImplementation`: `canonicalJson`,
  `fingerprint`, `verifyChainCheckpoint`, `verifyChainAgainstCheckpoint`, optional
  `createChainCheckpoint`), load the committed suites with your own loader, and run the pass
  criteria in `vectors/receipt-v1/README.md` / `vectors/checkpoint-v1/README.md` /
  `GOVERNANCE.md`. Do not modify the fixtures or expectations. Report the suite name(s)/version(s),
  commit, per-level results (receipt-v1) and any skipped cases. Listing an implementation here is
  informational, not an endorsement.

## Scope of the checkpoint, rotation, revocation and Omni-bridge work

- **Chain checkpoints** (`src/checkpoint.ts`, `schema/chain-checkpoint.schema.json`) are a
  separate artefact (`checkpointVersion: 1`) with their own error codes, unit tests
  (`test/checkpoint.test.ts`) and, since 0.4.0, their own committed conformance suite
  (`vectors/checkpoint-v1/`, 50 cases). Both implementation paths pass it (the independent path
  has its own checkpoint verify/chain/issuance code in `tools/openssl-verifier.ts`). They are not
  part of the receipt-v1 suite; the 80-case count is unchanged. Checkpoints do not change the
  receipt wire format.
- **Key rotation statements** (`src/rotation.ts`, `schema/key-rotation.schema.json`,
  `rotationVersion: 1`) and **revocation lists** (`src/revocation.ts`,
  `schema/revocation-list.schema.json`, `revocationVersion: 1`) are 0.4.0 reference-only library +
  CLI surfaces with unit tests and structural schemas. They have **no committed conformance
  vectors** and are **not implemented by the independent Node/OpenSSL path**; no cross-stack
  evidence exists for them. Rotation is not revocation; revocation only works with a current,
  authenticated list over a trusted channel and a pinned revoker key.
- **Omni task-export bridge** (`src/omni-task.ts`, CLI `from-omni-task`) is a non-normative
  adapter, not part of the format and not covered by conformance vectors. Read the caveats in
  the README ("Using Omni task exports") and SPEC §17 before using its output: Omni did not sign
  receipts or approvals at action/approval time.

## Scope of the 0.5.0 and 0.6.0 artefacts (Merkle/witness, approval quorums, timestamps, evidence pack v1/v2, guard anchor, evidence witnesses)

- **Reference-only, no cross-stack evidence.** `src/merkle.ts`, `src/witness.ts`,
  `src/approval-quorum.ts`, `src/timestamp.ts` + `src/der.ts`, `src/evidence-chain.ts` (v1/v2),
  `src/guard-audit.ts`, `src/guard-anchor.ts` and `src/evidence-witness.ts` have unit tests,
  structural schemas and additive fixtures (`vectors/proofs-v1/`, `vectors/timestamp-v1/`,
  `vectors/evidence-v1/`, `vectors/evidence-v2/`), but they are **not** in the receipt-v1 or
  checkpoint-v1 conformance suites and are **not** implemented by the independent Node/OpenSSL
  path. They are same-author code with no external audit; the demo/independent verifier in the
  separate `omni-evidence-demo` repository is a cross-check, not a conformance suite.
- **No transport, log, TSA client or PKI validation.** Witness statements/quorums and evidence
  witnesses/anchors have no gossip, public log, witness discovery or key distribution; trust is
  the pinned keys (a colluding quorum can fork or endorse a fabricated pack). Approval quorums are
  m-of-n **multi-signature** certificates, not compact/aggregated threshold signatures. Timestamp
  evidence is verified against a pinned TSA key only — no X.509 chain, CRL, name or policy
  validation, no public TSA contacted, and `genTime` is TSA-asserted. The Evidence Pack v1
  verifier proves consistency under pinned keys of an unsigned supply attestation, an
  unauthenticated guard chain and a signed receipt; Evidence Pack v2 additionally verifies a
  signed Ed25519 supply attestation, a signed guard audit anchor, strict guard events and an
  evidence witness quorum under pinned keys — still not honesty (a compromised supply/guard key
  or colluding witness quorum can endorse a fabricated pack).
- **The test-only local TSA (`tools/local-tsa.ts`)** exists only to produce real DER/CMS
  structures for tests and the committed fixture. It is not a timestamp authority, issues no
  certificate, enforces no policy, and must never be used to make trust decisions. No OpenSSL
  cross-check of the DER/CMS code was possible in the build environment (OpenSSL is not
  installed); tests cross-check the token signatures independently with `node:crypto`.
- **Fixtures are not conformance suites.** The additive fixture sets have no pass/fail case
  manifest and no runner; `test/anchor-vectors.test.ts` and `test/evidence-chain.test.ts` check
  them with the reference library and schemas only. Every key in
  `vectors/proofs-v1/keys`, `vectors/timestamp-v1/tsa-keys`, `vectors/evidence-v1/keys` and
  `vectors/evidence-v2/keys` is **TEST-ONLY** and labelled as such (the agent-supply Ed25519
  `test-supply-signing.*` files are fixed test seeds; `test-supply-signing.public.jwk.json` is the
  JWK wrapper for the CLI `--supply-key`). `generate-evidence-v2-vector.ts` requires the sibling
  checkouts `../agent-supply` and `../omni-guard` and records their `git` commit + dirty flags in
  `vectors/evidence-v2/manifest.json`; it is a fixture-maintenance helper, not part of the API.
