# tools/ — Node-only conformance implementations and repository helpers

Everything in `tools/` is **Node-only** and outside the browser-safe library graph
(`src/index.ts` never imports from `tools/`). These files are shipped in the package for
reproducibility; they are not part of the runtime API.

| File | Purpose |
| --- | --- |
| `openssl-verifier.ts` | **Independent second implementation** of format v1 on Node `node:crypto` / OpenSSL, in the conformance adapter shape. Own canonical JSON, own SHA-256 (`createHash`), own ECDSA P-256 / SHA-256 verify and sign (`createPublicKey`, `verify`, `sign`, IEEE-P1363), own receipt / approval / chain / bundle / issuance logic. No runtime import from `src/`. |
| `load-suite.ts` | Load `vectors/receipt-v1` (manifest + fixtures) and `schema/*.schema.json` for tests. |
| `schema-validator.ts` | Tiny test-only JSON Schema (draft 2020-12 subset) validator used by `test/schema.test.ts`. Not part of the API. |
| `generate-vectors.ts` | Regenerate the committed conformance vectors with fixed test-only keys. Review the diff; signatures are randomized. |
| `init-test-keys.ts` | One-off generator for the fixed test-only keys under `vectors/receipt-v1/keys/` (refuses to overwrite). |

## Two implementation paths, one suite

```bash
node src/cli.ts conformance                                      # reference (browser-safe WebCrypto library)
node src/cli.ts conformance --implementation openssl             # independent Node/OpenSSL verifier
node src/cli.ts conformance --implementation openssl --json
node --test test/openssl-verifier.test.ts                        # both paths over all 80 vectors + direct cross-checks
```

Both paths run the **same committed 80-case suite** (suite `omni-receipt-conformance` 1.0.0,
format v1) and pass all cases, including the `issue-*` cases (L5). `test/openssl-verifier.test.ts`
also compares the two implementations directly on every receipt, approval, chain and bundle
fixture (ok flag, error-code set, digest, checked count, first-error placement, trust verdict).

The independent verifier is used only for conformance evidence; the CLI's `verify*` commands
and the library still use the reference WebCrypto implementation. The threat model and trust
semantics are the same as the reference (pinned keys are required for trust; embedded bundle
keys are self-declared; the checkpoint signer key must be pinned).

### What this evidence is — and is not

- **It is** cross-crypto-stack, cross-code-path evidence: two independent implementations of the
  canonical JSON, SHA-256 and ES256 paths agree on every committed vector in this repository.
  Both are written and maintained by the same author. A mistake in *both* readings of `SPEC.md`
  would not be caught by this.
- **It is not** an independent third-party implementation, a clean-room reimplementation from the
  spec alone, an external audit, a security review, or evidence of production readiness. No
  third-party implementation, audit or transparency log exists yet (see `ROADMAP.md`).
- **You can change that.** Implement the adapter contract described in
  `src/conformance.ts` (`ConformanceImplementation`: `canonicalJson`, `fingerprint`,
  `verifyReceipt`, `verifyApproval`, `verifyReceiptChain`, `verifyReceiptBundle`, optional
  `issueReceipt` / `issueApprovalAttestation`), load the committed suite with your own loader, and
  run the pass criteria in `vectors/receipt-v1/README.md` / `GOVERNANCE.md`. Do not modify the
  fixtures or expectations. Report the suite name/version, commit, per-level results and any
  skipped cases. Listing an implementation here is informational, not an endorsement.

## Scope of the checkpoint and Omni-bridge work

- **Chain checkpoints** (`src/checkpoint.ts`, `schema/chain-checkpoint.schema.json`) are a new,
  separate artefact (`checkpointVersion: 1`) with their own error codes and tests
  (`test/checkpoint.test.ts`). They are **not** part of the receipt-v1 conformance suite; the
  80-case count is unchanged. Checkpoints do not change the receipt wire format.
- **Omni task-export bridge** (`src/omni-task.ts`, CLI `from-omni-task`) is a non-normative
  adapter, not part of the format and not covered by conformance vectors. Read the caveats in
  the README ("Using Omni task exports") and SPEC §17 before using its output: Omni did not sign
  receipts or approvals at action/approval time.
