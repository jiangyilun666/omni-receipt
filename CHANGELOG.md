# Changelog

All notable changes to `omni-receipt` are recorded here. The format follows the spirit of
Keep a Changelog; versions are semver. **Format version 1 is frozen** (see `GOVERNANCE.md`).

## [0.2.0] — 2026-12-16

Preview milestone: the "framework and rules" release for the Agent Action Receipts track.
**Wire compatibility: format version 1 is unchanged from 0.1.0.** Receipts and approval
attestations issued under 0.1.0 verify under 0.2.0 and vice versa. All 0.1.0 tests still pass.
Still a proposed open primitive — not an adopted standard, not audited, no production deployment
claimed.

### Added

- **Conformance test vectors** in `vectors/receipt-v1/` (suite `omni-receipt-conformance`,
  suite version `1.0.0`): `manifest.json` + 42 committed JSON fixtures and 80 cases covering
  canonicalization/hashes, valid and tampered receipts, approval attestations, chains
  (tamper/removal/reorder/seq gap/chainId mismatch/prev mismatch/anchoring), portable bundles
  (pinned/unpinned/wrong pin/tampered/unknown key/empty/malformed), and issuance. Fixed
  **test-only** keys (clearly marked; never for production), exact pass criteria, expected
  error-code sets from the closed vocabulary, and per-case conformance level tags.
- **Conformance runner**: browser-safe `runConformanceVectors()` (adapter-pluggable, so another
  implementation can run the same suite) and CLI command `omni-receipt conformance
  [--vectors DIR] [--json]`, reporting per-case pass/fail and cumulative L1–L5 summaries and
  exiting non-zero on any mismatch. `package.json` script `conformance`.
- **JSON Schemas** (draft 2020-12) in `schema/`: `receipt.schema.json`,
  `approval-attestation.schema.json`, `receipt-bundle.schema.json`. Provided for tooling;
  structural only — the reference library remains the normative validator. Tests check them with
  a small test-only subset validator against the vector fixtures.
- **Portable proof bundles**: `createReceiptBundle()` and `verifyReceiptBundle()`
  (`bundleVersion: 1`) — receipts plus embedded public keys in one JSON file. Verification uses
  embedded keys selected by the signed `keyId` labels, verifies per-receipt and bundled-chain
  links, and reports trust **separately and explicitly**: embedded keys are self-declared, so
  `trusted` is false unless every signing key used matches a caller-pinned key
  (`trustedIssuerKeys` / `trustedApproverKeys` as JWKs or key fingerprints), with a
  machine-readable `trust.reason` (`all-signing-keys-pinned`, `no-pinned-keys`,
  `issuer-key-unpinned`, `approver-key-unpinned`, `keys-unpinned`, `verification-failed`).
  New bundle codes: `invalid-bundle`, `bundle-empty`, `issuer-key-unknown`, `approver-key-unknown`.
  Bundles reject embedded private key material (`d`).
- **Reference CLI** (`src/cli.ts`, `bin: omni-receipt`): `keygen`, `verify`, `verify-chain`,
  `verify-bundle`, `inspect`, `digest`, `conformance`; `--json` output, documented flags and exit
  codes (0 ok, 1 verification/trust failure, 2 usage/IO). `keygen` writes public/private JWK
  files and refuses to overwrite without `--force`; it prints paths only and never prints private
  key material. Public-key arguments and bundle keys reject private material.
- **Replay and freshness helpers** (`src/replay.ts`): `createReplayGuard()` (tracks consumed
  receipt ids + approval ids; in-memory store by default, pluggable `store` with `has`/`add`,
  optional `persist` hook, structured `replay-detected` / `invalid-replay-input` /
  `replay-store-error` errors, no partial consumption on replay) and `checkFreshness()` /
  `isFresh()` (canonical signed timestamp vs verifier clock and max age, optional basis and clock
  skew). Documented as **verifier policy, not properties of the signature**; no default
  persistence and no signature verification inside these helpers.
- **Governance and contributor docs**: `GOVERNANCE.md` (status/framing, versioning policy, frozen
  v1, additive-change rules, required artifacts, conformance levels L1–L5 with cumulative
  criteria, self-certification wording), `CONTRIBUTING.md`, `ROADMAP.md` (done vs not-yet,
  v1.0 criteria), this changelog, and `vectors/receipt-v1/README.md` (suite format, pass
  criteria, how another language runs the vectors, how to add cases, trust semantics).
- **Tests**: suite grew from 37 to 76 `node --test` cases (vectors consistency and runner
  failure-detection, schema structure, bundle/trust/chain semantics, CLI end-to-end, replay and
  freshness, browser-safety/package metadata checks). Tests and vector tooling are Node-only.
- **Tooling**: `tools/generate-vectors.ts`, `tools/init-test-keys.ts` (refuses overwrite),
  `tools/schema-validator.ts` (test-only subset validator), `tools/load-suite.ts`; optional
  `tsconfig.json` for local strict type-checking.
- `package.json`: version `0.2.0`, updated description, `bin`, `files` (now includes `schema/`,
  `vectors/`, `tools/` and governance docs), `conformance` script, keywords, still zero
  dependencies and no devDependencies.

### Changed

- `README.md` and `SPEC.md` updated to 0.2.0 with conformance/vectors, bundle format and
  verification algorithm, CLI reference, schema links, replay/freshness, governance links, test
  counts and the explicit "format v1; proposed primitive; unaudited" framing; sibling project
  links extended (omni-guard and others).
- `src/index.ts` additionally exports the bundle, replay/freshness and conformance APIs; the
  index is still browser-safe and does not export the CLI.
- `SECURITY.md` scope updated for bundles, the CLI's local file/key handling and the helper
  modules; still no network and no storage in the library.

### Fixed

- **Chain-level option errors now report `index: -1`, matching SPEC §7.** In 0.1.0,
  `verifyReceiptChain` reported `chain-start-invalid` (a non-null `prevDigest` with `start: 1`)
  and `chain-start-unanchored` (`start > 1` without `prevDigest`) with `index: 0`, while the
  spec and the other chain-level option errors used `index: -1`. The implementation now uses
  `-1`; existing receipts, signatures, digests and chain semantics are unchanged. (No 0.1.0
  test asserted the old index; new vector cases `chain-prev-with-start-one` and
  `chain-slice-unanchored` pin the corrected value.)
- **Receipt digest no longer misread bodies that carry extra `body`/`signature` members.**
  In 0.1.0, `verifyReceipt`, `issueReceipt` and `nextChainLink` computed the receipt digest via the
  convenience helper `receiptDigest(receiptOrBody)`, which unwraps a value that has object `body`
  and `signature` members. Because SPEC §2 allows extra signed members, a body legitimately
  containing extra objects named `body` and `signature` was hashed as the nested decoy:
  correctly signed receipts were rejected (`signature-invalid`) and `nextChainLink` produced a
  `prevReceipt` over the wrong value. The library now hashes the complete body directly
  (`receiptBodyDigest(body)` / `fingerprint(body)`) in issuance, verification and chain linking.
  Receipts without such extra members hash exactly as before; canonicalization, signing rules,
  signatures and digests are unchanged. The ambiguous convenience helper `receiptDigest` is kept
  with a documented caveat; new export `receiptBodyDigest`. Pinned by the new
  `receipt-extra-envelope-like-members` vector and `test/robustness.test.ts`.
- No canonicalization, signing, field or approval-rule bugs were found during the 0.2 review. No
  changes were made to canonical JSON, signing messages/prefixes, signature encoding or existing
  error codes. Type-only annotations/casts in `src/keys.ts` and two existing tests make the
  project strict-typecheck clean with TypeScript 5.9 (no runtime or wire change).

### Compatibility and migration notes

- **No action needed for existing v1 receipts, approvals or chains.** `verifyReceipt`,
  `verifyApproval` and `verifyReceiptChain` keep their options, result shapes and semantics
  except for the corrected `index` on two chain-level option errors and the corrected handling of
  bodies with extra `body`/`signature` members (both are fixes toward the existing spec). For
  ordinary receipts nothing changes.
- New error codes apply only to the new bundle API; the receipt verifier's closed error
  vocabulary (SPEC §6.3) is unchanged. Replay/freshness helpers use their own codes.
- `createReceiptBundle`/`verifyReceiptBundle` and the CLI are new, additive APIs.
- Extensions of the signed body are still ignored by v1 verifiers (SPEC §2); the new bundle
  format is a separate artefact and does not change receipt bodies.

### Known limitations / not done (see `ROADMAP.md`)

- No independent implementation, no security audit, no key discovery/rotation/revocation, no
  transparency/anchoring protocol, no trusted timestamps, no privacy-preserving fingerprints, no
  multi-approver/threshold approvals, no real pilots. Conformance levels are self-certification,
  not certification. Schemas are structural tooling aids, not full validation. The replay guard
  is process-local unless the host supplies a durable store. The vectors' private keys are
  fixed test-only keys.

## [0.1.0] — 2026-12-16

Initial public preview. Proposed primitive, format version 1.

- **Agent Action Receipts**: issuer-signed JSON body (`version: 1`) with actor, action
  (service/action/resource + canonical-JSON `paramsFingerprint`), policy decision, risk,
  reversibility, outcome, optional issuer `display`, `chain` link and `auditAnchor`; ES256
  (ECDSA P-256 / SHA-256) over `omni-receipt-v1:receipt:<receiptDigest>`, IEEE-P1363 signatures,
  unpadded base64url, WebCrypto only, zero runtime dependencies.
- **Approval attestations**: approver countersignature over `omni-receipt-v1:approval:<digest>`
  binding actor/service/action/resource/params fingerprint and a validity window, with
  `approvedAt <= outcome.startedAt < expiresAt` plus verifier-time freshness.
- **Receipt chains**: `chainId` / 1-based `seq` / `prevReceipt` hash links, `nextChainLink`,
  `verifyReceiptChain`, anchored slices (`start` + `prevDigest`), no silent acceptance of
  unanchored slices.
- **Verification**: offline `verifyReceipt` / `verifyApproval` with pinned keys, closed error
  vocabulary, fail-closed handling, never-throw contracts for untrusted input.
- Canonical JSON + synchronous dependency-free SHA-256 matching Omni's fingerprint for JSON data,
  failing closed on non-JSON values.
- `SPEC.md`, `README.md`, `SECURITY.md`, Apache-2.0 `LICENSE`, CI running `node --test` on
  Node 24, 37 tests and an OpenSSL cross-check of IEEE-P1363 signatures.
