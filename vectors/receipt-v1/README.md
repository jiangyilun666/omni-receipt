# omni-receipt v1 conformance test vectors

This directory is the committed **conformance suite for format version 1** of the Agent Action
Receipt wire format defined in [`SPEC.md`](../../SPEC.md). It is the machine-checkable part of the
format: if two implementations disagree about a receipt, an approval, a chain, a bundle or a
canonical hash, the suite should be where that disagreement shows up.

- Suite name: `omni-receipt-conformance` · suite version `1.0.0` · format version `1`
- Manifest: [`manifest.json`](manifest.json) (keys, cases, expectations, schema expectations)
- Fixtures: [`cases/`](cases) (receipts, approvals, chains, bundles, issue inputs)
- Keys: [`keys/`](keys)
- Reference runner: `node src/cli.ts conformance --suite receipt-v1` (or plain `conformance`, which runs all suites including checkpoint-v1) or `runConformanceVectors()` from `omni-receipt`
- Structural JSON Schemas for tooling: [`../../schema/`](../../schema)

The suite is **test data, not a certification**. Passing it means an implementation agrees with the
reference implementation on these cases under the documented pass criteria. It does not mean the
implementation is secure, complete, or endorsed. `omni-receipt` is a proposed open primitive, not an
adopted standard.

## ⚠ Test-only keys — never use in production

The keys in [`keys/`](keys) are **public, fixed, test-only** P-256 keys. Their private halves are
committed on purpose so that fixtures can be regenerated and so that other implementations can
reproduce issuance tests. The key labels are:

| Name | Role | Key fingerprint (`SHA-256(canonicalJson({crv,kty,x,y}))`) |
| --- | --- | --- |
| `test-issuer-key` | issuer | `7dad662f8ddd0e55c667bce0d580d9d749bc39975f992f2c0d151ba25a0acc84` |
| `test-approver-key` | approver | `43ae3256a7901fe5cee2f62effb5329da48da84000dd82bc6ec8ed98e255ea9f` |
| `test-other-key` | wrong/foreign key | `2d29b4427076a25f5ca916a0eed610521f90b68c68d437c31bfbff5649074796` |

**Never use these keys in production, never accept value signed by them, never trust them as
pinned keys.** Each key file carries `"testOnly": true` and a warning. The labels above (for
example `test-issuer-key`) are the key ids receipts carry; trust decisions use key material or the
fingerprint, never the label (see "Trust" below).

## What "passes the vectors" means

An implementation may say **"passes Omni Receipt v1 test vectors"** (or name a level) only if:

1. it runs this committed suite (`suite: omni-receipt-conformance`, `suiteVersion: 1.0.0`) as it is
   in the repository — not a modified subset or a private copy — and
2. every case matches its `expect` block under the pass criteria below, and
3. for a **level** claim, every case tagged with that level or any lower level passes (levels are
   cumulative; the tags are in each case's `levels` array and defined in
   [`GOVERNANCE.md`](../../GOVERNANCE.md)).

Suggested wording: *"<impl> passes the omni-receipt v1 test vectors (suite 1.0.0), levels L1–L4."*
Do not write "certified", "standard-compliant" or "secure" on the strength of the vectors alone.

### Pass criteria

The runner compares only what is listed here. Messages, check flags, warnings and diagnostics are
informational and not compared. Error **order is not significant**; duplicate codes collapse to a
set.

| Case kind | Pass criteria |
| --- | --- |
| `canonical` | `canonicalJson(value)` equals `input.canonicalJson`, and `fingerprint(value)` (SHA-256 of canonical JSON) equals `input.sha256Hex`. `value` is inline, or read from the file named by `input.valueFile` (used for raw `-0`). These cases carry `expect: { "ok": true, "errorCodes": [] }` for manifest uniformity; the runner checks only the canonical/hash comparison (there is no error vocabulary for canonicalisation). |
| `receipt` | `verifyReceipt(input, options).ok === expect.ok` and the set of distinct error codes equals `expect.errorCodes`. If `expect.digest` is present it must equal the result's `digest`. |
| `approval` | Same as `receipt`, using `verifyApproval(input, options)`; optional `expect.digest` must equal the result's `digest`. |
| `chain` | `verifyReceiptChain(inputs, options)`: `ok`, distinct error-code set, `checked === expect.checked`, and the first error's `index` (`firstErrorIndex`) and optional `seq` (`firstErrorSeq`) must match. Error order matters only in that the chain verifier stops at the first failure, as SPEC §7 requires. |
| `bundle` | `verifyReceiptBundle(input, options)`: `ok`, distinct error-code set (bundle-level errors plus all per-receipt errors), `trusted === expect.trusted` when present, and `trust.reason === expect.trustReason` when present. |
| `issue-receipt` | Issuing from `input` (with the test private key named by `options.issuerKey`) must not throw; the canonical digest of the issued body (`SHA-256(canonicalJson(receipt.body))`) must equal `expect.digest`; then the issued receipt must verify with the same key options as a `receipt` case (`ok` and error-code set). |
| `issue-approval` | Issuing from `input` (test approver key) must not throw; the approval payload digest must equal `expect.digest`; the attestation must verify as an `approval` case. |

A failing case (`expect.ok === false`) **must** list at least one expected error code; a case that
expects success must list none. The runner reports violations of this rule as failed cases.

The reference runner (`src/conformance.ts`) implements exactly these criteria against the reference
library; it can also be pointed at another implementation through the `implementation` adapter
argument (`canonicalJson`, `fingerprint`, `verifyReceipt`, `verifyApproval`,
`verifyReceiptChain`, `verifyReceiptBundle`, and optionally `issueReceipt` /
`issueApprovalAttestation`).

Two implementation paths in this repository pass the committed suite: the reference browser-safe
WebCrypto library and the independent Node/OpenSSL (`node:crypto`) implementation in
`tools/openssl-verifier.ts` (CLI: `omni-receipt conformance --suite receipt-v1 --implementation
openssl`). Both are same-author work: this is cross-crypto-stack evidence, not a third-party
implementation or audit. External implementers are invited to run the suite and report their
results (see `tools/README.md` and `GOVERNANCE.md`). Signed chain checkpoints are a separate
artefact with their own committed suite in [`../checkpoint-v1/`](../checkpoint-v1) (50 cases);
key-rotation statements and revocation lists are separate artefacts with unit tests and schemas
only (no committed vectors in 0.4.0). None of those is part of this 80-case suite.

## Manifest format

```jsonc
{
  "suite": "omni-receipt-conformance",
  "suiteVersion": "1.0.0",
  "formatVersion": 1,
  "description": "...",
  "specification": "SPEC.md (format version 1) and vectors/receipt-v1/README.md",
  "passCriteria": "...",
  "keys": [
    {
      "name": "test-issuer-key",              // name used by options below
      "role": "issuer",
      "keyId": "test-issuer-key",             // label carried in receipts (issuer.keyId)
      "keyFingerprint": "<64-hex>",           // SHA-256 of canonical {crv,kty,x,y}
      "publicKey": "keys/test-issuer-key.public.json",
      "privateKey": "keys/test-issuer-key.private.json",
      "testOnly": true,
      "warning": "TEST ONLY — ..."
    }
  ],
  "schemaExpectations": { "cases/receipt/valid-with-approval.json": true, "...": false },
  "cases": [
    {
      "id": "receipt-valid-with-approval",
      "kind": "receipt",
      "description": "...",
      "levels": ["L2"],
      "input": "cases/receipt/valid-with-approval.json",
      "options": { "issuerKey": "test-issuer-key", "approverKey": "test-approver-key", "now": "2026-12-16T10:01:00.000Z", "requireApproval": true },
      "expect": { "ok": true, "errorCodes": [], "digest": "<64-hex>" }
    }
  ]
}
```

Paths in `publicKey`, `privateKey`, `input` and `schemaExpectations` are relative to this
directory. `input` shapes by kind:

- `canonical`: inline `{ value, canonicalJson, sha256Hex }` or `{ valueFile, canonicalJson, sha256Hex }`;
- `receipt`, `approval`, `bundle`: a fixture path;
- `chain`: an array of fixture paths;
- `issue-receipt`, `issue-approval`: inline issuance input. For `issue-receipt`, an `approval`
  string is resolved as a fixture path; `privateKeyJwk` and `issuerKeyId` are supplied from the
  key named by `options.issuerKey` and its `keyId`. For `issue-approval`, `privateKeyJwk` and
  `approverKeyId` come from `options.approverKey`.

### Options reference

| Kind | Options |
| --- | --- |
| `receipt` | `issuerKey` (manifest key name, `null` to omit, or `issuerPublicKeyJwk` raw); `approverKey` / `approverPublicKeyJwk`; `now`; `requireApproval`; `expectedIssuerKeyId`; `expectedApproverKeyId`; `expectedParams` (inline JSON value). |
| `approval` | `approverKey` / `approverPublicKeyJwk`; `now`; `expectedApproverKeyId`. |
| `chain` | receipt options without `expectedParams`, plus `start`, `prevDigest`. |
| `bundle` | `trustedIssuerKeys`, `trustedApproverKeys` (arrays; an entry `"@<name>"` resolves to that manifest key's public JWK, other strings are fingerprints, objects are raw JWKs); `now`; `requireApproval`; `expectedIssuerKeyId`; `expectedApproverKeyId`; `chainStart`; `chainPrevDigest`. |
| `issue-receipt` | `issuerKey` (also selects the private key used to issue); receipt verification options (`approverKey`, `now`, `requireApproval`, expected ids). |
| `issue-approval` | `approverKey` (also selects the private key used to issue); `now`; `expectedApproverKeyId`. |

`now` values are the ISO strings shown in fixtures (e.g. `2026-12-16T10:01:00.000Z`). The vector
timeline is fixed: approval `approvedAt = 2026-12-16T10:00:00.000Z`, `expiresAt =
2026-12-16T10:15:00.000Z`, execution `startedAt = 2026-12-16T10:00:30.000Z`, evaluation `now =
2026-12-16T10:01:00.000Z`, unless a case overrides them.

### Error codes

`expect.errorCodes` uses the closed vocabulary of SPEC §6.3 plus the bundle additions
`issuer-key-unknown` and `approver-key-unknown`, and the bundle-level codes `invalid-bundle`,
`bundle-empty` and `invalid-options`. For bundles the set is the union of the top-level `errors`
and each `receipts[i].errors`. The runner compares the set of distinct codes, so an implementation
that reports the same failure the same way in a different order passes; an implementation that
reports extra or missing codes does not.

## Fixture families and why they exist

- `cases/approval/` — a valid attestation plus tampered, expired-window, malformed and
  bad-signature-encoding variants.
- `cases/receipt/` — a valid receipt with an approval (display data included), a valid receipt
  without an approval, post-signing tampering of outcome/actor/display/approval/signature bytes,
  an approval signed by the wrong key, approvals that are unbound (params/actor), approvals after
  execution, approvals expired at execution, malformed bodies/signatures/envelopes, a signed
  receipt with reversed outcome timestamps, and a signed receipt with a malformed embedded approval.
  "Forged" fixtures (bad approval binding, approval after execution) are deliberately signed by
  the test issuer key to model a malicious or buggy issuer: the issuer signature is valid and the
  approval-stage rules must still reject them. One positive receipt carries legal extra signed
  members named `body` and `signature`; its digest must cover the whole body, not the decoy
  nested object (see `receipt-extra-envelope-like-members`).
- `cases/chain/` — three chained receipts, a tampered middle receipt, a seq gap, another
  `chainId`, a wrong `prevReceipt`; slices are anchored with `start`/`prevDigest` in the cases.
- `cases/bundle/` — a valid bundle (receipt with approval + embedded keys), a tampered bundle, a
  bundle whose embedded issuer key label does not match the receipt, an empty bundle and a
  malformed bundle.
- `cases/canonical/numbers.json` — raw JSON so that the `-0` input survives; the manifest carries
  the expected canonical JSON and hash.

`manifest.json` also has `schemaExpectations`: for each receipt/approval/chain/bundle fixture,
whether it is expected to validate against the structural JSON Schema in `schema/`. These are
**structural** expectations only. A tampered receipt whose signature is wrong is still
schema-valid; the reference verifier, not the schema, rejects it. The schema-validity check uses
a small test-only subset validator (`tools/schema-validator.ts`), not a full JSON Schema engine.

## Running the suite

Reference implementation (Node ≥ 22.18 / 24, no install):

```bash
node src/cli.ts conformance --suite receipt-v1               # per-case PASS/FAIL + summary + level table
node src/cli.ts conformance --suite receipt-v1 --json        # machine-readable single-suite report
node src/cli.ts conformance --vectors DIR                    # another copy of a suite (kind inferred from the manifest)
node --test test/vectors.test.ts            # committed suite + runner behaviour
```

Pass criteria for the CLI: exit `0` only when every case passes; exit `1` when any case mismatches;
exit `2` when the suite cannot be loaded or its manifest is malformed (for example duplicate case
ids or an unsupported `formatVersion`). Level summaries are cumulative (`L3` includes L1 and L2).

From JavaScript/TypeScript, without file I/O in the library:

```ts
import { runConformanceVectors, referenceConformanceImplementation } from 'omni-receipt';
// Repository tool (Node-only, not exported from the package entry point):
import { loadVectorsDir } from './tools/load-suite.ts';

const vectors = loadVectorsDir('vectors/receipt-v1');
const report = await runConformanceVectors(vectors);              // reference implementation
const other = await runConformanceVectors(vectors, {
  implementation: { ...referenceConformanceImplementation, verifyReceipt: myVerifyReceipt },
});
report.ok; // true iff every case passed
```

### Running the vectors from another language or implementation

The suite is plain JSON + a manifest; no JavaScript is required to consume it. A non-JS runner
should:

1. Parse `manifest.json`. Resolve each `input` path relative to this directory. Parse every
   fixture as JSON. (Duplicate JSON object members are not interoperable; the fixtures do not use
   them.)
2. For each key name referenced in options, load the file in `publicKey` and use its
   `publicKeyJwk` as the P-256 verification key; the `keyId` labels are `test-issuer-key`,
   `test-approver-key`, etc.
3. Implement the wire format from `SPEC.md`: canonical JSON (§2.1, UTF-16 key ordering and
   ECMAScript number/string rules), SHA-256, the signing messages, ES256 with IEEE-P1363
   `r||s` signatures, structure checks, approval binding/time rules, chain rules and bundle rules.
   Keys are JWK (`kty EC`, `crv P-256`, `x`, `y`); signatures are unpadded base64url of 64 bytes.
4. Map `options` to your verifier options as in the table above (the reference library's option
   names in SPEC §6.1 / §12 / §13 are the same). For `chain`, `start` defaults to 1 and
   `prevDigest` anchors slices. For `bundle`, resolve `@name` pins to that manifest key's JWK.
5. Compare results using the pass criteria table. For error codes, compare the set of distinct
   codes. Some implementations may report several errors where the reference reports one (for
   example a malformed envelope plus a bad version); the suite avoids such ambiguous cases —
   most cases expect exactly one code, and the recorded set is what SPEC requires.
6. For `issue-*` cases, sign with the manifest key's `privateKeyJwk` (these are **test-only**
   keys) using the specified fixed `id`/`issuedAt`/`approvedAt` values, then compare the issued
   body/payload digest with `expect.digest` and verify the result. ECDSA signatures are
   randomized, so signature bytes are never compared.

If your implementation's API differs, adapt at the runner boundary only; do not edit the
expectations to match your implementation. If you believe an expectation is wrong, open an issue
with the spec section and the reasoning.

## Trust semantics for bundles (important)

`bundle` cases test two different things at once:

- `ok: true` with no pins (`bundle-valid-unpinned`) means the receipts verify against the bundle's
  **embedded, self-declared** keys. The expected trust is `trusted: false` with reason
  `no-pinned-keys`.
- `trusted: true` requires the caller to pin the signing keys:
  `trustedIssuerKeys`/`trustedApproverKeys` entries may be public JWKs or strings. A string pin is
  compared with the key **fingerprint** (`SHA-256(canonicalJson({crv,kty,x,y}))`, the default
  `keyId` from `generateKeyPair`). Arbitrary labels are never trust anchors, because a bundle
  author can label any key with any string. Cases `bundle-valid-pinned` (JWK pins resolved from
  `@name`) and `bundle-valid-pinned-by-fingerprint` cover both forms.
- A wrong or partial pin must yield `ok: true` (or the appropriate verification verdict) but
  `trusted: false` with the recorded reason (`issuer-key-unpinned`, `approver-key-unpinned`,
  `keys-unpinned`, `no-pinned-keys`). An implementation that reports `trusted: true` for any
  unpinned bundle fails the suite.

## Adding or changing a case

Changes to the format and the vectors are made together (see `GOVERNANCE.md` and
`CONTRIBUTING.md`):

1. Decide the rule change or new case. If it changes wire behaviour, update `SPEC.md` first
   (and if it would break v1 compatibility, it needs a new format version — not an edit here).
2. Add the fixture and/or case in `tools/generate-vectors.ts`. **Hand-write** the `expect` block
   (`ok`, `errorCodes`, `trusted`, `trustReason`, `checked`, ...) from the spec; do not derive
   error expectations from the reference implementation. Derived values (canonical JSON, SHA-256,
   digests, `prevReceipt` links, key fingerprints) are computed by the generator.
3. Set `schemaValid` for a new fixture if it is a receipt/approval/chain/bundle file, and update
   the schema if the new valid shape is covered by the spec.
4. Run `node tools/generate-vectors.ts` and review the diff. The generator uses the fixed
   test-only keys and rewrites signatures, so expect randomized signature bytes and digests that
   cover approval signatures (for example `receipt/valid-with-approval.json`) to change on every
   regeneration; the manifest is rewritten in the same run so they stay consistent.
5. Run `node --test` and `node src/cli.ts conformance --suite receipt-v1` (and with `--implementation openssl`). Both must pass. Add or adjust reference
   tests when behaviour changed. The committed suite is also asserted by `test/vectors.test.ts`
   (all cases pass, fixtures exist, flipping any expectation makes the runner fail), and schema
   expectations are checked by `test/schema.test.ts`.
6. Update `CHANGELOG.md`. If expectations changed for an existing case, explain why in the commit
   message / PR.

Do not regenerate the keys unless you intend to invalidate every existing fixture and update the
key table above, the bundle cases, the schema expectations and any test fixtures that reference
the old fingerprints. `tools/init-test-keys.ts` refuses to overwrite existing key files.

## What the suite does not cover

- No security proof, no side-channel or key-management tests, no fuzzing corpus.
- No network, storage, UI, key discovery, revocation, transparency or timestamping behaviour
  (out of scope for the format).
- No full JSON Schema validation (structural expectations only; the normative validator is the
  reference library).
- No performance or resource-exhaustion requirements.
