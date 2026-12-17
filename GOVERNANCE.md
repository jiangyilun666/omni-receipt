# Governance

`omni-receipt` is a small, open **proposed primitive** for Agent Action Receipts. This document
says how the format is versioned, how changes are made, and what conformance claims mean. It is
deliberately modest about what this project is and is not.

## Status and framing (read this first)

- **Open proposed primitive, not an adopted standard.** No standards body (IETF, ISO, W3C, …) has
  adopted or is developing this format. No regulator, auditor, insurer or customer has endorsed it.
  Nothing here is a compliance certification.
- **Not a standards body.** This repository has no membership, no voting process and no
  accreditation. It is one open-source project with a maintainer and contributors. "Governance"
  here means transparent versioning and contribution rules, not multi-stakeholder governance.
- **No vendor lock-in is claimed — and none is created by the format.** The wire format is JSON plus
  SHA-256 plus ECDSA P-256; there is no server, registry, account or proprietary component. Any
  implementation in any language can issue and verify. At the same time, choosing this format does
  not by itself prevent lock-in: integrations, tooling, trust anchors and distribution still
  matter, and only adoption can decide whether it becomes a shared format rather than one
  project's proposal.
- **Two implementation paths live in this repository — both same-author.** `omni-receipt` (this
  package) is the reference; since 0.3.0 the repository also contains an independent
  Node/OpenSSL (`node:crypto`) conformance implementation in `tools/openssl-verifier.ts` with its
  own canonical JSON, SHA-256, ECDSA and verification code. Since 0.4.0 both paths pass the same
  **80-case receipt-v1 suite and 50-case checkpoint-v1 suite** (the independent path has its own
  checkpoint verify/chain/issuance code). They share an author and a project, so this is
  **cross-crypto-stack, cross-code-path evidence**, not an independent third-party implementation,
  clean-room implementation or audit. A shared misreading of the spec would not be caught. The
  authors are not the authority on what is correct: `SPEC.md` and the committed test vectors are.
  Third-party implementations, independent security review, an external audit and transparency
  logs are still missing (see `ROADMAP.md`). Since 0.5.0 the independent path still covers only
  receipt-v1 and checkpoint-v1: the Merkle/witness, approval-quorum, RFC 3161 timestamp, Evidence
  Pack (v1/v2), guard audit anchor and evidence-witness surfaces are reference-only (unit tests,
  structural schemas and additive fixtures; no conformance vectors).
- **Version 0.6.0 is an unaudited preview.** The format version is 1; the package version is
  0.6.0. API details may still change before 1.0, but breaking changes to the v1 wire format are
  handled by the versioning policy below, not by silently editing v1. Checkpoints
  (`checkpointVersion: 1`), key-rotation statements (`rotationVersion: 1`), revocation lists
  (`revocationVersion: 1`), witness statements (`witnessVersion: 1`), approval quorums
  (`approvalQuorumVersion: 1`), timestamp evidence (`timestampVersion: 1`), Evidence Packs
  (`evidenceVersion: 1` and `2`), guard audit anchors (`anchorVersion: 1`), evidence witnesses
  (`evidenceWitnessVersion: 1`) and the Omni task-export bridge are separate artefacts/adapter, not
  part of the frozen v1 receipt wire format; the bridge is non-normative and has no conformance
  vectors. Rotation, revocation and the 0.5.0/0.6.0 artefacts have no conformance vectors in
  0.6.0 (unit tests + schemas + additive fixtures only), and the independent implementation covers
  receipt-v1 and checkpoint-v1 only.

## Versioning

There are four version numbers. They move independently:

| Version | Where | Meaning |
| --- | --- | --- |
| **Format version** (`version: 1`, `bundleVersion: 1`, signing prefixes `omni-receipt-v1:*`, `formatVersion` in the manifest) | wire data and SPEC | Breaking changes to canonicalization, signing, field semantics or verification rules. **v1 is frozen.** |
| **Suite version** (`suiteVersion`, e.g. `1.0.0`) | `vectors/receipt-v1/manifest.json` and `vectors/checkpoint-v1/manifest.json` | Additions or corrections to the test vectors for that suite. Each suite is versioned independently: changing expectations or adding cases bumps that suite's version; it never changes format v1 semantics by itself. The receipt-v1 suite stays `1.0.0` / 80 cases; the checkpoint-v1 suite is `omni-receipt-checkpoint-conformance` `1.0.0` / 50 cases. |
| **Package version** (semver, `0.3.0`, later `1.0.0`) | `package.json` | The reference library, CLI, helper APIs, schemas and docs. Additive APIs/features bump minor (pre-1.0), fixes bump patch. |
| **Checkpoint version** (`checkpointVersion: 1`) | checkpoint artefacts; `schema/chain-checkpoint.schema.json`; `vectors/checkpoint-v1/manifest.json` | Breaking changes to the optional signed chain-checkpoint surface. It is not embedded in receipts and does not change format v1; a checkpoint-format change would use a new `checkpointVersion`, its own signing prefix, a new vectors directory/suite or suite version, and updated adapters. |
| **Rotation version** (`rotationVersion: 1`) | rotation statements; `schema/key-rotation.schema.json` | Breaking changes to the separate signed key-rotation surface. A rotation-format change would use a new `rotationVersion`, signing prefix and schema; receipts are unaffected. No conformance vectors exist yet. |
| **Revocation version** (`revocationVersion: 1`) | revocation lists; `schema/revocation-list.schema.json` | Breaking changes to the separate signed revocation-list surface. A revocation-format change would use a new `revocationVersion`, signing prefix and schema; receipts are unaffected. No conformance vectors exist yet. |
| **Witness version** (`witnessVersion: 1`) | witness statements; `schema/witness-statement.schema.json` | Breaking changes to the separate signed witness-statement surface (prefix `omni-receipt-v1:witness:`, digest over the statement body without `signature`). A change would use a new `witnessVersion`, prefix and schema; receipts are unaffected. Merkle proof field shapes are versioned with this surface. No conformance vectors exist yet; fixtures in `vectors/proofs-v1/` are additive, not a suite. |
| **Approval quorum version** (`approvalQuorumVersion: 1`) | approval quorums; `schema/approval-quorum.schema.json` | Breaking changes to the m-of-n multi-signature container. A change would use a new `approvalQuorumVersion` and schema; the embedded approvals keep the format-v1 approval payload and prefix. No conformance vectors exist yet. |
| **Timestamp version** (`timestampVersion: 1`) | timestamp evidence; `schema/timestamp-evidence.schema.json` | Breaking changes to the receipt-digest → TSA-token binding (including the `SHA-256(UTF-8(receiptDigest))` imprint rule). A change would use a new `timestampVersion` and schema; receipts are unaffected. No conformance vectors exist yet; fixtures in `vectors/timestamp-v1/` are additive, not a suite. |
| **Evidence version** (`evidenceVersion: 1` and `2`) | Evidence Packs; `schema/evidence-pack.schema.json` (v1), `schema/evidence-pack-v2.schema.json` (v2) | Breaking changes to the unified evidence-pack container or its check semantics. A change would use a new `evidenceVersion`; v1 and v2 are auto-detected and v1 behaviour is frozen. The embedded supply attestation (`attestationVersion: 1`, signed in v2 with `agent-supply-v1:attestation:`) and guard audit event hashing are defined across the sibling repositories; see SPEC §26 and §31. No conformance vectors exist yet; fixtures in `vectors/evidence-v1/` and `vectors/evidence-v2/` are additive, not a suite. |
| **Guard audit anchor version** (`anchorVersion: 1`) | guard audit anchors; `schema/guard-audit-anchor.schema.json` | Breaking changes to the signed guard root endorsement (including the `omni-receipt-v1:guard-anchor:` signing message). A change would use a new `anchorVersion`. No conformance vectors exist yet; used by Evidence Pack v2. |
| **Evidence witness version** (`evidenceWitnessVersion: 1`) | evidence witness statements; `schema/evidence-witness.schema.json` | Breaking changes to the evidence-witness statement/quorum surface (including the `omni-receipt-v1:evidence-witness:` signing message and the four head values). A change would use a new `evidenceWitnessVersion`. No conformance vectors exist yet; used by Evidence Pack v2. Separate from chain witness statements (`witnessVersion: 1`). |
| **Omni bridge** | `src/omni-task.ts` | Unversioned non-normative adapter; not part of format v1 and not covered by conformance vectors. |
| **Schema version** (draft 2020-12, format-versioned files) | `schema/*.schema.json` | The schemas describe v1 structure. They are tooling aids, not the normative validator. |

### Format v1 is frozen

For format version 1 the following are fixed and **MUST NOT** change in any 0.x or 1.x release:

- Canonical JSON rules (SPEC §2.1), SHA-256 usage, the digest definitions and the signing messages
  `omni-receipt-v1:receipt:<digest>` / `omni-receipt-v1:approval:<digest>`.
- The `ES256` algorithm, P-256 keys, IEEE-P1363 `r||s` signature encoding and unpadded base64url.
- Required fields, their types, the closed value sets, timestamp format and id/hex rules.
- The meaning of existing fields, the binding rules for approvals, the order-independent
  validity rules, the chain rules and the meaning of existing receipt error codes.
- Verification requirements (structure and version before trust; issuer signature before treating
  body fields as trustworthy; approval signature, binding and time rules before accepting an
  approval; `ok` iff there are no errors). A verifier may run non-fatal checks in another order
  but must not weaken these.

**Breaking changes require format version 2.** Examples: changing canonicalization, hashing,
signing messages or prefixes, adding/removing/renaming required fields, changing a closed value
set, changing what a field means, reusing a signing prefix for different bytes, or removing or
redefining an error code. v2 will use new `omni-receipt-v2:*` prefixes and a new body `version: 2`,
will ship with a migration note (how v1 receipts are expected to be handled alongside v2, and
whether dual verification is expected), and will have its own vectors directory. v1 verifiers are
expected to reject v2 receipts with `unsupported-version`; a v1 receipt stays checkable under a v1
verifier forever.

### Additive changes in v1

New **optional** features may be added to v1 only when all of the following hold:

1. They do not alter canonicalization, signing, existing fields, required fields or existing
   verification semantics for receipts that do not use them.
2. Existing v1 verifiers that ignore the new feature still reach the same verdict on the fields
   they understand (SPEC §2: unknown members inside the signed body are covered by the signature
   and are ignored; extra envelope members are unsigned and must not be relied on).
3. New verification behaviour is opt-in through an explicitly named option (like
   `requireApproval`), or lives in a separately versioned artefact with its own vocabulary (like
   the bundle format and bundle error codes).
4. The change ships with the full artifact set below (spec, vectors, tests, schemas, changelog)
   in the same release.

Additive features adopted so far: the **portable proof bundle** (`bundleVersion: 1`, separate
container, not embedded in a receipt), the **conformance suite/schemas**, **replay/freshness
helpers** (verifier policy; they do not change receipt verification), (0.3.0) **signed chain
checkpoints** (`checkpointVersion: 1`, a separate artefact with its own message prefix and error
codes) and the **independent Node/OpenSSL conformance implementation** and **Omni task-export
bridge** (tooling, not wire format), and (0.4.0) the **checkpoint-v1 conformance suite**, **signed
key-rotation statements** (`rotationVersion: 1`), **signed revocation lists**
(`revocationVersion: 1`) and the **lifecycle/anchoring CLI integration**, and (0.5.0) **Merkle
roots with signed witness statements/quorums** (`witnessVersion: 1`, prefix
`omni-receipt-v1:witness:`), **m-of-n multi-signature approval quorums**
(`approvalQuorumVersion: 1`), **RFC 3161 timestamp evidence** (`timestampVersion: 1`) and the
**Unified Evidence Pack verifier** (`evidenceVersion: 1`), and (0.6.0) **Evidence Pack v2**
(`evidenceVersion: 2`, auto-detected), **guard audit anchors** (`anchorVersion: 1`), **evidence
witness statements/quorums** (`evidenceWitnessVersion: 1`) and v2-only strict guard-event options
(`strictIds`, `strictMembers`) — all separate artefacts with their own message prefixes/error
codes and additive fixtures, not receipt wire changes. The receipt error
vocabulary in SPEC §6.3 is closed for the receipt verifier; bundle, checkpoint, rotation,
revocation, witness, quorum, timestamp, evidence, guard-anchor, evidence-witness and
replay/freshness helpers use their own documented codes so that the receipt vocabulary does not
grow silently. Passing the receipt-v1 vectors does not cover the checkpoint surface, rotation,
revocation or any 0.5.0/0.6.0 artefact; passing checkpoint-v1 does not cover rotation, revocation
or any 0.5.0/0.6.0 artefact. Rotation, revocation and the 0.5.0/0.6.0 artefacts currently have
unit tests + schemas (+ additive fixtures for witness/Merkle, approval quorum, timestamps and
Evidence Packs v1/v2) only, no committed conformance
vectors and no independent implementation.

### Deprecation

- Fields, options or helpers may be marked deprecated in docs/changelog; they stay working through
  the rest of the major line unless a format-version bump says otherwise.
- v1 vector cases are not deleted to hide a bug. If an expectation was wrong, the correction is
  recorded in `CHANGELOG.md` with the spec reason and a suite-version bump.
- `0.x` is pre-1.0: API removals can happen in a minor release with a changelog note, but the v1
  wire format still follows the rules above. Once 1.0 is reached, ordinary semver applies.

## Change process

Every behaviour change or new case is a single change set containing **all** of these artifacts,
or it is not merged:

1. **Spec** — normative text in `SPEC.md` (or an explicit statement that no normative change is
   intended, for tests/tooling-only fixes). The Omni bridge is explicitly non-normative (SPEC §17).
2. **Test vectors** — new/updated cases in `vectors/receipt-v1/` with hand-written expectations
   and a suite-version bump as appropriate (see the vectors README).
3. **Reference tests** — `node --test` coverage for the new behaviour or fix (vectors, schema and
   CLI behaviour where relevant).
4. **Schemas** — update `schema/*.schema.json` when the wire structure changes or a new valid
   shape is added; keep them consistent with fixtures.
5. **Changelog** — a `CHANGELOG.md` entry saying what changed, whether format v1 compatibility is
   preserved, and any fixes to wrong expectations.
6. **Docs** — README/SPEC/vectors README/CLI help as affected. Provenance and honesty statements
   must stay accurate.

Review criteria: zero new runtime dependencies; browser-safe `src/` (only `src/cli.ts` may import
`node:*`); Node ≥ 22.18/24 native TypeScript; strict type-checking where feasible; all tests green
on every commit; no overclaiming. Security-sensitive changes (crypto, canonicalization, trust
semantics, key handling) should state the threat model and ideally get external review; until
then they are marked as unreviewed in the changelog.

Decisions are currently made by the project maintainer after public discussion in issues/PRs.
There is no voting body. If the format gains independent implementations and users, the intent is
to document a light multi-maintainer process and a public change log of format decisions, not to
declare a standards organisation. Anyone can fork: the license is Apache-2.0 and the spec is
explicit enough to implement without this repository.

## Conformance levels

The committed suite tags every case with one or more levels. **Levels are cumulative:** to claim
level Ln, an implementation must pass every case tagged with L1, L2, …, Ln.

| Level | Name | Exact criteria (all tagged cases must pass) |
| --- | --- | --- |
| **L1** | Receipt verification (basic) | All `canonical` cases and all `receipt` cases that carry no approval and use no approval options: canonical JSON (including number/string/UTF-16 key-order vectors), SHA-256 fingerprints, receipt structure validation, issuer signature verification, outcome time order, version and envelope rejection. |
| **L2** | Approval attestation verification | All L1 cases plus all `approval` cases and every `receipt` case involving an approval or approval policy: approver signature, key pinning/failures, shape, window, freshness, binding (actor/service/action/resource/params fingerprint), `approvedAt`/`expiresAt` vs execution, `requireApproval`, expected key ids and parameter fingerprints. |
| **L3** | Receipt chains | All L1–L2 cases plus all `chain` cases: per-receipt verification, chain link presence, `seq` continuity, shared `chainId`, `prevReceipt` linkage, `start`/`prevDigest` anchoring rules, tamper/removal/reorder/gap detection and the documented error placement (`checked`, first error index/seq, `-1` for chain-level option errors). |
| **L4** | Portable proof bundles | All L1–L3 cases plus all `bundle` cases: bundle shape, embedded-key lookup by signed `keyId` label, per-receipt and bundled-chain verification, bundle-level error codes, **and honest trust semantics** (`trusted` true only with matching caller-pinned keys; exact `trust.reason`; unpinned bundles report `trusted: false`). Any implementation that returns `trusted: true` without pins fails L4. |
| **L5** | Issuing | All L1–L4 cases plus all `issue-approval` and `issue-receipt` cases: issuing from fixed fields with the test-only keys must yield the recorded canonical body/payload digest and the issued artefact must verify. Signatures are randomized and never compared byte-for-byte. |

"Passes the suite" with no level stated means every case in the suite passed (in practice
equivalent to L5 when all levels are tagged). The reference CLI prints cumulative level results.
Levels L1–L5 apply to the **receipt-v1** suite only; the **checkpoint-v1** suite
(`omni-receipt-checkpoint-conformance` 1.0.0, 50 cases) is untagged and has no levels yet —
"passes Omni Receipt checkpoint-v1 test vectors" means all 50 cases passed under its documented
pass criteria. The two claims are independent: receipt-v1 does not cover checkpoints, and
checkpoint-v1 does not cover receipts. Neither suite covers key rotation, revocation or any
0.5.0/0.6.0 artefact (Merkle/witness, approval quorum, timestamps, Evidence Pack v1/v2, guard
audit anchors, evidence witnesses) in 0.6.0; the 0.5.0/0.6.0 fixture directories are additive
fixtures with no pass/fail case manifest and no runner.

What the levels do **not** mean: they do not cover key management, replay/freshness policy,
storage, revocation, rotation, discovery, privacy, side channels, resource limits, or the truth of
what an issuer claims. L5 is an interoperability check for canonical issuing, not a judgement
that the implementation's signing environment is secure. Do not advertise a level as a security
rating.

### Self-certification against the vectors

An independent implementation can self-certify without contacting this project:

1. Run the committed suite(s) with the documented pass criteria (reuse `runConformanceVectors`
   and `runCheckpointConformanceVectors` — or `runAllConformanceSuites` — with an
   `implementation` adapter, or write a runner from the vectors READMEs). Do not modify fixtures
   or expectations.
2. Record which suite name(s)/version(s), commit/package version and pass criteria were used,
   and the per-level results for receipt-v1. State any cases you skipped — a skipped case means
   no claim for that level, and a suite you did not run is not claimed. In this repository,
   `node src/cli.ts conformance` runs both suites with the reference WebCrypto library and
   `node src/cli.ts conformance --implementation openssl` runs both through the independent
   Node/OpenSSL verifier in `tools/openssl-verifier.ts` (see `--suite receipt-v1|checkpoint-v1`);
   both are same-author. Rotation, revocation and the 0.5.0/0.6.0 artefacts have no committed
   conformance vectors in 0.6.0, so no conformance claim can be made about them. Third-party
   results should name the implementation,
   language, author/organisation and adapter.
3. Publish the runner/adaptor so others can reproduce the result, and report your implementation
   in an issue/PR if you want it listed. Listing is informational, not an endorsement or audit.
4. Fix disagreements by discussing the spec/vector in public; do not fork the suite for a claim.

There is no central certification authority and no fee. Independence, security review and real
pilots are tracked openly in `ROADMAP.md`.
