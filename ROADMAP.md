# Roadmap — Agent Action Receipts track

This is an honest backlog, not a promise or a release schedule. `omni-receipt` is a proposed
primitive; the goal of 0.2 was to make the **rules** of the track concrete and checkable, 0.3
added **evidence** (a second implementation path, signed chain checkpoints, an Omni export
adapter), and 0.4 adds **lifecycle & anchoring conformance** (a checkpoint-v1 suite passed by
both implementation paths, signed key-rotation statements, signed revocation lists, and
CLI/anchoring integration) without claiming that the track is settled. Anything not listed under
"Done" is not done; same-author work is not a third-party audit.

## Done in 0.4.0 (2026-12-16)

- **Checkpoint-v1 conformance suite** (`vectors/checkpoint-v1/`, suite
  `omni-receipt-checkpoint-conformance` 1.0.0, `checkpointVersion: 1`, 50 cases / 34 fixtures):
  checkpoint verification (pinned signer, tampered fields/signature/envelope/version,
  wrong/missing signer, keyId mismatch, freshness), checkpoint issuance from a contiguous chain,
  and chain-against-checkpoint verification (happy path with extra receipts allowed, truncation,
  fork / `headReceiptId` mismatch, chainId mismatch, malformed inputs). Browser-safe
  `runCheckpointConformanceVectors()` / `runAllConformanceSuites()` runners; CLI `conformance
  --suite receipt-v1|checkpoint-v1|all` (default `all`) with per-suite JSON results and cumulative
  totals. **Both implementation paths pass 80 receipt-v1 + 50 checkpoint-v1 cases**, and the
  independent Node/OpenSSL implementation now has its own checkpoint verify/chain/issuance code.
  Still same-author cross-crypto-stack evidence — not a third-party implementation or audit.
- **Signed key-rotation statements** (`rotationVersion: 1`, `src/rotation.ts`,
  `schema/key-rotation.schema.json`): `createKeyRotation`, `verifyKeyRotation` (pinned old key
  required; fail closed), `resolveRotatedKey` / `verifyKeyRotationChain` (root-anchored walk
  rejecting branching/duplicates/cycles/gaps/not-yet-effective links), `validateKeyRotation`.
  A rotation proves the old key holder endorsed the new key only if the old key was uncompromised;
  it is **not** revocation, does not rewrite receipts, and has **no conformance vectors and no
  independent implementation** yet. 11 unit tests + CLI `rotation create` / `verify-rotation`.
- **Signed revocation lists / status** (`revocationVersion: 1`, `src/revocation.ts`,
  `schema/revocation-list.schema.json`): `createRevocationList`, `verifyRevocationList` (pinned
  revoker key required; `nextUpdateAt`/`maxAgeMs`/`requireFresh` freshness), `checkRevocation` /
  `isRevoked` for receipt ids, approval ids and keyIds/fingerprints with optional digests.
  Revocation only works with a current, authenticated list obtained over a trusted channel and a
  pinned revoker key; there is no push/online status/transparency log. **No conformance vectors
  and no independent implementation** yet. 11 unit tests + CLI `revocation create`,
  `verify-revocation`, `check-revocation`.
- **CLI / anchoring integration:** `checkpoint create`, `verify-checkpoint`, and
  `--checkpoint` + `--checkpoint-key` (+ `--checkpoint-key-id`, `--checkpoint-max-age-ms`) on
  `verify-chain` / `verify-bundle`; `verify-bundle --checkpoint` requires exactly one pinned
  issuer key, at most one approver key, a full chain from seq 1, and a separate checkpoint-signer
  pin; combined `ok`/`trusted`; `--require-trusted` requires both. New end-to-end CLI tests;
  private key material is never printed or embedded. **Not added:** general receipt/approval
  issuing commands.
- **Docs/tests:** 102 -> 144 tests; new checkpoint-v1 README, 6 schemas, updated SPEC (§19–§22),
  README, GOVERNANCE, CONTRIBUTING, SECURITY, CHANGELOG, tools README. Package 0.4.0. Format v1,
  the 80-case receipt-v1 suite and its fixtures remain unchanged.

## Done in 0.3.0 (2026-12-16)

- **Independent Node/OpenSSL conformance implementation** (`tools/openssl-verifier.ts`): a second
  format-v1 implementation with its own canonical JSON, SHA-256 (`node:crypto`), ES256 verify/sign
  and receipt/approval/chain/bundle/issuance logic, in the adapter contract. CLI
  `conformance --implementation reference|openssl`; tests run all 80 vectors through both and
  compare them directly on every fixture. **Same-author cross-crypto-stack evidence — not a
  third-party implementation, clean-room implementation, audit or security review.**
- **Signed chain checkpoints** (`src/checkpoint.ts`, `checkpointVersion: 1`,
  `schema/chain-checkpoint.schema.json`): `createChainCheckpoint`, `verifyChainCheckpoint`,
  `verifyChainAgainstCheckpoint`. A *trusted* checkpoint (pinned signer key, trusted delivery
  channel) detects chain truncation before the checkpointed seq (`chain-behind-checkpoint`) and
  forks/rewritten history at that seq (`checkpoint-fork`); receipts after the checkpointed seq are
  allowed. Separate artefact, not in the receipt-v1 suite; unit-tested (10 tests). No transparency
  log, witness, trusted timestamp or distribution channel is added.
- **Omni task-export bridge** (`src/omni-task.ts`, CLI `from-omni-task`): maps an `omni.task.v1`
  export (task, optional approvals/audit) to chained format-v1 receipts and a bundle, skipping
  unsettled steps, and **co-signs** approval attestations from exported approved records when an
  approver key is supplied. **Omni did not sign at action/approval time**; the adapter is
  non-normative, does not verify Omni's audit chain, and derives approval expiry
  (`max(approvedAt + 1h, startedAt + 1h)`) because Omni stores none. README and SPEC §17 state
  this prominently.
- **Tests/docs/schema:** 102 tests (`node --test`), `tools/README.md`, SPEC §16–§18, README
  "Using Omni task exports", GOVERNANCE/CHANGELOG/SECURITY updates. Format v1, the 80-case
  conformance suite and its fixtures are unchanged from 0.2.0.

## Done in 0.2.0 (2026-12-16)

- **Format v1 specification frozen for 0.2** (`SPEC.md`), with the v0.1.0 wire format and
  approval attestation unchanged: same canonical JSON, SHA-256, signing prefixes, ES256 /
  IEEE-P1363 signatures, fields, closed value sets and error vocabulary.
- **Committed conformance vectors** (`vectors/receipt-v1/`, suite `omni-receipt-conformance`
  1.0.0, 80 cases): canonicalization/hash vectors, valid and invalid receipts, approval
  attestations, chains (including tamper/removal/reorder/gap/chainId/prev/anchor cases), bundles
  (pinned/unpinned/wrong-pin/tampered/empty/malformed), and issuance cases. Fixed test-only keys,
  a machine-readable manifest, explicit pass criteria and level tags.
- **Conformance runner**: `runConformanceVectors()` (browser-safe, adapter-pluggable) and
  `omni-receipt conformance [--vectors DIR] [--json]`; per-case pass/fail, non-zero exit on
  mismatch, cumulative level summaries.
- **JSON Schemas** (`schema/`, draft 2020-12) for receipts, approval attestations and bundles,
  with structural tests against the fixtures. Explicitly tooling aids; the reference library is
  the normative validator.
- **Portable proof bundles** (`createReceiptBundle` / `verifyReceiptBundle`): receipts plus
  embedded public keys in one JSON file, chain verification inside bundles, and **explicit trust
  semantics** — embedded keys are self-declared; `trusted` is true only with caller-pinned keys
  (JWKs or key fingerprints), with a machine-readable reason otherwise.
- **Reference CLI** `omni-receipt` (`keygen`, `verify`, `verify-chain`, `verify-bundle`,
  `inspect`, `digest`, `conformance`), documented exit codes and key-file handling; refuses to
  overwrite keys without `--force`; rejects private material in public-key arguments and never
  prints private key material.
- **Replay and freshness helpers** (`createReplayGuard`, `checkFreshness`, `isFresh`): opt-in
  verifier-policy helpers with a pluggable store/persist hook, documented as policy — not a
  property of the signature and not persisted by default.
- **Governance and contribution rules** (`GOVERNANCE.md`, `CONTRIBUTING.md`, this file,
  `CHANGELOG.md`): format vs suite vs package versioning, additive-change policy, conformance
  levels L1–L5 with cumulative criteria, self-certification rule, required artifacts per change.
- **Honesty pass**: docs state format v1, proposed primitive, unaudited, no standardisation and
  no vendor-lock-in claim; schemas/vectors/replay helpers are described with their limits.

## Not yet (honest backlog)

Ordered roughly by what would most increase confidence or adoption. None of these is started
unless explicitly noted.

### Interoperability and review

- **Independent implementations.** This repository now has two implementation paths (the
  reference browser-safe WebCrypto library and the independent Node/OpenSSL verifier in `tools/`),
  but they share an author and a project: this is cross-crypto-stack evidence, not third-party
  independence. At least one clean-room implementation by a different author in another language
  (Python, Go, Rust, Java/Kotlin) that runs the committed suite and reports levels would be a
  meaningful validation of the spec. Status: not yet. The suite and runner adapter are ready for
  it, and `tools/README.md` invites it.
- **Independent security review.** The crypto construction (sign-the-digest-string, WebCrypto
  ES256, IEEE-P1363), canonicalization, parser robustness and CLI key handling have **not** been
  audited. A public review or funded audit is not arranged. Status: not yet.
- **Cross-implementation test exchange.** A way to swap additional vectors/adapters upstream
  without one project controlling the suite. Status: open question; the vectors README is the
  current mechanism.
- **Fuzzing and resource limits.** Parser/validator fuzz targets, size/depth limits and denial-of-
  service guidance for hostile receipts/bundles. Status: not yet (out of scope for 0.2).

### Key lifecycle and trust distribution

- **Key discovery.** How a verifier obtains the right public key for an issuer/approver without
  out-of-band pinning (JWKS-like endpoint, DNS, registry, organisation directory). Deliberately
  out of scope for the format; must not become a required network dependency of verification.
  Status: not designed.
- **Key rotation.** 0.4.0 adds **signed rotation statements** (`rotationVersion: 1`, SPEC §19):
  the old key endorses a new key, standalone verification requires pinning the old key, and
  `resolveRotatedKey` walks a chain from a pinned root. What is still missing: conformance vectors
  and an independent implementation for rotation, a story for how a verifier obtains the
  statements/root pins, overlap windows and "which key was valid at signing time" policy, and
  handling of key compromise (a stolen old key can sign a rotation). Status: primitive added;
  lifecycle protocol, vectors and cross-stack evidence remain open.
- **Revocation and status.** 0.4.0 adds **signed revocation lists** (`revocationVersion: 1`,
  SPEC §20) with pinned-revoker verification, `nextUpdateAt`/`maxAgeMs`/`requireFresh` freshness
  and receipt/approval/key matching. Still missing: conformance vectors and an independent
  implementation, online/push distribution or discovery (deliberately out of scope), OCSP-like
  or transparency-backed status, short-lived key policy, and "was this key valid at signing
  time" evidence. A stale/suppressed list is a risk. Status: signed-list primitive added; online
  status and vectors remain open.
- **Trust anchors and pin distribution.** Beyond "caller pins JWKs/fingerprints", no guidance on
  pinning operations, key ceremonies, HSM/secure-element storage or multi-party custody of issuer
  and approver keys. Status: guidance only, no tooling.

### Evidence quality

- **Transparency / anchoring.** 0.3.0 added **signed chain checkpoints** (`checkpointVersion: 1`,
  SPEC §16) and 0.4.0 adds a committed checkpoint conformance suite passed by both implementation
  paths: a trusted checkpoint (pinned signer key, trusted delivery channel) detects truncation
  before its seq and forks at its seq. `auditAnchor` is still only a signed hash supplied by the
  issuer. There is still **no transparency log, witness, timestamp authority, checkpoint
  distribution/publication channel or audit-system recipe** defining what an anchor commits to or
  how a third party checks it. A checkpoint signer can sign a fork; checkpoints prevent quiet
  edits of a presented sequence only up to the checkpointed seq. Status: checkpoint primitive and
  conformance suite added; transparency/witnessing remains an open design question.
- **Trusted timestamps.** All times are issuer/approver assertions. `approvedAt <= startedAt <
  expiresAt` is checked from the signed data, and `now` is the verifier's clock; clock skew and
  backdating are policy concerns. No TSA/RFC 3161 or monotonic-clock binding. Status: not designed.
- **Privacy-preserving fingerprints.** `paramsFingerprint` is a bare SHA-256: low-entropy
  parameters can be brute-forced, and there is no salted commitment that still lets a verifier
  check equality with approval/expected parameters. Redaction is the caller's job; display data
  is issuer-supplied and not bound to the fingerprint. Status: open research/design question.
  Possible direction: optional salted commitment with an explicit proof/reveal, in a v2 field or
  separate artefact, with its own vectors.
- **Approval display binding.** What the human actually saw is not captured; `display` is issuer
  data and not part of what the approver signs. Adding a hash of an approval-UI preview is an
  open question (and competes with privacy).
- **Multi-approver / threshold approvals.** One approval attestation per receipt in v1. Multiple
  approvers, k-of-n thresholds, role separation and multi-issuer co-signing/delegation chains are
  not supported. Status: open design question (likely v2 or a wrapper format).
- **Chain completeness and forks.** A chain proves continuity from an anchor/trusted head; the
  issuer can omit a tail, present a prefix or fork with the same `chainId`. Detection needs a
  trusted head, external witnessing or independent receipts. Status: documented limitation, no
  mechanism.

### Tooling, adoption and standardisation

- **Real pilots.** No production deployment, customer, auditor, insurer or regulator is using
  this. A pilot should publish its threat model, key custody, verification policy (freshness,
  replay, trusted heads) and results — including what failed. Status: none.
- **Verifier policy profiles.** Replay/freshness helpers exist, but there are no standard policy
  profiles (max ages, trusted-head distribution, replay-store durability, multi-tenant stores),
  and the built-in replay guard is process-local by default. Status: helpers only.
- **Reference CLI hardening.** `keygen` writes local PEM-free JWK files; it is not an HSM/keychain
  tool. The CLI's signing commands are the bulk-import `from-omni-task` adapter (0.3.0),
  `checkpoint create`, `rotation create` and `revocation create` (0.4.0); general CLI commands for
  issuing arbitrary receipts/approvals are intentionally not included yet (issuance cases cover
  the library). They read private key files from disk and are not a hardened signing service. A
  safe general issuing CLI with key-custody guidance is future work. Status: not yet.
- **Distribution.** npm publication (v0.3.0-preview or later), package signing/provenance and
  versioned schema/vector identifiers. Lead/publisher step; not done by this repository's 0.3
  work alone.
- **Standardisation venue.** None. Adoption is not claimed. If independent implementers and users
  appear, options include an open specification repository with multiple maintainers; a formal
  standards body is not planned or presumed.

## Criteria for a stable v1.0 (proposed, not met)

1. Format v1 spec unchanged since 0.1 with no known wire ambiguities; bug fixes documented.
2. At least two independent implementations (different authors, ideally different languages) pass
   the committed vectors at L1–L4 (and ideally the checkpoint-v1 suite), with public runners and
   reproducible results. (The same-author Node/OpenSSL path does **not** satisfy this criterion by
   itself, and rotation/revocation have no committed vectors yet.)
3. At least one independent security review of the crypto, canonicalization, verification and
   key-handling surfaces, with findings resolved or documented.
4. A stable, versioned conformance suite and schemas; a clear freeze on suite semantics.
5. At least one real pilot outside the project with published verification policy and an honest
   report, including limitations found.
6. Documented, reviewed positions on key discovery/rotation, revocation and chain completeness
   (even if the answer is "out of scope; host policy"), and on the privacy of fingerprints.
7. No open critical/high correctness or security issues; API stability commitments stated.
8. Explicit agreement that "v1.0" means *stable format and reference implementation*, not
   standardisation, certification or endorsement.

Until those are met, releases stay `0.x` preview and docs keep saying so.
