# Roadmap — Agent Action Receipts track

This is an honest backlog, not a promise or a release schedule. `omni-receipt` is a proposed
primitive; the goal of 0.2 is to make the **rules** of the track concrete and checkable, not to
claim that the track is settled. Anything not listed under "Done in 0.2.0" is not done.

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

- **Independent implementations.** Only the reference implementation exists in this repository.
  At least one clean-room implementation in another language (Python, Go, Rust, Java/Kotlin) that
  runs the committed suite and reports levels would be a meaningful validation of the spec.
  Status: not yet. The suite and runner adapter are ready for it.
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
- **Key rotation.** How one issuer/approver label maps to multiple keys over time, overlap
  windows, and what a verifier accepts. Current bundles can carry several keys and verify by
  trying embedded candidates, but there is no rotation protocol or history. Status: not designed.
- **Revocation and status.** No revocation list, OCSP-like check, short-lived key policy or
  "was this key valid at signing time" evidence. Key compromise cannot be signalled inside v1.
  Status: not designed (would need a separate artefact/version; likely not in the receipt).
- **Trust anchors and pin distribution.** Beyond "caller pins JWKs/fingerprints", no guidance on
  pinning operations, key ceremonies, HSM/secure-element storage or multi-party custody of issuer
  and approver keys. Status: guidance only, no tooling.

### Evidence quality

- **Transparency / anchoring.** `auditAnchor` is only a signed hash supplied by the issuer. There
  is no transparency log, witness, timestamp authority or audit-system recipe defining what the
  anchor commits to or how a third party checks it. Chains prevent quiet edits of the presented
  sequence, not omission or forks. Status: open design question.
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
  tool. CLI signing commands for issuing receipts/approvals are intentionally not included yet
  (issuance cases cover the library); a safe issuing CLI with key-custody guidance is future work.
  Status: not yet.
- **Distribution.** npm publication (v0.2.0-preview.1 or later), package signing/provenance and
  versioned schema/vector identifiers. Lead/publisher step; not done by this repository's 0.2
  work alone.
- **Standardisation venue.** None. Adoption is not claimed. If independent implementers and users
  appear, options include an open specification repository with multiple maintainers; a formal
  standards body is not planned or presumed.

## Criteria for a stable v1.0 (proposed, not met)

1. Format v1 spec unchanged since 0.1 with no known wire ambiguities; bug fixes documented.
2. At least two independent implementations (different languages/authors) pass the committed
   vectors at L1–L4, with public runners and reproducible results.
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
