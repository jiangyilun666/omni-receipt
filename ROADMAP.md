# Roadmap — Agent Action Receipts track

This is an honest backlog, not a promise or a release schedule. `omni-receipt` is a proposed
primitive; the goal of 0.2 was to make the **rules** of the track concrete and checkable, 0.3
added **evidence** (a second implementation path, signed chain checkpoints, an Omni export
adapter), 0.4 added **lifecycle & anchoring conformance** (a checkpoint-v1 suite passed by both
implementation paths, signed key-rotation statements, signed revocation lists, and CLI/anchoring
integration), 0.5 covered **evidence & anchoring artefacts** (Merkle roots with signed witness
statements/quorums, m-of-n multi-signature approval quorums, RFC 3161 timestamp evidence, and a
unified Evidence Pack verifier), and **0.6** narrows the Evidence Pack's honesty gap with a signed
agent-supply attestation (Ed25519), a signed guard audit anchor, strict guard events, an
independent evidence witness quorum, optional timestamp evidence and an assurance block
(Evidence Pack v2; `evidenceVersion: 1` remains supported unchanged). All of it is separate
artefacts with unit tests and additive fixtures, not conformance suites, and not a proposal that
the track is settled. Anything not listed under "Done" is not done; same-author work is not a
third-party audit.

## Done in 0.6.0 (2026-12-17)

- **Evidence Pack v2** (`src/evidence-chain.ts`, `schema/evidence-pack-v2.schema.json`, SPEC
  §31): `verifyEvidencePack` auto-detects `evidenceVersion: 1` (unchanged behaviour, seven checks
  plus `evidenceVersion`/`assurance`) and `2` (13 checks + `assurance`). v2 requires the pinned
  Ed25519 supply key (signature over `agent-supply-v1:attestation:<digest>`, digest body excludes
  `attestationDigest` AND `signature`), the pinned guard/host P-256 key (signed guard audit
  anchor binding root + chain length), strict guard events (ids `evt-NNNNNN`, known members; new
  opt-in `strictIds`/`strictMembers` options default off so v1 is unchanged), a witness quorum
  (≥ threshold distinct pinned witnesses over `evidenceId`/`supplyDigest`/`guardRoot`/
  `receiptDigest`, every supplied statement must verify and agree, duplicates rejected) and
  optional pinned-TSA timestamp evidence (no maxAge). Unknown options rejected; malformed input
  never throws; 21 new closed error codes. **Limits:** still no gossip transport, public
  transparency log, witness discovery, key distribution, X.509/TSA trust or audit; a colluding
  witness quorum or compromised supply/guard/issuer keys can endorse a fabricated pack. A verified
  pack proves consistency + attestations under the pinned keys, not honesty.
- **Guard audit anchors** (`src/guard-anchor.ts`, SPEC §29): `anchorVersion: 1` ES256 statements
  binding `auditRoot` + `chainLength` to a pinned guard/host key, with expected root/length/
  signerKeyId expectations and freshness; strict members, never throws on malformed verify input.
- **Evidence witnesses** (`src/evidence-witness.ts`, SPEC §30): `evidenceWitnessVersion: 1`
  ES256 statements over an Evidence Pack head + quorum with distinctness by key material, keyId
  and witness.id, fail-closed options, `witnessKeys` object or `Map`. Separate from chain-witness
  statements.
- **Schemas (10 → 13), real fixture and CLI:** three new schemas; `vectors/evidence-v2/` (23
  files, TEST-ONLY keys) generated from real agent-supply 5.1.0 (`87e90ff`) signed attestation +
  omni-guard 0.3.0 (`b831882`) audit chain, plus real receipt/approval, guard anchor, 3 witnesses
  (threshold 2) and local-TSA timestamp; CLI `evidence verify` gains `--supply-key`,
  `--guard-key`, `--witness-key keyId=FILE`, `--witness-threshold`, `--tsa-key`,
  `--expected-supply-key-id`, `--expected-guard-key-id`. `vectors/evidence-v1/` untouched.
- **Tests (+21, total 233):** guard-anchor 4, evidence-witness 5, in-memory v2 8 (incl. Ed25519
  contract test vector B and tamper matrix), real-fixture 4 (tamper matrix + CLI end-to-end + v1
  untouched); v1 evidence tests 25/25; schema/portability/CLI updated. Conformance
  **80 receipt-v1 + 50 checkpoint-v1 = 130**, both implementation paths green, unchanged.
- **Three-repo demo:** [`omni-evidence-demo`](https://github.com/jiangyilun666/omni-evidence-demo)
  runs omni-guard + agent-supply + omni-receipt end to end; a separate demonstration repository,
  not part of this package or a conformance suite.
- **Still not done:** an **independent** implementation/verification of the Evidence Pack v2 /
  guard anchor / evidence-witness artefacts (the independent Node/OpenSSL path covers
  receipt-v1/checkpoint-v1 only; a Python verifier in the demo repo is a cross-check, not a
  conformance suite); a gossip transport, public transparency log, witness discovery or key
  distribution; a compact/aggregated threshold signature or DKG; X.509/TSA trust; an external
  audit; receipt/approval wire changes; production deployments.

## Done in 0.5.0 (2026-12-17)

- **Merkle roots and proofs** (`src/merkle.ts`, SPEC §23): RFC 6962-style SHA-256 tree over
  receipt body digests in seq order (`merkleRoot`, inclusion proof create/verify, consistency
  proof create/verify, `receiptMerkleLeaves`, `chainMerkleRoot`). Tested against an independent
  `node:crypto` implementation (all sizes up to 33 roots; all leaf/tree pairs up to 20/18),
  known roots and tampering. **No gossip/log transport here**; inclusion verification alone does
  not bind `treeSize`.
- **Signed witness statements and quorums** (`src/witness.ts`, `schema/witness-statement.schema.json`,
  SPEC §23): `witnessVersion: 1` statements signed with the `omni-receipt-v1:witness:` prefix;
  `createWitnessStatement` over a contiguous chain; `verifyWitnessStatement` with a pinned key
  and expected keyId/chainId/treeSize/rootHash/freshness; `verifyWitnessQuorum` requiring ≥
  threshold distinct pinned witnesses (keyId and witness.id) on one head; `findWitnessEquivocations`
  (does not verify signatures); `verifyWitnessConsistency` with a Merkle consistency proof.
  **No gossip transport, no public log, no key discovery; a quorum is only as strong as the
  pinned keys and a colluding quorum can fork.** No conformance vectors, no independent
  implementation. Distinctness in `verifyWitnessQuorum` is by pinned key material (fingerprint)
  plus labels; unknown option names are rejected. Tests `test/witness.test.ts` (9), fixtures
  `vectors/proofs-v1/`.
- **m-of-n approval quorums** (`src/approval-quorum.ts`, `schema/approval-quorum.schema.json`,
  SPEC §24): `approvalQuorumVersion: 1`, one `ApprovalAttestation` per signer plus a shared
  payload and threshold; `createApprovalQuorum`, `verifyApprovalQuorum` (pinned approver keys,
  expected action fields, distinct approver/key/approvalId, per-approval windows and
  `startedAt`, quorum threshold ≥ verifier threshold) and `verifyReceiptWithApprovalQuorum`
  (receipt + quorum + embedded-approval linkage). **This is an m-of-n multi-signature
  certificate, not a compact/single aggregated threshold signature (not FROST/BLS/MuSig); no
  signer privacy, no DKG, no consensus.** Distinctness is by approver id/keyId/approvalId and
  pinned key material; unknown option names are rejected. Tests `test/approval-quorum.test.ts`
  (9), fixture
  `vectors/proofs-v1/quorum-2of3.json`.
- **RFC 3161 timestamp anchoring** (`src/timestamp.ts` + `src/der.ts`,
  `schema/timestamp-evidence.schema.json`, SPEC §25): real DER `TimeStampReq` creation; strict
  minimal DER/CMS SignedData + TSTInfo parsing and signature verification over WebCrypto
  (ECDSA P-256 SHA-256 and RSA PKCS#1 v1.5 SHA-256); `timestampVersion: 1` evidence binding
  `messageImprint = SHA-256(UTF-8(receiptDigest))`; `verifyReceiptTimestamp` with pinned TSA key,
  `now` and `maxAgeMs`; malformed DER returns issues. Test-only local TSA `tools/local-tsa.ts`
  and fixture `vectors/timestamp-v1/` (10 files, test-only keys); tests
  `test/timestamp.test.ts` (9) including an independent `node:crypto` signature cross-check.
  **No X.509 chain/CRL/name/policy validation, no public TSA contacted, `genTime` is
  TSA-asserted, no OpenSSL cross-check, no production TSA interoperability evidence.**
  Tests a no-signedAttrs token path too (accepted for verification; not RFC 3161 conformant).
- **Unified Evidence Pack verifier** (`src/evidence-chain.ts`, `src/guard-audit.ts`,
  `schema/evidence-pack.schema.json`, SPEC §26): `verifyEvidencePack` ties an unsigned
  agent-supply attestation, an unauthenticated omni-guard audit chain and an issuer-signed
  receipt together via the shared `evidenceId`; `computeEvidenceId`, `guardEventHash`,
  `verifyGuardAuditChain`. Tests `test/evidence-chain.test.ts` (25); fixture
  `vectors/evidence-v1/` (11 files; generated from the real sibling builders, see its README for
  provenance and the commits used). **Consistency under pinned keys, not proof of honesty; a host
  controlling guard and issuer key can fabricate a consistent pack.**
- **CLI + docs + counts:** `witness sign|verify|quorum`, `approval-quorum create|verify`,
  `timestamp request|evidence|verify`, `evidence verify`; schemas 6 → 10; tests 144 → 211;
  additive fixtures `vectors/proofs-v1/` (23 files), `vectors/timestamp-v1/` (10 files),
  `vectors/evidence-v1/` (11 files); README/SPEC §23–§28/tools README/fixture READMEs updated.
  Package 0.5.0. Conformance suites and counts unchanged (80 + 50 = 130 cases).
- **Not added in 0.5.0:** gossip transport/public log/transparency service, compact/aggregated
  threshold signatures (FROST/BLS/MuSig/DKG), X.509 validation or a TSA client, public/qualified
  timestamps, conformance vectors or an independent implementation for any 0.5.0 artefact, an
  external audit, receipt/approval wire changes, or real pilots.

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
  it, and `tools/README.md` invites it. The 0.5.0 artefacts (Merkle/witness, approval quorum,
  RFC 3161 timestamp evidence, Evidence Pack) are reference-only: same-author unit tests and
  additive fixtures, no conformance vectors and no independent implementation; a non-`node:crypto`
  DER/CMS implementation (or an OpenSSL cross-check) would be a useful next step.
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
  before its seq and forks at its seq. 0.5.0 adds **Merkle roots with signed witness statements
  and witness quorums** (SPEC §23) plus **RFC 3161 timestamp evidence** (SPEC §25), so a chain head
  can be attested by independently pinned witnesses and a receipt digest can be bound to a TSA
  token. Still missing: a **gossip transport, public transparency log, publication/distribution
  channel, witness discovery/onboarding or cross-witness gossip**, so witness statements must be
  delivered by the host and a colluding quorum can fork; `verifyWitnessConsistency` needs a
  consistency proof the host computes from receipts it fetched. `auditAnchor` is still only a
  signed hash supplied by the issuer (the Evidence Pack verifier checks consistency with a guard
  chain the host supplies). A checkpoint or witness signer can sign a fork; they prevent quiet
  edits of a presented sequence only up to the signed seq. Status: primitives added; transport,
  gossip and public logging remain open design questions.
- **Trusted timestamps.** All times are issuer/approver assertions, except where a TSA token is
  used. 0.5.0 adds **RFC 3161 timestamp evidence** verified against a **pinned TSA key** (no X.509
  certificate-chain/validity/name/policy/CRL/OCSP validation, no public TSA contacted or
  interoperability demonstrated, no TSA client). `genTime` is the TSA's signed assertion; a TSA
  key holder can backdate it, and `now`/`maxAgeMs` only bound the assertion. Still missing: X.509
  validation, a real-TSA interop test, long-term timestamp renewal, and any binding of
  issuer/approver clock claims to external time. Status: pinned-key timestamp primitive added;
  PKI validation and TSA interop remain open.
- **Privacy-preserving fingerprints.** `paramsFingerprint` is a bare SHA-256: low-entropy
  parameters can be brute-forced, and there is no salted commitment that still lets a verifier
  check equality with approval/expected parameters. Redaction is the caller's job; display data
  is issuer-supplied and not bound to the fingerprint. Status: open research/design question.
  Possible direction: optional salted commitment with an explicit proof/reveal, in a v2 field or
  separate artefact, with its own vectors.
- **Approval display binding.** What the human actually saw is not captured; `display` is issuer
  data and not part of what the approver signs. Adding a hash of an approval-UI preview is an
  open question (and competes with privacy).
- **Multi-approver / threshold approvals.** One approval attestation per receipt in v1 (format
  unchanged). 0.5.0 adds an **m-of-n multi-signature approval quorum** as a separate
  `approvalQuorumVersion: 1` artefact (SPEC §24): one ordinary approval attestation per signer,
  all signatures in the artefact, threshold enforced at verification, with
  `verifyReceiptWithApprovalQuorum` linkage. Still missing: a **compact/single aggregated
  threshold signature** (FROST/BLS/MuSig or similar; none is implemented), DKG/key generation,
  signer privacy, role separation, multi-issuer co-signing/delegation chains, and conformance
  vectors or an independent implementation for quorums. Status: multi-signature certificate
  added; aggregated threshold schemes and receipt-embedded multi-approval remain open.
- **Chain completeness and forks.** A chain proves continuity from an anchor/trusted head; the
  issuer can omit a tail, present a prefix or fork with the same `chainId`. Detection needs a
  trusted head, external witnessing or independent receipts. 0.5.0 adds a **mechanism without
  transport**: checkpoints (0.4), Merkle roots with signed witness statements (pinned witness
  keys, quorum distinctness, equivocation detection, consistency proofs with a consistency-proof
  requirement). It does not add gossip, a public log, witness discovery or a trusted head feed,
  so the issuer can still withhold or fork unless the verifier has pinned witnesses/checkpoints
  and receives their statements through a trusted channel. Status: documented limitation;
  delivery/gossip remains open.

### Tooling, adoption and standardisation

- **Real pilots.** No production deployment, customer, auditor, insurer or regulator is using
  this. A pilot should publish its threat model, key custody, verification policy (freshness,
  replay, trusted heads) and results — including what failed. Status: none.
- **Verifier policy profiles.** Replay/freshness helpers exist, but there are no standard policy
  profiles (max ages, trusted-head distribution, replay-store durability, multi-tenant stores),
  and the built-in replay guard is process-local by default. Status: helpers only.
- **Reference CLI hardening.** `keygen` writes local PEM-free JWK files; it is not an HSM/keychain
  tool. The CLI's signing commands are the bulk-import `from-omni-task` adapter (0.3.0),
  `checkpoint create`, `rotation create` and `revocation create` (0.4.0), plus `witness sign` and
  `approval-quorum create` (0.5.0); general CLI commands for issuing arbitrary receipts/approvals
  are intentionally not included yet (issuance cases cover the library). They read private key
  files from disk and are not a hardened signing service. `timestamp request|evidence|verify` and
  `evidence verify` never sign and never use the network; there is no TSA client. A safe general
  issuing CLI with key-custody guidance is future work. Status: not yet.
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
   itself, and rotation, revocation and the 0.5.0 artefacts have no committed conformance vectors
   or independent implementation yet.)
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
