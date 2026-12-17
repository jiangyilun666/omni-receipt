# Changelog

All notable changes to `omni-receipt` are recorded here. The format follows the spirit of
Keep a Changelog; versions are semver. **Format version 1 is frozen** (see `GOVERNANCE.md`).

## [0.6.0] — 2026-12-17

Preview milestone: "closing the Evidence Pack holes". **Wire compatibility: format version 1 and
all existing artefacts are unchanged from 0.5.0.** Receipts, approval attestations, chains,
bundles, checkpoints, rotation statements, revocation lists, chain-witness statements, approval
quorums, timestamp evidence and `evidenceVersion: 1` packs are unchanged; the committed
receipt-v1 (80 cases) and checkpoint-v1 (50 cases) suites and their fixtures are untouched;
`vectors/evidence-v1/` is untouched and still verifies through the unchanged v1 path. New,
separate artefacts: **Evidence Pack v2** (`evidenceVersion: 2`, auto-detected by
`verifyEvidencePack`), **guard audit anchors** (`anchorVersion: 1`) and **evidence witness
statements** (`evidenceWitnessVersion: 1`), plus v2-only strict guard-event options, three
schemas, a real fixture, CLI flags and docs. Still a proposed open primitive — not an adopted
standard, not audited, no third-party implementation, no production deployment claimed; all new
code is same-author work with reference-library unit tests and additive fixtures only (the
independent Node/OpenSSL path still covers receipt-v1 and checkpoint-v1 only). A verified v2 pack
is consistent under the pinned keys and the supply signature, guard anchor and witness quorum —
it still does **not** prove the supply audit or guard were honest.

### Added

- **Guard audit anchors** (`src/guard-anchor.ts`, `schema/guard-audit-anchor.schema.json`,
  SPEC §29): `anchorVersion: 1` statement `{ anchorVersion, auditRoot, chainLength, issuedAt,
  signer { keyId, id?, name? }, signature { alg: 'ES256', value } }` over
  `"omni-receipt-v1:guard-anchor:" + sha256Hex(canonicalJson(body without signature))`.
  `createGuardAuditAnchor` / `verifyGuardAuditAnchor` / `validateGuardAuditAnchor` /
  `guardAnchorDigest` / `guardAnchorSigningMessage`; pinned P-256 key, optional expected
  root/chainLength/signerKeyId, freshness (`issuedAt <= now`, `maxAgeMs`), strict member sets,
  unknown option names rejected, never throws for malformed input. A host controlling the guard
  and this key can still sign a fabricated chain; this is a separate artefact, not in the receipt.
- **Evidence witnesses** (`src/evidence-witness.ts`, `schema/evidence-witness.schema.json`,
  SPEC §30): `evidenceWitnessVersion: 1` statement `{ evidenceWitnessVersion, kind:
  'evidence-pack', evidenceId, supplyDigest, guardRoot, receiptDigest, issuedAt, witness { keyId,
  id?, name? }, signature { alg: 'ES256', value } }` over
  `"omni-receipt-v1:evidence-witness:" + digest`.
  `createEvidenceWitnessStatement` / `verifyEvidenceWitnessStatement` /
  `verifyEvidenceWitnessQuorum` / `validateEvidenceWitnessStatement` / `evidenceWitnessDigest` /
  `evidenceWitnessSigningMessage` / `isEvidenceWitnessKeyMap`. Quorum: every supplied statement
  must verify with a pinned key and agree on the exact four values; distinctness by pinned key
  material, `witness.keyId` and `witness.id` (same key under two keyIds / same witness.id = one);
  duplicates rejected, not counted; threshold ≥ 1; `witnessKeys` object or `Map`; unknown option
  names rejected. Separate from chain-witness statements (different kind, members, prefix, keys).
  No gossip transport, public log, witness discovery or key distribution; a colluding quorum of
  pinned keys can endorse a fabricated pack.
- **Strict guard events (v2-only)** (`src/guard-audit.ts`, SPEC §32.1):
  `verifyGuardAuditChain(events, { expectedRoot?, strictIds?, strictMembers? })`. `strictIds`
  requires `id === 'evt-' + seq padded to 6 digits` (`id-mismatch`); `strictMembers` rejects
  unknown event members (`invalid-event`); both default **off**, so the v1 pack path keeps its
  0.5.0 behaviour. `GUARD_AUDIT_EVENT_KEYS`, new `GUARD_AUDIT_ERROR_CODES`,
  `GuardAuditFailureReason` values `id-mismatch` and `invalid-event`. Hashes are
  omni-guard-0.3.0-compatible and unchanged.
- **Evidence Pack v2** (`src/evidence-chain.ts`, `schema/evidence-pack-v2.schema.json`,
  SPEC §31): `evidenceVersion: 2` pack `{ evidenceVersion, evidenceId, supply (+ required
  signature), guard { audit, root, anchor }, receipt, witnesses, timestamp? }`.
  `verifyEvidencePack` auto-detects v1/v2 (v1 path unchanged; v1 results gain `evidenceVersion: 1`
  and an `assurance` block with all new flags false; v2 options passed with a v1 pack are rejected
  as unknown options). `EVIDENCE_VERSION = 2`, `EVIDENCE_VERSIONS = [1, 2]`,
  `SUPPLY_ATTESTATION_SIGNATURE_ALG = 'Ed25519'`,
  `SUPPLY_ATTESTATION_SIGNATURE_PREFIX = 'agent-supply-v1:attestation:'`.
  - **Signed supply verification:** pinned Ed25519 `supplyPublicKeyJwk` (`{kty:'OKP',
    crv:'Ed25519', x}`, no `d`) verifies `supply.signature` over
    `agent-supply-v1:attestation:<attestationDigest>`; `attestationDigest` recomputes over the
    body **excluding `attestationDigest` and `signature`** (so signing does not change the digest,
    `supplyDigest` or `evidenceId`). The signature binds the claimed digest; the digest binds the
    body. Codes: `supply-key-missing`, `supply-key-invalid`, `supply-signature-missing`,
    `supply-signature-invalid`, `supply-key-id-mismatch`; fail closed when the runtime lacks
    WebCrypto Ed25519.
  - **Guard anchor check:** pinned P-256 `guardPublicKeyJwk` verifies `guard.anchor` binding
    `guard.root` + `audit.length` (no maxAge), with code mapping to
    `guard-anchor-{signature-invalid,root-mismatch,chain-length-mismatch,signer-key-id-mismatch,
    issued-in-future,invalid,missing}`.
  - **Strict guard chain:** `guardAudit` uses `strictIds` + `strictMembers`;
    `guardEvent` requires the match and the strict chain to pass; failures surface as
    `guard-chain-invalid` with `[<code>]` in the message. No `guard-event-invalid` code.
  - **Witness quorum:** pinned `witnessKeys` + `witnessThreshold`; expected values derived from
    the pack (`pack.evidenceId`, `supply.attestationDigest`, `guard.root`,
    `receiptDigest(pack.receipt)`); every supplied statement must verify and agree; failures are
    `evidence-witness-quorum-failed` with the underlying `[<code>]`.
  - **Timestamp:** optional `timestamp` verified with pinned `tsaPublicKeyJwk` via
    `verifyReceiptTimestamp` (no maxAge); missing key → `tsa-key-missing`; failures →
    `timestamp-invalid`; absent → `checks.timestamp = true`, `timestampPresent = false`.
  - **Result/checks:** 13 checks (`structure, supply, supplySignature, evidenceId, guardAudit,
    guardRoot, guardAnchor, guardEvent, receipt, receiptAnchor, witnessQuorum, timestamp,
    timestampPresent`); `ok` requires all except `timestampPresent` and no errors;
    `assurance { selfConsistent, supplySigned, guardAnchored, witnessed, timestamped, witnesses? }`.
  - **Options:** strict set adds `supplyPublicKeyJwk`, `guardPublicKeyJwk`, `witnessKeys`,
    `witnessThreshold`, `tsaPublicKeyJwk`, `expectedSupplyKeyId`, `expectedGuardKeyId`; unknown
    option names rejected (`invalid-options`). **21 new closed error codes** (total 49), listed
    in SPEC §31.4.
- **CLI** (`src/cli.ts`, SPEC §27): `evidence verify` gains `--supply-key <ed25519-jwk-file>`,
  `--guard-key <public-key.json>`, `--witness-key keyId=FILE` (repeatable; duplicate keyId or
  missing `=` is a usage error), `--witness-threshold N`, `--tsa-key <public-key.json>`,
  `--expected-supply-key-id`, `--expected-guard-key-id`; v1/v2 auto-detected; `--json` prints
  `evidenceVersion`, `checks`, `assurance`, `witnesses`, `errors`; human output shows version and
  assurance flags. Help updated.
- **Schemas (10 → 13):** `guard-audit-anchor.schema.json`, `evidence-witness.schema.json`,
  `evidence-pack-v2.schema.json` (strict; references receipt/guard-audit-anchor/evidence-witness/
  timestamp-evidence; guard event requires `id` matching `^evt-[0-9]{6}$`; supply requires
  `signature`). `evidence-pack.schema.json` is unchanged.
- **Real fixture** `vectors/evidence-v2/` (23 files, TEST-ONLY keys, README with provenance):
  generated by `tools/generate-evidence-v2-vector.ts` from real sibling outputs — agent-supply
  5.1.0 at `87e90ff` (`build_supply_attestation` + `sign_supply_attestation`, Ed25519), omni-guard
  0.3.0 at `b831882` (real `createGuard` approval flow `approval_requested` →
  `approval_approved` → `executed`/`success`), plus real `issueApprovalAttestation` /
  `issueReceipt`, `createGuardAuditAnchor`, 3 `createEvidenceWitnessStatement` (threshold 2 of 3)
  and a local-TSA RFC 3161 token + `createTimestampEvidence`. `manifest.json` records sibling
  commits, `verifyAt.now`, expected values and verification key files.
- **Tests (+21, total 233):** `test/guard-anchor.test.ts` (4), `test/evidence-witness.test.ts`
  (5), `test/evidence-v2.test.ts` (8 in-memory packs, including the contract's Ed25519 test vector
  B and the tamper matrix: supply signature unsigned/tampered/wrong key/keyId, guard anchor
  missing/tampered/wrong key/root/length/signer/future/unknown members, strict guard event
  unknown member/id mismatch/hash edit, witness threshold/duplicate/same-key-two-keyIds/unknown
  key/future, timestamp present/absent/tampered/wrong key, evidenceId/receipt tamper, unknown
  options, malformed packs never throw), `test/evidence-v2-fixture.test.ts` (4: real fixture,
  tamper matrix, CLI end-to-end success/failures, v1 fixture untouched); `test/evidence-chain.test.ts`
  v1 tests updated only for version-aware shape and the changed `EVIDENCE_VERSION` constant
  (25/25); `test/schema.test.ts` (13 schemas + new spot tests), `test/portability.test.ts`
  (new assets, 0.6.0), `test/cli.test.ts` version. Full `node --test`: **233/233**; conformance
  **80 + 50 = 130**, reference and independent Node/OpenSSL paths green.
- **Docs:** README (0.6.0 rows, Evidence Pack v2 section and limits, API/CLI tables, counts,
  link to the three-repo demo `https://github.com/jiangyilun666/omni-evidence-demo`), SPEC
  (§29–§32), ROADMAP, SECURITY, GOVERNANCE, `tools/README.md`, fixture READMEs.
- **Version:** package `0.6.0` (description/keywords updated). `evidenceVersion: 1` remains
  supported; wire format v1 and all existing versions unchanged.

## [0.5.0] — 2026-12-17

Preview milestone: "evidence & anchoring" for the Agent Action Receipts track. **Wire
compatibility: format version 1 is unchanged from 0.4.0, 0.3.0, 0.2.0 and 0.1.0.** Receipts,
approval attestations, chains, bundles, checkpoints, rotation statements and revocation lists are
unchanged; the committed receipt-v1 (80 cases) and checkpoint-v1 (50 cases) suites and their
fixtures are untouched. Every 0.5.0 addition is a **separate, optional artefact** (`witnessVersion:
1`, `approvalQuorumVersion: 1`, `timestampVersion: 1`, `evidenceVersion: 1`) plus CLI/export/doc
integration. Still a proposed open primitive — not an adopted standard, not audited, no third-party
implementation, no production deployment claimed; all new code is same-author work with
reference-library unit tests and additive fixtures only (the independent Node/OpenSSL path does
not cover the 0.5.0 artefacts).

### Added

- **Merkle roots and proofs** (`src/merkle.ts`): RFC 6962-style SHA-256 tree over receipt body
  digests in seq order (leaf `0x00 || digest`, node `0x01 || left || right`, split at the largest
  power of two < n, empty root SHA-256("")). Exports `merkleRoot`, `MERKLE_EMPTY_ROOT`,
  `merkleInclusionProof`, `verifyMerkleInclusion` (with optional expected root),
  `merkleConsistencyProof`, `verifyMerkleConsistency`, `receiptMerkleLeaves`,
  `chainMerkleRoot`, `merkleLeafBytes`, `merkleHexToBytes`. Proof creation throws on invalid
  input; verification returns `false` instead of throwing and handles the empty tree, equal sizes
  and tampering. Tests (`test/merkle.test.ts`, 7) compare against an **independent**
  `node:crypto` implementation of MTH/PATH/SUBPROOF for every tree size up to 33 (roots) and every
  leaf/size pair up to 20/18 (proofs), plus hard-coded known roots and tampering cases. Note:
  inclusion verification alone does not bind `treeSize`; witness statements sign `treeSize` and
  `rootHash` together.
- **Signed witness statements and witness quorums** (`src/witness.ts`): `witnessVersion: 1`
  statement `{ witnessVersion, chainId, treeSize, rootHash, issuedAt, witness: { keyId, id?, name? },
  signature }`, signed ES256 over `"omni-receipt-v1:witness:" + SHA-256(canonicalJson(body without
  signature))`. `createWitnessStatement` validates a contiguous receipt chain from seq 1
  (`chainId`, `seq` 1..n, `prevReceipt` links) and computes the root but does **not** verify receipt
  signatures. `verifyWitnessStatement` pins the witness key and checks optional expected
  keyId/chainId/treeSize/rootHash as well as freshness (`issuedAt <= now`, `maxAgeMs`;
  future-dated statements rejected). `verifyWitnessQuorum` requires `>= threshold` **distinct**
  pinned witnesses (dedupe by pinned key material, `keyId` and `witness.id`; duplicates are
  rejected, not counted twice) on one chainId/treeSize/rootHash, failing closed on unpinned keys,
  invalid statements or conflicting heads. `findWitnessEquivocations` reports the same `witness.keyId` signing different
  roots for the same chainId+treeSize (it does not verify signatures; verify first).
  `verifyWitnessConsistency` links older/newer statements, requiring a Merkle consistency proof
  for a larger tree size. `verifyWitnessStatement` and `verifyWitnessQuorum` reject unknown
  option names. Tests (`test/witness.test.ts`, 9) cover
  creation, rejection of
  non-contiguous chains, every tamper field, key pinning, quorum threshold/distinctness/head
  conflicts, equivocation and consistency. **No gossip transport, no public log, no key
  discovery; a quorum is only as strong as the pinned keys, and a colluding quorum can fork.**
- **m-of-n approval quorums** (`src/approval-quorum.ts`, `approvalQuorumVersion: 1`):
  `createApprovalQuorum` issues one ordinary ES256 `ApprovalAttestation` per signer (distinct
  approver id/keyId/approvalId and key material, `1 <= threshold <= signers.length`) sharing `actor`, `service`,
  `action`, `resource` and `paramsFingerprint`. `verifyApprovalQuorum` pins approver keys by
  keyId→JWK, checks every approval's signature/binding/window, expected action fields, distinct
  approvers/keys/approvalIds, `approvedAt <= now < expiresAt` and (with `startedAt`)
  `approvedAt <= startedAt < expiresAt`, requires both the quorum's declared threshold and the
  verifier's threshold, and refuses a quorum that declares less than the verifier requires.
  `verifyReceiptWithApprovalQuorum` verifies the receipt and the quorum separately, binds the
  quorum to the receipt's actor/action/params at `outcome.startedAt`, and requires an embedded
  approval (if any) to be one of the quorum's approvals. Tests
  (`test/approval-quorum.test.ts`, 9; distinctness by approver id/keyId/approvalId and pinned
  key material, unknown options rejected) + `schema/approval-quorum.schema.json` + CLI
  `approval-quorum create` / `verify`. **This is an m-of-n MULTI-SIGNATURE CERTIFICATE, not a
  compact or single aggregated threshold signature (not FROST/BLS/MuSig/DKG): every signature
  travels in `approvals[]`, the container is unsigned, and the threshold is enforced at
  verification time. Never describe it as "one signature on chain".**
- **RFC 3161 timestamp anchoring** (`src/timestamp.ts` + minimal DER helpers `src/der.ts`, no
  node:* imports): real DER `TimeStampReq` creation (`createTimestampRequest`,
  `createReceiptTimestampRequest`) and strict minimal DER/CMS SignedData parsing
  (`parseTimestampToken`, `verifyTimestampToken`) over WebCrypto with a pinned **P-256 EC
  (ecdsa-with-SHA256)** or **RSA PKCS#1 v1.5 SHA-256** TSA key. Checks ContentInfo
  `id-signedData`, `eContentType id-ct-TSTInfo`, SignedData version 3, one SignerInfo,
  TSTInfo version 1, messageImprint (SHA-256, 32 bytes), positive serialNumber, GeneralizedTime
  `genTime`, signedAttrs `messageDigest == SHA-256(eContent)` and `contentType == id-ct-TSTInfo`,
  and the signature over the DER `SET OF` signedAttrs (tag `0x31`) or over eContent when
  signedAttrs are absent (no-signedAttrs tokens are accepted but are not RFC 3161 conformant).
  Timestamp evidence `{ timestampVersion: 1, receiptDigest, token }` with
  `createTimestampEvidence` and `verifyReceiptTimestamp`: the token's message imprint must equal
  `timestampImprint(receiptDigest) = SHA-256(UTF-8(receiptDigest))`;
  `evidence.receiptDigest` must equal `receiptDigest(receipt)`; `genTime <= now` and, with
  `maxAgeMs`, `now - genTime <= maxAgeMs`. Unknown option names are rejected
  (`timestamp-invalid-options`) before any check; a malformed `evidence.receiptDigest` skips the
  imprint comparison instead of emitting a spurious `timestamp-imprint-mismatch`. Malformed DER
  never throws from verify APIs and is tested with truncations, trailing bytes, wrong
  OIDs/content types, tampered TSTInfo, signedAttrs, signature and wrong keys. A **TEST-ONLY local TSA** (`tools/local-tsa.ts`, P-256
  and RSA-2048 test keys; no certificate issued/included) generates the committed fixture in
  `vectors/timestamp-v1/` (10 files, test-only keys) via
  `tools/generate-timestamp-fixture.ts`; tests (`test/timestamp.test.ts`, 9) also cross-check the
  token signatures independently with `node:crypto`. **Trust is the pinned TSA key only: no X.509
  chain/validity/name/policy/CRL/OCSP validation, no public TSA was contacted, `genTime` is
  TSA-asserted, the fixture TSA is test-only, and the DER code was not cross-checked with OpenSSL.**
- **Unified Evidence Pack verifier** (`src/evidence-chain.ts`, `src/guard-audit.ts`,
  `evidenceVersion: 1`): `verifyEvidencePack` verifies the three-repo evidence chain
  (agent-supply's unsigned supply attestation, omni-guard's unauthenticated hash-chained audit
  log, omni-receipt's issuer-signed receipt anchored at the guard root) against pinned keys:
  supply digest/verdict, shared
  `evidenceId = sha256Hex(canonicalJson({ action, paramsFingerprint, supplyDigest }))`, guard
  audit chain/root (including the optional `evidenceId` event field), the matching
  executed/success guard event, the receipt and its approval link, and
  `receipt.auditAnchor === guard.root`. `computeEvidenceId`, `guardEventHash`,
  `verifyGuardAuditChain` are exported; `schema/evidence-pack.schema.json`;
  `test/evidence-chain.test.ts` (25); `vectors/evidence-v1/` (11 files; test-only keys, see its
  README for provenance and fixture status); CLI `evidence verify`. **A verified pack is
  consistency under the pinned keys and verifier rules, not proof that the supply audit or guard
  were honest.**
- **CLI:** `witness sign|verify|quorum`, `approval-quorum create|verify`, `timestamp
  request|evidence|verify` and `evidence verify` (SPEC §27); `--help` and per-command help
  updated. Private key files are read locally and never printed; public-key positions reject
  private material; no command uses the network. End-to-end CLI tests in
  `test/cli-anchoring.test.ts` (4).
- **Schemas:** `schema/witness-statement.schema.json`, `schema/approval-quorum.schema.json`
  (references `approval-attestation.schema.json`), `schema/timestamp-evidence.schema.json`,
  `schema/evidence-pack.schema.json`; schema count **6 → 10**.
- **Fixtures (additive, NOT conformance suites):** `vectors/proofs-v1/` (23 files: 4-receipt
  chain, fork, Merkle roots/proofs, three witness statements, prefix/fork statements, 2-of-3
  approval quorum, six test-only key pairs) generated by `tools/generate-proof-fixtures.ts`;
  `vectors/timestamp-v1/` (10 files) generated by `tools/generate-timestamp-fixture.ts`;
  `vectors/evidence-v1/` (11 files). Checked by `test/anchor-vectors.test.ts` (4) and the
  evidence tests; conformance totals stay **80 receipt-v1 + 50 checkpoint-v1 = 130 cases**.
- **Tests:** 144 → **211** (`node --test`, all pass on Node v24.21.0).
- **Review hardening (pre-publish):** `verifyWitnessStatement`, `verifyWitnessQuorum`,
  `verifyApprovalQuorum`, `verifyReceiptWithApprovalQuorum`, `verifyTimestampToken` and
  `verifyReceiptTimestamp` now reject unknown option keys (fail closed with their existing
  invalid-options error codes) instead of silently ignoring them; tests cover typo'd options.
  Witness-quorum and approval-quorum distinctness now also counts **pinned key material** (P-256
  key fingerprint), so the same key pinned under two keyIds counts once and is rejected as a
  duplicate; `createApprovalQuorum` refuses duplicate key material up front. `verifyReceiptTimestamp`
  no longer emits a spurious `timestamp-imprint-mismatch` when `evidence.receiptDigest` is malformed
  and no imprint is computable. README/SPEC/SECURITY wording updated; no wire-format change.

### Changed

- Package version `0.5.0`; description and keywords updated (`merkle`, `witness`, `timestamp`,
  `rfc3161`, `approval-quorum`, `multi-signature`, `evidence-pack`, ...). Zero runtime
  dependencies; still WebCrypto-only library modules (portability test enforces no `node:*`/Buffer
  in `src/`, with `src/cli.ts` the only Node-only entry point).
- `src/index.ts` re-exports the new modules (Merkle/witness, approval quorum, timestamp/base64,
  evidence pack, guard-audit); `src/cli.ts` imports them. `src/der.ts` is a new library module
  used by `src/timestamp.ts`; it is not re-exported from the package root.
- `test/portability.test.ts`, `test/schema.test.ts` (exact schema list) and `test/cli.test.ts`
  (version) updated for 0.5.0; the `test/schema.test.ts` list now includes all 10 schemas.
- Docs: README (0.5.0 milestone rows, four new sections, CLI/API tables, honest limits),
  SPEC (§23–§28 plus scope/status updates), ROADMAP, `tools/README.md`, new fixture READMEs.

### Known limitations / not done (see `ROADMAP.md`)

- **No gossip/public log/witness transport**: witness statements must be delivered by the host;
  a colluding quorum can fork; freshness of statements is verifier policy.
- **Approval quorum is multi-signature, not a threshold signature**: no FROST/BLS/MuSig/DKG, no
  signer privacy, no consensus; m-of-n is only as strong as key custody/independence.
- **Timestamps**: pinned TSA key only; no X.509 chain/CRL/name/policy validation; no public TSA
  contacted; fixture TSA is test-only; `genTime` is TSA-asserted; no OpenSSL cross-check; no
  interop evidence with real TSAs.
- **Evidence Pack**: supply attestation unsigned, guard chain unauthenticated; consistency, not
  truth; a host controlling guard + issuer key can fabricate a consistent pack. The committed
  fixture in `vectors/evidence-v1/` is generated from the real sibling builders
  (`tools/generate-evidence-vector.ts`); see its README for provenance and the commits used.
- **No independent implementation, conformance vectors or third-party audit for the 0.5.0
  artefacts**; the independent Node/OpenSSL path still covers receipt-v1 and checkpoint-v1 only.
- Still no general CLI for issuing arbitrary receipts/approvals, no proof that the DER parser is
  complete for all real-world TSA tokens, and no real pilots.

## [0.4.0] — 2026-12-16

Preview milestone: "lifecycle & anchoring conformance" for the Agent Action Receipts track.
**Wire compatibility: format version 1 is unchanged from 0.3.0, 0.2.0 and 0.1.0.** Receipts,
approval attestations, chains, bundles and checkpoint artefacts are unchanged; the committed
receipt-v1 conformance suite is still 80 cases (suite `1.0.0`, fixtures and expectations
untouched). Still a proposed open primitive — not an adopted standard, not audited, no third-party
implementation, no production deployment claimed. Same-author cross-crypto-stack evidence only
(the reference WebCrypto library + the independent Node/OpenSSL verifier in `tools/`).

### Added

- **Checkpoint-v1 conformance suite** (`vectors/checkpoint-v1/`, suite
  `omni-receipt-checkpoint-conformance` 1.0.0, format version 1, `checkpointVersion: 1`): 50 cases
  / 34 fixture files with fixed **test-only** keys (`test-checkpoint-key`,
  `test-checkpoint-other-key`; receipt-chain fixtures copied byte-for-byte from receipt-v1 and
  signed by `test-issuer-key`). Cases: valid verification with pinned signer + expected keyId +
  `maxAgeMs`; extra signed members; different signer label signed by the pinned key (label is not
  trust); missing pin (fail closed); wrong signer key; keyId mismatch; expired; not-yet-valid; bad
  `maxAgeMs`/`now`; tampering with every signed field, signature bytes, extra member, envelope alg
  and encoding; unsupported version; malformed signer/digest/issuedAt/seq/chainId; non-checkpoint
  input; issuance over full/partial chains and with another test key (deterministic canonical body
  digest + verification); chain-against-checkpoint happy path, extra receipts after
  `checkpoint.seq` allowed, truncation (`chain-behind-checkpoint`), fork on digest and on
  `headReceiptId`, chainId mismatch, checkpoint seq beyond chain, missing/wrong/expired signer
  policy, malformed checkpoint, tampered/gap/bad-prev/non-receipt entries, non-array and empty
  receipt inputs, wrong issuer key. Explicit expected `ok`/error-code sets/`trusted`/digests/
  receiptsChecked/checkpointSeq/first-error placement; `schemaExpectations` for every checkpoint
  and chain fixture. New `vectors/checkpoint-v1/README.md`; `tools/init-checkpoint-test-keys.ts`,
  `tools/generate-checkpoint-vectors.ts`.
- **Checkpoint conformance runner + combined suites:** browser-safe
  `runCheckpointConformanceVectors(vectors, options?)` (adapter:
  `canonicalJson`, `fingerprint`, `verifyChainCheckpoint`, `verifyChainAgainstCheckpoint`,
  `createChainCheckpoint?`), `referenceCheckpointConformanceImplementation`,
  `runAllConformanceSuites({ 'receipt-v1'?, 'checkpoint-v1'? }, { receiptImplementation?,
  checkpointImplementation? }?)` returning per-suite results + cumulative totals, and new
  `ConformanceSuiteResult`/`AllConformanceReport` types. `runConformanceVectors` (receipt-v1) is
  unchanged. CLI `conformance` gains `--suite receipt-v1|checkpoint-v1|all` (default `all`),
  per-suite human output and JSON `{ ok, suite: "all", total, passed, failed, cumulative, suites }`;
  single-suite JSON keeps the suite's own fields at the top level plus `cumulative`/`suites`;
  `--vectors DIR` still runs one directory (suite inferred from the manifest when `--suite` is
  omitted; cannot be combined with `--suite all`). `package.json` script
  `conformance:checkpoint`.
- **Independent Node/OpenSSL checkpoint implementation** (`tools/openssl-verifier.ts`): its own
  canonical JSON/SHA-256/ES256, `verifyChainCheckpoint`, `verifyChainAgainstCheckpoint` and
  `createChainCheckpoint`, exposed as `opensslCheckpointConformanceImplementation`. Both
  implementation paths pass **80 receipt-v1 + 50 checkpoint-v1 cases**; tests compare both
  directly case-by-case on every checkpoint/chain-checkpoint vector case as well as the
  receipt-v1 fixtures. Still same-author cross-crypto-stack evidence, not a third-party
  implementation or audit.
- **Signed key-rotation statements** (`rotationVersion: 1`): browser-safe `src/rotation.ts` +
  exports — `createKeyRotation({ oldKeyId, oldPrivateKeyJwk, newKeyId, newPublicKeyJwk, issuedAt?,
  notBefore?, reason?, now? })`, `verifyKeyRotation(statement, { expectedOldKeyJwk?,
  expectedOldKeyId?, expectedOldKeyFingerprint?, now? })`, `resolveRotatedKey({ rootPublicKeyJwk,
  rootKeyId?, statements, now?, expectedKeyId?, expectedKeyFingerprint?, expectedPublicKeyJwk? })`
  and alias `verifyKeyRotationChain`, `validateKeyRotation`, `rotationDigest`,
  `rotationSigningMessage`, `ROTATION_VERSION`, `ROTATION_SIGNATURE_PREFIX`
  (`omni-receipt-v1:rotation:`). The old key signs an endorsement of the new key; the verifier must
  pin the old key (JWK or fingerprint) or verification fails closed; chain walking requires old
  key material, verifies each signature with the current key, enforces keyId matches and rejects
  branching, duplicates, cycles, gaps, invalid statements and not-yet-effective links. Explicitly
  documented: rotation proves the old holder endorsed the new key only if the old key was
  uncompromised; it does NOT revoke the old key, protect against a stolen key, or rewrite existing
  receipts. New `schema/key-rotation.schema.json`, 11 unit tests, CLI `rotation create` /
  `verify-rotation` (`rotation verify` alias). **No conformance vectors and no independent
  implementation for rotation in 0.4.0.**
- **Signed revocation lists / status** (`revocationVersion: 1`): browser-safe
  `src/revocation.ts` + exports — `createRevocationList({ issuerKeyId, issuer?, privateKeyJwk,
  entries, issuedAt?, nextUpdateAt?, listId?, now? })`, `verifyRevocationList(list, {
  signerPublicKeyJwk?, now?, maxAgeMs?, requireFresh? })`, `checkRevocation(subject, lists)` /
  `isRevoked(subject, lists)`, `validateRevocationList`, `revocationListDigest`,
  `revocationSigningMessage`, `REVOCATION_VERSION`, `REVOCATION_SIGNATURE_PREFIX`
  (`omni-receipt-v1:revocation:`). Entries cover receipts, approvals and keys (optional digest /
  fingerprint); unique kind+id; pinned revoker key required (fail closed); freshness via
  `nextUpdateAt`, `maxAgeMs` and `requireFresh` (`revocation-list-expired`,
  `revocation-list-not-yet-valid`, `revocation-list-stale`). `checkRevocation` only matches
  entries and does NOT verify signatures/freshness — callers must authenticate lists with
  `verifyRevocationList` first (documented in code/README/SPEC/SECURITY). No
  `verifyReceiptWithRevocation` wrapper is provided (compose explicitly). New
  `schema/revocation-list.schema.json`, 11 unit tests, CLI `revocation create` /
  `verify-revocation` / `check-revocation` (`check-revocation` only matches against lists that
  authenticated with the pinned `--revoker-key`(s) and freshness policy; exit 0 = check ran and
  not revoked, 1 = revoked or a list failed). **No conformance vectors and no independent
  implementation for revocation in 0.4.0.**
- **CLI / anchoring integration:** `checkpoint create --receipts <receipts.json> --signer-key
  <private> [--signer-key-id ID] [--signer-name NAME] [--signer-id ID] [--chain-id ID]
  [--issued-at ISO] --out <checkpoint.json> [--json]`; `verify-checkpoint <checkpoint.json>
  --signer-key <public> [--now] [--max-age-ms] [--expected-signer-key-id] [--json]`;
  `--checkpoint <checkpoint.json> --checkpoint-key <public> [--checkpoint-key-id ID]
  [--checkpoint-max-age-ms N]` on `verify-chain` and `verify-bundle`, running
  `verifyChainAgainstCheckpoint` and reporting checkpoint checks/errors/trust. The checkpoint
  signer is a separate pin (not the receipt issuer key); `verify-chain --checkpoint` needs a full
  chain from seq 1 (rejects `--start`/`--prev`) and `--require-trusted` requires `--checkpoint`;
  `verify-bundle --checkpoint` requires exactly one pinned issuer key, at most one approver key, a
  full chain from seq 1 and a pinned checkpoint key, and combines `ok`/`trusted` as the
  conjunction of bundle + checkpoint results (details under `checkpoint`); `--require-trusted`
  then requires both. Exit codes remain 0/1/2. Signing commands never print or embed private key
  material; private keys are rejected in public-key positions. New end-to-end `spawnSync` tests
  (`test/cli-lifecycle.test.ts`).
- **Tests:** 102 → **144** (`node --test`): new `test/checkpoint-vectors.test.ts` (7),
  `test/rotation.test.ts` (11), `test/revocation.test.ts` (11), `test/cli-lifecycle.test.ts` (8),
  `test/openssl-verifier.test.ts` +2, plus 3 new schema tests; updated existing conformance/version/schema-list assertions for the new
  suite, schemas and package version. Existing 102 tests still pass (assertions that pinned the
  old package version, schema list and single-suite default were updated to the new documented
  behaviour; no receipt/approval/chain/bundle/checkpoint expectation changed).

### Changed

- Package version `0.4.0`; description/keywords updated. `src/index.ts` additionally exports the
  rotation, revocation and new conformance APIs; still browser-safe and does not export the CLI.
- README (0.4 milestone table, rotation/revocation sections, conformance/verifier updates, API
  tables, CLI table, honest limits, development), SPEC (v0.4 header/status/scope, §12.1/§12.2/
  §12.3, §16.6, new §19–§22; receipt/approval/chain/bundle/checkpoint semantics unchanged),
  GOVERNANCE (0.4 status, versioning rows for rotation/revocation/checkpoint suite, additive
  features, conformance levels/claim rules for checkpoint-v1, self-certification), CONTRIBUTING,
  ROADMAP (Done in 0.4.0 + honest backlog), SECURITY, CHANGELOG, `vectors/checkpoint-v1/README.md`,
  `vectors/receipt-v1/README.md` (cross-reference only), `tools/README.md`.
- Schema count: 4 → 6 (adds `key-rotation.schema.json`, `revocation-list.schema.json`; existing
  four schemas unchanged). Vector counts: 80 receipt-v1 (unchanged) + 50 checkpoint-v1 (new).

### Fixed

- No wire-format or pre-existing verification/issuance behaviour was changed; no bug fixes to
  receipt/approval/chain/bundle/checkpoint semantics were needed in this release.
- Issues found and fixed while authoring the new material (never released): the rotation verifier's
  `trusted` flag was not set after a successful old-key pin (fixed to require both no errors and a
  pinned old key); vector expectations for the `maxAgeMs` boundary (age equal to `maxAgeMs` is
  fresh; expiry starts one millisecond later) and for malformed non-checkpoint inputs (multiple
  structural codes) were corrected against SPEC §16; a CLI test used the wrong flag name
  (`--checkpoint-key-id`) and a duplicate `--now` (fixed).

### Known limitations / not done (see `ROADMAP.md`)

- No independent third-party implementation (both implementation paths share an author and cover
  receipt-v1 + checkpoint-v1 only), no external audit, no transparency log/witness/publication
  channel/trusted timestamp, no online status/OCSP-like lookup or key discovery, no
  rotation/revocation conformance vectors or independent rotation/revocation implementation, no
  general receipt/approval issuing CLI commands, no multi-approver/threshold approvals, no
  privacy-preserving fingerprints, no real pilots. Rotation/revocation have unit tests + structural
  schemas only; stale/suppressed revocation lists and stolen old keys remain real risks. Checkpoint
  distribution and signer-key pinning remain the verifier's responsibility.

## [0.3.0] — 2026-12-16

Preview milestone: the "evidence" release for the Agent Action Receipts track. **Wire compatibility:
format version 1 is unchanged from 0.2.0 and 0.1.0.** Receipts and approval attestations are
unchanged; the committed receipt-v1 conformance suite is still 80 cases (suite `1.0.0`, fixtures
and expectations untouched). Still a proposed open primitive — not an adopted standard, not
audited, no third-party implementation, no production deployment claimed.

### Added

- **Independent Node/OpenSSL conformance implementation** (`tools/openssl-verifier.ts`, Node-only):
  implements the same `ConformanceImplementation` adapter contract as the reference library with
  its **own** canonical JSON, SHA-256 (`node:crypto` `createHash`), ES256 verify/sign
  (`createPublicKey`/`verify`/`sign`, IEEE-P1363) and receipt/approval/chain/bundle/issuance logic;
  it imports only types from `src/` (erased at runtime; no reference verifier code is called). CLI option
  `omni-receipt conformance --implementation reference|openssl` (default `reference`; unknown names
  are exit 2); npm script `conformance:openssl`. New `test/openssl-verifier.test.ts` runs **all 80
  vectors through both implementations**, asserts the same case-by-case outcomes/levels, compares
  the two directly on every receipt/approval/chain/bundle fixture (ok flag, error-code set, digest,
  checked count, first-error placement, trust verdict), and checks the openssl adapter is a
  separate code path. New `tools/README.md` documents both paths and the claim rules.
  **Honest framing:** this is same-author cross-crypto-stack evidence, **not** a third-party
  implementation, clean-room implementation, audit or security review. External implementers are
  invited to run the suite through the adapter contract.
- **Signed chain checkpoints (anchoring)**: browser-safe `src/checkpoint.ts` + exports from
  `src/index.ts` — `createChainCheckpoint()`, `verifyChainCheckpoint()`,
  `verifyChainAgainstCheckpoint()`, `validateChainCheckpoint()`, `checkpointDigest()`,
  `checkpointSigningMessage()`, `CHECKPOINT_VERSION`, `CHECKPOINT_SIGNATURE_PREFIX`. Checkpoint
  (`checkpointVersion: 1`): `chainId`, `seq`, `headDigest`, optional `headReceiptId`, `issuedAt`,
  `signer { keyId, id?, name? }`, ES256 `signature` over
  `omni-receipt-v1:checkpoint:<SHA-256(canonical checkpoint body)>`. Pinned signer key is required
  (fail closed; no "self-consistent but untrusted" mode). `verifyChainAgainstCheckpoint` accepts
  extra receipts after `checkpoint.seq`, and reports `checkpoint-chain-mismatch`,
  `chain-behind-checkpoint` and `checkpoint-fork`; `maxAgeMs` is optional verifier freshness
  policy (`checkpoint-not-yet-valid` / `checkpoint-expired`). Checkpoints are a separate artefact:
  not embedded in receipts and **not** in the 80-case receipt-v1 suite. Documented threat model:
  a *trusted* checkpoint (pinned signer key, trusted delivery channel) detects truncation before
  `seq` and forks at `seq`; no transparency log, witness, trusted timestamp or key distribution
  is implied. New `schema/chain-checkpoint.schema.json` (draft 2020-12) + structural schema test.
  New `test/checkpoint.test.ts` (10 tests).
- **Omni task-export bridge** (non-normative adapter): browser-safe `src/omni-task.ts` + exports —
  `validateOmniTaskExport()`, `receiptsFromOmniTaskExport()`, `bundleFromOmniTaskExport()`,
  `OMNI_TASK_SCHEMA`, `OMNI_BRIDGE_APPROVAL_TTL_MS`; CLI
  `omni-receipt from-omni-task <export.json> --issuer-key <private.jwk.json> [--issuer-key-id ID]
  [--issuer-name NAME] [--approver-key <private.jwk.json>] [--approver-key-id ID]
  [--approver-name NAME] [--approver-id ID] --out <bundle.json> [--now <iso-time>] [--json]`.
  Maps each settled Omni step (`done`/`failed`/`skipped`) to one chained format-v1 receipt
  (skipping `pending`/`running`/`awaitingApproval` and unknown statuses), derives resource, risk,
  reversibility, decision, actor, timestamps and `chainId = omni-task:<taskId>`; tolerates missing
  `approvals`/`audit` and unknown fields; malformed exports return structured errors. When a
  matching approved `Approval` exists and an approver key is supplied, the bridge **co-signs** an
  approval attestation from the exported record (derived `approvedAt`, `expiresAt = max(approvedAt
  + 1h, startedAt + 1h)` since Omni stores no expiry; signed `note` and bundle `note` state the
  caveat). **Omni did not sign at action/approval time and the bridge is not an Omni-issued
  receipt**; the adapter does not verify Omni's audit chain. New `test/omni-task.test.ts`
  (11 tests, including CLI end-to-end with spawnSync and assertions that private key bytes never
  appear in output or bundle). README "Using Omni task exports" + SPEC §17.
- **Tests:** 76 → **102** (`node --test`): 10 checkpoint, 4 openssl-verifier, 11 omni-task, 1
  additional schema test; existing tests updated only for the package version and schema list.

### Changed

- Package version `0.3.0`; description/keywords updated. `src/cli.ts` gains the `from-omni-task`
  command and the `conformance --implementation` option; human conformance output now prints the
  implementation name (JSON report shape unchanged).
- README, SPEC (new §16–§18; §12 updated), GOVERNANCE (two same-author implementation paths,
  checkpoint versioning, conformance/caveat language), ROADMAP, SECURITY and `tools/README.md`
  updated to cover the new artefacts and their limits. Schema count: 3 → 4 (adds
  `chain-checkpoint.schema.json`; receipt/approval/bundle schemas unchanged).
- `README` test-count claims and CLI/API tables; `vectors/receipt-v1` unchanged (still 80 cases).

### Fixed

- No wire-format or existing verification/issuance behaviour was changed; no bug fixes to
  receipt/approval/chain/bundle semantics were needed in this release.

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
