# Security policy

- **Reporting:** use GitHub **Security → Advisories → Report a vulnerability** on this repository
  (private). Do not post exploit details in a public issue. This is a volunteer preview with no
  bug bounty; reports are acknowledged as promptly as practical.
- **Scope:** this package defines a receipt/bundle format and helpers: canonical JSON, SHA-256,
  ECDSA P-256 (ES256) signatures over domain-separated digests, approval attestations, receipt /
  chain / bundle verification, signed chain checkpoints, signed key-rotation statements, signed
  revocation lists/status matching, RFC 6962-style Merkle roots with signed witness
  statements/quorums, m-of-n multi-signature approval quorums, RFC 3161 timestamp evidence
  (pinned TSA key), a unified Evidence Pack verifier, conformance vectors for receipts and
  checkpoints, additive fixtures, JSON Schemas, replay/freshness policy helpers, an independent
  Node/OpenSSL conformance verifier (tools/, receipt-v1 + checkpoint-v1 only), an Omni task-export
  bridge, and a local CLI. The library performs no network I/O and stores nothing. The CLI is the
  only Node-only entry point; it reads and writes only the local files you name (its `keygen`
  command writes key files under the chosen output directory).
  - A valid receipt proves that a **holder of the issuer private key** signed the receipt body
    and (when present) that a **holder of the approver private key** signed the embedded approval
    payload. It does **not** prove the action was safe, correct, complete, or actually executed as
    described; the issuer can sign a false claim.
  - It provides no identity, KYC, key discovery, transparency log or gossip transport, and no
    online revocation service. A timestamp can be anchored only to a **pinned TSA key** (0.5+);
    there is no X.509/PKI validation, no public TSA client and no transparency-backed time.
    Revocation exists only as a signed list you obtain yourself (0.4+); pinning the right public
    keys, revoker keys, witness keys and TSA keys is the verifier's / host's responsibility.
  - `keyId` values are labels carried inside signed data. They are not proof of key ownership;
    pin the public key and, if you need it, pass the expected key id.
  - A `paramsFingerprint` is an integrity checksum of JSON parameters, not a hiding commitment:
    low-entropy or guessable parameters can be recovered by brute force. No raw parameters are
    included by default, but callers must still avoid secrets in `display`, `resultSummary`,
    `errorCode`, `note` and other free-text fields.
  - `display` (summary / redactedParams) is signed by the issuer, but is **not** derived from
    `paramsFingerprint`. Approval binding is against `paramsFingerprint` only.
  - Receipt expiry, replay resistance, freshness, chain-head trust and anchoring are verifier
    policies; the package detects tampering and broken links, not whether a receipt is fresh, has
    been presented before, or whether a chain is the only one an issuer ever produced.
- **Chain checkpoints (0.3+):** a checkpoint is a signer's statement of a chain head at a seq. It
  is only as trustworthy as the pinned signer key and the channel that delivered the checkpoint;
  `signer.keyId` is a label. A trusted checkpoint detects truncation before its seq and forks at
  its seq, but there is no publication or distribution mechanism: a key holder can sign a
  checkpoint over a fork, and suppressing or substituting the checkpoint defeats the detection.
  Checkpoints are a separate artefact (`checkpointVersion: 1`). They are not covered by the
  receipt-v1 suite; since 0.4.0 they have their own committed checkpoint-v1 suite (both
  same-author implementation paths pass it). Passing the suite is not a security review. 0.5 adds
  signed witness statements/quorums (below) but still no gossip transport, public log or
  trusted timestamp authority.
- **Merkle roots and witness statements/quorums (0.5+):** a verified `witnessVersion: 1`
  statement proves only that the holder of the pinned witness key signed a chainId/treeSize/
  rootHash/timestamp claim. It does not prove the witness verified receipt signatures, that the
  receipts exist, or that the witness is honest, independent or online. Trust is the pinned
  witness key(s) only; `witness.keyId`/`id`/`name` are labels. There is **no gossip transport,
  public transparency log, publication channel or key discovery**: delivering statements is the
  host's job and a host should pass exactly the statements it intends to count. A quorum is only
  as strong as the pinned keys and their independence; distinctness is by pinned **key material**
  (fingerprint) plus keyId/witness.id labels, so the same key pinned under two keyIds is one
  signer and duplicate signers (same keyId, witness id or key material) are rejected. A
  colluding quorum or one compromised pinned key can produce a valid signature on a fork.
  Unknown option names are rejected (fail closed), so a typo'd option cannot silently disable an
  expectation or freshness bound. `findWitnessEquivocations` does not verify signatures (verify the listed
  statements with pinned keys first, or a forged statement can manufacture a false equivocation).
  `verifyWitnessConsistency` requires a Merkle consistency proof for a larger tree size and does
  not verify signatures. Inclusion verification alone does not bind treeSize; witness statements
  sign treeSize and rootHash together.
- **Approval quorums (0.5+):** an `approvalQuorumVersion: 1` quorum is an **m-of-n
  multi-signature certificate**: every approver's signature travels in `approvals[]`, the
  container itself is **not signed**, and the threshold is enforced at verification. It is **not**
  a compact or single aggregated threshold signature (not FROST/BLS/MuSig/DKG), gives no signer
  privacy, and is not "one signature on chain". A verifier must pin approver keys, check the
  expected action identity and enforce its own threshold; the quorum's declared threshold/payload
  are only as trustworthy as those checks. m-of-n is only as strong as key custody and
  independence; a colluding set of `threshold` keys can approve anything; collecting approvals is
  not consensus and approvals can be withheld. Duplicate approver ids, keyIds, approvalIds and
  **duplicate pinned key material** (the same JWK pinned under two keyIds = one signer) are
  rejected and never counted twice; labels are checked separately from key material.
  `createApprovalQuorum` refuses duplicate key material up front. Unknown option names are
  rejected (fail closed: `quorum-invalid-options`), so a typo'd `started`/`expected*` option
  cannot silently disable a check. `verifyReceiptWithApprovalQuorum` also requires any approval
  embedded in the receipt to be one of the quorum's approvals.
- **RFC 3161 timestamp evidence (0.5+):** verified against a **pinned TSA public key only** (P-256
  EC SHA-256 or RSA PKCS#1 v1.5 SHA-256). **No X.509 certificate-chain, validity, name/key-usage,
  policy or CRL/OCSP validation is performed**; embedded certificates are ignored and none are
  required. No public TSA was contacted by this package or its tests; the committed fixture was
  produced by the **test-only** local TSA in `tools/local-tsa.ts` with committed test-only keys,
  so it is not a trusted/qualified timestamp and demonstrates no production TSA interoperability.
  `genTime` is the TSA's signed assertion (a TSA key holder can backdate it), and `now`/`maxAgeMs`
  only bound the assertion; a future genTime is rejected. The evidence binds the receipt
  **digest** — verify the receipt separately. The DER/CMS parser is same-author and was not
  cross-checked with OpenSSL (not installed in the build environment); malformed DER is fuzzed
  only by the tests listed in `test/timestamp.test.ts`, not by a fuzzing harness. Malformed DER
  returns issues from the verify APIs instead of throwing. Unknown option names are rejected
  (`timestamp-invalid-options`) before any check, so a typo'd `maxAge`/`expectedHash` option
  cannot silently disable freshness or the imprint check; a malformed `evidence.receiptDigest`
  skips the imprint comparison instead of reporting a spurious mismatch.
- **Evidence Pack v1 (0.5+):** `verifyEvidencePack` checks consistency under pinned keys of an
  **unsigned** agent-supply attestation, an **unauthenticated** omni-guard audit chain and an
  issuer-signed receipt. It proves consistency, not honesty: a host controlling the guard and the
  issuer key can fabricate a consistent, fictional pack, the supply audit may be dishonest or
  wrong, and `auditAnchor` only shows the issuer committed to that guard root at signing time.
  No independent witness of the guard root is included or required. v1 behaviour is unchanged in
  0.6 (the v1 result gains `evidenceVersion: 1` and an `assurance` block with all new flags
  false); v2 options are rejected on v1 packs.
- **Evidence Pack v2 (0.6+):** `verifyEvidencePack` auto-detects `evidenceVersion: 2` and requires,
  beyond the v1 consistency checks: (a) an **Ed25519 signature** on the supply attestation
  (`supply.signature` over `'agent-supply-v1:attestation:' + attestationDigest`, verified with the
  pinned `supplyPublicKeyJwk`; the digest body excludes `attestationDigest` AND `signature`); (b) a
  signed **guard audit anchor** (`anchorVersion: 1`, ES256 over `omni-receipt-v1:guard-anchor:` +
  digest, pinned `guardPublicKeyJwk`, binding `guard.root` and `audit.length`, not future-dated);
  (c) **strict guard events** (every event must have only known members and `id === 'evt-' +
  seq` zero-padded to 6; the chain is verified with `strictIds` + `strictMembers`); (d) a
  **witness quorum** of ≥ `witnessThreshold` distinct pinned witness keys over the exact pack
  `evidenceId`/`supply.attestationDigest`/`guard.root`/`receiptDigest(receipt)` (every supplied
  statement must verify with a pinned key and agree; duplicates are rejected, not counted;
  statements may not be future-dated); and (e) if `timestamp` is present, a timestamp token
  verified with the pinned `tsaPublicKeyJwk` (no maxAge). Unknown options and unknown pack/guard/
  anchor/witness members fail closed; the result reports 13 checks and an `assurance` block.
  **What v2 does not fix:** it is still not proof of honesty. A host controlling the supply
  signing key can sign a fabricated attestation; a host controlling the guard and the anchor key
  can sign a fabricated chain root; a **colluding quorum** of the pinned witness keys, or
  compromised supply/guard/issuer keys, can endorse a fabricated pack. There is still no gossip
  transport, public transparency log, witness discovery, key distribution, revocation refresh or
  X.509/TSA trust; the pinned witness/supply/guard keys and their independence are the entire
  trust base, and the host chooses what to present. The fixture timestamp is from the test-only
  local TSA. See SPEC §31.6 and `vectors/evidence-v2/README.md`.
- **Guard audit anchors (0.6+):** a verified `anchorVersion: 1` anchor proves only that the holder
  of the pinned guard/host key signed `{ auditRoot, chainLength, issuedAt, signer }`. It does not
  prove the audit content is honest or that the events happened; `signer.keyId` is a label
  (expected via `expectedSignerKeyId` only). Freshness (`issuedAt <= now`, optional `maxAgeMs`) is
  the verifier's policy; unknown members and unknown option names are rejected.
- **Evidence witnesses (0.6+):** a verified `evidenceWitnessVersion: 1` statement proves only that
  the holder of the pinned witness key signed an Evidence Pack head
  (`evidenceId`/`supplyDigest`/`guardRoot`/`receiptDigest`) at `issuedAt`. `witness.keyId`/`id`/
  `name` are labels; distinctness is enforced by pinned key material, keyId and `witness.id`, but
  a quorum proves only that those keys signed — **not** that the witnesses are independent,
  honest, uncompromised or that they verified anything. There is no gossip transport, public log,
  witness discovery or key distribution; statements are separate from chain-witness statements
  (different kind, members and prefix).
- **Key rotation statements (0.4+):** a rotation statement is signed by the OLD key and endorses a
  NEW key. It proves the old-key holder endorsed the new key **only if the old key was
  uncompromised**; a stolen old key can sign a rotation to an attacker's key. It is **not**
  revocation of the old key, not proof the new key is uncompromised, and does not rewrite
  existing receipts. Trust requires pinning the old key (JWK or fingerprint); labels are not
  trust. `resolveRotatedKey` starts from a caller-pinned root and rejects branching, duplicates,
  cycles, gaps and not-yet-effective links, but a missing statement that nothing refers to cannot
  be detected unless an expected final key is supplied. There is no key registry, discovery,
  publication or timestamp authority, and no rotation conformance vectors or independent
  implementation in 0.4.0. Private keys are rejected in public-key positions.
- **Revocation lists / status (0.4+):** revocation only works if the verifier obtains a
  **current, authenticated** list over a trusted channel and pins the revoker public key.
  `issuer.keyId`/`issuer.name` are labels. There is no push, online OCSP-like lookup, gossip,
  transparency log, key discovery or freshness oracle; stale or suppressed lists are a real risk.
  Enforce `nextUpdateAt` and/or `maxAgeMs`/`requireFresh`. `verifyRevocationList` fails closed
  without a pinned revoker key. **`checkRevocation` does not verify signatures or freshness** —
  only pass lists you authenticated first; it is an entry matcher. Revocation is not retroactive
  proof of safety, non-revocation is not proof of safety or uncompromised keys, and `revokedAt`
  does not automatically invalidate earlier signatures. Digests/fingerprints are not hiding
  commitments. No revocation conformance vectors or independent implementation in 0.4.0. The CLI
  `check-revocation` only matches against lists that passed verification with the supplied
  `--revoker-key`(s) and freshness policy.
- **Independent Node/OpenSSL implementation (0.3+):** `tools/openssl-verifier.ts` is a second
  implementation path for conformance evidence, built on `node:crypto`. Since 0.4.0 it implements
  its own receipt-v1 **and checkpoint-v1** verification/issuance code. It is same-author work and
  is **not** an independent third-party implementation, clean-room implementation or audit. The
  CLI `verify*` commands and the library use the reference WebCrypto implementation; the
  independent path is selected only by `conformance --implementation openssl` (it does not
  implement rotation, revocation, Merkle/witness, approval-quorum, timestamp or Evidence Pack
  verification; those are reference-only in 0.5.0/0.6.0, with unit tests and additive fixtures).
- **Omni task-export bridge (0.3+):** `from-omni-task` / `src/omni-task.ts` is a non-normative
  adapter. **Omni did not sign the resulting receipts or approvals at action/approval time.** The
  bridge operator's issuer key signs the mapping of the exported record and the supplied approver
  key co-signs derived approval attestations at bridge run time; approvedAt/expiresAt/approver
  identity are derived (Omni stores no approval expiry or decision signature) and the bridge does
  not verify Omni's audit chain or the export's authenticity. Do not present the output as
  Omni-issued evidence. Private key files are read locally and never printed or embedded; the
  bundle carries only public keys.
- **Bundles (0.2+):** a bundle's embedded public keys are **self-declared**. Verifying a bundle
  against its own keys establishes internal consistency only. `verifyReceiptBundle` reports
  `trusted: false` unless the caller pins the signing keys (`trustedIssuerKeys` /
  `trustedApproverKeys`); a string pin is a key fingerprint, never an arbitrary label. Do not
  treat `ok: true` as trust. Bundles and public-key files must never contain private key
  material; the library rejects a private `d` in bundle keys and the CLI rejects private key
  files where public keys are expected (it will not echo their contents).
- **Replay / freshness helpers (0.2+):** `createReplayGuard` and `checkFreshness` are verifier
  policy helpers. They do not verify signatures, do not persist state by default, and do not make
  a receipt single-use across processes unless the host supplies a durable store/persist hook.
  Clocks are self-asserted. Apply them after `verifyReceipt` and treat store failures as
  fail-closed where your policy requires it.
- **Test-only keys and vectors:** the fixed keys under `vectors/receipt-v1/keys/`,
  `vectors/checkpoint-v1/keys/`, `vectors/proofs-v1/keys/`, `vectors/timestamp-v1/tsa-keys/`,
  `vectors/evidence-v1/keys/` and `vectors/evidence-v2/keys/` (P-256 issuer/approver/guard-anchor/
  witnesses/TSA, plus the agent-supply Ed25519 `test-supply-signing.*` key files) are public test
  keys whose private halves are committed on purpose. **Never use them in production and never
  accept or trust value signed or stamped by them** (including tokens from the test-only local
  TSA and signatures by the test-only supply/guard/witness keys). Passing the conformance vectors
  or the additive fixtures is a self-check, not a security certification or audit. The fixtures
  in `vectors/proofs-v1/`, `vectors/timestamp-v1/`, `vectors/evidence-v1/` and
  `vectors/evidence-v2/` are **not** conformance suites and are not cross-checked by the
  independent Node/OpenSSL path.
- **CLI:** `keygen` writes private JWK files to local disk (mode 0600 where supported) and prints
  only paths. The CLI's signing commands are the bulk-import `from-omni-task` adapter (0.3+),
  `checkpoint create`, `rotation create` and `revocation create` (0.4+), plus `witness sign` and
  `approval-quorum create` (0.5+); each reads private key files from disk, uses them locally and
  writes only the named public artefact (bundle/checkpoint/statement/list/witness/quorum). It is
  not a key-management or HSM tool. There are no general commands for issuing arbitrary
  receipts/approvals in this preview; general issuance uses the library with your own key
  storage. Private key files are rejected in public-key positions and private key material is
  never printed, embedded or echoed. Do not paste private keys into shell arguments or logs.
  `check-revocation` exits 1 when the subject is revoked or a supplied list fails
  verification/freshness; lists that fail are never used for matching. `timestamp request` /
  `evidence` / `verify` and `evidence verify` never sign and never use the network.
- **Preview (`0.6.x`):** this is an early, unaudited proposed primitive. Do not rely on it as the
  only control for destructive, regulated or high-value actions without independent review.
  See `SPEC.md`, `GOVERNANCE.md` and the limits section of `README.md`.
