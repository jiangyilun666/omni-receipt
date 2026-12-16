# Security policy

- **Reporting:** use GitHub **Security → Advisories → Report a vulnerability** on this repository
  (private). Do not post exploit details in a public issue. This is a volunteer preview with no
  bug bounty; reports are acknowledged as promptly as practical.
- **Scope:** this package defines a receipt/bundle format and helpers: canonical JSON, SHA-256,
  ECDSA P-256 (ES256) signatures over domain-separated digests, approval attestations, receipt /
  chain / bundle verification, signed chain checkpoints, signed key-rotation statements, signed
  revocation lists/status matching, conformance vectors for receipts and checkpoints, JSON
  Schemas, replay/freshness policy helpers, an independent Node/OpenSSL conformance verifier
  (tools/, receipt-v1 + checkpoint-v1 only), an Omni task-export bridge, and a local CLI. The
  library performs no network I/O and stores nothing. The CLI is the only Node-only entry point;
  it reads and writes only the local files you name (its `keygen` command writes key files under
  the chosen output directory).
  - A valid receipt proves that a **holder of the issuer private key** signed the receipt body
    and (when present) that a **holder of the approver private key** signed the embedded approval
    payload. It does **not** prove the action was safe, correct, complete, or actually executed as
    described; the issuer can sign a false claim.
  - It provides no identity, KYC, key discovery, transparency log or trusted timestamping, and no
    online revocation service. Revocation exists only as a signed list you obtain yourself
    (0.4+); pinning the right public keys and revoker keys is the verifier's / host's
    responsibility.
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
  its seq, but there is no transparency log, witness, trusted timestamp, publication or
  distribution mechanism: a key holder can sign a checkpoint over a fork, and suppressing or
  substituting the checkpoint defeats the detection. Checkpoints are a separate artefact
  (`checkpointVersion: 1`). They are not covered by the receipt-v1 suite; since 0.4.0 they have
  their own committed checkpoint-v1 suite (both same-author implementation paths pass it). Passing
  the suite is not a security review.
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
  implement rotation or revocation verification).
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
- **Test-only keys and vectors:** the fixed keys under `vectors/receipt-v1/keys/` and
  `vectors/checkpoint-v1/keys/` are public test keys whose private halves are committed on
  purpose. **Never use them in production and never accept or trust value signed by them.**
  Passing the conformance vectors is a self-check, not a security certification or audit.
- **CLI:** `keygen` writes private JWK files to local disk (mode 0600 where supported) and prints
  only paths. The CLI's signing commands are the bulk-import `from-omni-task` adapter (0.3+),
  `checkpoint create`, `rotation create` and `revocation create` (0.4+); each reads private key
  files from disk, uses them locally and writes only the named public artefact (bundle/checkpoint/
  statement/list). It is not a key-management or HSM tool. There are no general commands for
  issuing arbitrary receipts/approvals in this preview; general issuance uses the library with
  your own key storage. Private key files are rejected in public-key positions and private key
  material is never printed, embedded or echoed. Do not paste private keys into shell arguments
  or logs. `check-revocation` exits 1 when the subject is revoked or a supplied list fails
  verification/freshness; lists that fail are never used for matching.
- **Preview (`0.4.x`):** this is an early, unaudited proposed primitive. Do not rely on it as the
  only control for destructive, regulated or high-value actions without independent review.
  See `SPEC.md`, `GOVERNANCE.md` and the limits section of `README.md`.
