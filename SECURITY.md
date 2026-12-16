# Security policy

- **Reporting:** use GitHub **Security → Advisories → Report a vulnerability** on this repository
  (private). Do not post exploit details in a public issue.
- **Scope:** this package defines a receipt format and helpers: canonical JSON, SHA-256, ECDSA
  P-256 (ES256) signatures over a domain-separated digest, approval attestations, and receipt /
  chain verification. It performs no network or file I/O and stores nothing.
  - A valid receipt proves that a **holder of the issuer private key** signed the receipt body and
    (when present) that a **holder of the approver private key** signed the embedded approval
    payload. It does **not** prove the action was safe, correct, complete, or actually executed as
    described; the issuer can sign a false claim.
  - It provides no identity, KYC, key discovery, revocation, transparency log or trusted
    timestamping. Pinning the right public keys is the verifier's / host's responsibility.
  - `keyId` values are labels carried inside signed data. They are not proof of key ownership;
    pin the public key and, if you need it, pass the expected key id.
  - A `paramsFingerprint` is an integrity checksum of JSON parameters, not a hiding commitment:
    low-entropy or guessable parameters can be recovered by brute force. No raw parameters are
    included by default, but callers must still avoid secrets in `display`, `resultSummary`,
    `errorCode`, `note` and other free-text fields.
  - `display` (summary / redactedParams) is signed by the issuer, but is **not** derived from
    `paramsFingerprint`. Approval binding is against `paramsFingerprint` only.
  - Receipt expiry, replay resistance, chain-head trust and anchoring are verifier policies; the
    package detects tampering and broken links, not whether a receipt is fresh or a chain is the
    only one an issuer ever produced.
- **Preview (`0.1.x`):** this is an early, unaudited proposed primitive. Do not rely on it as the
  only control for destructive, regulated or high-value actions without independent review.
  See `SPEC.md` and the limits section of `README.md`.
