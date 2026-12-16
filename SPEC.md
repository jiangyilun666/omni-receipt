# omni-receipt — specification (v0.4, format version 1)

Status: **proposed open format, package version 0.4, format version 1**. This document is
normative for `omni-receipt` 0.4.x; the test suite and the committed conformance vectors check the
behaviour described here. It is not an IETF/ISO/W3C standard, has not been through independent
security review, and no adoption is claimed. The key words MUST, MUST NOT, SHOULD and MAY are used
in the usual requirements sense.

Format version 1 (the receipt wire format and approval attestation) is **unchanged from 0.1.0**.
The 0.2 additions are separate or additive: proof bundles (a new container, `bundleVersion: 1`),
verifier-policy replay/freshness helpers, conformance vectors, structural JSON Schemas, a
reference CLI and governance docs. The 0.3 additions are also separate or additive: an
independent Node/OpenSSL conformance implementation in `tools/` (same-author cross-crypto-stack
evidence, not a third-party audit), signed chain checkpoints (a separate `checkpointVersion: 1`
artefact), a checkpoint schema, and a non-normative Omni task-export bridge. The 0.4 additions are
separate artefacts and conformance/tooling: a checkpoint-v1 conformance suite (both
implementations pass it), signed key-rotation statements (`rotationVersion: 1`), signed
revocation lists (`revocationVersion: 1`), their schemas, and CLI/anchoring integration. See §15
(0.2), §18 (0.3) and §22 (0.4) for the change lists.

## 1. Scope and status

This specification defines:

1. **Agent Action Receipts**: a JSON envelope with one issuer-signed receipt body.
2. **Approval attestations**: an optional, separately signed payload that the issuer embeds in
   the receipt, binding an approver to the exact action and parameters fingerprint.
3. **Receipt chains**: optional `chainId` / `seq` / `prevReceipt` links that let receipts form
   an append-only hash-linked ledger.
4. **Verification**: the offline algorithm and the closed error vocabulary.
5. **Portable proof bundles** (§10): a separate JSON container carrying receipts plus embedded
   public keys, with explicit trust semantics. Bundles do not change the receipt format.
6. **Replay and freshness helpers** (§11): verifier-policy building blocks that are explicitly
   *not* properties of the signature.
7. **Conformance vectors, schemas and the reference CLI** (§12): the machine-checkable
   artefacts and reference tooling that accompany the format.
8. **Signed chain checkpoints** (§16): a separate signed statement of a chain's head at a seq
   (`checkpointVersion: 1`). Optional and not embedded in receipts.
9. **An independent Node/OpenSSL verifier** (`tools/openssl-verifier.ts`, §12.1): a second
   implementation path for the 80-case receipt-v1 suite and the 50-case checkpoint-v1 suite, with
   its own canonical JSON/SHA-256/ECDSA code. Same-author evidence, not a third-party
   implementation or audit.
10. **Omni task-export bridge** (§17): a non-normative adapter from an `omni.task.v1` export to
    receipts/bundles. It is not part of format v1.
11. **Signed key-rotation statements** (§19): a separate `rotationVersion: 1` artefact in which
    the old key endorses a new key. Optional; does not revoke the old key or rewrite receipts.
12. **Signed revocation lists / status** (§20): a separate `revocationVersion: 1` artefact listing
    revoked receipt/approval ids and keys. Optional; not an online status service.
13. **Lifecycle and anchoring CLI integration** (§21): checkpoint/rotation/revocation commands and
    `--checkpoint` support on `verify-chain` / `verify-bundle`.

Version 1 fixes the algorithms to SHA-256 and ECDSA P-256 with SHA-256 (JWA `ES256`). There is
no algorithm negotiation or agility in v1; a verifier that sees another `alg`, another body
`version` or a non-P-256 key MUST reject. Changing any of these rules requires a new format
version and a new signing prefix (`GOVERNANCE.md`).

Out of scope (§13): policy decisions, identity/KYC, key discovery, transparency logs, trusted
timestamping, storage, transport, encryption, sandboxing, and any network interaction. Revocation
status and rotation exist only as the separate signed artefacts of §19/§20 — not as an online
protocol, registry or automated lifecycle.

## 2. Conventions

- **JSON data** means: `null`, booleans, finite numbers, strings, arrays of JSON data, and plain
  objects (prototype `Object.prototype` or `null`) whose enumerable own string-keyed properties
  hold JSON data. `undefined`, `NaN`, `Infinity`, `bigint`, functions, symbols, non-plain objects
  and cyclic structures are **not** JSON data.
- **SHA-256 hex** is the lowercase 64-character hex encoding of SHA-256.
- **Base64url** is RFC 4648 §5 unpadded (`A-Z a-z 0-9 - _`). Decoders MUST reject padding, other
  characters, impossible lengths and non-zero trailing bits; there is exactly one encoding.
- **Timestamps** are strings matching the output of ECMAScript `Date.prototype.toISOString()`:
  `YYYY-MM-DDTHH:mm:ss.sssZ` (UTC, exactly three fractional digits, trailing `Z`). Verifiers MUST
  reject anything else, including other offsets, missing milliseconds and invalid calendar dates.
  Issuing helpers accept `Date`, epoch-millisecond numbers and strings that `Date` can parse, and
  normalize to this form.
- **Ids** (`id`, `approvalId`, `chainId`, key ids) are non-empty strings. Generators SHOULD use a
  UUIDv4 for receipt/approval ids; verifiers MUST NOT require UUID syntax.
- **Members not defined here** MAY be present. Inside `body` or an approval `payload` they are
  covered by the signature and canonical digest; v1 verifiers MUST ignore their meaning and
  MUST NOT reject solely because of them. Extra members on the envelope or `signature` are not
  signed and MUST NOT be relied on. Objects MUST NOT contain duplicate members; behaviour on
  JSON text with duplicates is implementation-defined and not interoperable.

### 2.1 Canonical JSON

`canonicalJson(value)` over JSON data is the UTF-8 string produced by:

1. `null` → `null`; booleans → `true` / `false`;
2. numbers → ECMAScript `JSON.stringify(number)` (`-0` → `0`, finite JSON numbers);
3. strings → ECMAScript `JSON.stringify(string)` (control characters, quote and backslash
   escaped; other Unicode written literally; lone surrogates escaped);
4. arrays → `[` + canonical elements joined by `,` + `]`, order preserved, no whitespace;
5. plain objects → `{` + members joined by `,` + `}`, each as `JSON.stringify(key) + ':' +
   canonicalJson(value)`, with keys sorted ascending by **UTF-16 code unit** (JavaScript
   `Array.prototype.sort()` on the key strings). No whitespace.

Keys are **not** Unicode-normalized and values are **not** normalized or case-folded. Input that is
not JSON data MUST be rejected (this package throws `TypeError`).

For JSON data this matches Omni's `canonicalJson` / `fingerprint` (and the copies in
omni-connector-contract and omni-trust), so `fingerprint(params)` equals an Omni approval snapshot
fingerprint. The reference implementation deliberately diverges for non-JSON input: it fails
closed instead of coercing `undefined`/`NaN` to `null` or omitting properties. Key sorting,
whitespace and number/string rules align with RFC 8785 (JCS) for ordinary JSON data, but this
document does not claim full JCS conformance (input validity and lone-surrogate handling are not
specified further here). The committed `canonical` vectors in `vectors/receipt-v1/` pin concrete
examples, including `-0`, `1e21`, `1e-7`, lone surrogates and UTF-16 key order.

### 2.2 Fingerprints, digests and signed messages

| Name | Definition |
| --- | --- |
| `paramsFingerprint(params)` | `SHA-256(canonicalJson(params))` as hex |
| `approvalDigest(payload)` | `SHA-256(canonicalJson(payload))` as hex |
| `receiptDigest(body)` | `SHA-256(canonicalJson(body))` as hex |
| `approvalSigningMessage(payload)` | UTF-8 of `"omni-receipt-v1:approval:" + approvalDigest(payload)` |
| `receiptSigningMessage(digest)` | UTF-8 of `"omni-receipt-v1:receipt:" + digest` |

`body` is the receipt's complete signed object, including any embedded approval, chain link,
audit anchor and display data. `payload` is the approval's complete signed object. The digest
always covers the whole body (including extra members, §2): a verifier MUST NOT probe the value
for envelope-shaped members and hash a nested object instead. A body may legally contain extra
object members named `body` and `signature`; they are ordinary signed members. The reference
implementation hashes the complete body directly with `receiptBodyDigest(body)` (an alias of
`fingerprint(body)`) in issuance, verification and chain linking. The convenience helper
`receiptDigest(receiptOrBody)` accepts a receipt or a body and detects the receipt form by object
`body` and `signature` members; that heuristic is ambiguous for such a body, so callers holding a
body should use `receiptBodyDigest`. This is pinned by the
`receipt-extra-envelope-like-members` vector.

## 3. Keys and signatures

- **Keys** are ECDSA keys on NIST P-256, carried as JWK (`kty: "EC"`, `crv: "P-256"`, `x`, `y`;
  private key adds `d`). Extra JWK members are ignored for key material. A private key MUST NOT
  appear in a receipt, approval attestation, chain, bundle or verification result.
- **Signature envelope** is `{ "alg": "ES256", "value": "<base64url>" }`. `alg` MUST be `"ES256"`.
  `value` MUST decode to exactly 64 bytes.
- **Signature bytes** are the IEEE-P1363 concatenation `r || s`, 32-byte big-endian each, not
  ASN.1 DER. This is the format returned by WebCrypto
  `subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, message)` and accepted by `subtle.verify`.
- **Signing**: ES256 over the UTF-8 bytes of the signing message from §2.2. (ECDSA hashes that
  message with SHA-256, so the hex digest is hashed a second time; this is intentional and
  matches the JWS-style "sign the digest string" construction.) Verification uses the same
  message, the pinned public key and `subtle.verify`.
- **Randomization**: ECDSA signatures use a fresh nonce; two signatures over the same message are
  expected to differ. Verifiers MUST NOT compare signature bytes for equality.
- **Domain separation**: the `approval:` and `receipt:` prefixes bind a signature to its role. A
  signature made for an approval payload MUST NOT verify as a receipt signature or vice versa.
- **Key ids**: `issuer.keyId` and `approver.keyId` are labels carried inside signed data. A
  verifier MUST derive trust from the pinned public key it was given, NOT from a key id. A
  verifier MAY additionally require the expected label (`expectedIssuerKeyId` /
  `expectedApproverKeyId`). The helper `keyIdFromPublicKeyJwk` derives a default label:
  `SHA-256(canonicalJson({ crv: "P-256", kty: "EC", x, y }))`. §10 defines when a string pin is a
  trust anchor (only when it is this fingerprint).

The reference implementation uses WebCrypto (`globalThis.crypto.subtle`) for keys and signatures
and a synchronous, dependency-free SHA-256/canonical JSON for hashing. It imports no `node:crypto`
and needs no Buffer.

## 4. Approval attestation

```json
{ "payload": { ...ApprovalPayload... }, "signature": { "alg": "ES256", "value": "..." } }
```

### 4.1 Payload fields

| Field | Type | Required | Rule |
| --- | --- | --- | --- |
| `version` | number | yes | MUST be `1` |
| `approvalId` | string | yes | non-empty; unique per approval is RECOMMENDED (UUIDv4 by default) |
| `approver` | object | yes | `{ id: non-empty string, keyId: non-empty string, name?: string }` |
| `actor` | string | yes | the receipt actor's `id` |
| `service` | string | yes | the receipt `action.service` |
| `action` | string | yes | the receipt `action.action` |
| `resource` | string | yes | the receipt `action.resource` |
| `paramsFingerprint` | string | yes | 64 lowercase hex; MUST equal the receipt's `action.paramsFingerprint` |
| `approvedAt` | timestamp | yes | when the approver signed/approved |
| `expiresAt` | timestamp | yes | MUST be after `approvedAt` |
| `note` | string | no | informational; signed; MUST NOT contain secrets |

### 4.2 Binding and validity

An approval is **bound** to a receipt when `actor`, `service`, `action`, `resource` and
`paramsFingerprint` in the payload equal the receipt's `actor.id`, `action.service`,
`action.action`, `action.resource` and `action.paramsFingerprint` respectively. The
`approvalId` and `approver` object are not compared with receipt fields; the signature is what
links the approver.

An approval attestation is **not single-use** and does not bind an issuer, a receipt id or the
outcome: the same valid attestation may be embedded in several receipts, and an issuer may reuse
it for repeated claims of the same action. Verifiers that need single-use MUST track `approvalId`
or the approval digest themselves; state is not part of the signature (§11 offers an optional
helper).

The approval is valid for an action when:

1. `approvedAt < expiresAt`;
2. `approvedAt <= outcome.startedAt` (approval was not given after execution began);
3. `outcome.startedAt < expiresAt` (it had not expired when execution started);
4. at verification/evaluation time: `now < expiresAt` (freshness).

Rules 1–3 are checked by `verifyReceipt` using the receipt's own timestamps; rule 4 uses the
`now` option (default: current clock). `approvedAt` MAY be after `now` if a verifier chooses a
historical evaluation time; v1 does not reject future-dated approvals beyond rule 2. Clock skew
is the verifier's policy concern. `issueApprovalAttestation` creates `approvedAt` (default `now`)
and `expiresAt` (default `approvedAt + 15 minutes`) and rejects `expiresAt <= approvedAt`.
`issueReceipt` rejects an embedded approval that is malformed, unbound, or violates rules 1–3; it
cannot check the approver signature (no key) and does not check rule 4.

### 4.3 Standalone verification (`verifyApproval`)

Options: `approverPublicKeyJwk?`, `now?`, `expectedApproverKeyId?`. Result:
`{ ok, digest?, checks: { structure, signature, timestamps, expiry, approverKeyId? }, errors }`.
Order: structure → optional key-id expectation → approver key presence/import → signature →
window (`approvedAt < expiresAt`) → freshness (`now < expiresAt`). `digest` is
`approvalDigest(payload)` when computable. Any failure yields `errors` and `ok: false`; the
function MUST NOT throw. `approvedAt <= execution time` is not applicable standalone and is
checked by `verifyReceipt`. Missing/invalid keys fail closed (`approver-key-missing` /
`approver-key-invalid`).

## 5. Receipt

```json
{ "body": { ...ReceiptBody... }, "signature": { "alg": "ES256", "value": "..." } }
```

### 5.1 Body fields

| Field | Type | Required | Rule |
| --- | --- | --- | --- |
| `version` | number | yes | MUST be `1` |
| `id` | string | yes | non-empty; UUIDv4 by default; identifies the receipt |
| `issuedAt` | timestamp | yes | when the issuer signed; self-asserted |
| `issuer` | object | yes | `{ keyId: non-empty string, id?: string, name?: string }` |
| `actor` | object | yes | `{ type: "agent" \| "human" \| "service", id: non-empty string, name?: string }` |
| `action` | object | yes | `{ service, action, resource: non-empty strings, paramsFingerprint: 64 lowercase hex }` |
| `decision` | object | yes | `{ decision, risk, reversibility, policyId?: string }`; value sets below |
| `outcome` | object | yes | `{ status, startedAt, finishedAt, errorCode?: string, resultSummary?: string }`; `status` in `succeeded \| failed \| blocked \| cancelled` |
| `approval` | object | no | an `ApprovalAttestation` (§4) |
| `chain` | object | no | `{ chainId: non-empty string, seq: integer >= 1, prevReceipt: string \| null }`; `seq = 1` requires `prevReceipt: null`; `seq > 1` requires a 64-lowercase-hex digest (§7) |
| `auditAnchor` | string | no | 64 lowercase hex; hash of the host's last audit event or chain root, when one exists |
| `display` | object | no | `{ summary?: string, redactedParams?: <any JSON data> }`; signed issuer display data (§5.3) |

`decision.decision` ∈ `approved | auto-approved | denied | not-required`.
`decision.risk` ∈ `low | medium | high | unknown`.
`decision.reversibility` ∈ `reversible | compensable | irreversible | unknown`.

`issueReceipt` sets `action.paramsFingerprint = paramsFingerprint(params)`; parameters themselves
are not stored. `outcome.startedAt` and `finishedAt` are normalized timestamps; `finishedAt >=
startedAt` is required by verification, and `issueReceipt` rejects inputs where it is earlier.
`blocked` and `cancelled` receipts still carry both timestamps (the start/end of the recorded
attempt). No rule requires an approval for any particular decision or risk; `requireApproval` is a
verifier option.

### 5.2 Issuance rules

`issueReceipt(input)` MUST validate before signing and MUST throw on invalid input. It fills
`id` (UUIDv4 unless supplied), `issuedAt` (supplied or `now` or the current clock), normalizes
timestamps, and omits optional fields that were not supplied. If `approval` is supplied it MUST
validate the attestation's shape and enforce the binding and validity rules of §4.2 rules 1–3.
It then signs the receipt (§2.2, §3).

### 5.3 Privacy rule for parameters and display data

- Raw parameters MUST NOT be stored in a receipt. They appear only as `action.paramsFingerprint`.
- `display` is optional and entirely issuer-supplied. It is inside the signed body, so the issuer
  signature covers it and tampering is detected. It is **not** derived from
  `action.paramsFingerprint`; a verifier MUST NOT treat `display` as proof that the executed
  parameters matched the approved ones. Approval binding uses `paramsFingerprint` only.
- A verifier MUST NOT attempt to reconstruct parameters from a fingerprint. Fingerprints are not
  hiding commitments (§8).

## 6. Verification

### 6.1 Options and result

`verifyReceipt(receipt, options)` accepts untrusted `unknown` input and MUST NOT throw for any
input or options. Options:

| Option | Default | Meaning |
| --- | --- | --- |
| `issuerPublicKeyJwk` | — (required) | pinned issuer P-256 public JWK |
| `approverPublicKeyJwk` | — | pinned approver P-256 public JWK; required whenever an approval is embedded |
| `now` | current clock | evaluation time for approval freshness |
| `requireApproval` | `false` | when true, absence of an embedded approval is an error |
| `expectedIssuerKeyId` | — | if supplied, MUST equal `body.issuer.keyId` |
| `expectedApproverKeyId` | — | if supplied and an approval is embedded, MUST equal `approval.payload.approver.keyId` |
| `expectedParams` | — | if the property is present, its fingerprint MUST equal `action.paramsFingerprint`; non-JSON values are `invalid-options` |

Result: `{ ok, digest?, checks: { structure, digest, signature, timestamps, approval,
approvalPresent, params?, issuerKeyId? }, errors: [{ code, message, path? }] }`.

- `ok` is `true` iff `errors` is empty.
- `digest` is the computed `receiptDigest(body)` when the structure has passed and the canonical
  digest could be computed (including when the signature later fails).
- `params` is present iff `expectedParams` was supplied; `issuerKeyId` iff
  `expectedIssuerKeyId` was supplied. Each is `false` if the check failed or an earlier stage
  prevented it.
- `structure` covers envelope shape, `version`, body fields, signature-envelope shape and
  canonicalizability of the body. `digest` is true when the canonical digest was computed.
  `signature` is true when the issuer signature verified. `timestamps` is true when
  `outcome.finishedAt >= outcome.startedAt`. `approvalPresent` reflects whether `body.approval`
  was present once structure passed. `approval` is true when an embedded approval verified
  completely, or when no approval is present and `requireApproval` is false.
- Checks that were not reached after a failure remain `false`; consumers MUST rely on `ok` and
  `errors`, not on individual checks alone.

`verifyApproval` returns `{ ok, digest?, checks: { structure, signature, timestamps, expiry,
approverKeyId? }, errors }` where `timestamps` is the window (`approvedAt < expiresAt`) and
`expiry` is freshness (`now < expiresAt`).

### 6.2 Receipt verification algorithm

1. **Envelope.** `receipt` MUST be an object with object `body` and `signature`; otherwise
   `invalid-receipt` (stop).
2. **Version.** `body.version` MUST be `1`; otherwise `unsupported-version` (stop before
   interpreting or verifying anything else).
3. **Structure.** Validate every required body field and closed value set of §5.1 (`invalid-body`,
   with `path`); validate the signature envelope per §3 (`invalid-signature`); validate `chain`
   and `auditAnchor` format when present. Collect all issues; if any, stop.
4. **Digest.** Compute `digest = receiptDigest(body) = SHA-256(canonicalJson(body))` over the
   whole body (never by unwrapping a nested `body` member). If canonicalization fails, report
   `invalid-body` and stop. Set `checks.digest = true`.
5. **Issuer signature.** Verify the signature over `receiptSigningMessage(digest)` with
   `issuerPublicKeyJwk`. Invalid key → `issuer-key-invalid`; failed verification →
   `signature-invalid`; stop. Set `checks.signature = true`.
6. **Expectations.** If supplied, compare `expectedIssuerKeyId` (`issuer-key-id-mismatch`),
   outcome time order (`outcome-time-order`), and `expectedParams` fingerprint
   (`params-mismatch`; non-JSON expectedParams → `invalid-options`). Collect errors and continue.
7. **Approval.**
   - If `body.approval` is absent: when `requireApproval` is true, record `approval-missing` and
     set `checks.approval = false`; otherwise set `checks.approval = true`.
   - If present: run `verifyApproval` on it with `approverPublicKeyJwk`, `now` and
     `expectedApproverKeyId` (if any); prefix issue paths with `approval.`. Then, if its
     structure was valid, check the binding (§4.2), `approvedAt <= outcome.startedAt`
     (`approval-after-execution`) and `outcome.startedAt < expiresAt`
     (`approval-expired-at-execution`), all using the receipt's own timestamps. Missing/invalid
     approver key, a bad signature, mismatches, window/freshness/ordering failures all make
     `checks.approval = false` and add errors. Collect all approval-stage errors.
8. **Verdict.** `ok = errors.length === 0`. Return digest, checks and errors.

Unexpected exceptions are caught and reported as `internal-error` with `ok: false`; the function
never throws. A verifier is not required to match the order of non-fatal checks, but the security
requirements are: structure and version first; cryptographic issuer signature before treating
body fields as trustworthy; approval signature, binding and time rules before accepting an
approval; `ok` iff no issues.

### 6.3 Error codes

| Code | Raised when |
| --- | --- |
| `invalid-receipt` | receipt (or its `body`) is not an object |
| `unsupported-version` | receipt `body.version` is not `1` |
| `invalid-body` | a required field is missing/mistyped, a value is outside its closed set, a 64-hex/id/timestamp rule is violated, or the body is not canonicalizable |
| `invalid-signature` | signature envelope is malformed, `alg` is not `ES256`, or `value` is not exactly 64 decoded bytes |
| `invalid-options` | `now`, `expectedParams` or another provided option is unusable |
| `issuer-key-invalid` | issuer public JWK cannot be imported as a P-256 verification key |
| `signature-invalid` | issuer signature does not verify over the canonical body digest |
| `issuer-key-id-mismatch` | `expectedIssuerKeyId` differs from `body.issuer.keyId` |
| `outcome-time-order` | `outcome.finishedAt < outcome.startedAt` |
| `params-mismatch` | `fingerprint(expectedParams) != action.paramsFingerprint` |
| `approval-missing` | `requireApproval` is true and the receipt embeds no approval |
| `approval-malformed` | approval attestation or payload is structurally invalid (also used by `verifyApproval`) |
| `approval-signature-invalid` | approval signature does not verify with the pinned approver key |
| `approver-key-missing` | an approval is embedded but no approver public key was supplied |
| `approver-key-invalid` | approver public JWK cannot be imported as a P-256 verification key |
| `approver-key-id-mismatch` | `expectedApproverKeyId` differs from `approval.payload.approver.keyId` |
| `approval-actor-mismatch` | approval `actor` differs from `body.actor.id` |
| `approval-service-mismatch` | approval `service` differs from `body.action.service` |
| `approval-action-mismatch` | approval `action` differs from `body.action.action` |
| `approval-resource-mismatch` | approval `resource` differs from `body.action.resource` |
| `approval-params-mismatch` | approval `paramsFingerprint` differs from `body.action.paramsFingerprint` |
| `approval-window-invalid` | approval `expiresAt <= approvedAt` |
| `approval-expired` | `now >= approval.expiresAt` at the evaluation time |
| `approval-expired-at-execution` | `outcome.startedAt >= approval.expiresAt` |
| `approval-after-execution` | `approval.approvedAt > outcome.startedAt` |
| `invalid-chain` | chain verifier input is not an array |
| `chain-start-invalid` | `start` is not an integer ≥ 1, or a non-null `prevDigest` is given with `start = 1` |
| `chain-start-unanchored` | `start > 1` without a 64-hex `prevDigest` |
| `chain-missing` | a receipt in a chain has no `body.chain` |
| `chain-seq-mismatch` | `body.chain.seq` differs from `start + index` |
| `chain-id-mismatch` | `body.chain.chainId` differs from the first receipt's |
| `chain-prev-mismatch` | `body.chain.prevReceipt` differs from the expected previous digest |
| `internal-error` | an unexpected exception was caught; the input is rejected |

This vocabulary is closed for receipt and approval verification in format v1; new codes are added
only for new artefacts/helpers under their own documentation (§10, §11) so the receipt vocabulary
does not change meaning. Bundle-specific codes are listed in §10.5; replay/freshness codes in §11.

## 7. Receipt chains

A receipt MAY carry `body.chain = { chainId, seq, prevReceipt }`.

- `chainId` is a non-empty string naming the chain. Receipts in one verified chain MUST share it.
  It is not a global identifier and does not prevent forks.
- `seq` is a 1-based integer position.
- `prevReceipt` is `null` for `seq = 1`; for `seq > 1` it is `receiptDigest` of the immediately
  preceding receipt body. Because the chain link is inside the body, it is covered by the issuer
  signature and by the digest the next receipt commits to.
- `nextChainLink(previous, chainId)` returns the link for the next receipt: `{ chainId, seq: 1,
  prevReceipt: null }` when `previous` is `null`; otherwise `{ chainId, seq:
  previous.body.chain.seq + 1, prevReceipt: receiptDigest(previous.body) }`, throwing if
  `previous` has no chain or a different `chainId`.

`verifyReceiptChain(receipts, options)` verifies an ordered array and MUST NOT throw:

- Options are `VerifyReceiptChainOptions`: the `verifyReceipt` options except `expectedParams`,
  plus `start?` (default `1`) and `prevDigest?`.
- `start` MUST be an integer ≥ 1. For a slice beginning after `seq 1` (`start > 1`), `prevDigest`
  MUST be a 64-hex digest (the digest of receipt `start - 1`); otherwise
  `chain-start-unanchored`. With `start = 1`, `prevDigest` MUST be omitted or `null`, and the
  first receipt's `prevReceipt` MUST be `null`.
- Each receipt MUST pass `verifyReceipt` with the supplied issuer/approver keys, `now`,
  `requireApproval` and expected-key-id options (in array order). The first failure stops the
  chain check.
- Each receipt MUST have a chain link; its `seq` MUST equal `start + index`; all MUST share the
  first receipt's `chainId`; its `prevReceipt` MUST equal the expected previous digest (null or
  `prevDigest` for the first, otherwise the preceding receipt's `receiptDigest`).
- Result: `{ ok, checked, errors: [{ code, message, path?, index, seq? }] }`. `checked` is the
  number of receipts fully verified before the first failure (or all of them); chain-level option
  errors use `index: -1`; receipt/chain errors carry the failing array index and, when readable,
  the receipt's `seq`. An empty array with valid options is `{ ok: true, checked: 0, errors: [] }`.
  Chain-level option errors are `chain-start-invalid` and `chain-start-unanchored`; in 0.1.0 the
  reference implementation reported these two with `index: 0` while this section said `-1`; 0.2.0
  corrected the implementation to `-1` (§15).
- What chains prove: given a trusted head (or an anchored `prevDigest`), the listed receipts are
  authentic, in order and linked. They do **not** prove completeness: an issuer can omit a tail,
  present a prefix, fork, or build another chain with the same `chainId`. Detect that with a
  trusted head/anchor, external transparency or independent receipts. `auditAnchor` is only a
  signed hash; nothing here checks it against an external audit system.

## 8. Privacy and redaction

- No raw parameters in receipts; only fingerprints and caller-supplied `display`. `resultSummary`,
  `errorCode`, `note`, resource strings, names and keys are signed plaintext — callers MUST NOT
  put credentials or unnecessary personal data in them and are responsible for redaction before
  calling issuing helpers (the libraries do not redact).
- A fingerprint is an integrity checksum, not a hiding commitment: low-entropy parameters can be
  guessed and confirmed by recomputing the fingerprint. Never fingerprint secrets.
- `display.summary` / `display.redactedParams` are signed by the issuer but not bound to the
  fingerprint; verify approval binding only against `paramsFingerprint`.
- Receipts, approvals and bundles are not encrypted. Anyone holding one sees all signed fields,
  the public key labels, fingerprints and timestamps; a bundle additionally exposes its embedded
  public keys and any `note`. Transport/at-rest confidentiality is the host's job.
- Private keys are never embedded; the caller is responsible for key storage, rotation and access
  control. Bundles MUST NOT carry private key material (`d`); the reference verifier rejects a
  bundle that does, and `createReceiptBundle` refuses such input. The CLI rejects private key
  files where public keys are expected and never echoes their content.

## 9. Interoperability notes

- Reference runtime: Node 24 (tested on v24.21.0). WebCrypto ECDSA P-256 returns/accepts 64-byte
  IEEE-P1363 `r||s` in Node and per the WebCrypto specification in browsers. WebCrypto ECDSA
  signatures are randomized; no RFC 6979 deterministic signatures are required.
- Signing helpers import the supplied JWK via `subtle.importKey("jwk", …, { name: "ECDSA",
  namedCurve: "P-256" }, false, ["sign"|"verify"])`. Generated JWK exports include `key_ops` and
  `ext`; those extra members are not part of any signed message or key-id derivation.
- A synchronous SHA-256 is used for fingerprints/digests so receipts can be built and inspected
  without awaiting a hash; the ECDSA operations are async. For JSON data the SHA-256/canonical
  JSON output matches Omni's `src/core/lib/hash.ts`, omni-connector-contract and omni-trust.
- Implementations in other languages MUST reproduce §2.1–§2.2 byte-for-byte, including number
  formatting, string escaping and UTF-16 key ordering, and must use P-256/SHA-256 with IEEE-P1363
  signatures. The test suite includes a cross-check against OpenSSL via `node:crypto` (tests
  only) showing that signatures produced on either side verify on the other in IEEE-P1363 form.
- Cross-implementation agreement is defined by the format and rules above, and is exercised by
  the committed conformance vectors (§12): an implementation may claim "passes Omni Receipt v1
  test vectors" only by running that suite with the documented pass criteria. The JSON Schemas
  are structural tooling aids, not the normative validator. Verification results are diagnostic;
  no conformance claim substitutes for review or adoption.
- Version/algorithm agility is intentionally absent; adding it is a v2 change with new prefixes.

## 10. Portable proof bundles (bundleVersion 1)

A **bundle** is a separate JSON artefact (never embedded in a receipt body) that packages
receipts together with the public keys needed to check them. It is a convenience container for
transport/archiving, **not a trust anchor**. Its format is its own versioned surface
(`bundleVersion`), separate from format version 1 receipts.

```json
{
  "bundleVersion": 1,
  "receipts": [ { "body": { "...": "ReceiptBody" }, "signature": { "alg": "ES256", "value": "..." } } ],
  "keys": {
    "issuers": [ { "keyId": "<label carried in body.issuer.keyId>", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." } } ],
    "approvers": [ { "keyId": "<label carried in approval.payload.approver.keyId>", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." } } ]
  },
  "createdAt": "2026-12-16T10:05:00.000Z",
  "note": "optional informational string"
}
```

### 10.1 Fields

| Field | Type | Required | Rule |
| --- | --- | --- | --- |
| `bundleVersion` | number | yes | MUST be `1` |
| `receipts` | array | yes | non-empty array of receipts (§5); an empty bundle is rejected (`bundle-empty`) |
| `keys` | object | yes | `{ issuers: KeyEntry[], approvers?: KeyEntry[] }`; at least one issuer key for a well-formed bundle |
| `keys.issuers[]` | object | yes | `{ keyId: non-empty string, publicKeyJwk }`; receipts are matched to issuer keys by `keyId` |
| `keys.approvers[]` | object | no | `{ keyId: non-empty string, publicKeyJwk }`; required (as a set) for embedded approvals |
| `publicKeyJwk` | object | yes | P-256 public JWK (`kty: "EC"`, `crv: "P-256"`, `x`, `y`); MUST NOT contain `d`; extra standard JWK members are ignored |
| `createdAt` | timestamp | no | canonical UTC timestamp |
| `note` | string | no | informational; not signed |

Extra members are allowed at every level and ignored. `keyId` on a key entry is the label used to
match it to the receipt/approval; it is **not** trusted and MUST NOT be used as a trust anchor by
itself.

### 10.2 Verification algorithm (`verifyReceiptBundle`)

`verifyReceiptBundle(bundle, options)` accepts untrusted input, MUST NOT throw, and proceeds:

1. **Bundle shape.** `bundle` must be an object with `bundleVersion === 1`, `receipts` an array,
   `keys` an object, `keys.issuers` an array, optional `keys.approvers` an array, valid optional
   `createdAt` (canonical timestamp) and `note` (string). Each key entry needs a non-empty
   `keyId` and an object `publicKeyJwk`; a key entry containing `d` is rejected. Any violation is
   `invalid-bundle` (stop). An empty `receipts` array is `bundle-empty` (stop).
2. **Options.** `trustedIssuerKeys` / `trustedApproverKeys` (if present) must be arrays of public
   P-256 JWKs (no `d`) or non-empty strings; `now` (if present) must be a parseable time; a
   malformed option is `invalid-options` (stop). `now` is evaluated even when no approval is
   present.
3. **Per receipt.** Let `issuerLabel = body.issuer.keyId` (when readable) and, if an approval is
   present, `approverLabel = approval.payload.approver.keyId` (when readable).
   - Candidate issuer keys are the embedded entries with `keyId === issuerLabel`; candidate
     approver keys are the embedded entries with `keyId === approverLabel`.
   - If the envelope is too malformed to read an issuer label, the receipt is verified with the
     verifier's own structural errors (using the first embedded issuer key or none).
   - If no embedded issuer key carries `issuerLabel`, the receipt fails with
     `issuer-key-unknown` and is not verified further.
   - If an approval is present and no embedded approver key carries `approverLabel`, the receipt
     is verified without an approver key (so approval structure errors still surface), and an
     `approver-key-missing` result is reported as `approver-key-unknown`.
   - Otherwise the receipt is checked as in §6 with each candidate issuer/approver key
     combination (with the caller's `now`, `requireApproval`, `expectedIssuerKeyId`,
     `expectedApproverKeyId` passed through). If several embedded keys share a label, a
     combination that verifies (`ok: true`) is accepted; candidate choice is not specified
     beyond accepting any verifying combination.
   - Per-receipt result: `{ index, ok, trusted, issuerKeyId?, approverKeyId?,
     issuerKeyPinned, approverKeyPinned, checks, digest?, errors }`. `approverKeyPinned` is
     `null` when no approval is present; `checks` is the §6.1 structure. `digest` is the
     receipt digest when computable.
4. **Chain continuity.** If any receipt carries `body.chain`, then all receipts must form one
   chain: every receipt must have a chain link (`chain-missing` otherwise); `seq` must equal
   `chainStart + index` (`chain-seq-mismatch`); all must share the first receipt's `chainId`
   (`chain-id-mismatch`); `prevReceipt` must equal the previous digest, with `null` for the first
   receipt when `chainStart = 1` or the 64-hex `chainPrevDigest` when `chainStart > 1`
   (`chain-prev-mismatch`). Chain checks are performed only when every receipt verified on its
   own; the first continuity failure is added to that receipt's `errors` and stops the chain
   walk. Chain option errors (`chain-start-invalid`, `chain-start-unanchored`) are top-level
   `errors` and stop the chain check. A bundle with no chain links has no chain check.
5. **Trust.** Trust is computed separately from verification and is **never** implied by
   `ok: true`:
   - An embedded key is **pinned** when a caller-supplied pin matches it: a JWK pin matches when
     its key fingerprint `SHA-256(canonicalJson({crv:"P-256",kty:"EC",x,y}))` equals the
     embedded key's fingerprint; a string pin matches only when the string equals that
     fingerprint. (The default `keyId` produced by `generateKeyPair` is this fingerprint, so
     pinning that keyId works; an arbitrary label never does.)
   - `trust.issuerKeysPinned` is true only when every receipt's verifying issuer key is pinned.
     `trust.approverKeysPinned` is true when every embedded approval's verifying approver key is
     pinned (and no approver key is needed when no approval is present).
   - `trust.trusted = ok AND issuerKeysPinned AND approverKeysPinned`.
   - `trust.reason` is one of: `verification-failed` (ok is false), `all-signing-keys-pinned`
     (trusted), `no-pinned-keys` (ok, but neither pin list supplied any key), `keys-unpinned`,
     `issuer-key-unpinned`, or `approver-key-unpinned` (the corresponding keys were not pinned).
   - Per-receipt `trusted = receipt.ok AND issuerKeyPinned AND (no approval OR approverKeyPinned)`.
6. **Result.** `{ ok, trusted, trust: { trusted, reason, issuerKeysPinned, approverKeysPinned },
   bundleVersion?, receipts, errors }`. `ok` is true iff there are no top-level errors and every
   receipt has `ok: true`. Unexpected exceptions yield `ok: false`, `trusted: false`,
   `trust.reason: 'verification-failed'` and an `internal-error` top-level error.

### 10.3 Creating bundles (`createReceiptBundle`)

`createReceiptBundle({ receipts, issuerKeys?, issuerPublicKeyJwk?, approverKeys?,
approverPublicKeyJwk?, createdAt?, note? })` builds a bundle synchronously and throws
`TypeError`/`RangeError` on invalid input. It:

- requires a non-empty `receipts` array; each receipt must have object `body` and a
  well-formed `signature` envelope (§3) and a body that is canonicalizable JSON data;
- requires at least one issuer key; every receipt's `body.issuer.keyId` must be covered by a
  supplied issuer key, and every embedded approval's readable `approver.keyId` by a supplied
  approver key;
- rejects private key material (`d`) in supplied keys and reduces public keys to the essential
  `{ kty, crv, x, y }` fields;
- defaults a key entry's `keyId` to its fingerprint when not supplied, de-duplicates identical
  `(keyId, fingerprint)` pairs, normalizes `createdAt` to a canonical timestamp, and omits an
  empty `approvers` array;
- does **not** verify signatures and does not claim trust; verification is separate.

### 10.4 What bundles prove

With `ok: true` and `trusted: true`: every receipt verifies under keys the caller pinned, every
embedded approval verifies under a pinned approver key, and (when present) the chain is
continuous from the specified anchor. With `ok: true, trusted: false`: the bundle is internally
consistent under its self-declared keys but says nothing about who controls them. Bundles do not
add revocation, discovery, timestamping, completeness or truth, and the §7 limits on chains apply
unchanged.

### 10.5 Bundle-specific error codes

| Code | Where | Raised when |
| --- | --- | --- |
| `invalid-bundle` | top-level | bundle shape/version/keys/createdAt/note malformed, or a key entry has private `d` |
| `bundle-empty` | top-level | `receipts` is empty |
| `invalid-options` | top-level | a pin array/entry or `now` is unusable |
| `chain-start-invalid` / `chain-start-unanchored` | top-level | bad `chainStart` / missing `chainPrevDigest` for chain slices |
| `issuer-key-unknown` | per receipt | no embedded issuer key has the receipt's `issuer.keyId` |
| `approver-key-unknown` | per receipt | an approval is present and no embedded approver key has its `approver.keyId` (replaces `approver-key-missing` in that situation) |
| `internal-error` | top-level | unexpected exception |

Per-receipt verification errors reuse the §6.3 codes plus `chain-missing`,
`chain-seq-mismatch`, `chain-id-mismatch`, `chain-prev-mismatch` for continuity.

## 11. Replay and freshness (verifier policy helpers)

Replay resistance and freshness are **not properties of the signature**. A receipt is a bearer
artefact that can be copied and presented again; the approval window and execution ordering
checked by `verifyReceipt` live in signed data, but whether *this verifier* has already accepted
*a receipt* or finds it timely depends on state and on a clock, both outside the receipt. v1
requires no state and defines no timestamp authority. The helpers below are optional, browser-safe
policy building blocks; they do not verify signatures, do not run automatically, and persist
nothing unless the host supplies a store/persist hook.

### 11.1 Replay guard (`createReplayGuard`)

`createReplayGuard({ store?, seen?, persist?, keyPrefix? })` returns a guard with
`isConsumed(key)`, `consume(key)` and `consumeReceipt(receipt)`.

- **Keys.** `consumeReceipt` derives `${keyPrefix}receipt:${body.id}` and, when
  `body.approval.payload.approvalId` is a non-empty string, `${keyPrefix}approval:${approvalId}`.
  `keyPrefix` defaults to `omni-receipt-v1:`. A receipt without a readable non-empty `body.id`
  yields `invalid-replay-input`. `consume(key)` uses a literal caller-chosen key. The guard is
  meant to be applied after successful verification.
- **Check-and-consume.** All keys of a call are checked first. If any was already consumed, the
  call returns `replayed: true`, `replayedKeys`, one `replay-detected` error per such key, and
  adds **none** of the call's keys (no partial consumption of new keys). Otherwise each key is
  added to the store.
- **Store.** `store` is `{ has(key), add(key) }`; methods may be synchronous or async and may
  throw. Without `store` an in-memory set is used, seeded from `seen` if provided (the built-in
  store is process-local and lost on restart; `seen` is not merged into an explicit store). A
  store error is reported as `replay-store-error`; keys already added before a failure are not
  rolled back. `isConsumed` rejects on invalid input or store failure (it does not fail open).
- **Persistence hook.** `persist(key)` is called once per newly consumed key after it is added;
  if it throws, the result is `replay-store-error` for that key (the key may already be in the
  store). Cross-process atomicity and durability are the host's responsibility.
- **Result.** `{ ok, replayed, keys, replayedKeys, errors }`; `ok` is true iff there are no
  errors. Codes: `replay-detected`, `invalid-replay-input`, `replay-store-error`.

### 11.2 Freshness (`checkFreshness`, `isFresh`)

`checkFreshness(receipt, { now?, maxAgeMs, basis?, maxClockSkewMs? })` returns
`{ fresh, ageMs?, basis?, timestamp?, errors }`; `isFresh` returns the boolean only. `now`
defaults to the current clock; `maxAgeMs` is required, finite and ≥ 0; `basis` selects the signed
timestamp: `issuedAt` (default), `outcome.startedAt` or `outcome.finishedAt`; `maxClockSkewMs`
(default 0) tolerates a signed timestamp slightly in the future. The selected timestamp MUST be a
canonical timestamp (§2). With `ageMs = now - timestamp`:

- fresh iff `-maxClockSkewMs <= ageMs <= maxAgeMs`;
- `ageMs > maxAgeMs` → `stale-receipt`; `ageMs < -maxClockSkewMs` → `future-dated-receipt`;
- invalid options → `invalid-freshness-options`; unreadable receipt/body/timestamp →
  `invalid-receipt`.

Both never throw. The timestamp is an issuer assertion, not trusted time; apply freshness after
`verifyReceipt`. Freshness does not make a receipt single-use and the replay guard does not make
an old receipt fresh.

## 12. Conformance vectors, JSON Schemas and the reference CLI

### 12.1 Conformance vectors

`vectors/receipt-v1/` is the committed suite for format version 1: manifest
`omni-receipt-conformance`, suite version `1.0.0`, format version `1`, 80 cases and 42
fixture files. It covers canonical JSON/hashes, valid and invalid receipts, approval attestations,
chains, bundles and issuance, using fixed **test-only** keys (committed private halves; never for
production). `manifest.json` carries the keys, cases, options, expectations and
`schemaExpectations`; `cases/` holds the fixtures; `vectors/receipt-v1/README.md` is the normative
description of the suite format, the pass criteria and how to add cases or run the suite from
another language.

`vectors/checkpoint-v1/` is the committed suite for the `checkpointVersion: 1` artefact: manifest
`omni-receipt-checkpoint-conformance`, suite version `1.0.0`, format version `1`,
`checkpointVersion: 1`, 50 cases and 34 fixture files. It covers checkpoint verification
(structure, pinned signer, expected signer keyId, ES256 signature, tampered fields/signature/
envelope/version, freshness `maxAgeMs`/`now`, missing/wrong signer key), issuance from a
contiguous chain, and chain-against-checkpoint verification (matching head, extra receipts after
`seq`, truncation, fork, `headReceiptId` mismatch, chainId mismatch, bad receipts and malformed
inputs). `vectors/checkpoint-v1/README.md` is its normative description and pass criteria. Keys are
fixed **test-only** keys; the receipt-chain fixtures are copies of the receipt-v1 chain fixtures.

**Two implementation paths in this repository pass both suites:** the reference browser-safe
WebCrypto library (`src/`, default) and the independent Node/OpenSSL implementation in
`tools/openssl-verifier.ts` (own canonical JSON, own `node:crypto` SHA-256, own ECDSA P-256
verify/sign, own checkpoint verification and issuance code). The CLI selects them with
`--implementation reference|openssl` and `--suite receipt-v1|checkpoint-v1|all` (default `all`);
the adapter contracts are the same shape. Both are authored and maintained in this repository:
this is cross-crypto-stack, cross-code-path evidence, **not** an independent third-party
implementation, a clean-room implementation or an audit. `test/openssl-verifier.test.ts` runs all
80 receipt-v1 cases and all 50 checkpoint-v1 cases through both, compares them directly on every
receipt/approval/chain/bundle fixture and on every checkpoint/chain-checkpoint vector case, and
checks the independent adapter has its own implementations. The Omni bridge (§17) and the rotation
(§19) and revocation (§20) artefacts are separate and are **not** part of either suite; rotation and
revocation have reference unit tests and structural schemas only (no vectors, no cross-stack
implementation in 0.4.0).

Pass criteria (summary; the READMEs are authoritative): canonical output and hash must match;
for receipt/approval/bundle/issue cases `ok` and the **set** of distinct error codes must match
the recorded values; chain cases additionally compare `checked` and the first error's index and
(optionally) seq; bundle cases additionally compare `trusted` and `trust.reason`; recorded
digests must match; a failing case must list at least one error code. For checkpoint-v1:
`checkpoint` cases compare `ok`, the error-code set, `trusted` and `digest` when recorded;
`issue-checkpoint` cases compare the issued canonical body digest, then verify the issued
checkpoint; `chain-checkpoint` cases additionally compare `trusted`, `receiptsChecked`,
`checkpointSeq` and the first error's index/seq when recorded. Error order, messages and check
flags are not compared. The browser-safe runners (`runConformanceVectors`,
`runCheckpointConformanceVectors`, `runAllConformanceSuites`, with pluggable implementation
adapters) and the CLI (`omni-receipt conformance [--suite receipt-v1|checkpoint-v1|all]
[--vectors DIR] [--implementation reference|openssl] [--json]`, default suite `all`) implement
these criteria; the CLI exits 0 only when every selected case passes, 1 on mismatch, 2 when a
suite cannot be loaded or is malformed or an option name is unknown. A single-suite JSON report
carries that suite's fields at the top level plus `cumulative` and `suites`; the multi-suite
report has `suite: "all"`, cumulative totals and per-suite `suites` entries.

**Rule for claims:** an implementation may say "passes Omni Receipt v1 test vectors" only if it
runs the committed suite as committed, with the documented pass criteria, and every case passes;
a level claim requires all cases tagged with that level and every lower level (levels are
cumulative and defined in `GOVERNANCE.md`). Passing the suite is a self-check of interoperability,
not certification, an audit, or evidence of security/production readiness.

### 12.2 JSON Schemas

`schema/receipt.schema.json`, `schema/approval-attestation.schema.json`,
`schema/receipt-bundle.schema.json`, `schema/chain-checkpoint.schema.json`,
`schema/key-rotation.schema.json` and `schema/revocation-list.schema.json` are JSON Schema
draft 2020-12 descriptions of the v1 receipt, approval attestation, bundle, checkpoint, key
rotation statement and revocation list structures. They are **provided for tooling** (editors,
linters, form filling, code generation) and reflect required fields, closed enums, timestamp /
hex / signature patterns, chain `seq`/`prevReceipt` consistency, and the rule that public-key
positions and bundle keys must not contain `d`. Extra members are allowed everywhere
(`additionalProperties: true`) to match §2's forward-compatibility rule. They do **not** verify
canonical JSON, digests, signatures, approval binding, time windows, freshness, key-id/old-key
matching, entry uniqueness, or trust, and JSON Schema `format` is an annotation. **The normative
validator is the reference library**; the schemas are not a second source of truth. The
checkpoint, rotation and revocation schemas describe the separate artefacts of §16, §19 and §20;
they are likewise structural and check neither signatures nor relations to keys/chains. The
repository tests check the schema files with a small test-only subset validator against the
vector fixtures (`schemaExpectations` for both suites) and spot rules; that is a structural
consistency check, not a claim of full JSON Schema conformance.

### 12.3 Reference CLI

The CLI is the only Node-only part of the package (`bin: omni-receipt`; shebang; imports
`node:fs`/`node:path`/`node:url`). The library entry point remains browser-safe. The README's CLI
reference is authoritative for flags; the commands are:

| Command | Purpose |
| --- | --- |
| `keygen [--out-dir DIR] [--role issuer\|approver\|both] [--force] [--json]` | Generate P-256 pairs; write `<role>.public.json` / `<role>.private.json` (private mode 0600 where supported); print paths only; refuse to overwrite existing files without `--force`; never print key material |
| `verify <receipt.json> --issuer <key.json> [--approver <key.json>] [--params <params.json>] [--now <iso>] [--require-approval] [--expected-issuer-key-id ID] [--expected-approver-key-id ID] [--json]` | Verify one receipt (§6) against pinned public keys |
| `verify-chain <receipts.json> --issuer-key <key.json> [--approver-key <key.json>] [--now <iso>] [--start N] [--prev <digest>] [--require-approval] [--expected-issuer-key-id ID] [--expected-approver-key-id ID] [--checkpoint <checkpoint.json> --checkpoint-key <key.json> [--checkpoint-key-id ID] [--checkpoint-max-age-ms N]] [--require-trusted] [--json]` | Verify a chain (§7); file is a JSON array or `{ "receipts": [...] }`. With `--checkpoint`, run `verifyChainAgainstCheckpoint` (§16.5) on a complete chain from seq 1; the checkpoint signer key is pinned separately with `--checkpoint-key`; `--start`/`--prev` cannot be combined with it; `--require-trusted` requires `--checkpoint` and exits 1 unless the combined result is trusted |
| `verify-bundle <bundle.json> [--issuer-key <key.json>]... [--approver-key <key.json>]... [--now <iso>] [--require-approval] [--require-trusted] [--expected-issuer-key-id ID] [--expected-approver-key-id ID] [--chain-start N] [--chain-prev <digest>] [--checkpoint <checkpoint.json> --checkpoint-key <key.json> [--checkpoint-key-id ID] [--checkpoint-max-age-ms N]] [--json]` | Verify a bundle (§10); repeated `--issuer-key`/`--approver-key` pins; without pins it prints a warning to stderr and reports `trusted: false`; `--require-trusted` exits 1 unless trusted. With `--checkpoint`, additionally run `verifyChainAgainstCheckpoint` over the bundled receipts, which requires exactly one pinned `--issuer-key`, at most one `--approver-key`, a chain from seq 1, and a pinned `--checkpoint-key`; `ok`/`trusted` become the conjunction and the checkpoint result is reported under `checkpoint`; `--require-trusted` then requires both the bundle and the checkpoint to be trusted |
| `inspect <receipt.json> [--json]` | Print fields and canonical digest without verifying; JSON output includes `verified: false` |
| `digest <receipt.json>` | Print `receiptDigest` (accepts a receipt or a body) |
| `conformance [--suite receipt-v1\|checkpoint-v1\|all] [--vectors DIR] [--implementation reference\|openssl] [--json]` | Run the selected conformance suite(s) (§12.1; default `--suite all`); `--vectors DIR` runs one directory (suite inferred from the manifest unless `--suite` is given; cannot be combined with `--suite all`) |
| `checkpoint create --receipts <receipts.json> --signer-key <private.jwk.json> [--signer-key-id ID] [--signer-name NAME] [--signer-id ID] [--chain-id ID] [--issued-at <iso>] --out <checkpoint.json> [--json]` | Build and sign a checkpoint (§16.3) over a contiguous chain from seq 1 (array or `{ "receipts": [...] }`); does not verify receipt signatures; exit 0 created, 1 not a checkpointable chain, 2 usage/I/O/key error |
| `verify-checkpoint <checkpoint.json> --signer-key <key.json> [--now <iso>] [--max-age-ms N] [--expected-signer-key-id ID] [--json]` | Verify structure, signature and optional freshness policy (§16.4); exit 0/1/2 |
| `rotation create --old-key <private.jwk.json> --new-key <key.json> [--old-key-id ID] [--new-key-id ID] [--issued-at <iso>] [--not-before <iso>] [--reason TEXT] --out <statement.json> [--json]` | Sign a key-rotation statement (§19) with the old key; key ids default to the key file's `keyId` or fingerprint; does not revoke the old key |
| `verify-rotation <statement.json> (--old-key <key.json> \| --old-key-fingerprint <64-hex>) [--old-key-id ID] [--now <iso>] [--json]` | Verify a rotation statement against a pinned old key or fingerprint (§19); `rotation verify` is an equivalent spelling |
| `revocation create --entries <entries.json> --signer-key <private.jwk.json> [--signer-key-id ID] [--signer-id ID] [--signer-name NAME] [--list-id ID] [--issued-at <iso>] [--next-update-at <iso>] --out <list.json> [--json]` | Sign a revocation list (§20); the entries file is an array or `{ "entries": [...] }` of entries with `kind` (`receipt`/`approval`/`key`), `id`, optional `digest`/`fingerprint`/`reason` and optional `revokedAt` (defaults to `issuedAt`) |
| `verify-revocation <list.json> --revoker-key <key.json> [--now <iso>] [--max-age-ms N] [--require-fresh] [--json]` | Verify a revocation list against the pinned revoker key and freshness policy (§20); exit 0/1/2 |
| `check-revocation (--receipt <receipt.json> \| --bundle <bundle.json> \| --approval <approval.json>) --list <list.json>... --revoker-key <key.json>... [--issuer-key-id ID] [--approver-key-id ID] [--issuer-key-fingerprint HEX] [--approver-key-fingerprint HEX] [--now <iso>] [--max-age-ms N] [--require-fresh] [--json]` | Authenticate each list with the pinned revoker key(s) and freshness policy, then match the subject (§20). Lists that fail authentication/freshness are not used for matching. Exit 0 = check ran and subject not revoked; 1 = revoked, or a list failed; 2 = usage/I/O error |
| `from-omni-task <export.json> --issuer-key <private.jwk.json> [--issuer-key-id ID] [--issuer-name NAME] [--approver-key <private.jwk.json>] [--approver-key-id ID] [--approver-name NAME] [--approver-id ID] --out <bundle.json> [--now <iso-time>] [--json]` | Bridge an `omni.task.v1` export to a bundle (§17; non-normative adapter). Private key files are read locally and never printed; exit 0 bridged, 1 export/options invalid or nothing settled, 2 usage/I/O/key-file error |

Public key files may be a raw JWK, a `keygen` output file (`{ "publicKeyJwk": ... }`) or a wrapper
with `keyId`/`keyFingerprint`; private key files, files containing `d`, and unparseable files are
rejected in public-key positions and never echoed. Exit codes: `0` success/verified (or, for
`check-revocation`, check ran and the subject is not revoked); `1` verification failed,
`--require-trusted` not satisfied, a create/issuance input is semantically invalid, the subject is
revoked, or inspect/digest could not evaluate the input; `2` usage error, I/O error, malformed
input file, or unexpected internal error. `--issuer`/`--approver` are accepted aliases for
`--issuer-key`/`--approver-key`. The CLI is a reference tool, not a hardened signing service; it
has no general commands for issuing arbitrary receipts/approvals. Its signing commands are the
bulk-import `from-omni-task` adapter (§17), `checkpoint create` (§16), `rotation create` (§19) and
`revocation create` (§20); each reads private key files named by the user, uses them locally and
never prints or embeds key material. General receipt/approval issuance uses the library.

## 13. Non-goals and open questions

**Non-goals for v1:** policy evaluation or enforcement; proving an action's real-world occurrence
or correctness; identity, KYC, PKI, key discovery; revocation or rotation **inside the receipt
format** (0.4 adds them only as optional separate signed artefacts, §19–§20), transparency logs,
trusted timestamps; preventing replay or ensuring freshness without verifier policy; chain
completeness/fork prevention without an external anchor; secret redaction; encryption or access
control; storage, transport or UI; compliance certification or standardisation. Bundles,
schemas, vectors, checkpoints, rotation statements, revocation lists, the Omni bridge and the CLI
are convenience/interoperability artefacts and add no trust or security guarantee by themselves.
A checkpoint is not a publication, witness, transparency log or timestamp authority; a rotation
statement is not revocation; a revocation list is not an online status service; and the Omni
bridge is not an Omni-issued signature: it is a mapping signed by the bridge operator.

**Open questions:** key discovery and how `keyId` should resolve to pinned keys; how verifiers
obtain rotation statements/root pins and revocation lists over trustworthy channels, overlap
windows and "valid at signing time" policy, and conformance vectors/independent implementations
for rotation and revocation (signed statements/lists were added in 0.4 but the lifecycle protocol,
vectors and cross-stack evidence remain open); approval display UX (what the human actually saw)
and whether a hash of that display should be added; multiple approvers / threshold approvals;
multi-issuer co-signing and delegation chains; verifier policy profiles (freshness windows,
trusted heads, replay caches) and durable replay stores; JCS alignment/number edge cases;
auditAnchor anchoring recipes and transparency witnessing; whether `display` should be moved
outside the signed body or additionally bound to the params fingerprint; privacy-preserving
commitments (e.g. salted fingerprints) while keeping exact equality verifiable; standardisation
venue, if any. (Canonical test vectors, a conformance suite, JSON Schemas, a bundle container and
verifier-policy helpers were open in 0.1 and are addressed in 0.2; signed checkpoints, a second
implementation path and an Omni import adapter were open and addressed in 0.3; a checkpoint
conformance suite, signed rotation/revocation artefacts and CLI/anchoring integration were
addressed in 0.4. All remain proposals, not standards. Still open: a third-party implementation,
external audit/security review, transparency log/witnessing, trusted timestamps, checkpoint/status
distribution and rotation/revocation conformance evidence.)

## 14. Provenance, attribution and license

- The canonical JSON and SHA-256 implementation is adapted from Omni's `src/core/lib/hash.ts` and
  the copies in omni-connector-contract / omni-trust (same output for JSON data).
- The ES256 / P-256 / SHA-256 / IEEE-P1363 signature pattern follows omni-model-sign, re-expressed
  on WebCrypto so there is no `node:crypto` dependency.
- The receipt format, approval attestation, chain rules, verification algorithm and API are new to
  this package (v0.1.0, proposed). Bundles, the conformance vectors/runner, JSON Schemas, the
  replay/freshness helpers, the CLI and governance documents are new in 0.2.0. The independent
  Node/OpenSSL conformance implementation (`tools/openssl-verifier.ts`), signed chain checkpoints
  (`src/checkpoint.ts`, `schema/chain-checkpoint.schema.json`) and the Omni task-export bridge
  (`src/omni-task.ts`, `from-omni-task`) are new in 0.3.0. The vectors are generated from the
  reference library using fixed test-only keys; they contain no third-party test data. The two
  implementation paths share an author; this is not an independent third-party implementation or
  audit.
- `omni-receipt` is independent of and not affiliated with, endorsed by, or associated with The
  Omni Group. Licensed under Apache-2.0; see `LICENSE`.

## 15. Changes in 0.2 (format v1 compatibility)

- **Wire format unchanged.** No change to canonical JSON, SHA-256/digests, signing messages or
  prefixes, ES256/IEEE-P1363 encoding, fields, closed value sets, approval binding/time rules,
  receipt/approval/chain verification semantics or the receipt error vocabulary. Receipts and
  approval attestations from 0.1.0 verify under 0.2.0 and vice versa.
- **Fixed:** `verifyReceiptChain` now reports `chain-start-invalid` (non-null `prevDigest` with
  `start: 1`) and `chain-start-unanchored` (`start > 1` without `prevDigest`) with `index: -1`, as
  §7 always specified, instead of `0`. Receipts, signatures, digests and chain acceptance are
  unaffected; only the diagnostic index changed. New vector cases pin it.
- **Fixed:** in 0.1.0, `verifyReceipt`, `issueReceipt` and `nextChainLink` computed the receipt
  digest through the public convenience helper `receiptDigest(receiptOrBody)`, which unwraps a
  value that has object `body` and `signature` members. A receipt body that legitimately carries
  extra members named `body` and `signature` (allowed and signed per §2) was therefore hashed as
  the nested decoy: correctly signed receipts were rejected as `signature-invalid` and chain
  links computed by `nextChainLink` committed to the wrong value. 0.2.0 hashes the complete body
  directly with `receiptBodyDigest(body)` / `fingerprint(body)` in issuance, verification and
  chain linking. The wire format is unchanged: receipts whose bodies do not contain those extra
  members hash exactly as before, and the canonicalization/signing rules were not modified. The
  ambiguous convenience helper `receiptDigest` is kept for compatibility with a documented caveat
  (§2.2); new `receiptBodyDigest` is exported. Pinned by the new
  `receipt-extra-envelope-like-members` vector and a regression test.
- **Added (additive):** proof bundles (§10), replay/freshness helpers (§11), conformance vectors
  and runner, JSON Schemas, the reference CLI, and the governance/contributor/roadmap documents.
  Bundle and helper error codes are separate from §6.3. See `CHANGELOG.md` for the complete list
  and `GOVERNANCE.md` for versioning and conformance-level rules.
- No other bugs were found in the 0.1.0 canonicalization, signing, approval or chain logic during
  the 0.2 review; no existing test expectations were changed. The two fixes above are the only
  behaviour changes to existing functions (an error `index` and hashing the complete body
  instead of a misread nested member); both are corrections toward what this specification
  already required. Type-only edits in `src/keys.ts` / tests (casts for strict TypeScript) change
  no runtime behaviour.


## 16. Signed chain checkpoints (checkpointVersion 1)

A **chain checkpoint** is a separate signed artefact — never embedded in a receipt — in which a
signer states that, at `issuedAt`, chain `chainId` had head digest `headDigest` at seq `seq`. It
does not change the receipt/approval/chain wire format or the receipt-v1 conformance suite. Its
format is its own versioned surface (`checkpointVersion`). The checkpoint schema is
`schema/chain-checkpoint.schema.json`.

```json
{
  "checkpointVersion": 1,
  "chainId": "omni-task:task-1",
  "seq": 3,
  "headDigest": "<SHA-256 hex of the canonical receipt body at seq 3>",
  "headReceiptId": "rcpt-3",
  "issuedAt": "2026-12-16T10:05:00.000Z",
  "signer": { "keyId": "audit-checkpoint-key", "id": "audit-host", "name": "Audit host" },
  "signature": { "alg": "ES256", "value": "<base64url IEEE-P1363 r||s>" }
}
```

### 16.1 Fields

| Field | Type | Required | Rule |
| --- | --- | --- | --- |
| `checkpointVersion` | number | yes | MUST be `1` |
| `chainId` | string | yes | non-empty; the chain the checkpoint is about |
| `seq` | integer | yes | `>= 1`; the last covered receipt seq |
| `headDigest` | SHA-256 hex | yes | `receiptBodyDigest` of the receipt body at `seq` |
| `headReceiptId` | string | no | non-empty `body.id` of the receipt at `seq`, when recorded |
| `issuedAt` | timestamp | yes | canonical UTC timestamp (signer-asserted) |
| `signer` | object | yes | `{ keyId: non-empty string, id?: string, name?: string }`; a label, not trust |
| `signature` | object | yes | `{ alg: "ES256", value }` over the checkpoint signing message |

Extra members are allowed. All members except `signature` are the **checkpoint body** and are
covered by the signature and canonical digest; `signature` itself is not.

### 16.2 Digests and signing message

- `checkpointDigest = SHA-256(canonicalJson(checkpoint body))`, i.e. the checkpoint without its
  `signature` member. (Extra members other than `signature` are included.)
- The signer signs the UTF-8 string `omni-receipt-v1:checkpoint:` + `checkpointDigest` with ES256
  (ECDSA P-256 + SHA-256, IEEE-P1363 `r||s` in unpadded base64url), exactly as §3 describes for
  receipts. The distinct `checkpoint:` prefix prevents a checkpoint signature from being replayed
  as a receipt or approval signature, and vice versa.
- `signer.keyId` is a label carried in signed data. Verifiers MUST NOT select or trust a key by
  label alone; pin the signer public key.

### 16.3 Issuance (`createChainCheckpoint`)

`createChainCheckpoint({ receipts, chainId?, signerKeyId, signer?, privateKeyJwk, issuedAt?, now? })`
is async and throws `TypeError`/`RangeError` on invalid input. It:

1. requires a non-empty `receipts` array forming a contiguous chain **from seq 1** (a slice
   starting after seq 1 is rejected): each receipt has object `body` with `body.version === 1`
   and a readable `body.chain`; `chain.seq` is `1..n`; the first `prevReceipt` is `null`; all
   share one non-empty `chainId`; each later `prevReceipt` equals `receiptBodyDigest` of the
   previous body. A mismatch or gap is rejected. Supplied `chainId` (if any) must match.
2. derives `chainId` (from the receipts), `seq = receipts.length`, `headDigest =
   receiptBodyDigest(last body)`, and `headReceiptId` from the last body's `id` when non-empty.
3. builds `signer = { keyId: signerKeyId, id?, name? }` and `issuedAt` (canonical; defaults to
   `now` or the current clock) and signs as in §16.2.
4. does **not** verify receipt signatures; callers should verify the chain against pinned
   issuer/approver keys separately. Extra fields on receipts are covered through
   `receiptBodyDigest` as usual.

### 16.4 Verification (`verifyChainCheckpoint`)

`verifyChainCheckpoint(checkpoint, { signerPublicKeyJwk?, now?, maxAgeMs?, expectedSignerKeyId? })`
accepts untrusted input, MUST NOT throw, and returns
`{ ok, trusted, digest?, checks: { structure, signature, freshness, signerKeyId? }, errors }`.

1. **Structure:** object; `checkpointVersion === 1` (`checkpoint-unsupported-version` otherwise);
   non-empty `chainId`; integer `seq >= 1`; 64-hex `headDigest`; valid `headReceiptId` if present;
   canonical `issuedAt`; `signer` object with non-empty `keyId` and string optional `id`/`name`;
   `signature` envelope `{ alg: "ES256", value }` decoding to exactly 64 bytes
   (`checkpoint-invalid-signature`). Structure violations are `invalid-checkpoint` (or
   `checkpoint-unsupported-version` / `checkpoint-invalid-signature`) and stop.
2. **Digest and label:** compute `checkpointDigest`; if `expectedSignerKeyId` is supplied and
   differs from `signer.keyId`, add `checkpoint-signer-key-id-mismatch` (evaluation continues).
3. **Pinned key:** a checkpoint embeds no key, so `signerPublicKeyJwk` is REQUIRED. If absent,
   add `checkpoint-signer-key-missing` and stop (fail closed). An unusable key is
   `checkpoint-signer-key-invalid`; a bad signature is `checkpoint-signature-invalid`.
4. **Freshness policy:** optional. If `maxAgeMs` is supplied it must be a finite number `>= 0`
   (`checkpoint-invalid-options`). Resolve `now` (invalid -> `checkpoint-invalid-options`); with
   `age = now - issuedAt`: `age < 0` -> `checkpoint-not-yet-valid`; `age > maxAgeMs` ->
   `checkpoint-expired`; otherwise the check passes. Without `maxAgeMs`, no age limit is applied
   (`checks.freshness` is true). This is verifier policy, not a trusted timestamp.
5. **Result:** `ok` iff no errors; `trusted = ok AND signerPublicKeyJwk was supplied` (with the
   fail-closed rule above, `ok` already implies the pin). `checks.signerKeyId` is present only
   when `expectedSignerKeyId` was supplied. Unexpected exceptions yield `ok: false`,
   `trusted: false` and `internal-error`.

Unlike a bundle, there is no "internally consistent but untrusted" mode: `signer.keyId` is
self-declared and no key is embedded.

### 16.5 Verifying a chain against a checkpoint (`verifyChainAgainstCheckpoint`)

`verifyChainAgainstCheckpoint(receipts, checkpoint, options)` accepts
`options` = the `verifyReceiptChain` options other than `start`/`prevDigest` (pinned
`issuerPublicKeyJwk`, optional `approverPublicKeyJwk`, `now`, `requireApproval`,
`expectedIssuerKeyId`, `expectedApproverKeyId`) plus the checkpoint options
(`signerPublicKeyJwk`, `expectedSignerKeyId`, `maxAgeMs`, `now`). The receipts MUST form a full
chain starting at seq 1 (use `verifyReceiptChain` with `start`/`prevDigest` for slices). It never
throws.

1. Verify the checkpoint with `verifyChainCheckpoint` and the receipts with
   `verifyReceiptChain` (from seq 1); errors from both are reported with their codes (chain
   errors keep `index`/`seq`).
2. Only when **both** succeed, compare the chain with the checkpoint:
   - the chain's `chainId` must equal `checkpoint.chainId`, else `checkpoint-chain-mismatch`;
   - the chain must have at least `checkpoint.seq` receipts, else `chain-behind-checkpoint` (the
     chain is shorter than the trusted checkpoint: truncation);
   - `receiptBodyDigest` of the receipt at `checkpoint.seq` must equal `checkpoint.headDigest`,
     else `checkpoint-fork` (path `headDigest`); and its `body.id` must equal `headReceiptId`
     when the checkpoint records one, else `checkpoint-fork` (path `headReceiptId`).
   - Receipts after `checkpoint.seq` are allowed as long as the prefix matches; the checkpoint
     makes no claim about them.
3. Result: `{ ok, trusted, chainId?, checkpointSeq?, receiptsChecked, checks: { checkpoint,
   chainOk }, digest?, chain, errors }`; `chain` is the underlying `verifyReceiptChain` result;
   `ok` iff `errors` is empty; `trusted = ok AND checkpoint.trusted` (which requires the pinned
   signer key and the pinned issuer key used by the chain step).

Checkpoint comparison is skipped when either verification step fails; the corresponding errors
are still reported.

### 16.6 Threat model and limits

- **What a trusted checkpoint detects:** if the verifier obtains the checkpoint through a
  channel it trusts and pins the signer public key, then a presented receipt chain that is
  shorter than `checkpoint.seq` (`chain-behind-checkpoint`) or whose history up to `seq` differs
  from the checkpointed head (`checkpoint-fork`) is detected. This is the anchoring property:
  truncation before `seq` and rewriting/forks at `seq` become detectable.
- **What it does not provide:** no transparency log, no publication or gossip, no witness, no
  trusted timestamp authority, no proof of liveness or of future checkpoints, no key-discovery
  or revocation mechanism. A checkpoint signer who holds the key can sign a checkpoint over a
  fork; a checkpoint for an older seq simply anchors less; a checkpoint whose `seq` lies beyond
  the presented chain can never be satisfied (the chain is behind — this is the detection, not a
  proof that the missing receipts existed); an attacker who suppresses the checkpoint or
  substitutes a different trusted-signed checkpoint wins. Delivery and pinning are the
  verifier's/host's job.
- Checkpoints do not assert the validity of receipt issuer or approver signatures, nor which
  receipts are "the" chain; callers still verify the chain against pinned keys.
- Checkpoints are not part of the 80-case receipt-v1 conformance suite. Since 0.4.0 they have
  their own committed suite, `vectors/checkpoint-v1/` (50 cases, suite
  `omni-receipt-checkpoint-conformance` 1.0.0) §12.1, passed by both implementation paths;
  unit tests (`test/checkpoint.test.ts`) and the structural schema test remain.

### 16.7 Checkpoint error codes

| Code | Raised when |
| --- | --- |
| `invalid-checkpoint` | checkpoint shape invalid, non-canonicalizable, or `signer`/fields missing/mistyped |
| `checkpoint-unsupported-version` | `checkpointVersion !== 1` |
| `checkpoint-invalid-signature` | signature envelope is not `{ alg: "ES256", value }` with a 64-byte base64url value |
| `checkpoint-signer-key-missing` | no `signerPublicKeyJwk` supplied (pinned key required) |
| `checkpoint-signer-key-invalid` | supplied signer key is not a valid P-256 public JWK |
| `checkpoint-signer-key-id-mismatch` | `signer.keyId` differs from `expectedSignerKeyId` |
| `checkpoint-signature-invalid` | signature does not verify over the canonical checkpoint body |
| `checkpoint-invalid-options` | bad `maxAgeMs` or `now` |
| `checkpoint-not-yet-valid` | checkpoint `issuedAt` is after the evaluation time |
| `checkpoint-expired` | `now - issuedAt > maxAgeMs` |
| `checkpoint-chain-mismatch` | chain `chainId` differs from `checkpoint.chainId` |
| `chain-behind-checkpoint` | chain ends before `checkpoint.seq` (or covers no receipts) |
| `checkpoint-fork` | receipt at `checkpoint.seq` has a different digest or `headReceiptId` |
| `internal-error` | unexpected exception |

Plus the §6.3 / §7 receipt and chain codes surfaced by the chain step of
`verifyChainAgainstCheckpoint`.

## 17. Omni task-export bridge (non-normative adapter)

This section describes a **non-normative convenience adapter**, not part of format v1. It maps an
Omni `omni.task.v1` export to format-v1 receipts and an optional bundle. The bridge is
implemented in `src/omni-task.ts` (browser-safe, uses WebCrypto signing) and the CLI
`from-omni-task`. It does not change receipts, approvals or verification.

### 17.1 Input

The export is a JSON object with `schema: "omni.task.v1"`, `exportedAt`, `task` (with
`id`, `agentId?`, `status?`, `createdAt?`, `updatedAt?`, `steps[]`), optional `approvals[]`
(filtered to the task) and optional `audit[]`. Step fields used: `id`, `service`, `action`,
`input`, `status` (`pending | running | done | failed | skipped | awaitingApproval`),
`riskLevel`, `reversibility`, `approvalSnapshotId?`, `approvalGranted?`, `startedAt?`,
`finishedAt?`, `errorCode?`. Approval fields used: `id`, `taskId?`, `stepId`, `snapshotId?`,
`status`, `decidedAt?`, `approvedAt?`, `createdAt?`, `assigneeId?`. Audit fields used only for
timestamps: `stepId?`, `taskId?`, `ts`. Omni timestamps are epoch milliseconds; parseable strings
are accepted defensively.

Defensive validation: missing `approvals`/`audit` is allowed; unknown members are ignored; a
non-object export, wrong `schema`, missing/invalid `task`/`task.steps`, non-array
`approvals`/`audit`, or an approval entry without a non-empty `id`, `stepId` or `status` is a
structured error (`invalid-export`, `unsupported-schema`, `invalid-task`, `invalid-approval`).
The library functions never throw on malformed exports; they return `ok: false` with `errors`.

### 17.2 Mapping

| Export | Receipt | Rule |
| --- | --- | --- |
| step status `done` / `failed` / `skipped` | one receipt each | outcome `succeeded` / `failed` / `blocked`; `pending`, `running`, `awaitingApproval` and unknown statuses are skipped and listed, and do not consume a chain seq |
| `step.service`, `step.action` | `action.service`, `action.action` | non-empty strings required; otherwise a structured `invalid-step` error and the step is skipped |
| `step.input` | `params` -> `action.paramsFingerprint` | params are never stored; `resource` = first non-empty string among `input.repo`, `input.path`, `input.query`, `input.target`, `input.service`, else `omni-task:<taskId>#step:<stepId>` |
| `step.riskLevel`, `step.reversibility` | `decision.risk`, `decision.reversibility` | recognised value kept, else `unknown` |
| matching Approval / `approvalGranted` | `decision.decision` | a matching `rejected` Approval with no approved match -> `denied`; a matching `approved` Approval or `approvalGranted === true` -> `approved`; else `auto-approved` (derived heuristic: the export has no policy verdict) |
| `task.agentId` | `actor` | `{ type: "agent", id: task.agentId || "omni-agent" }` unless overridden |
| `task.id` | `chain` | `chainId = "omni-task:" + task.id`, `seq` 1..n over emitted receipts, `prevReceipt` via `nextChainLink` |
| `step.startedAt`/`finishedAt` | `outcome.startedAt`/`finishedAt` | fallbacks: earliest/latest audit entry for the step, then `task.createdAt`/`task.updatedAt`, then `exportedAt`, then bridge time; `finishedAt` is clamped to be `>= startedAt`; `issuedAt` is the bridge run time (`now` option); audit entries are used for nothing else (`auditAnchor` is not set) |

**Approval attestation:** if a step matches an `approved` Approval (by `stepId` or
`snapshotId`, ignoring approvals whose `taskId` belongs to another task) **and** an approver
private key is supplied, the bridge signs an approval attestation now: `actor`, service,
action, resource and `paramsFingerprint` bind the receipt; `approver` id =
`options.approverId` or `approval.assigneeId` or `omni-approver`; `approver.keyId` = the supplied
approver key label; `approvalId` = `approval.id`; `approvedAt` = `decidedAt` (fallback
`approvedAt`, `createdAt`); `expiresAt` = `max(approvedAt + 1h, startedAt + 1h)` because Omni
stores no expiry (chosen so verification at execution time succeeds); the signed `note` records
that this is a bridge co-signature. If `approvedAt` is after `startedAt` the bridge refuses to
backdate and issues the receipt without an attestation (warning). With an approved record but no
approver key the receipt is issued without an attestation (decision still `approved`; warning).

### 17.3 Output and caveats

- Receipts are ordinary format-v1 receipts; the bundle (`createReceiptBundle`) embeds the issuer
  and approver **public** keys (private `d` stripped), all receipts, a `createdAt` and a `note`
  repeating the caveat. Verify with `verifyReceiptBundle` against pinned keys.
- **Omni did not issue these receipts or approvals.** The bridge operator's issuer key signs the
  mapping and the approver key signs a derived approval attestation at bridge run time, not at
  Omni approval time. The adapter does not verify Omni's audit chain, identity of the approver,
  or the authenticity of the export. Omni's approval record carries no expiry; the derived
  `expiresAt` is a bridge policy, not an Omni statement. A verifier must not describe the result
  as "signed by Omni" or "approved in Omni at that time"; the caveat is repeated in the signed
  approval `note` and the bundle `note`.
- Library API: `validateOmniTaskExport`, `receiptsFromOmniTaskExport`,
  `bundleFromOmniTaskExport`; error codes `invalid-export`, `unsupported-schema`, `invalid-task`,
  `invalid-step`, `invalid-approval`, `invalid-options`, `no-settled-steps`, `issuance-failed`.
  CLI exit codes: 0 bridged and written; 1 export/options invalid or nothing settled; 2 usage,
  I/O, parse or key-file error. Private key material is never printed or embedded in output.
- The bridge is not covered by conformance vectors.

## 18. Changes in 0.3 (format v1 compatibility)

- **Wire format unchanged.** Canonical JSON, SHA-256/digests, signing messages and prefixes,
  ES256/IEEE-P1363 encoding, receipt/approval fields and closed value sets, approval binding and
  time rules, chain rules, receipt/approval/chain/bundle verification semantics and the receipt
  error vocabulary are unchanged from 0.2.0. The committed receipt-v1 suite remains 80 cases /
  suite `1.0.0`; fixtures and expectations were not modified. Receipts and approval
  attestations issued under 0.1.0/0.2.0 verify unchanged.
- **Added:** signed chain checkpoints (`src/checkpoint.ts`, `checkpointVersion: 1`,
  `schema/chain-checkpoint.schema.json`, §16) with their own error codes and unit tests; an
  independent Node/OpenSSL conformance implementation (`tools/openssl-verifier.ts`) implementing
  the adapter contract, CLI `conformance --implementation reference|openssl`, and tests that run
  all 80 vectors through both implementations and compare them directly (§12.1); the
  non-normative Omni task-export bridge (`src/omni-task.ts`, CLI `from-omni-task`, §17);
  `tools/README.md`; additional tests (102 total).
- **No behaviour change to existing verification/issuance APIs or to the CLI's `verify*`
  commands.** The CLI gained the `--implementation` option on `conformance` (default remains
  `reference`) and the new `from-omni-task` command. The only changed existing test expectations
  are the package version (`0.3.0`) and the schema count/list; no vector or wire expectation
  changed.
- **Not added:** an independent third-party implementation (the two paths share an author), an
  external security audit, a transparency log/witness/trusted timestamp, trusted-head or
  checkpoint distribution, revocation/key discovery, or general CLI issuing commands.

## 19. Signed key-rotation statements (rotationVersion 1)

A **key-rotation statement** is a separate signed artefact — never embedded in a receipt — in
which the holder of an OLD key endorses a NEW key. It does not change the receipt/approval/chain/
bundle/checkpoint wire format. Its schema is `schema/key-rotation.schema.json`. Rotation
statements are not part of either committed conformance suite in 0.4.0; they are specified here
and covered by reference unit tests (`test/rotation.test.ts`).

```json
{
  "rotationVersion": 1,
  "oldKey": { "keyId": "issuer-2026", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" } },
  "newKey": { "keyId": "issuer-2027", "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" } },
  "issuedAt": "2026-12-16T10:00:00.000Z",
  "notBefore": "2026-12-16T10:05:00.000Z",
  "reason": "annual rotation",
  "signature": { "alg": "ES256", "value": "<base64url IEEE-P1363 r||s>" }
}
```

### 19.1 Fields

| Field | Type | Required | Rule |
| --- | --- | --- | --- |
| `rotationVersion` | number | yes | MUST be `1` |
| `oldKey` | object | yes | `{ keyId: non-empty string, publicKeyJwk?: P-256 public JWK }`; the endorsing key. `publicKeyJwk` is optional in the wire shape, but `resolveRotatedKey` requires it to link statements by fingerprint; `verifyKeyRotation` can accept its absence when the caller pins `expectedOldKeyJwk` |
| `newKey` | object | yes | `{ keyId: non-empty string, publicKeyJwk: P-256 public JWK }`; the endorsed key. MUST differ from the old key (keyId and, when old public material is present, fingerprint) |
| `issuedAt` | timestamp | yes | canonical UTC timestamp (old-key-asserted) |
| `notBefore` | timestamp | no | canonical UTC timestamp; MUST NOT be before `issuedAt`; effectiveness policy |
| `reason` | string | no | non-empty string when present |
| `signature` | object | yes | `{ alg: "ES256", value }` over the rotation signing message |

Public-key positions MUST NOT contain private `d`. Extra members are allowed and, except
`signature`, are covered by the signature/digest.

### 19.2 Digest and signing message

- `rotationDigest = SHA-256(canonicalJson(statement without its signature member))` (extra
  members other than `signature` are included).
- The old key signs `omni-receipt-v1:rotation:` + `rotationDigest` with ES256 as in §3. The
  distinct `rotation:` prefix prevents replay as a receipt/approval/checkpoint/revocation
  signature and vice versa.
- `oldKey.keyId` and `newKey.keyId` are labels. Trust comes from the verifier pinning the OLD
  public key (or its fingerprint); the embedded `oldKey.publicKeyJwk` alone is not a pin.

### 19.3 Issuance (`createKeyRotation`)

`createKeyRotation({ oldKeyId, oldPrivateKeyJwk, newKeyId, newPublicKeyJwk, issuedAt?, notBefore?,
reason?, now? })` is async and throws `TypeError`/`RangeError` on invalid input:

1. `oldKeyId`/`newKeyId` non-empty and different; `oldPrivateKeyJwk` a usable P-256 private JWK;
   `newPublicKeyJwk` a usable P-256 public JWK without `d`; the new key differs from the old key.
2. `issuedAt` canonical (defaults to `now` or the clock); `notBefore` canonical and not before
   `issuedAt`; `reason` non-empty when supplied.
3. Builds `oldKey = { keyId: oldKeyId, publicKeyJwk: <essential public half of oldKey> }`,
   `newKey = { keyId: newKeyId, publicKeyJwk: <essential new public JWK> }` and signs as in §19.2.
4. Does **not** revoke the old key, does **not** rewrite existing receipts, and stores no private
   material.

### 19.4 Verification (`verifyKeyRotation`)

`verifyKeyRotation(statement, { expectedOldKeyJwk?, expectedOldKeyId?,
expectedOldKeyFingerprint?, now? })` accepts untrusted input, MUST NOT throw, and returns `{ ok,
trusted, digest?, oldKeyFingerprint?, newKeyFingerprint?, checks: { structure, oldKey, signature,
effective }, errors }`.

1. **Structure:** object; `rotationVersion === 1` (`rotation-unsupported-version` otherwise);
   old/new key shapes; non-empty distinct keyIds; new key differs from old; canonical timestamps;
   `notBefore >= issuedAt`; signature envelope (`rotation-invalid-signature`). Violations are
   `invalid-rotation` (or `rotation-unsupported-version` / `rotation-invalid-signature`) and stop.
2. **Digest/label:** compute `rotationDigest`. If `expectedOldKeyId` is supplied and differs from
   `oldKey.keyId`, add `rotation-old-key-id-mismatch` (evaluation continues).
3. **Old-key pin (required):** one of `expectedOldKeyJwk` or `expectedOldKeyFingerprint` MUST be
   supplied; otherwise add `rotation-old-key-missing` and stop (fail closed). An unusable JWK is
   `rotation-old-key-invalid`. A pin that disagrees with the statement's embedded old public key
   (or with the other pin) is `rotation-old-key-mismatch` and stop. A fingerprint pin resolves
   the embedded `oldKey.publicKeyJwk`. `checks.oldKey` is true once a pin matched.
4. **Signature:** verify the ES256 signature over the rotation signing message with the pinned
   old key; failure is `rotation-signature-invalid`.
5. **Effectiveness:** if `notBefore` is present, resolve `now` (invalid ->
   `rotation-invalid-options`); `now < notBefore` -> `rotation-not-yet-effective`; otherwise the
   check passes. Without `notBefore`, `checks.effective` is true.
6. **Result:** `ok` iff no errors; `trusted = ok AND a pinned old key was supplied` (with the
   fail-closed rule, `ok` implies the pin). Unexpected exceptions yield `ok: false`,
   `trusted: false` and `invalid-rotation`.

### 19.5 Chain resolution (`resolveRotatedKey` / `verifyKeyRotationChain`)

`resolveRotatedKey({ rootPublicKeyJwk, rootKeyId?, statements, now?, expectedKeyId?,
expectedKeyFingerprint?, expectedPublicKeyJwk? })` accepts untrusted input, MUST NOT throw, and
returns `{ ok, trusted, currentKey?: { keyId?, publicKeyJwk, fingerprint }, chain, errors }`.
`verifyKeyRotationChain` is an alias.

1. Validate the pinned root key (usable P-256 public JWK; no `d`), `statements` (array), `now`
   and expectation options. Validate every statement structurally; an invalid statement fails
   the resolution. Chain walking matches keys by fingerprint, so each statement MUST carry
   `oldKey.publicKeyJwk`; a statement without it is `rotation-gap`.
2. Start at `current = { keyId: rootKeyId (when supplied), publicKeyJwk: root, fingerprint }`.
3. Repeatedly find unused statements whose `oldKey.publicKeyJwk` fingerprint equals the current
   key fingerprint:
   - none: stop. If an unused statement claims the current `keyId` but carries a different old
     key, report `rotation-gap` (a forged/broken link). Statements that do not connect to the
     pinned root are ignored.
   - more than one: if they endorse the same new-key fingerprint -> `rotation-duplicate`; else
     `rotation-branching`; stop.
   - exactly one: if the current `keyId` is known and `oldKey.keyId` differs ->
     `rotation-key-id-mismatch`; verify the statement signature with the **current** key
     (`rotation-signature-invalid` / `rotation-old-key-invalid`); if `now < notBefore` ->
     `rotation-not-yet-effective`; if the new key fingerprint or keyId was already visited ->
     `rotation-cycle`; otherwise append the statement to `chain` and move `current` to the new
     key (`keyId = newKey.keyId`, essential public JWK, fingerprint). Errors stop the walk at the
     last good key.
4. After the walk, if there are no errors, apply optional expectations: `expectedKeyId`,
   `expectedKeyFingerprint`, `expectedPublicKeyJwk` must match the resolved key, otherwise
   `rotation-unexpected-key` (this is how the caller detects a missing statement/gap; with no
   expectation, a missing link that nothing refers to is indistinguishable from "no further
   rotation").
5. `ok` iff no errors; `trusted = ok` (the root key was pinned by the caller).
6. Limits: the walk does not check revocation, receipt validity/freshness, or whether the root
   key itself is still trusted. Combine with `verifyRevocationList`/`checkRevocation` and the
   receipt verifiers.

### 19.6 Threat model and limits

- A valid statement proves the **old private-key holder** signed an endorsement of the new
  public key at the signed time — **only if the old key was uncompromised**. A stolen old key can
  endorse an attacker's key; nothing here detects that. 
- A rotation is **not revocation** of the old key, **not** proof the new key is uncompromised,
  **not** a statement that the old key stopped signing, and **not** a rewrite of existing
  receipts. Receipts reference the `keyId` they were signed with; a verifier that wants to accept
  a new key resolves the chain from its pinned root and verifies against the resolved key.
- There is no registry, publication, gossip, timestamp authority or key discovery. Distribution of
  root pins and rotation statements is the verifier's/host's job. `notBefore` is verifier policy
  against a self-asserted clock.
- Rotation statements are not covered by conformance vectors in 0.4.0.

### 19.7 Rotation error codes

| Code | Raised when |
| --- | --- |
| `invalid-rotation` | statement/key/id/timestamp shape invalid or canonicalization failed |
| `rotation-unsupported-version` | `rotationVersion !== 1` |
| `rotation-invalid-signature` | signature envelope malformed |
| `rotation-invalid-options` | bad option/time/fingerprint value |
| `rotation-old-key-missing` | no pinned old key (JWK or fingerprint) supplied, or fingerprint pin without embedded old key |
| `rotation-old-key-invalid` | pinned/root key unusable, or a private key in a public-key position |
| `rotation-old-key-mismatch` | pinned old key/fingerprint disagrees with the statement's old key or with the other pin |
| `rotation-old-key-id-mismatch` | `oldKey.keyId` differs from `expectedOldKeyId` |
| `rotation-key-id-mismatch` | chain walk: statement `oldKey.keyId` differs from the current keyId |
| `rotation-signature-invalid` | signature does not verify with the pinned/current old key |
| `rotation-not-yet-effective` | evaluation time is before `notBefore` |
| `rotation-branching` | two statements from the current key endorse different new keys |
| `rotation-duplicate` | two statements from the current key endorse the same new key |
| `rotation-cycle` | the walk returns to a key/keyId already visited |
| `rotation-gap` | unlinkable statement: no `oldKey.publicKeyJwk`, or claims the current keyId with different key material |
| `rotation-unexpected-key` | resolved key does not match an expected keyId/fingerprint/public key |

## 20. Signed revocation lists / status (revocationVersion 1)

A **revocation list** is a separate signed artefact — never embedded in a receipt — in which a
revoker states that certain receipt ids, approval ids or keys are revoked. It does not change the
receipt/approval/chain/bundle/checkpoint/rotation wire format. Its schema is
`schema/revocation-list.schema.json`. Revocation lists are not part of either committed
conformance suite in 0.4.0; they are specified here and covered by reference unit tests
(`test/revocation.test.ts`).

```json
{
  "revocationVersion": 1,
  "listId": "revocation-2026-12-16",
  "issuer": { "keyId": "status-authority-key", "id": "acme-status", "name": "Acme status" },
  "issuedAt": "2026-12-16T10:03:00.000Z",
  "nextUpdateAt": "2026-12-16T11:03:00.000Z",
  "entries": [
    { "kind": "receipt", "id": "rcpt-123", "digest": "<optional receiptBodyDigest(body)>", "revokedAt": "2026-12-16T10:02:00.000Z", "reason": "issued in error" },
    { "kind": "approval", "id": "appr-9", "revokedAt": "2026-12-16T10:02:00.000Z" },
    { "kind": "key", "id": "issuer-2026", "fingerprint": "<optional key fingerprint>", "revokedAt": "2026-12-16T10:02:00.000Z" }
  ],
  "signature": { "alg": "ES256", "value": "<base64url IEEE-P1363 r||s>" }
}
```

### 20.1 Fields and entries

| Field | Type | Required | Rule |
| --- | --- | --- | --- |
| `revocationVersion` | number | yes | MUST be `1` |
| `listId` | string | yes | non-empty; assigned by the issuer (default at creation: random `revocation-<32 hex>`) |
| `issuer` | object | yes | `{ keyId: non-empty string, id?: string, name?: string }`; key label/organisation labels, not trust |
| `issuedAt` | timestamp | yes | canonical UTC timestamp |
| `nextUpdateAt` | timestamp | no | canonical UTC timestamp; MUST be after `issuedAt`; at/after it the list MUST NOT be used |
| `entries` | array | yes | entries as below; `(kind,id)` pairs MUST be unique; may be empty |
| `signature` | object | yes | `{ alg: "ES256", value }` over the revocation signing message |

A **revocation entry** is `{ kind, id, digest?, fingerprint?, revokedAt, reason? }`:
`kind` in `receipt | approval | key`; `id` a non-empty string (receipt id, approval id, or
keyId/key fingerprint for `key`); optional 64-lowercase-hex `digest` (receipt: `receiptBodyDigest`
of the revoked body; approval: `approvalDigest` of the revoked payload) and optional 64-hex
`fingerprint` (key entries); `revokedAt` canonical UTC timestamp (defaults to `issuedAt` at
creation); optional `reason` string. Unknown kinds, missing ids, malformed digests/fingerprints,
non-canonical timestamps and duplicate `(kind,id)` pairs are structural/entry errors. Extra
members are allowed; except `signature`, they are covered by the signature/digest.

### 20.2 Digest and signing message

- `revocationListDigest = SHA-256(canonicalJson(list without its signature member))` (extra
  members other than `signature` are included).
- The revoker signs `omni-receipt-v1:revocation:` + `revocationListDigest` with ES256 as in §3.
  The distinct `revocation:` prefix prevents replay as a receipt/approval/checkpoint/rotation
  signature and vice versa.
- `issuer.keyId`/`issuer.id`/`issuer.name` are labels. The verifier MUST pin the revoker public
  key; the list embeds no key. Lists may be signed by the issuer key or by a separate status-
  authority key; that is a policy choice, not something the format infers.

### 20.3 Issuance (`createRevocationList`)

`createRevocationList({ issuerKeyId, issuer?, privateKeyJwk, entries, issuedAt?, nextUpdateAt?,
listId?, now? })` is async and throws `TypeError`/`RangeError` on invalid input: non-empty
`issuerKeyId`; issuer labels strings; usable P-256 private JWK (no public key accepted); entries
an array of objects with valid kind/id/digest/fingerprint/reason, canonicalizable `revokedAt`
(defaults to `issuedAt`), no duplicate `(kind,id)`; `issuedAt` canonical (defaults to `now` or the
clock); `nextUpdateAt` canonical and after `issuedAt`; `listId` non-empty (default random). It
builds `issuer = { keyId, id?, name? }`, signs as in §20.2, stores no private material, and does
not fetch, publish or distribute anything.

### 20.4 Verification (`verifyRevocationList`)

`verifyRevocationList(list, { signerPublicKeyJwk?, now?, maxAgeMs?, requireFresh? })` accepts
untrusted input, MUST NOT throw, and returns `{ ok, trusted, digest?, listId?, checks: { structure,
signature, freshness }, errors }`.

1. **Structure/entries:** all of §20.1, including duplicate detection
   (`revocation-duplicate-entry`) and the signature envelope (`revocation-invalid-signature`);
   version mismatch is `revocation-unsupported-version`; other shape violations are
   `invalid-revocation-list`. Violations stop.
2. **Digest and pinned revoker key:** compute `revocationListDigest`. `signerPublicKeyJwk` is
   REQUIRED (fail closed: `revocation-signer-key-missing`). An unusable key is
   `revocation-signer-key-invalid`. Verify ES256 over the revocation signing message; failure is
   `revocation-signature-invalid`.
3. **Freshness policy:** validate `maxAgeMs` (finite >= 0) and `requireFresh` (boolean) ->
   `revocation-invalid-options`; resolve `now` (defaults to the clock; invalid ->
   `revocation-invalid-options`). Let `age = now - issuedAt`:
   - `issuedAt > now` -> `revocation-list-not-yet-valid`;
   - `nextUpdateAt` present and `now >= nextUpdateAt` -> `revocation-list-expired`;
   - `maxAgeMs` present and `age > maxAgeMs` -> `revocation-list-expired`;
   - `requireFresh === true` and neither `nextUpdateAt` nor `maxAgeMs` is present ->
     `revocation-list-stale`;
   - otherwise freshness passes. `checks.freshness` is true iff no freshness error was added.
   Freshness is verifier policy against the verifier's clock; without `nextUpdateAt`/`maxAgeMs`
   (and without `requireFresh`) no age limit is applied.
4. **Result:** `ok` iff no errors; `trusted = ok AND a pinned signer key was supplied` (with the
   fail-closed rule, `ok` implies the pin). Unexpected exceptions yield `ok: false`,
   `trusted: false` and `invalid-revocation-list`.

### 20.5 Matching (`checkRevocation` / `isRevoked`)

`checkRevocation({ receipt?, approval?, issuerKeyId?, approverKeyId?, issuerKeyFingerprint?,
approverKeyFingerprint? }, lists)` never throws and returns `{ revoked, matches, errors }` with
`matches: [{ listId, kind, id, digestMatch?, fingerprint?, revokedAt?, reason? }]`.
`isRevoked(subject, lists)` is a boolean wrapper.

- **Important:** `checkRevocation` only matches entries. It does **NOT** verify list signatures or
  freshness. Callers MUST pass only lists authenticated with `verifyRevocationList` (pinned
  revoker key + freshness policy) or obtained over a trusted channel. Malformed list shapes are
  reported in `errors` and skipped.
- A `receipt` subject yields `receipt.body.id`, its body digest (`receiptBodyDigest`), the issuer
  `keyId`, and (when an approval is embedded) the approval id, approval digest and approver
  `keyId`. An `approval` subject yields the approval id, approval digest and approver `keyId`.
  Explicit `issuerKeyId`/`approverKeyId`/fingerprint options are merged with (and fill gaps in)
  what is derived from the subject.
- `kind: 'receipt'`: matches when `entry.id` equals the receipt id; if `entry.digest` is present
  it MUST equal the receipt body digest (otherwise no match), and the match reports
  `digestMatch: true`. A missing body digest or a different one does not match a digest-bearing
  entry.
- `kind: 'approval'`: matches `approval.payload.approvalId`; optional `entry.digest` must equal
  `approvalDigest(payload)` and yields `digestMatch: true`.
- `kind: 'key'`: matches an issuer/approver key identity: an entry `id` equal to the target keyId
  or target fingerprint, or an entry `fingerprint` equal to the target fingerprint or target
  keyId (so a keyId that is itself a fingerprint matches an entry fingerprint). An entry whose
  `id` matches the caller's keyId label matches even if its extra `fingerprint` field differs;
  the caller chooses which identity to query.
- `revoked` is true iff at least one entry matched. `revokedAt` is an entry field, not a validity
  window: it does not gate matching and does not by itself invalidate signatures made earlier.

### 20.6 Threat model and limits

- Revocation only works if the verifier obtains a **current, authenticated** list over a channel
  it trusts and pins the revoker public key. `issuer.*` labels are not trust. There is **no push,
  online OCSP-like lookup, gossip, transparency log, key discovery or freshness oracle**.
- A stale or suppressed list (or no list) can make a revoked artefact look valid; the signer can
  also issue a list that omits an entry. Enforce `nextUpdateAt` and/or `maxAgeMs`/`requireFresh`,
  fetch over a trusted channel, and treat lists as one input to policy.
- Revocation is **not** retroactive proof of safety; non-revocation is not proof that something
  was safe, correctly authorised, or that a key was uncompromised. A revocation recorded after a
  signature does not by itself make that signature invalid.
- Existing receipts/approvals are not rewritten when revoked. No convenience wrapper
  (`verifyReceiptWithRevocation`) is provided; compose `verifyReceipt`/`verifyReceiptBundle` with
  `verifyRevocationList` + `checkRevocation` so authentication, freshness and trust stay explicit.
- Revocation lists are not covered by conformance vectors in 0.4.0.

### 20.7 Revocation error codes

| Code | Raised when |
| --- | --- |
| `invalid-revocation-list` | list/entry shape invalid, canonicalization failed, or (in checking) a malformed list shape |
| `revocation-unsupported-version` | `revocationVersion !== 1` |
| `revocation-invalid-signature` | signature envelope malformed |
| `revocation-duplicate-entry` | duplicate `(kind,id)` entry in a list |
| `revocation-invalid-options` | bad `maxAgeMs`/`now`/`requireFresh` option, or malformed check subject/lists |
| `revocation-signer-key-missing` | no pinned revoker key supplied (fail closed) |
| `revocation-signer-key-invalid` | pinned revoker key unusable |
| `revocation-signature-invalid` | signature does not verify over the canonical list body with the pinned revoker key |
| `revocation-list-not-yet-valid` | `issuedAt` is after the evaluation time |
| `revocation-list-expired` | `now >= nextUpdateAt`, or `now - issuedAt > maxAgeMs` |
| `revocation-list-stale` | `requireFresh` was set but the list has neither `nextUpdateAt` nor a `maxAgeMs` policy |

## 21. CLI lifecycle and anchoring integration

The CLI surface in §12.3 is extended in 0.4. This section states the integration semantics; the
README CLI reference and `omni-receipt --help` are authoritative for flags.

- **`checkpoint create` / `verify-checkpoint`:** create signs a checkpoint over a receipt chain
  from seq 1 (array or `{ "receipts": [...] }`) with a private key file; it does not verify the
  receipt signatures and does not write a checkpoint for a non-contiguous/sliced chain (exit 1).
  `verify-checkpoint` verifies structure, signature and optional freshness against a pinned
  public key file (`--signer-key`); it never accepts private material in that position (exit 2).
- **`verify-chain --checkpoint <checkpoint.json> --checkpoint-key <public-key.json>`:** runs
  `verifyChainAgainstCheckpoint` over the chain plus checkpoint. The checkpoint signer key is a
  separate pin (`--checkpoint-key`, optional label check `--checkpoint-key-id`, optional
  `--checkpoint-max-age-ms`); it is never assumed to be the receipt issuer key. Because the
  combined verification requires a complete chain from seq 1, `--start`/`--prev` cannot be
  combined with `--checkpoint` (usage error, exit 2). JSON output is the
  `verifyChainAgainstCheckpoint` result (`ok`, `trusted`, `chainId`, `checkpointSeq`,
  `receiptsChecked`, `checks.checkpoint`, `checks.chainOk`, `digest`, `chain`, `errors`).
  `--require-trusted` requires `--checkpoint` and exits 1 unless the combined result is trusted
  (which requires the pinned issuer and checkpoint-signer keys).
- **`verify-bundle --checkpoint ...`:** runs normal bundle verification and additionally
  `verifyChainAgainstCheckpoint` over the bundled `receipts`. Because that function verifies a
  chain against one issuer key (and one approver key), the CLI requires exactly one pinned
  `--issuer-key` and at most one pinned `--approver-key`, a chain from seq 1 (`--chain-start` must
  be 1/omitted; `--chain-prev` is rejected), and a pinned `--checkpoint-key`. The combined JSON
  result keeps the bundle fields and adds `checkpoint` (the chain/checkpoint result); top-level
  `ok` and `trusted` become the conjunction of the bundle and checkpoint results (`trust` still
  describes the bundle step only). `--require-trusted`
  therefore requires both to be trusted. Without `--checkpoint`, verify-bundle semantics are
  unchanged.
- **Rotation/revocation commands:** `rotation create` / `verify-rotation` (and alias
  `rotation verify`), `revocation create`, `verify-revocation`, and `check-revocation` wrap §19
  and §20. `rotation create` defaults `--old-key-id`/`--new-key-id` to the key file's `keyId` or
  the key fingerprint; `revocation create` defaults `--signer-key-id` the same way and accepts
  the entries as an array or `{ "entries": [...] }`; `check-revocation` parses the subject,
  authenticates every supplied list against the pinned revoker key(s) and freshness policy
  (`--now`, `--max-age-ms`, `--require-fresh`) — lists that fail are **not** used for matching —
  and then matches receipt/approval/key entries. Exit 0 means the check ran and the subject is
  not revoked; exit 1 means revoked, a list failed authentication/freshness, or a subject could
  not be parsed as a bundle; exit 2 is usage/I/O/key-file error.
- Signing commands never print private key material and never copy `d` into an artefact; public
  key positions reject private key files. They read/write only the local files named. They are
  not a hardened signing service or HSM.
- The conformance CLI defaults to `--suite all` and the reference implementation; both suites
  can be run through the independent implementation in `tools/openssl-verifier.ts` (§12.1). The
  independent path does not implement rotation or revocation verification; those are reference-
  only in 0.4.0.

## 22. Changes in 0.4 (format v1 compatibility)

- **Wire format unchanged.** Canonical JSON, SHA-256/digests, signing messages and prefixes for
  receipts/approvals, ES256/IEEE-P1363 encoding, receipt/approval/chain/bundle/checkpoint fields
  and closed value sets, verification semantics and the receipt error vocabulary are unchanged
  from 0.3.0. The committed receipt-v1 suite remains **80 cases / 42 fixtures** with suite
  version `1.0.0`; its fixtures and expectations were not modified.
- **Added — checkpoint conformance:** `vectors/checkpoint-v1/` (suite
  `omni-receipt-checkpoint-conformance` 1.0.0, `checkpointVersion: 1`, **50 cases / 34 fixture
  files**), browser-safe runners `runCheckpointConformanceVectors()` and
  `runAllConformanceSuites()`, reference adapters, and an independent checkpoint implementation
  (verify, chain-against-checkpoint, issuance) in `tools/openssl-verifier.ts` with its own
  canonical JSON/SHA-256/ES256. Both implementation paths pass 80 receipt-v1 + 50 checkpoint-v1
  cases; tests compare both directly case-by-case. CLI `conformance` gains `--suite
  receipt-v1|checkpoint-v1|all` (default `all`), per-suite JSON results and cumulative totals;
  `--vectors DIR` still runs a single directory (suite inferred from the manifest when `--suite`
  is omitted).
- **Added — rotation:** browser-safe `src/rotation.ts` (`createKeyRotation`, `verifyKeyRotation`,
  `resolveRotatedKey` / `verifyKeyRotationChain`, `validateKeyRotation`, `rotationDigest`,
  `rotationSigningMessage`), `schema/key-rotation.schema.json`, 11 unit tests, CLI `rotation
  create` / `verify-rotation`. Separate `rotationVersion: 1` artefact; no vectors; reference-only
  (no independent implementation).
- **Added — revocation:** browser-safe `src/revocation.ts` (`createRevocationList`,
  `verifyRevocationList`, `checkRevocation`, `isRevoked`, `validateRevocationList`,
  `revocationListDigest`, `revocationSigningMessage`), `schema/revocation-list.schema.json`, 11
  unit tests, CLI `revocation create` / `verify-revocation` / `check-revocation`. Separate
  `revocationVersion: 1` artefact; no vectors; reference-only.
- **Added — CLI/anchoring integration:** `checkpoint create`, `verify-checkpoint`, `--checkpoint`
  (+ `--checkpoint-key`, `--checkpoint-key-id`, `--checkpoint-max-age-ms`) on `verify-chain` and
  `verify-bundle`, `--require-trusted` semantics for the combined result, and the lifecycle
  commands of §21. New end-to-end CLI tests. Private key material is never printed or embedded;
  private keys are rejected in public-key positions.
- **Schemas:** 4 -> 6 (`key-rotation.schema.json`, `revocation-list.schema.json`); the existing
  four are unchanged. Checkpoint-v1 fixtures have `schemaExpectations` checked against the
  checkpoint/receipt schemas.
- **Tests/docs:** 102 -> **144 tests** (`node --test`); new `test/checkpoint-vectors.test.ts`,
  `test/rotation.test.ts`, `test/revocation.test.ts`, `test/cli-lifecycle.test.ts`; updated
  conformance/version/schema assertions in existing tests. New `vectors/checkpoint-v1/README.md`;
  `tools/README.md`, README, GOVERNANCE, CONTRIBUTING, ROADMAP, SECURITY and CHANGELOG updated.
  Package `0.4.0`.
- **Not added:** an independent third-party implementation (both paths share an author), an
  external security audit, a transparency log/witness/publication channel or trusted timestamp,
  online status/OCSP-like lookup or key discovery, rotation/revocation conformance vectors or an
  independent rotation/revocation implementation, receipt/approval wire changes, general receipt
  issuing CLI commands, multi-approver/threshold approvals, or real pilots.
