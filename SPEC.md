# omni-receipt — specification (v0.1)

Status: **proposed open format, version 0.1**. This document is normative for `omni-receipt`
0.1.x; the test suite checks the behaviour described here. It is not an IETF/ISO/W3C standard,
has not been through independent security review, and no adoption is claimed. The key words
MUST, MUST NOT, SHOULD and MAY are used in the usual requirements sense.

## 1. Scope and status

This specification defines:

1. **Agent Action Receipts**: a JSON envelope with one issuer-signed receipt body.
2. **Approval attestations**: an optional, separately signed payload that the issuer embeds in
   the receipt, binding an approver to the exact action and parameters fingerprint.
3. **Receipt chains**: optional `chainId` / `seq` / `prevReceipt` links that let receipts form
   an append-only hash-linked ledger.
4. **Verification**: the offline algorithm and the closed error vocabulary.

Version 1 fixes the algorithms to SHA-256 and ECDSA P-256 with SHA-256 (JWA `ES256`). There is
no algorithm negotiation or agility in v0.1; a verifier that sees another `alg`, another body
`version` or a non-P-256 key MUST reject. Changing any of these rules requires a new version and
a new signing prefix.

Out of scope (§10): policy decisions, identity/KYC, key discovery, revocation, transparency logs,
trusted timestamping, storage, transport, encryption, sandboxing, and any network interaction.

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
  covered by the signature and canonical digest; v0.1 verifiers MUST ignore their meaning and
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
specified further here).

### 2.2 Fingerprints, digests and signed messages

| Name | Definition |
| --- | --- |
| `paramsFingerprint(params)` | `SHA-256(canonicalJson(params))` as hex |
| `approvalDigest(payload)` | `SHA-256(canonicalJson(payload))` as hex |
| `receiptDigest(body)` | `SHA-256(canonicalJson(body))` as hex |
| `approvalSigningMessage(payload)` | UTF-8 of `"omni-receipt-v1:approval:" + approvalDigest(payload)` |
| `receiptSigningMessage(digest)` | UTF-8 of `"omni-receipt-v1:receipt:" + digest` |

`body` is the receipt's complete signed object, including any embedded approval, chain link,
audit anchor and display data. `payload` is the approval's complete signed object.

## 3. Keys and signatures

- **Keys** are ECDSA keys on NIST P-256, carried as JWK (`kty: "EC"`, `crv: "P-256"`, `x`, `y`;
  private key adds `d`). Extra JWK members are ignored for key material. A private key MUST NOT
  appear in a receipt, approval attestation, chain or verification result.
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
  `SHA-256(canonicalJson({ crv: "P-256", kty: "EC", x, y }))`.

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
or the approval digest themselves; v0.1 defines no state.

The approval is valid for an action when:

1. `approvedAt < expiresAt`;
2. `approvedAt <= outcome.startedAt` (approval was not given after execution began);
3. `outcome.startedAt < expiresAt` (it had not expired when execution started);
4. at verification/evaluation time: `now < expiresAt` (freshness).

Rules 1–3 are checked by `verifyReceipt` using the receipt's own timestamps; rule 4 uses the
`now` option (default: current clock). `approvedAt` MAY be after `now` if a verifier chooses a
historical evaluation time; v0.1 does not reject future-dated approvals beyond rule 2. Clock skew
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
4. **Digest.** Compute `digest = receiptDigest(body)`. If canonicalization fails, report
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
- Receipts and approvals are not encrypted. Anyone holding one sees all signed fields, the public
  key labels, fingerprints and timestamps. Transport/at-rest confidentiality is the host's job.
- Private keys are never embedded; the caller is responsible for key storage, rotation and access
  control.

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
  Verification results are diagnostic; cross-implementation agreement is defined by the format
  and rules above, not by test vectors shipped in 0.1.0 (none are shipped yet).
- Version/algorithm agility is intentionally absent; adding it is a v2 change with new prefixes.

## 10. Non-goals and open questions

**Non-goals for v0.1:** policy evaluation or enforcement; proving an action's real-world
occurrence or correctness; identity, KYC, PKI, key discovery; revocation, rotation,
transparency logs, trusted timestamps; preventing replay or ensuring freshness without verifier
policy; chain completeness/fork prevention; secret redaction; encryption or access control;
storage, transport or UI; compliance certification or standardisation.

**Open questions:** key discovery/rotation/revocation and how `keyId` should resolve to pinned
keys; approval display UX (what the human actually saw) and whether a hash of that display should
be added; multiple approvers / threshold approvals; multi-issuer co-signing and delegation
chains; verifier policy profiles (freshness windows, trusted heads, replay caches); canonical
test vectors and a conformance suite; JCS alignment/number edge cases; auditAnchor anchoring
recipes; whether `display` should be moved outside the signed body or additionally bound to the
params fingerprint; privacy-preserving commitments (e.g. salted fingerprints) while keeping exact
equality verifiable; standardisation venue, if any.

## 11. Provenance, attribution and license

- The canonical JSON and SHA-256 implementation is adapted from Omni's `src/core/lib/hash.ts` and
  the copies in omni-connector-contract / omni-trust (same output for JSON data).
- The ES256 / P-256 / SHA-256 / IEEE-P1363 signature pattern follows omni-model-sign, re-expressed
  on WebCrypto so there is no `node:crypto` dependency.
- The receipt format, approval attestation, chain rules, verification algorithm and API are new to
  this package (v0.1.0, proposed).
- `omni-receipt` is independent of and not affiliated with, endorsed by, or associated with The
  Omni Group. Licensed under Apache-2.0; see `LICENSE`.
