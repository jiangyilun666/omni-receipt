# omni-receipt

**Agent Action Receipts — portable, offline-verifiable proof of what an AI agent was authorised to do, and what it did.**

A receipt binds two signatures around one action: the **issuer** (the agent host, gateway or tool runner) signs a record of the action, its parameters fingerprint, the policy decision and the outcome; the **approver** (a human, or a key acting for one) separately countersigns the exact action and parameters they approved. Anyone holding the two public keys can check the claim offline.

- **Zero runtime dependencies** · TypeScript source · Apache-2.0
- **Runs natively on Node ≥ 22.18 / 24** (built-in TypeScript type stripping) — no build step, no bundler, no `node_modules`
- **WebCrypto only** (`globalThis.crypto.subtle`): no `node:crypto`, no `Buffer` in `src/`, so the same modules are meant to run in a web app or an edge worker after TypeScript stripping/bundling
- **37 test cases** via `node --test`
- **Preview (`0.1.x`)**: a proposed open primitive and format, **not** an adopted standard and **not** audited. See [Honest scope & limits](#honest-scope--limits).

## The problem

Agents now act: they open pull requests, send email, move money, change tickets, call internal APIs. Afterwards, the evidence that an action was authorised and executed as claimed usually lives in logs, chat transcripts or screenshots controlled by the same party being asked to prove it. None of those travels well. A customer, auditor, insurer, regulator or the user's own lawyer cannot take a row from someone else's database and check it.

Two questions need an answer that survives leaving the system:

1. **Was this exact action, with these exact parameters, authorised?**
2. **What did the agent record as having done, and did the same party sign both claims?**

Policy engines, red lines, audit chains and model signatures each solve a piece of this inside a host. The missing piece is the artefact the user or third party can **hold**.

## The primitive

An **Agent Action Receipt** is a compact JSON document with two independent signatures:

| Part | Signed by | Binds |
| --- | --- | --- |
| `Receipt.body` | issuer key (ES256) | actor, service/action/resource, **parameters fingerprint**, policy decision, risk, reversibility, outcome, optional approval, chain link, audit anchor, display data |
| `ApprovalAttestation` (embedded, optional) | approver key (ES256) | the same actor/service/action/resource and **the same parameters fingerprint**, plus `approvedAt` / `expiresAt` |

The parameters themselves are not stored — only `paramsFingerprint = SHA-256(canonical JSON of params)`. This is the same approval-fingerprint idea Omni uses to stop a stale approval being replayed against changed parameters; here it becomes a portable, dual-signed record.

A receipt can optionally carry a **chain link** (`chainId`, `seq`, `prevReceipt` = the previous receipt's digest), turning receipts into an append-only, hash-linked ledger in which removal, reordering and edits are detectable.

An open proposed primitive, v0.1 — not a standard, not a product, not a claim of adoption.

### Why this can be a category, not a feature

- **It works offline with pinned keys.** No verification server, account, marketplace, registry or network call is required. JSON in, verdict out.
- **The verifier need not trust the issuer's infrastructure.** They pin the issuer and approver public keys (and optionally expected key ids). Trust comes from keys, not from a URL.
- **It is portable by construction.** A receipt is a JSON file that can be attached to an email, embedded in a PDF or export, pasted into a CRM note or a ticket, or archived — and verified years later by a party that has never seen the host.
- **It is stack-neutral.** Anything that can hash JSON and sign with P-256 can issue or verify one. This package is one implementation; `SPEC.md` is the normative format.
- **It proves human consent to exact parameters, not to a summary.** The approver signs the parameters fingerprint, actor, service, action and resource. Changing the payload after approval invalidates the approval or leaves it unbound (and `verifyReceipt` rejects the receipt).
- **Like a paper receipt, it is issued by one party and held by another.** That inversion — evidence the acting party hands to the affected party — is what everyday receipts do for commerce. Doing it for delegated agent actions is the proposal.

Whether this becomes a category depends on adoption, review and tooling this preview does not claim to have. The format and code are small enough to argue about.

## Quick start

Node 24 (or ≥ 22.18) runs the TypeScript source directly. From this repository import `./src/index.ts`; once published, import `omni-receipt`.

```ts
import {
  generateKeyPair,
  issueApprovalAttestation,
  issueReceipt,
  verifyReceipt,
} from 'omni-receipt';

// 1. Keys: the issuer (agent host / gateway) and the approver (a human-held key).
const issuer = await generateKeyPair();
const approver = await generateKeyPair();
// Pin approver.publicKeyJwk with verifiers out of band. Keep private keys in the host / a vault.

// 2. The approver countersigns the exact action and parameters.
const params = { repo: 'acme/web', pullNumber: 73, mergeMethod: 'squash' };
const approvedAt = new Date();
const approval = await issueApprovalAttestation({
  approver: 'human-maya',
  approverKeyId: approver.keyId,
  approverName: 'Maya',
  privateKeyJwk: approver.privateKeyJwk,
  actor: 'agent-ada',
  service: 'github',
  action: 'pr.merge',
  resource: 'acme/web#73',
  params,
  approvedAt, // expiresAt defaults to approvedAt + 15 minutes
});

// 3. After the action, the issuer records the authorisation and the outcome.
const receipt = await issueReceipt({
  issuerKeyId: issuer.keyId,
  issuer: { id: 'acme-agent-host', name: 'Acme agent host' },
  privateKeyJwk: issuer.privateKeyJwk,
  actor: { type: 'agent', id: 'agent-ada', name: 'Ada' },
  action: { service: 'github', action: 'pr.merge', resource: 'acme/web#73' },
  params,
  decision: { decision: 'approved', risk: 'high', reversibility: 'compensable', policyId: 'policy.pr.merge' },
  outcome: {
    status: 'succeeded',
    startedAt: new Date(approvedAt.getTime() + 1000),
    finishedAt: new Date(approvedAt.getTime() + 2000),
    resultSummary: 'merged PR #73',
  },
  approval,
  issuedAt: new Date(approvedAt.getTime() + 3000),
});

// 4. A third party verifies offline with pinned public keys.
const result = await verifyReceipt(receipt, {
  issuerPublicKeyJwk: issuer.publicKeyJwk,
  approverPublicKeyJwk: approver.publicKeyJwk,
  expectedIssuerKeyId: issuer.keyId,
  expectedParams: params, // optional: a copy of the parameters the verifier expects
  requireApproval: true,
  now: new Date(approvedAt.getTime() + 3000), // evaluation time for approval freshness
});
result.ok; // true
```

`now` is the time at which approval freshness is evaluated; it defaults to the current clock. For a historical audit, pass the moment at which you are evaluating the evidence (here, just after execution); approval validity **at execution start** is always checked against the receipt's own timestamps and needs no clock.

### Chaining receipts

```ts
import { nextChainLink, issueReceipt, verifyReceiptChain } from 'omni-receipt';

const chainId = 'acme-prod-2026-12';
const first = await issueReceipt({ ...receiptInput, chain: nextChainLink(null, chainId) });
const second = await issueReceipt({ ...receiptInput, chain: nextChainLink(first, chainId) });

const verdict = await verifyReceiptChain([first, second], {
  issuerPublicKeyJwk: issuer.publicKeyJwk,
  approverPublicKeyJwk: approver.publicKeyJwk,
  now: /* same evaluation-time policy as above */ new Date(),
});
verdict.ok;       // true
verdict.checked;  // 2
```

`nextChainLink(previous, chainId)` returns `{ chainId, seq: 1, prevReceipt: null }` for the first receipt and `{ chainId, seq: previous.seq + 1, prevReceipt: receiptDigest(previous.body) }` afterwards. `verifyReceiptChain` rejects a receipt that fails its own verification, a missing chain link, a broken `seq`, a changed `chainId` or a wrong `prevReceipt`. A slice that starts after `seq 1` must be anchored with `start` and `prevDigest`; it is not silently accepted as a complete chain.

## Receipt format (illustrative, abridged)

```json
{
  "body": {
    "version": 1,
    "id": "6f1c2c2e-6a0e-4f0e-9d3e-2b7d5f6a1c90",
    "issuedAt": "2026-12-16T10:00:32.000Z",
    "issuer": { "keyId": "<64-hex public-key fingerprint or label>", "id": "acme-agent-host" },
    "actor": { "type": "agent", "id": "agent-ada" },
    "action": {
      "service": "github",
      "action": "pr.merge",
      "resource": "acme/web#73",
      "paramsFingerprint": "<64 lowercase hex = SHA-256 of canonical params>"
    },
    "decision": { "decision": "approved", "risk": "high", "reversibility": "compensable", "policyId": "policy.pr.merge" },
    "approval": {
      "payload": {
        "version": 1,
        "approvalId": "b1e6e0f2-7c3a-4d2b-9a11-6f0a2c8d4e77",
        "approver": { "id": "human-maya", "keyId": "<approver key label>" },
        "actor": "agent-ada",
        "service": "github",
        "action": "pr.merge",
        "resource": "acme/web#73",
        "paramsFingerprint": "<same 64 hex as action.paramsFingerprint>",
        "approvedAt": "2026-12-16T10:00:00.000Z",
        "expiresAt": "2026-12-16T10:15:00.000Z"
      },
      "signature": { "alg": "ES256", "value": "<86 base64url chars = 64-byte r||s>" }
    },
    "outcome": {
      "status": "succeeded",
      "startedAt": "2026-12-16T10:00:01.000Z",
      "finishedAt": "2026-12-16T10:00:02.000Z",
      "resultSummary": "merged PR #73"
    },
    "chain": { "chainId": "acme-prod-2026-12", "seq": 1, "prevReceipt": null },
    "auditAnchor": "<optional 64-hex hash of the host's last audit event / chain root>"
  },
  "signature": { "alg": "ES256", "value": "<86 base64url chars = 64-byte r||s>" }
}
```

The full normative field table, validation rules, error codes and verification order are in [`SPEC.md`](SPEC.md).

## API

The public API is exported from the package root; all key, signature and verification operations are async because WebCrypto is async. Hashing (`sha256Hex`, `canonicalJson`, `fingerprint`) is synchronous.

### Keys and crypto primitives

| Export | What it does |
| --- | --- |
| `generateKeyPair()` | Generate an extractable P-256 key pair; returns `{ publicKeyJwk, privateKeyJwk, keyId }` |
| `keyIdFromPublicKeyJwk(jwk)` | SHA-256 hex of canonical `{ crv, kty, x, y }`; a default key label, not a trust anchor |
| `signMessage(message, privateKeyJwk)` | ES256 sign UTF-8 string or bytes → unpadded base64url (64-byte IEEE-P1363 `r\|\|s`) |
| `verifyMessage(message, signatureBase64Url, publicKeyJwk)` | `{ ok: true }` or `{ ok: false, reason: 'key-invalid' \| 'signature-invalid' }`; never throws |
| `canonicalJson(value)` / `fingerprint(value)` / `paramsFingerprint(params)` | Deterministic JSON and its SHA-256; fails closed on non-JSON values. Same output as Omni's fingerprint for JSON data |
| `sha256Hex(text)`, `sha256Bytes(bytes)`, `toHex(bytes)`, `utf8Bytes(text)` | Dependency-free synchronous SHA-256 helpers |

### Approvals (the countersignature)

| Export | What it does |
| --- | --- |
| `issueApprovalAttestation(input)` | Build and sign an `ApprovalAttestation` |
| `createApprovalPayload(input)` / `signApproval(payload, privateKeyJwk)` | The split form: build the payload, then sign it with any approver key / flow |
| `verifyApproval(attestation, options)` | Verify structure, approver signature, window (`approvedAt < expiresAt`) and freshness (`now < expiresAt`) |
| `approvalDigest(payload)`, `approvalSigningMessage(payload)` | SHA-256 of canonical payload; the exact prefixed string signed (`omni-receipt-v1:approval:<digest>`) |
| `DEFAULT_APPROVAL_TTL_MS` | 15 minutes |

`issueApprovalAttestation` input: `approver`, `approverKeyId`, `approverName?`, `privateKeyJwk`, `actor`, `service`, `action`, `resource`, `params`, `approvedAt?` (defaults to `now`), `expiresAt?` (defaults to `approvedAt + 15 min`), `approvalId?`, `note?`, `now?`. The approver key id in the payload is a label; pin the approver **public key** in the verifier.

### Receipts and chains

| Export | What it does |
| --- | --- |
| `issueReceipt(input)` | Validate inputs, fingerprint params, build the body, sign it and return a `Receipt` |
| `verifyReceipt(receipt, options)` | Never throws; returns `{ ok, digest?, checks, errors }` |
| `receiptDigest(receiptOrBody)` | SHA-256 hex of canonical receipt body |
| `receiptSigningMessage(digest)` | The exact prefixed string signed (`omni-receipt-v1:receipt:<digest>`) |
| `verifyReceiptChain(receipts, options)` | Verify each receipt plus `chainId` / `seq` / `prevReceipt` continuity; returns `{ ok, checked, errors }` |
| `nextChainLink(previous, chainId)` | Build the chain link for the next receipt (`null` for the first) |

`issueReceipt` input: `issuerKeyId`, `issuer?` (`{ id?, name? }`), `privateKeyJwk`, `actor` (`{ type: 'agent' | 'human' | 'service', id, name? }`), `action` (`{ service, action, resource }`), `params`, `decision` (`{ decision, risk, reversibility, policyId? }`), `outcome` (`{ status, startedAt, finishedAt, errorCode?, resultSummary? }`), `approval?`, `chain?`, `auditAnchor?`, `display?`, `id?`, `issuedAt?`, `now?`.

`verifyReceipt` options: `issuerPublicKeyJwk` (required, pinned), `approverPublicKeyJwk?` (required whenever the receipt embeds an approval), `now?`, `requireApproval?` (default `false`), `expectedIssuerKeyId?`, `expectedApproverKeyId?`, and `expectedParams?` (when the property is supplied, its canonical fingerprint must equal `action.paramsFingerprint`).

The result's `checks` object: `structure`, `digest` (digest computed), `signature`, `timestamps` (outcome `startedAt <= finishedAt`), `approval`, `approvalPresent`; optional `params` and `issuerKeyId` are present whenever the corresponding expectation option is supplied. `approval` is `true` when an embedded approval verified, or when there is no approval and one is not required. `ok` is true only when `errors` is empty. Checks that could not be evaluated because an earlier stage failed remain `false`; read `errors` for the reason.

### Closed value sets

`risk`: `low | medium | high | unknown` · `reversibility`: `reversible | compensable | irreversible | unknown` · `decision`: `approved | auto-approved | denied | not-required` · `outcome.status`: `succeeded | failed | blocked | cancelled` · `actor.type`: `agent | human | service`.

## Design rules worth knowing

- **Canonical JSON.** Object keys sorted recursively by UTF-16 code unit, array order preserved, no whitespace, JSON-stringified primitives. Unlike the Omni hash helpers this implementation throws on values that are not unambiguous JSON data (`undefined`, `NaN`/`Infinity`, functions, `bigint`, non-plain objects, cycles) instead of coercing them. For JSON data the output is byte-identical to Omni's `fingerprint`, so existing Omni approval fingerprints match.
- **What exactly is signed.** `omni-receipt-v1:receipt:<receiptDigest>` for receipts and `omni-receipt-v1:approval:<approvalDigest>` for approvals, each with SHA-256 hashed again by ECDSA. The prefixes separate the trust domains: an approval signature cannot be replayed as a receipt signature, and vice versa. Signatures are randomized (WebCrypto ECDSA nonce), so never compare signature bytes — verify them.
- **Signature encoding.** ES256 = ECDSA P-256 with SHA-256. Signature bytes are IEEE-P1363 raw `r||s` (exactly 64 bytes), encoded as unpadded base64url. In Node 24 WebCrypto this is what `subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, …)` returns; browsers following the WebCrypto spec do the same.
- **Timestamps.** Stored timestamps must be canonical UTC `Date#toISOString()` values (`YYYY-MM-DDTHH:mm:ss.sssZ`). Issuing helpers accept `Date`, epoch milliseconds or parseable strings and normalize.
- **Approval binding.** The approval must match the receipt's actor id, service, action, resource and params fingerprint, and satisfy `approvedAt <= outcome.startedAt < expiresAt`; freshness adds `now < expiresAt`. `issueReceipt` refuses to sign a receipt whose embedded approval does not satisfy the binding or execution-window rules. It checks the attestation's shape and binding but cannot verify the approver's signature (it holds no approver public key); `verifyReceipt` / `verifyApproval` do that.
- **Keys are pinned; key ids are labels.** `issuer.keyId` / `approver.keyId` live in signed data, but a verifier must not select or trust a key by id alone. Pass the public key you expect, and optionally the key id you expect. Private keys never appear in receipts or attestations.
- **Display data is display data.** No raw `params` are stored; only `paramsFingerprint` and optional `display: { summary?, redactedParams? }`. Display data sits inside the signed body, so it is covered by the issuer signature — but it is **not** derived from `paramsFingerprint`, and approval binding is against the fingerprint only. Treat a preview as the issuer's signed statement, not as evidence the executed parameters looked like that.

## Honest scope & limits

A valid receipt with a valid approval establishes: **a holder of the issuer private key signed this receipt body, and (when an approval is embedded and verified) a holder of the approver private key signed an approval for these exact claims**. It proves nothing more by itself.

- **Not truth.** The issuer can sign a false or incomplete claim; the receipt does not prove the action was safe, correct, authorised by policy, or even that it happened. Corroborate `auditAnchor` with the host's audit log and `resultSummary` with the downstream system.
- **Approval scope.** The approver signs the intended action (actor, service, action, resource, parameters fingerprint and validity window) — not the issuer, the receipt id or the outcome. One valid approval attestation can be embedded in several receipts, so "the approver approved this action" does not by itself prove the action happened once, or that the issuer's claimed outcome is what was approved.
- **Not identity.** There is no KYC, CA, PKI, SSO or key directory. The approver's key proves possession, not that a particular named human understood what they signed. Compromise of either private key defeats the corresponding guarantee.
- **No revocation, transparency log or key rotation protocol.** Key pinning, rotation, revocation and trust distribution are the host's / verifier's job. Nothing here tells you an issuer key was valid at signing time beyond the timestamps the issuer itself wrote.
- **Freshness and replay are verifier policy.** A receipt is a bearer artefact; it can be copied and presented again. Approval expiry and execution-time ordering are checked inside the receipt, but nothing stops replay of an old valid receipt. Add your own policy (freshness window, unique `id` and `approvalId` tracking, a trusted chain head, `now = execution time` for historical audits). Clocks are self-asserted and can skew.
- **Chains are continuity, not completeness.** A verified chain shows order and integrity from its first receipt (and, for a slice, from the anchored `prevDigest`) onward. An issuer can omit the tail, build a different fork, or produce a second chain with the same `chainId`; without a trusted head or external anchor you cannot detect that. `chainId` is a label, not a globally unique registration.
- **Fingerprints are not hiding commitments.** Guessable parameters (a boolean, a small amount, an email address) can be recovered by brute force. Do not fingerprint secrets; no encryption is provided. `display`, `resultSummary`, `errorCode`, `note`, resource names and keys may leak; redaction before calling the issuing helpers is your responsibility.
- **Scope of the code.** No policy engine, sandbox, credential store, approval UI, storage, transport or network code. The receipt format records a decision; it does not make one.
- **Preview and portability.** `0.1.x` is an early, unaudited proposed format; the API and format may change before 1.0. The test suite runs on Node 24; the source deliberately uses only standard ECMAScript, `TextEncoder` and WebCrypto so it *can* run in browsers and edge workers after TypeScript stripping/bundling, but that is a design property, not something this preview's CI verifies.
- **Not a standard.** No standards body has adopted this; no production deployment is claimed. It is an open proposal for discussion and implementation.

## Relationship to Omni and other packages

`omni-receipt` is an independent package in the same project family as [Omni](https://github.com/jiangyilun666/omni), a self-hosted desktop fleet of digital employees. It takes Omni's approval-fingerprint idea and its audit-chain habits and extends them into a portable, two-party artifact:

- [**omni**](https://github.com/jiangyilun666/omni) — the host application. Its approval snapshots use the same `fingerprint(step.input)` and its audit log uses the same canonical JSON / SHA-256 approach; `auditAnchor` can carry the host's last audit event hash or chain root.
- [**omni-trust**](https://github.com/jiangyilun666/omni-trust) — policy kernel, red lines, URL safety and the append-only audit chain whose head can be referenced by `auditAnchor`.
- [**omni-model-sign**](https://github.com/jiangyilun666/omni-model-sign) — provenance signatures for model files using the same ECDSA P-256 / SHA-256 / IEEE-P1363 pattern (via `node:crypto`). `omni-receipt` uses WebCrypto instead so verification can live in a browser.
- [**omni-connector-contract**](https://github.com/jiangyilun666/omni-connector-contract) — connector protocol and the approval fingerprint that this format builds on.

No dependencies run in either direction between `omni-receipt` and those packages; the relationship is conceptual and format-level.

**Non-affiliation:** `omni-receipt` is an independent open-source project and is not affiliated with, endorsed by, or associated with The Omni Group.

## Development

```bash
node --test
```

Node ≥ 22.18 (CI uses Node 24) is required. There are no install or build steps. The source contains no network access and no `node:crypto` / `node:fs` imports. Tests use `node:test` / `node:assert/strict` and the public modules, plus one `node:crypto` cross-check that IEEE-P1363 signatures interoperate with OpenSSL (tests only). Run on Node v24.21.0 locally: 37 tests, 37 pass.

The normative format, verification order and error vocabulary are in [`SPEC.md`](SPEC.md). Security reporting and scope are in [`SECURITY.md`](SECURITY.md). Licensed under Apache-2.0; see [`LICENSE`](LICENSE).
