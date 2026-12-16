# omni-receipt

**Agent Action Receipts — portable, offline-verifiable proof of what an AI agent was authorised to do, and what it did.**

A receipt binds two signatures around one action: the **issuer** (the agent host, gateway or tool runner) signs a record of the action, its parameters fingerprint, the policy decision and the outcome; the **approver** (a human, or a key acting for one) separately countersigns the exact action and parameters they approved. Anyone holding the two public keys can check the claim offline.

- **Zero runtime dependencies** · TypeScript source · Apache-2.0
- **Runs natively on Node ≥ 22.18 / 24** (built-in TypeScript type stripping) — no build step, no bundler, no `node_modules`
- **WebCrypto only** in the library (`globalThis.crypto.subtle`): no `node:crypto`, no `Buffer` in library modules, so the same modules are meant to run in a web app or an edge worker after TypeScript stripping/bundling (CI runs Node; a portability test enforces the import rules)
- **144 test cases** via `node --test` · **130 conformance vector cases** in two suites: **80 receipt-v1** ([`vectors/receipt-v1/`](vectors/receipt-v1)) + **50 checkpoint-v1** ([`vectors/checkpoint-v1/`](vectors/checkpoint-v1)) · **6 JSON Schemas** in [`schema/`](schema) (receipt, approval, bundle, chain checkpoint, key rotation, revocation list)
- **Format version 1** (wire-compatible with 0.1.0) · package **0.4.0**
- **Preview (`0.4.x`)**: a proposed open primitive and format, **not an adopted standard** and **not audited**. See [Honest scope & limits](#honest-scope--limits).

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

An open proposed primitive, format v1 (package 0.4) — not a standard, not a product, not a claim of adoption.

### Why this can be a category, not a feature

- **It works offline with pinned keys.** No verification server, account, marketplace, registry or network call is required. JSON in, verdict out.
- **The verifier need not trust the issuer's infrastructure.** They pin the issuer and approver public keys (and optionally expected key ids). Trust comes from keys, not from a URL.
- **It is portable by construction.** A receipt is a JSON file that can be attached to an email, embedded in a PDF or export, pasted into a CRM note or a ticket, or archived — and verified years later by a party that has never seen the host.
- **It is stack-neutral.** Anything that can hash JSON and sign with P-256 can issue or verify one. This package is one implementation; `SPEC.md` and the committed test vectors are the normative reference.
- **It proves human consent to exact parameters, not to a summary.** The approver signs the parameters fingerprint, actor, service, action and resource. Changing the payload after approval invalidates the approval or leaves it unbound (and `verifyReceipt` rejects the receipt).
- **Like a paper receipt, it is issued by one party and held by another.** That inversion — evidence the acting party hands to the affected party — is what everyday receipts do for commerce. Doing it for delegated agent actions is the proposal.

Whether this becomes a category depends on adoption, review and tooling this preview does not claim to have. The format and code are small enough to argue about.

## What is in 0.4.0

0.4.0 is the "lifecycle & anchoring conformance" milestone. The receipt/approval wire format is still **format version 1** (unchanged since 0.1.0); everything here is additive or a separate artefact. Still a proposed primitive: not an adopted standard, no third-party implementation, no audit.

| Area | What you get | Where |
| --- | --- | --- |
| Checkpoint conformance (new) | A second committed suite for `checkpointVersion: 1` (50 cases, 34 fixtures) covering valid verification, pinned signer, wrong/missing signer, tampered fields/signature/envelope/version, freshness, issuance, chain-against-checkpoint happy path (extra receipts allowed), truncation, forks, chainId mismatch and malformed inputs. **Both implementation paths pass it**; same-author cross-crypto-stack evidence | [`vectors/checkpoint-v1/`](vectors/checkpoint-v1), `runCheckpointConformanceVectors`, `runAllConformanceSuites`, `conformance --suite checkpoint-v1` |
| Key rotation statements (new) | Signed `rotationVersion: 1` statement where the OLD key endorses the NEW key; pinned-old-key verification and a root-anchored chain walk. Rotation is **not** revocation and does **not** rewrite existing receipts | `src/rotation.ts`, `schema/key-rotation.schema.json`, [SPEC §19](SPEC.md), CLI `rotation create` / `verify-rotation` |
| Revocation lists (new) | Signed `revocationVersion: 1` status lists for receipts, approvals and keys; pinned-revoker verification with `nextUpdateAt`/`maxAgeMs`/`requireFresh` freshness; entry matching. Only as current/authentic as the list you obtain over a trusted channel | `src/revocation.ts`, `schema/revocation-list.schema.json`, [SPEC §20](SPEC.md), CLI `revocation create` / `verify-revocation` / `check-revocation` |
| Anchoring CLI (new) | `checkpoint create`, `verify-checkpoint`, and `--checkpoint`/`--checkpoint-key` support on `verify-chain` and `verify-bundle` (separate checkpoint-signer pin; `--require-trusted` requires bundle + checkpoint trust) | `src/cli.ts`, [SPEC §21](SPEC.md) |
| Independent verifier | Second format-v1 implementation on Node `node:crypto`/OpenSSL with its own canonical JSON, SHA-256, ECDSA and verification code. Both paths pass **80 receipt-v1 + 50 checkpoint-v1** cases. **Same-author cross-crypto-stack evidence, not a third-party audit** | `tools/openssl-verifier.ts`, [`tools/README.md`](tools/README.md) |
| Chain checkpoints | Signed statement of a chain's head at a seq: detects truncation/forks when the verifier has the checkpoint via a trusted channel. Separate `checkpointVersion: 1` artefact + schema | `src/checkpoint.ts`, `schema/chain-checkpoint.schema.json`, [SPEC §16](SPEC.md) |
| Omni bridge | `from-omni-task` CLI + library: map an `omni.task.v1` export to format-v1 receipts and a bundle, co-signing approvals from exported records. **Omni did not sign at approval time** — see caveats below | `src/omni-task.ts`, "Using Omni task exports" below, [SPEC §17](SPEC.md) |
| Conformance | 80 receipt-v1 cases (unchanged) + 50 checkpoint-v1 cases, fixed **test-only** keys, explicit pass criteria and an adapter-pluggable runner + combined multi-suite runner | [`vectors/receipt-v1/`](vectors/receipt-v1), [`vectors/checkpoint-v1/`](vectors/checkpoint-v1), `runConformanceVectors`, `runCheckpointConformanceVectors`, `runAllConformanceSuites`, `omni-receipt conformance` |
| Schemas | Draft 2020-12 structural schemas for receipt, approval attestation, bundle, chain checkpoint, key rotation statement and revocation list (6; tooling aids; the library is the normative validator) | [`schema/`](schema) |
| Bundles | `createReceiptBundle` / `verifyReceiptBundle`: receipts + embedded keys in one file, with **explicit trust semantics** (embedded keys are not trusted; pins are required) | `src/bundle.ts`, [SPEC §10](SPEC.md) |
| CLI | `keygen`, `verify`, `verify-chain` (+`--checkpoint`), `verify-bundle` (+`--checkpoint`), `inspect`, `digest`, `conformance` (`--suite`), `from-omni-task`, `checkpoint create`, `verify-checkpoint`, `rotation create`, `verify-rotation`, `revocation create`, `verify-revocation`, `check-revocation` | `src/cli.ts`, [SPEC §21](SPEC.md) |
| Verifier policy | Replay guard (receipt + approval ids, pluggable store) and freshness helper — policy, not signature properties | `src/replay.ts`, [SPEC §11](SPEC.md) |
| Governance | Format/suite/package versioning, additive-change rules, L1–L5 conformance levels, suite/versioning rules for checkpoint-v1 and rotation/revocation artefacts, self-certification rule, honest roadmap | [`GOVERNANCE.md`](GOVERNANCE.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), [`ROADMAP.md`](ROADMAP.md), [`CHANGELOG.md`](CHANGELOG.md) |

Rows without "(new)" are carried forward from 0.2.0/0.3.0. Test counts: 144 tests (`node --test`); conformance: 80 receipt-v1 + 50 checkpoint-v1 cases (130 total), both implementation paths green.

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
const approvedAt = new Date('2026-12-16T10:00:00.000Z');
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

### Portable proof bundles (new in 0.2)

A bundle packages receipts together with the public keys they reference, so an archive or e-mail can carry everything needed for offline verification. The embedded keys are **self-declared** — a bundle verifying against its own keys proves internal consistency, not who signed.

```ts
import { createReceiptBundle, verifyReceiptBundle } from 'omni-receipt';

const bundle = createReceiptBundle({
  receipts: [receipt],
  issuerKeys: [{ keyId: issuer.keyId, publicKeyJwk: issuer.publicKeyJwk }],
  approverKeys: [{ keyId: approver.keyId, publicKeyJwk: approver.publicKeyJwk }],
  createdAt: new Date(),
  note: '2026-12 audit export',
});

// Unpinned: verifies against embedded keys, but explicitly NOT trusted.
const unpinned = await verifyReceiptBundle(bundle, { now, requireApproval: true });
unpinned.ok;      // true (internally consistent)
unpinned.trusted; // false
unpinned.trust.reason; // 'no-pinned-keys'

// Pinned: pass the keys you actually trust (JWKs or key fingerprints).
const pinned = await verifyReceiptBundle(bundle, {
  trustedIssuerKeys: [issuer.publicKeyJwk],       // or issuer.keyId (the key fingerprint)
  trustedApproverKeys: [approverKeyIdFingerprint], // JWK or fingerprint string
  now,
  requireApproval: true,
});
pinned.ok;      // true
pinned.trusted; // true only if every signing key used matched a pinned key
pinned.trust.reason; // 'all-signing-keys-pinned' | 'no-pinned-keys' | 'issuer-key-unpinned' | 'approver-key-unpinned' | 'keys-unpinned' | 'verification-failed'
```

Trust rules, precisely:

- `trusted` is **never** implied by `ok`. Embedded keys are only self-declared.
- A JWK pin matches by key fingerprint (`SHA-256(canonicalJson({crv:"P-256",kty:"EC",x,y}))`). A string pin must be that fingerprint; `generateKeyPair().keyId` already is. **Arbitrary keyId labels are not accepted as trust anchors**, because whoever builds a bundle can attach any label to any key.
- `trusted` requires every receipt's issuer key and every embedded approval's approver key to be pinned (an approver pin is unnecessary when no approval is embedded).
- If any receipt carries a chain link, the bundled receipts must form one chain (seq/chainId/prevReceipt); slices use `chainStart`/`chainPrevDigest`. A bundle with a receipt without a chain link is `chain-missing`.
- Bundles reject private key material (`d`) and empty receipt lists (`bundle-empty`).

`createReceiptBundle` checks structures and key coverage (every receipt's issuer keyId and every embedded approval's approver keyId must be supplied) but does not verify signatures. See [SPEC §10](SPEC.md) for the full format and algorithm.

### Signed chain checkpoints / anchoring (new in 0.3)

A checkpoint is a separate signed statement: "at `issuedAt`, chain `chainId` had head digest `headDigest` at seq `seq`". It does not change receipts or the 80-case receipt suite; it is its own `checkpointVersion: 1` artefact (`schema/chain-checkpoint.schema.json`, [SPEC §16](SPEC.md)).

```ts
import {
  createChainCheckpoint, verifyChainCheckpoint, verifyChainAgainstCheckpoint,
} from 'omni-receipt';

// receipts: a contiguous chain starting at seq 1, issued earlier with issueReceipt + nextChainLink.
const checkpoint = await createChainCheckpoint({
  receipts,
  signerKeyId: 'auditor-checkpoint-key',
  privateKeyJwk: checkpointSigner.privateKeyJwk,
  issuedAt: new Date('2026-12-16T10:05:00.000Z'),
});
// Deliver the checkpoint to verifiers over a channel they trust; pin its signer public key.

const checked = await verifyChainAgainstCheckpoint(receipts, checkpoint, {
  issuerPublicKeyJwk: issuer.publicKeyJwk,
  signerPublicKeyJwk: checkpointSigner.publicKeyJwk, // pinned; required (fail closed without it)
  expectedSignerKeyId: 'auditor-checkpoint-key',
  now: '2026-12-16T10:06:00.000Z',
  maxAgeMs: 5 * 60 * 1000, // optional freshness policy for the checkpoint
});
checked.ok; // chain verifies + checkpoint signature verifies + chainId matches +
            // chain reaches checkpoint.seq + digest at that seq equals headDigest
```

- The signer signs `omni-receipt-v1:checkpoint:<SHA-256(canonicalJson(checkpoint body))>` where the checkpoint body is the checkpoint without `signature`; the distinct prefix prevents cross-protocol replay.
- `verifyChainAgainstCheckpoint` allows extra receipts after `checkpoint.seq` while the prefix matches. It reports `chain-behind-checkpoint` (chain shorter than the trusted checkpoint: truncation), `checkpoint-fork` (digest or `headReceiptId` at `checkpoint.seq` differs) and `checkpoint-chain-mismatch` (different `chainId`), plus the normal receipt/chain errors.
- **Threat model:** a *trusted* checkpoint (signer key pinned, obtained via a trusted channel) detects truncation before `seq` and rewritten/forked history at `seq`. It is **not** a transparency log, witness, trusted timestamp or publication guarantee: a signer who holds the key can sign a checkpoint over a fork, an old checkpoint simply anchors less history, a checkpoint ahead of the chain cannot be satisfied (`chain-behind-checkpoint`), and a verifier without the checkpoint learns nothing. Pinning the checkpoint signer key and delivering the checkpoint out of band are the verifier's job; `signer.keyId` is a label. Unlike bundles, a checkpoint embeds no key, so verification fails closed without `signerPublicKeyJwk` (`checkpoint-signer-key-missing`).

### Key rotation statements (new in 0.4)

A key-rotation statement is a separate signed artefact (`rotationVersion: 1`, `schema/key-rotation.schema.json`, [SPEC §19](SPEC.md)) in which the **old key endorses the new key**. Receipts, approvals, chains, bundles and checkpoints are unchanged.

```ts
import {
  createKeyRotation, verifyKeyRotation, resolveRotatedKey,
} from 'omni-receipt';

const statement = await createKeyRotation({
  oldKeyId: 'issuer-2026', oldPrivateKeyJwk: oldKey.privateKeyJwk,
  newKeyId: 'issuer-2027', newPublicKeyJwk: newKey.publicKeyJwk,
  issuedAt: new Date('2026-12-16T10:00:00.000Z'), reason: 'annual rotation',
});

// Standalone: the verifier pins the OLD key (JWK, or fingerprint, plus optional label).
const checked = await verifyKeyRotation(statement, {
  expectedOldKeyJwk: oldKey.publicKeyJwk,   // required for trust unless expectedOldKeyFingerprint is given
  expectedOldKeyId: 'issuer-2026',          // label check only
  now: new Date('2026-12-16T10:06:00.000Z'),
});
checked.ok; // true

// Chain: start from the pinned root key and follow old -> new endorsements.
const resolved = await resolveRotatedKey({
  rootPublicKeyJwk: rootKey.publicKeyJwk, rootKeyId: 'issuer-root',
  statements: [olderStatement, statement], now: new Date(),
  // optional expectedKeyId / expectedKeyFingerprint / expectedPublicKeyJwk make a missing link detectable
});
resolved.currentKey; // { keyId, publicKeyJwk, fingerprint }
resolved.chain;      // statements followed, in order
resolved.errors;     // rotation-branching / -duplicate / -cycle / -gap / -signature-invalid / -not-yet-effective / ...
```

- Signed message: `omni-receipt-v1:rotation:` + `rotationDigest(body)` where the body is the statement without `signature`; ES256, same rules as receipts.
- `createKeyRotation` validates P-256 keys (old private JWK, new public JWK without `d`), non-empty and different keyIds, a different new key, and `notBefore >= issuedAt`; it never revokes the old key or rewrites a receipt. `verifyKeyRotation` never throws; without a pinned old key it fails closed (`rotation-old-key-missing`). `resolveRotatedKey` / `verifyKeyRotationChain` (alias) never throw and reject branching, duplicates, cycles, not-yet-effective links and unlinkable statements.
- **What it proves — and what it does not.** A valid statement says the holder of the old private key signed an endorsement of the new public key, at the signed time. That is meaningful **only if the old key was uncompromised** when it signed; a stolen old key can endorse an attacker's key. A rotation is **not revocation**, not proof the new key is uncompromised, not a rewrite of existing receipts (they keep referencing the keyId they were signed with), and not a statement that the old key stopped signing. Combine with a signed revocation list and verify each receipt/chain against the keys you accept. Existing receipts are not rewritten and remain verifiable with the old key; a verifier that wants to accept the new key resolves the chain from its pinned root and then verifies against the resolved key.

### Signed revocation lists / status (new in 0.4)

A revocation list is a separate signed artefact (`revocationVersion: 1`, `schema/revocation-list.schema.json`, [SPEC §20](SPEC.md)): a revoker's signed statement that certain receipts, approvals or keys are revoked.

```ts
import {
  createRevocationList, verifyRevocationList, checkRevocation, isRevoked,
} from 'omni-receipt';

const list = await createRevocationList({
  issuerKeyId: 'status-authority-key', issuer: { id: 'acme-status', name: 'Acme status' },
  privateKeyJwk: revoker.privateKeyJwk, listId: 'revocation-2026-12-16',
  issuedAt: new Date('2026-12-16T10:03:00.000Z'), nextUpdateAt: new Date('2026-12-16T11:03:00.000Z'),
  entries: [
    { kind: 'receipt', id: 'rcpt-123', revokedAt: new Date('2026-12-16T10:02:00.000Z'), reason: 'issued in error' },
    { kind: 'approval', id: 'appr-9', revokedAt: new Date('2026-12-16T10:02:00.000Z') },
    { kind: 'key', id: 'issuer-2026', fingerprint: issuerKeyFingerprint, revokedAt: new Date('2026-12-16T10:02:00.000Z') },
  ],
});

// 1. Authenticate the list with the pinned revoker key and a freshness policy.
const verified = await verifyRevocationList(list, {
  signerPublicKeyJwk: revoker.publicKeyJwk, // required; issuer.keyId is only a label
  now: new Date('2026-12-16T10:04:00.000Z'),
  maxAgeMs: 10 * 60 * 1000,                 // optional
  requireFresh: true,                       // reject a list with no nextUpdateAt/maxAgeMs bound
});
verified.ok;      // signature + structure + freshness
verified.trusted; // ok AND pinned revoker key

// 2. Only query lists you authenticated (checkRevocation does NOT verify signatures/freshness).
const status = checkRevocation({ receipt }, [list]);
status.revoked; // true/false
status.matches; // [{ listId, kind, id, digestMatch?, revokedAt?, reason? }]
isRevoked({ approval }, [list]); // boolean wrapper
```

- Signed message: `omni-receipt-v1:revocation:` + `revocationListDigest(body)`; ES256. `verifyRevocationList` never throws; a pinned revoker key is required (fail closed, `revocation-signer-key-missing`). Freshness codes: `revocation-list-expired` (`now >= nextUpdateAt` or `now - issuedAt > maxAgeMs`), `revocation-list-not-yet-valid`, `revocation-list-stale` (`requireFresh` with neither bound).
- Entry matching: `kind: 'receipt'` matches `receipt.body.id` (an optional `digest` must equal `receiptBodyDigest(body)`); `kind: 'approval'` matches `approval.payload.approvalId` (optional `digest` = `approvalDigest(payload)`); `kind: 'key'` matches an issuer/approver keyId or fingerprint the caller supplies (`issuerKeyId`, `approverKeyId`, `issuerKeyFingerprint`, `approverKeyFingerprint`, or those derived from the receipt/approval). A receipt subject also matches its embedded approval's entry/key.
- **Threat model — read this.** Revocation only works if the verifier obtains a **current, authenticated** list over a channel it trusts and pins the revoker key. Lists may be signed by the issuer key or a separate status-authority key; `issuer.keyId`/`issuer.name` are labels. There is **no push, online OCSP-like lookup, gossip, transparency log, key discovery or freshness oracle**, and stale or suppressed lists are a real risk — enforce `nextUpdateAt` and/or `maxAgeMs` (and `requireFresh`) and fetch lists over a trusted channel. `checkRevocation` does **not** authenticate lists: call `verifyRevocationList` first. Revocation is not retroactive proof of safety; non-revocation is not proof that something was safe or a key was uncompromised; entries with a `revokedAt` after signing do not by themselves invalidate that signature; existing receipts/approvals are not rewritten. Combine with rotation and normal receipt verification.

### Conformance vectors and schemas (new in 0.2)

Two committed suites live under [`vectors/`](vectors), both with fixed **test-only** keys (never use in production):

- [`vectors/receipt-v1/`](vectors/receipt-v1) (`omni-receipt-conformance`, suite `1.0.0`, format v1): **80 cases / 42 fixture files** covering canonical JSON/hashes, receipts, approvals, chains, bundles and issuance. Unchanged in 0.4.0.
- [`vectors/checkpoint-v1/`](vectors/checkpoint-v1) (`omni-receipt-checkpoint-conformance`, suite `1.0.0`, `checkpointVersion: 1`): **50 cases / 34 fixture files** covering checkpoint verification (pinned signer, tampered fields/signature/envelope/version, wrong/missing signer, freshness), checkpoint issuance, and chain-against-checkpoint verification (happy path with extra receipts allowed, truncation, forks, chainId mismatch, malformed inputs).

```bash
node src/cli.ts conformance                       # default: all suites, per-case PASS/FAIL + per-suite + cumulative totals
node src/cli.ts conformance --json                # machine-readable: { ok, suite: "all", total, passed, failed, cumulative, suites: [...] }
node src/cli.ts conformance --suite receipt-v1    # only the 80-case format-v1 suite (top level is that suite's own report)
node src/cli.ts conformance --suite checkpoint-v1 # only the 50-case checkpoint suite
node src/cli.ts conformance --suite all --implementation openssl
node src/cli.ts conformance --vectors DIR         # one custom suite; kind inferred from the manifest name unless --suite is given
```

The CLI exits 0 only when every case in every selected suite passes, 1 on any mismatch, 2 when a suite cannot be loaded or its manifest is malformed, or for an unknown suite/implementation name. The browser-safe runners are also exported:

```ts
import {
  runConformanceVectors, referenceConformanceImplementation,
  runCheckpointConformanceVectors, runAllConformanceSuites,
} from 'omni-receipt';

const report = await runConformanceVectors({ manifest, files }); // 80 receipt-v1 cases
const checkpointReport = await runCheckpointConformanceVectors({ manifest, files }); // 50 checkpoint-v1 cases
const all = await runAllConformanceSuites(
  { 'receipt-v1': receiptVectors, 'checkpoint-v1': checkpointVectors },
  { receiptImplementation: myReceiptImpl, checkpointImplementation: myCheckpointImpl },
);
all.ok; all.total; all.passed; all.failed; all.cumulative; all.suites; // per-suite reports
report.ok; // true iff every case matches its expectation

const other = await runConformanceVectors({ manifest, files }, {
  implementation: {
    ...referenceConformanceImplementation,
    verifyReceipt: myVerifyReceipt,
    // canonicalJson, fingerprint, verifyApproval, verifyReceiptChain, verifyReceiptBundle, issueReceipt?, issueApprovalAttestation?
  },
});
```

**Claim rule:** an implementation may say "passes Omni Receipt v1 test vectors" only if it runs the committed receipt-v1 suite as committed, with the documented pass criteria (see the [vectors README](vectors/receipt-v1/README.md)), and every case passes; a level claim requires all cases tagged with that level and every lower level (levels are cumulative). Suggested wording: *"passes the omni-receipt v1 test vectors (suite 1.0.0), levels L1–L4"*. Separately, "passes Omni Receipt checkpoint-v1 test vectors" requires all 50 committed checkpoint-v1 cases (suite `omni-receipt-checkpoint-conformance` 1.0.0) under its own pass criteria ([checkpoint vectors README](vectors/checkpoint-v1/README.md)); passing receipt-v1 does **not** cover checkpoints. The receipt-v1 suite covers:

| Level | Covers |
| --- | --- |
| L1 | canonical JSON/hashes + receipt structure, issuer signature, version/envelope, outcome order |
| L2 | + approval attestations, signature/binding/window/freshness, `requireApproval`, expected ids/params |
| L3 | + chains, slices/anchors and chain error placement |
| L4 | + portable bundles, embedded-key lookup, bundled chains, **honest trust/pin semantics** |
| L5 | + issuing approvals/receipts from fixed fields with the test-only keys (digest equality + verification) |

Passing either suite is an interoperability self-check, not certification, audit, or evidence of security. There is no central certification authority. [`GOVERNANCE.md`](GOVERNANCE.md) defines the versioning policy, change process (spec + vectors + tests + schemas + changelog together) and self-certification steps.

**Schemas** (`schema/receipt.schema.json`, `schema/approval-attestation.schema.json`, `schema/receipt-bundle.schema.json`, `schema/chain-checkpoint.schema.json`, `schema/key-rotation.schema.json`, `schema/revocation-list.schema.json`) are 6 draft 2020-12 structural descriptions for editors/linters/tooling. They allow extra members (SPEC §2), encode required fields/enums/patterns and reject private `d` in public-key positions — but they do **not** check canonical JSON, digests, signatures, binding, windows, freshness, validity or trust. **The normative validator is the reference library**, not the schema. Tests check the schemas against both suites' fixtures and spot rules with a small test-only subset validator; that is not a claim of full JSON Schema conformance.

### Independent Node/OpenSSL verifier (new in 0.3)

A second implementation lives in [`tools/openssl-verifier.ts`](tools/openssl-verifier.ts) (Node-only, outside the browser-safe library). It shares **no runtime code** with the reference: canonical JSON, SHA-256 (`node:crypto` `createHash`), ECDSA P-256 verification/signing (`createPublicKey`/`verify`/`sign`, IEEE-P1363), the receipt/approval/chain/bundle/issuance algorithms **and** the checkpoint (verify, chain-against-checkpoint, issuance) algorithms are re-implemented from SPEC, exposed as adapters for the conformance runners.

```bash
node src/cli.ts conformance --implementation reference       # default: browser-safe WebCrypto library, all suites
node src/cli.ts conformance --implementation openssl         # independent Node/OpenSSL implementation, all suites
node src/cli.ts conformance --suite checkpoint-v1 --implementation openssl
node --test test/openssl-verifier.test.ts                    # 80 receipt-v1 + 50 checkpoint-v1 through both + direct cross-checks
```

Both paths pass all **80 receipt-v1** cases (L1–L5) and all **50 checkpoint-v1** cases. Tests also compare the two implementations directly on every receipt, approval, chain of receipts, bundle, checkpoint and chain-checkpoint vector case (ok flag, error-code set, digest, checked/receiptsChecked counts, checkpointSeq, first-error placement, trust verdict). The independent path covers **receipt-v1 and checkpoint-v1 only**; key rotation statements and revocation lists are not cross-checked by it (reference library + unit tests only).

**What this is:** same-author, cross-crypto-stack, cross-code-path evidence that the spec and vectors are implementable with a second stack. **What it is not:** an independent third-party implementation, a clean-room implementation written from the spec alone, an audit, or a security review. A shared misreading of the spec in both implementations would not be caught. External implementers are invited to run the committed suites through the adapter contracts (see [`tools/README.md`](tools/README.md), [`GOVERNANCE.md`](GOVERNANCE.md)); listing is informational, not an endorsement.

### Reference CLI

`src/cli.ts` is the only Node-only entry point (`bin: omni-receipt`); it imports `node:fs`, `node:path` and `node:url`. All commands print human-readable output by default and `--json` where noted.

| Command | Usage |
| --- | --- |
| `keygen` | `omni-receipt keygen [--out-dir DIR] [--role issuer\|approver\|both] [--force] [--json]` — generates P-256 pairs and writes `<role>.public.json` / `<role>.private.json` into DIR (default `./omni-receipt-keys`). Refuses to overwrite existing key files without `--force`. Prints **paths only**, never key material. Private files are written with mode 0600 where the platform supports it. |
| `verify` | `omni-receipt verify <receipt.json> --issuer <public-key.json> [--approver <public-key.json>] [--params <params.json>] [--now <iso-time>] [--require-approval] [--expected-issuer-key-id ID] [--expected-approver-key-id ID] [--json]` — verifies one receipt. `--params` checks the canonical fingerprint of that JSON file. |
| `verify-chain` | `omni-receipt verify-chain <receipts.json> --issuer-key <public-key.json> [--approver-key <public-key.json>] [--now <iso-time>] [--start N] [--prev <64-hex digest>] [--require-approval] [--expected-issuer-key-id ID] [--expected-approver-key-id ID] [--checkpoint <checkpoint.json> --checkpoint-key <public-key.json> [--checkpoint-key-id ID] [--checkpoint-max-age-ms N]] [--require-trusted] [--json]` — `receipts.json` is an ordered array or `{ "receipts": [...] }`. A slice starting after seq 1 needs `--start N --prev <digest of seq N-1>`. With `--checkpoint`, runs `verifyChainAgainstCheckpoint` on the full chain from seq 1 (cannot be combined with `--start`/`--prev`); the checkpoint signer is pinned separately with `--checkpoint-key` (never the receipt issuer key); `--require-trusted` exits 1 unless the combined result is trusted. |
| `verify-bundle` | `omni-receipt verify-bundle <bundle.json> [--issuer-key <public-key.json>]... [--approver-key <public-key.json>]... [--now <iso-time>] [--require-approval] [--require-trusted] [--expected-issuer-key-id ID] [--expected-approver-key-id ID] [--chain-start N] [--chain-prev <digest>] [--checkpoint <checkpoint.json> --checkpoint-key <public-key.json> [--checkpoint-key-id ID] [--checkpoint-max-age-ms N]] [--json]` — verifies against embedded keys and reports trust against the pinned keys you pass. Repeatable `--issuer-key` / `--approver-key` flags pin keys. **Without pins** it prints an explicit warning to stderr and reports `trusted: false`. `--require-trusted` exits 1 unless trusted. With `--checkpoint`, also runs `verifyChainAgainstCheckpoint` over the bundled receipts: requires exactly one pinned `--issuer-key` (at most one `--approver-key`), a full chain from seq 1, and a separate pinned `--checkpoint-key`; `ok`/`trusted` become the conjunction and the checkpoint result is under `checkpoint` (`trust` continues to describe the bundle step only); `--require-trusted` then requires both the bundle and the checkpoint to be trusted. |
| `inspect` | `omni-receipt inspect <receipt.json> [--json]` — prints fields and canonical digest **without verifying**; JSON output includes `"verified": false` and a note. |
| `digest` | `omni-receipt digest <receipt.json>` — prints the canonical body digest (accepts a receipt or a bare body). |
| `conformance` | `omni-receipt conformance [--suite receipt-v1\|checkpoint-v1\|all] [--vectors DIR] [--implementation reference\|openssl] [--json]` — default `--suite all` (receipt-v1 + checkpoint-v1) with the reference WebCrypto library; `--implementation openssl` uses the independent Node/OpenSSL verifier for both suites. `--vectors DIR` runs a single suite directory (kind inferred from the manifest unless `--suite` is given). |
| `from-omni-task` | `omni-receipt from-omni-task <export.json> --issuer-key <private.jwk.json> [--issuer-key-id ID] [--issuer-name NAME] [--approver-key <private.jwk.json>] [--approver-key-id ID] [--approver-name NAME] [--approver-id ID] --out <bundle.json> [--now <iso-time>] [--json]` — bridges an `omni.task.v1` export to a bundle (see the next section for mapping and caveats). Private key files are read locally and never printed. |
| `checkpoint create` | `omni-receipt checkpoint create --receipts <receipts.json> --signer-key <private.jwk.json> [--signer-key-id ID] [--signer-name NAME] [--signer-id ID] [--chain-id ID] [--issued-at <iso-time>] --out <checkpoint.json> [--json]` — signs a checkpoint over a contiguous chain starting at seq 1 (array or `{ "receipts": [...] }`). Does **not** verify receipt signatures; run `verify-chain --checkpoint` afterwards. The signer key may differ from the receipt issuer. Exit 1 if the receipts are not a checkpointable chain, 2 for usage/I/O/key-file errors. |
| `verify-checkpoint` | `omni-receipt verify-checkpoint <checkpoint.json> --signer-key <public-key.json> [--now <iso-time>] [--max-age-ms N] [--expected-signer-key-id ID] [--json]` — verifies structure, pinned ES256 signature and optional freshness policy. |
| `rotation create` | `omni-receipt rotation create --old-key <private.jwk.json> --new-key <public-key.json> [--old-key-id ID] [--new-key-id ID] [--issued-at <iso-time>] [--not-before <iso-time>] [--reason TEXT] --out <statement.json> [--json]` — the OLD key signs an endorsement of the NEW key. Key ids default to the key file's keyId or fingerprint. Signs only: does not revoke the old key. |
| `verify-rotation` | `omni-receipt verify-rotation <statement.json> (--old-key <public-key.json> \| --old-key-fingerprint <64-hex>) [--old-key-id ID] [--now <iso-time>] [--json]` — verifies a rotation statement against the pinned OLD key or its fingerprint (`rotation verify` is an alias). |
| `revocation create` | `omni-receipt revocation create --entries <entries.json> --signer-key <private.jwk.json> [--signer-key-id ID] [--signer-id ID] [--signer-name NAME] [--list-id ID] [--issued-at <iso-time>] [--next-update-at <iso-time>] --out <list.json> [--json]` — entries file is an array (or `{ "entries": [...] }`) of `{ kind: 'receipt'\|'approval'\|'key', id, digest?, fingerprint?, revokedAt?, reason? }`; `revokedAt` defaults to `issuedAt`, `listId` to a random id. |
| `verify-revocation` | `omni-receipt verify-revocation <list.json> --revoker-key <public-key.json> [--now <iso-time>] [--max-age-ms N] [--require-fresh] [--json]` — verifies the pinned revoker signature and applies the freshness policy; without a freshness bound `--require-fresh` fails (`revocation-list-stale`). |
| `check-revocation` | `omni-receipt check-revocation (--receipt <receipt.json> \| --bundle <bundle.json> \| --approval <approval.json>) --list <list.json>... --revoker-key <public-key.json>... [--issuer-key-id ID] [--approver-key-id ID] [--issuer-key-fingerprint HEX] [--approver-key-fingerprint HEX] [--now <iso-time>] [--max-age-ms N] [--require-fresh] [--json]` — authenticates every list against the pinned revoker key(s) and freshness policy, **does not match with lists that fail**, then checks the subject against the verified lists. Exit 0 = check ran and the subject is NOT revoked; 1 = revoked, or a list failed authentication/freshness; 2 = usage/I/O error. |

`--issuer` / `--approver` are accepted aliases for `--issuer-key` / `--approver-key`. A public key argument may be a raw JWK, a `keygen` wrapper (`{ "publicKeyJwk": ... }`) or a wrapped key file with `keyId`/`keyFingerprint`. Private key files, files containing `d`, and unparseable files are rejected (exit 2) and never echoed. Signing commands (`from-omni-task`, `checkpoint create`, `rotation create`, `revocation create`) read private key files from disk, use them locally and never print or embed key material. They are convenience tools, not a hardened signing service or HSM.

**Exit codes:** `0` success / verified / check ran and the subject is not revoked · `1` verification failed, `--require-trusted` not satisfied, create/issuance input semantically invalid, the subject is revoked, or inspect/digest could not evaluate the input · `2` usage error, I/O error, malformed input file, or unexpected internal error.

A typical offline check:

```bash
omni-receipt keygen --out-dir ./keys                 # print public/private paths only
omni-receipt verify receipt.json --issuer keys/issuer.public.json \
  --approver keys/approver.public.json --require-approval --now 2026-12-16T10:01:00.000Z
omni-receipt verify-bundle bundle.json --issuer-key keys/issuer.public.json \
  --approver-key keys/approver.public.json --require-approval --require-trusted
```

The CLI has no general commands for issuing arbitrary receipts or approvals; issuing uses the library with your own key storage. Its signing commands are the bulk-import adapter `from-omni-task` (next section), `checkpoint create`, `rotation create` and `revocation create`; each reads a private key file you name, signs the artefact, and never prints key material. See [SPEC §12.3](SPEC.md) and [§21](SPEC.md) for the same reference in the specification.

## Using Omni task exports (new in 0.3)

Omni's task detail export (`omni.task.v1`: `{ schema, exportedAt, task, approvals?, audit? }`) can be bridged to receipts and a bundle with the CLI or the library:

```bash
omni-receipt from-omni-task export.json \
  --issuer-key keys/issuer.private.json --issuer-key-id my-bridge \
  --approver-key keys/approver.private.json --approver-key-id human-owner \
  --out bundle.json
# then verify it against pinned PUBLIC keys, as for any bundle:
omni-receipt verify-bundle bundle.json --issuer-key keys/issuer.public.json \
  --approver-key keys/approver.public.json --require-trusted
```

**Read this first — Omni did not issue these receipts.** The bridge operator holds the issuer key and signs one receipt per settled Omni step; the approver key co-signs an approval attestation *now*, derived from the exported `Approval` record. Omni's approval UI did not sign at approval time, Omni's `Approval` has no decision signature or stored expiry, and the bridge does not verify Omni's audit chain. Treat the result as "the bridge operator attests to this mapping of the export", not as evidence that Omni itself issued or approved it. The approval payload's signed `note` and the bundle `note` repeat this caveat. Verify the bundle with pinned keys; `ok: true` alone is only internal consistency.

| Omni export | Receipt field | Rule / caveat |
| --- | --- | --- |
| step status `done` / `failed` / `skipped` | emitted receipt | one receipt per step; outcome `succeeded` / `failed` / `blocked` (Omni has no `blocked` step, so `skipped` maps to `blocked`) |
| step status `pending` / `running` / `awaitingApproval` / unknown | none | skipped and listed in `skipped`; skipped steps do not consume a chain seq |
| `step.service`, `step.action` | `action.service`, `action.action` | required non-empty strings; a step missing them is a structured `invalid-step` error and is skipped |
| `step.input` | `action.paramsFingerprint`, `params` | params are fingerprinted (SHA-256 of canonical JSON) and not stored; resource = first non-empty string among `input.repo`, `input.path`, `input.query`, `input.target`, `input.service`, else `omni-task:<taskId>#step:<stepId>` |
| `step.riskLevel`, `step.reversibility` | `decision.risk`, `decision.reversibility` | recognised values kept; anything else becomes `unknown` |
| matching `approved` Approval (by `stepId` or `snapshotId`, same or absent `taskId`) or `step.approvalGranted === true` | `decision.decision` | `approved`; a matching `rejected` Approval with no approved match → `denied`; otherwise `auto-approved`. Derived heuristic — the export carries no policy verdict |
| `approved` Approval + approver private key | `body.approval` attestation | `approvedAt` = `decidedAt` (fallback `approvedAt`, `createdAt`); `expiresAt` = max(`approvedAt` + 1h, `startedAt` + 1h) because Omni stores no expiry; approver id = `assigneeId` (fallback `omni-approver`) or `--approver-id`; `approvalId` = `approval.id`; the signed `note` says it was co-signed from the export. If `approvedAt` is after `startedAt`, the bridge refuses to backdate and issues the receipt without an attestation (warning) |
| `approved` Approval but no approver key | no attestation | receipt still issued; `decision` stays `approved`; warning recorded |
| `step.startedAt` / `step.finishedAt` | `outcome.startedAt` / `finishedAt` | epoch-ms fields kept; fallbacks: earliest/latest audit entry for the step, then `task.createdAt` / `task.updatedAt`, then `exportedAt`, then bridge time; `finishedAt >= startedAt` is enforced; `issuedAt` is the bridge run time (`--now` overrides for tests); audit is used only for timestamps (no `auditAnchor`) |
| `task.id` | `chain.chainId` = `omni-task:<taskId>` | receipts are chained seq 1..n over emitted steps |
| `task.agentId` | `actor` | `{ type: 'agent', id: task.agentId \|\| 'omni-agent' }` (overridable in the library) |
| `approvals` / `audit` missing | tolerated | no approval attestations; timestamps fall back as above; unknown fields ignored |
| malformed export / approval / step | none | structured `errors` (`invalid-export`, `unsupported-schema`, `invalid-task`, `invalid-step`, `invalid-approval`, `invalid-options`, `no-settled-steps`, `issuance-failed`) and exit 1 |

The bundle embeds the issuer and approver **public** keys (private `d` stripped) and all receipts; verify it with `verifyReceiptBundle` / `verify-bundle` using keys you pin. CLI exit codes: `0` bridged and written; `1` export/options invalid, nothing settled, or issuance failed; `2` usage/I/O/parse error or key file rejected. Private key files are read locally, never printed and never written into the bundle. The library API is `validateOmniTaskExport`, `receiptsFromOmniTaskExport`, `bundleFromOmniTaskExport` (they never throw on malformed exports; inspect `ok`, `errors`, `warnings`). This adapter is non-normative ([SPEC §17](SPEC.md)) and has no conformance vectors.

### Replay and freshness (verifier policy, new in 0.2)

A receipt is a bearer artefact: it can be copied and presented again, and an old valid receipt stays valid. Those are **policy** questions for the verifier, not properties of the signature. The optional helpers make that policy explicit; they do not verify signatures, do not run automatically and persist nothing unless you supply a store.

```ts
import { createReplayGuard, checkFreshness, isFresh } from 'omni-receipt';

// Run verifyReceipt first; then apply policy to a receipt you already accept.
const guard = createReplayGuard({
  // Default: in-memory Set (process-local). Supply { has(key), add(key) } for durable storage.
  // persist?: async (key) => { ... } // host hook called after each newly consumed key
});
const first = await guard.consumeReceipt(receipt);  // consumes receipt:<id> and approval:<approvalId>
first.ok;            // true
const again = await guard.consumeReceipt(receipt);  // { ok: false, replayed: true, errors: [{ code: 'replay-detected', ... }] }
// No partial consumption: if any key was already seen, none of the call's keys are added.

const fresh = checkFreshness(receipt, { now: new Date(), maxAgeMs: 5 * 60_000 }); // basis: 'issuedAt' (default), 'outcome.startedAt' | 'outcome.finishedAt'
fresh.fresh;         // true iff -maxClockSkewMs <= now - timestamp <= maxAgeMs
isFresh(receipt, { now: Date.now(), maxAgeMs: 5 * 60_000 }); // boolean convenience
```

- The replay guard tracks consumed receipt ids (`omni-receipt-v1:receipt:<body.id>`) and approval ids (`omni-receipt-v1:approval:<approvalId>`). It returns structured `replay-detected`, `invalid-replay-input` and `replay-store-error` errors. The built-in memory store is lost on restart; cross-process single-use requires a host store/persist with the atomicity your policy needs (the guard itself does not claim distributed transactions).
- Freshness compares a **canonical signed timestamp** with the verifier clock: `stale-receipt`, `future-dated-receipt`, `invalid-receipt`, `invalid-freshness-options`. The timestamp is an issuer assertion, not trusted time; clock skew and choice of basis are policy.
- These helpers are not part of receipt verification and do not change `verifyReceipt`. Applying them is optional; their absence does not make a receipt invalid, and their use does not prove a receipt is fresh or unique across systems.

See [SPEC §11](SPEC.md).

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

The full normative field table, validation rules, error codes and verification order are in [`SPEC.md`](SPEC.md); the bundle format is in [SPEC §10](SPEC.md).

## API

The public API is exported from the package root; all key, signature and verification operations are async because WebCrypto is async. Hashing (`sha256Hex`, `canonicalJson`, `fingerprint`) is synchronous.

### Keys and crypto primitives

| Export | What it does |
| --- | --- |
| `generateKeyPair()` | Generate an extractable P-256 key pair; returns `{ publicKeyJwk, privateKeyJwk, keyId }` |
| `keyIdFromPublicKeyJwk(jwk)` | SHA-256 hex of canonical `{ crv, kty, x, y }`; a default key label and the value a string trust pin must equal — not a trust anchor by itself |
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
| `receiptBodyDigest(body)` | SHA-256 hex of canonical JSON of a receipt **body**; hashes the whole value unconditionally (use this when you hold a body) |
| `receiptDigest(receiptOrBody)` | Convenience: accepts a receipt or a body (unwraps when object `body` and `signature` members are present). Because extra members are allowed, prefer `receiptBodyDigest` when you hold a body |
| `receiptSigningMessage(digest)` | The exact prefixed string signed (`omni-receipt-v1:receipt:<digest>`) |
| `verifyReceiptChain(receipts, options)` | Verify each receipt plus `chainId` / `seq` / `prevReceipt` continuity; returns `{ ok, checked, errors }` |
| `nextChainLink(previous, chainId)` | Build the chain link for the next receipt (`null` for the first) |

`issueReceipt` input: `issuerKeyId`, `issuer?` (`{ id?, name? }`), `privateKeyJwk`, `actor` (`{ type: 'agent' | 'human' | 'service', id, name? }`), `action` (`{ service, action, resource }`), `params`, `decision` (`{ decision, risk, reversibility, policyId? }`), `outcome` (`{ status, startedAt, finishedAt, errorCode?, resultSummary? }`), `approval?`, `chain?`, `auditAnchor?`, `display?`, `id?`, `issuedAt?`, `now?`.

`verifyReceipt` options: `issuerPublicKeyJwk` (required, pinned), `approverPublicKeyJwk?` (required whenever the receipt embeds an approval), `now?`, `requireApproval?` (default `false`), `expectedIssuerKeyId?`, `expectedApproverKeyId?`, and `expectedParams?` (when the property is supplied, its canonical fingerprint must equal `action.paramsFingerprint`).

The result's `checks` object: `structure`, `digest` (digest computed), `signature`, `timestamps` (outcome `startedAt <= finishedAt`), `approval`, `approvalPresent`; optional `params` and `issuerKeyId` are present whenever the corresponding expectation option is supplied. `approval` is `true` when an embedded approval verified, or when there is no approval and one is not required. `ok` is true only when `errors` is empty. Checks that could not be evaluated because an earlier stage failed remain `false`; read `errors` for the reason.

### Bundles (new in 0.2)

| Export | What it does |
| --- | --- |
| `createReceiptBundle(input)` | Build a self-contained bundle from receipts and public keys; throws on invalid input; does not verify signatures |
| `verifyReceiptBundle(bundle, options)` | Never throws; verifies against embedded keys, optionally checks bundled chains, and reports `{ ok, trusted, trust, receipts, errors }` |
| `BUNDLE_VERSION` | `1` |

`createReceiptBundle` input: `receipts`, `issuerKeys?` (`{ keyId?, publicKeyJwk }[]`), `issuerPublicKeyJwk?` (convenience; keyId defaults to fingerprint), `approverKeys?`, `approverPublicKeyJwk?`, `createdAt?`, `note?`. `verifyReceiptBundle` options: `trustedIssuerKeys?`, `trustedApproverKeys?` (arrays of public JWKs or fingerprint strings), `now?`, `requireApproval?`, `expectedIssuerKeyId?`, `expectedApproverKeyId?`, `chainStart?` (default 1), `chainPrevDigest?`. Result: `{ ok, trusted, trust: { trusted, reason, issuerKeysPinned, approverKeysPinned }, bundleVersion?, receipts: [{ index, ok, trusted, issuerKeyId?, approverKeyId?, issuerKeyPinned, approverKeyPinned, checks, digest?, errors }], errors }`. Bundle codes: `invalid-bundle`, `bundle-empty`, `invalid-options`, `issuer-key-unknown`, `approver-key-unknown` (plus the §6.3 codes and chain codes). `trusted` is true only when verification passed **and** every signing key used matched a caller pin.

### Replay and freshness helpers (new in 0.2)

| Export | What it does |
| --- | --- |
| `createReplayGuard(options?)` | Returns `{ keyPrefix, isConsumed(key), consume(key), consumeReceipt(receipt) }`; options `store?` (`{ has, add }`), `seen?`, `persist?`, `keyPrefix?` |
| `receiptReplayKeys(receipt, keyPrefix?)` | Keys a receipt contributes (`receipt:<id>`, optional `approval:<approvalId>`), or `null` when no receipt id is readable |
| `checkFreshness(receipt, options)` | `{ fresh, ageMs?, basis?, timestamp?, errors }`; options `now?`, `maxAgeMs`, `basis?`, `maxClockSkewMs?` |
| `isFresh(receipt, options)` | Boolean wrapper around `checkFreshness` |
| `DEFAULT_REPLAY_KEY_PREFIX` | `omni-receipt-v1:` |

### Chain checkpoints (new in 0.3)

| Export | What it does |
| --- | --- |
| `createChainCheckpoint({ receipts, chainId?, signerKeyId, signer?, privateKeyJwk, issuedAt?, now? })` | Derive chainId/seq/head from a contiguous receipt chain starting at seq 1 and sign a checkpoint; throws on empty/non-chain/sliced/inconsistent chains |
| `verifyChainCheckpoint(checkpoint, { signerPublicKeyJwk?, now?, maxAgeMs?, expectedSignerKeyId? })` | Never throws; returns `{ ok, trusted, digest?, checks: { structure, signature, freshness, signerKeyId? }, errors }`; a pinned signer key is required (fail closed) |
| `verifyChainAgainstCheckpoint(receipts, checkpoint, options)` | Verify a full chain from seq 1 plus the checkpoint; returns `{ ok, trusted, chainId?, checkpointSeq?, receiptsChecked, checks, digest?, chain, errors }`. Codes `checkpoint-chain-mismatch`, `chain-behind-checkpoint`, `checkpoint-fork` plus checkpoint/chain codes |
| `checkpointDigest(checkpoint)`, `checkpointSigningMessage(digest)` | SHA-256 of the canonical checkpoint body (checkpoint without `signature`); the exact signed string `omni-receipt-v1:checkpoint:<digest>` |
| `validateChainCheckpoint(checkpoint)` | Structural issues; never throws |
| `CHECKPOINT_VERSION`, `CHECKPOINT_SIGNATURE_PREFIX` | `1`, `'omni-receipt-v1:checkpoint:'` |

Checkpoint codes: `invalid-checkpoint`, `checkpoint-unsupported-version`, `checkpoint-invalid-signature`, `checkpoint-invalid-options`, `checkpoint-signer-key-missing`, `checkpoint-signer-key-invalid`, `checkpoint-signer-key-id-mismatch`, `checkpoint-signature-invalid`, `checkpoint-not-yet-valid`, `checkpoint-expired`, `checkpoint-chain-mismatch`, `chain-behind-checkpoint`, `checkpoint-fork` (plus the §6.3 chain codes from the receipt-chain step). `maxAgeMs` is verifier policy (`issuedAt <= now <= issuedAt + maxAgeMs`); without it no age limit is applied. Extra members on the checkpoint (except `signature`) are covered by the signature. No transparency log or trusted timestamp is implied.

### Key rotation statements (new in 0.4)

| Export | What it does |
| --- | --- |
| `createKeyRotation({ oldKeyId, oldPrivateKeyJwk, newKeyId, newPublicKeyJwk, issuedAt?, notBefore?, reason?, now? })` | Validate keys/ids and sign a `rotationVersion: 1` statement with the OLD private key endorsing the NEW public key; throws `TypeError`/`RangeError` on invalid input; never revokes the old key |
| `verifyKeyRotation(statement, { expectedOldKeyJwk?, expectedOldKeyId?, expectedOldKeyFingerprint?, now? })` | Never throws; returns `{ ok, trusted, digest?, oldKeyFingerprint?, newKeyFingerprint?, checks: { structure, oldKey, signature, effective }, errors }`. Requires a pinned old key (JWK or fingerprint); `expectedOldKeyId` is only a label check |
| `resolveRotatedKey({ rootPublicKeyJwk, rootKeyId?, statements, now?, expectedKeyId?, expectedKeyFingerprint?, expectedPublicKeyJwk? })` | Never throws; walk signed statements from the pinned root key (matching old-key fingerprints, verifying each signature with the current key, requiring old keyId match, rejecting branching/duplicates/cycles/gaps/not-yet-effective); returns `{ ok, trusted, currentKey?: { keyId?, publicKeyJwk, fingerprint }, chain, errors }` |
| `verifyKeyRotationChain` | Alias of `resolveRotatedKey` |
| `rotationDigest(statement)`, `rotationSigningMessage(digest)` | SHA-256 of canonical rotation body (statement without `signature`); signed string `omni-receipt-v1:rotation:<digest>` |
| `validateKeyRotation(statement)` | `{ issues, oldKeyFingerprint?, newKeyFingerprint? }`; never throws |
| `ROTATION_VERSION`, `ROTATION_SIGNATURE_PREFIX` | `1`, `'omni-receipt-v1:rotation:'` |

Rotation codes: `invalid-rotation`, `rotation-unsupported-version`, `rotation-invalid-signature`, `rotation-invalid-options`, `rotation-old-key-missing`, `rotation-old-key-invalid`, `rotation-old-key-mismatch`, `rotation-old-key-id-mismatch`, `rotation-key-id-mismatch`, `rotation-signature-invalid`, `rotation-not-yet-effective`, `rotation-branching`, `rotation-duplicate`, `rotation-cycle`, `rotation-gap`, `rotation-unexpected-key`. See SPEC §19.

### Revocation lists / status (new in 0.4)

| Export | What it does |
| --- | --- |
| `createRevocationList({ issuerKeyId, issuer?, privateKeyJwk, entries, issuedAt?, nextUpdateAt?, listId?, now? })` | Validate keys/entries and sign a `revocationVersion: 1` list; throws `TypeError`/`RangeError` on invalid input (duplicate kind+id, bad hex/digest, `nextUpdateAt <= issuedAt`, ...); `revokedAt` defaults to `issuedAt`, `listId` to a random `revocation-<32 hex>` |
| `verifyRevocationList(list, { signerPublicKeyJwk?, now?, maxAgeMs?, requireFresh? })` | Never throws; returns `{ ok, trusted, digest?, listId?, checks: { structure, signature, freshness }, errors }`. Pinned revoker key required; `now >= nextUpdateAt` or `now - issuedAt > maxAgeMs` -> expired; `requireFresh` with no bound -> stale |
| `checkRevocation({ receipt?, approval?, issuerKeyId?, approverKeyId?, issuerKeyFingerprint?, approverKeyFingerprint? }, lists)` | Never throws; entry matcher returning `{ revoked, matches: [{ listId, kind, id, digestMatch?, fingerprint?, revokedAt?, reason? }], errors }`. **Does not verify list signatures or freshness** — pass only lists you authenticated with `verifyRevocationList` |
| `isRevoked(subject, lists)` | Boolean wrapper around `checkRevocation` |
| `revocationListDigest(list)`, `revocationSigningMessage(digest)` | SHA-256 of canonical list body (list without `signature`); signed string `omni-receipt-v1:revocation:<digest>` |
| `validateRevocationList(list)` | Structural/entry issues; never throws |
| `REVOCATION_VERSION`, `REVOCATION_SIGNATURE_PREFIX` | `1`, `'omni-receipt-v1:revocation:'` |

Revocation codes: `invalid-revocation-list`, `revocation-unsupported-version`, `revocation-invalid-signature`, `revocation-duplicate-entry`, `revocation-invalid-options`, `revocation-signer-key-missing`, `revocation-signer-key-invalid`, `revocation-signature-invalid`, `revocation-list-not-yet-valid`, `revocation-list-expired`, `revocation-list-stale`. No convenience wrapper `verifyReceiptWithRevocation` is provided: compose `verifyReceipt`/`verifyReceiptBundle` with `verifyRevocationList` + `checkRevocation` yourself, so list authentication, freshness and trust stay explicit. See SPEC §20.

### Omni task export bridge (new in 0.3)

| Export | What it does |
| --- | --- |
| `receiptsFromOmniTaskExport(exportValue, options)` | Map an `omni.task.v1` export to `{ ok, errors, warnings, receipts, skipped, summary }`; never throws on malformed exports |
| `bundleFromOmniTaskExport(exportValue, options)` | Same, plus a `bundle` (receipts + issuer/approver public keys) for `verifyReceiptBundle`; `no-settled-steps` when nothing was emitted |
| `validateOmniTaskExport(exportValue)` | Structured structural issues for an export; never throws |
| `OMNI_TASK_SCHEMA`, `OMNI_BRIDGE_APPROVAL_TTL_MS` | `'omni.task.v1'`, 1 hour |

`options`: `privateKeyJwk`, `issuerKeyId`, `issuer?`, `approverPrivateKeyJwk?`, `approverKeyId?`, `approverName?`, `approverId?`, `actor?`, `now?`, `createdAt?`. See "Using Omni task exports" for the full mapping and caveats.

### Conformance (new in 0.2)

| Export | What it does |
| --- | --- |
| `runConformanceVectors({ manifest, files }, options?)` | Run the receipt-v1 vector suite against the reference implementation or an adapter (`options.implementation`); returns `{ ok, total, passed, failed, byKind, levels, cases }`; no I/O |
| `referenceConformanceImplementation` | The reference receipt-v1 operations used by default; spread it and override members to test another implementation |
| `runCheckpointConformanceVectors({ manifest, files }, options?)` | Run the checkpoint-v1 suite (manifest must carry `checkpointVersion: 1`); same report shape; adapter `{ canonicalJson, fingerprint, verifyChainCheckpoint, verifyChainAgainstCheckpoint, createChainCheckpoint? }` |
| `referenceCheckpointConformanceImplementation` | The reference checkpoint operations used by default |
| `runAllConformanceSuites({ 'receipt-v1'?, 'checkpoint-v1'? }, { receiptImplementation?, checkpointImplementation? }?)` | Run one or both suites; returns `{ ok, suite: 'all', total, passed, failed, cumulative: { total, passed, failed, ok }, suites: [{ name, ...report }] }` |
| `CONFORMANCE_LEVELS` | `['L1', 'L2', 'L3', 'L4', 'L5']` (receipt-v1 levels; checkpoint-v1 cases are untagged) |

The CLI (`src/cli.ts`) is not exported from the package root; it is the Node-only entry point.

### Closed value sets

`risk`: `low | medium | high | unknown` · `reversibility`: `reversible | compensable | irreversible | unknown` · `decision`: `approved | auto-approved | denied | not-required` · `outcome.status`: `succeeded | failed | blocked | cancelled` · `actor.type`: `agent | human | service`.

## Design rules worth knowing

- **Canonical JSON.** Object keys sorted recursively by UTF-16 code unit, array order preserved, no whitespace, JSON-stringified primitives. Unlike the Omni hash helpers this implementation throws on values that are not unambiguous JSON data (`undefined`, `NaN`/`Infinity`, functions, `bigint`, non-plain objects, cycles) instead of coercing them. For JSON data the output is byte-identical to Omni's `fingerprint`, so existing Omni approval fingerprints match.
- **What exactly is signed.** `omni-receipt-v1:receipt:<receiptDigest(body)>` for receipts and `omni-receipt-v1:approval:<approvalDigest>` for approvals, each with SHA-256 hashed again by ECDSA. The digest always covers the complete body, including any extra members (SPEC §2). The prefixes separate the trust domains: an approval signature cannot be replayed as a receipt signature, and vice versa. Signatures are randomized (WebCrypto ECDSA nonce), so never compare signature bytes — verify them.
- **Signature encoding.** ES256 = ECDSA P-256 with SHA-256. Signature bytes are IEEE-P1363 raw `r||s` (exactly 64 bytes), encoded as unpadded base64url. In Node 24 WebCrypto this is what `subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, …)` returns; browsers following the WebCrypto spec do the same.
- **Timestamps.** Stored timestamps must be canonical UTC `Date#toISOString()` values (`YYYY-MM-DDTHH:mm:ss.sssZ`). Issuing helpers accept `Date`, epoch milliseconds or parseable strings and normalize.
- **Approval binding.** The approval must match the receipt's actor id, service, action, resource and params fingerprint, and satisfy `approvedAt <= outcome.startedAt < expiresAt`; freshness adds `now < expiresAt`. `issueReceipt` refuses to sign a receipt whose embedded approval does not satisfy the binding or execution-window rules. It checks the attestation's shape and binding but cannot verify the approver's signature (it holds no approver public key); `verifyReceipt` / `verifyApproval` do that.
- **Keys are pinned; key ids are labels.** `issuer.keyId` / `approver.keyId` live in signed data, but a verifier must not select or trust a key by id alone. Pass the public key you expect, and optionally the key id you expect. Private keys never appear in receipts or attestations.
- **Bundle keys are not trust.** A bundle's embedded keys are chosen by whoever built the bundle. `verifyReceiptBundle` reports `ok` (internal consistency) separately from `trusted` (caller pins matched). String pins must be key fingerprints, never arbitrary labels.
- **Display data is display data.** No raw `params` are stored; only `paramsFingerprint` and optional `display: { summary?, redactedParams? }`. Display data sits inside the signed body, so it is covered by the issuer signature — but it is **not** derived from `paramsFingerprint`, and approval binding is against the fingerprint only. Treat a preview as the issuer's signed statement, not as evidence the executed parameters looked like that.

## Honest scope & limits

A valid receipt with a valid approval establishes: **a holder of the issuer private key signed this receipt body, and (when an approval is embedded and verified) a holder of the approver private key signed an approval for these exact claims**. It proves nothing more by itself.

- **Not truth.** The issuer can sign a false or incomplete claim; the receipt does not prove the action was safe, correct, authorised by policy, or even that it happened. Corroborate `auditAnchor` with the host's audit log and `resultSummary` with the downstream system.
- **Approval scope.** The approver signs the intended action (actor, service, action, resource, parameters fingerprint and validity window) — not the issuer, the receipt id or the outcome. One valid approval attestation can be embedded in several receipts, so "the approver approved this action" does not by itself prove the action happened once, or that the issuer's claimed outcome is what was approved. The optional replay guard is verifier state, not a format property.
- **Not identity.** There is no KYC, CA, PKI, SSO or key directory. The approver's key proves possession, not that a particular named human understood what they signed. Compromise of either private key defeats the corresponding guarantee.
- **Rotation and revocation are signed artefacts, not managed lifecycles.** Key pinning, distribution, custody and policy remain the host's / verifier's job. 0.4 adds signed key-rotation statements (the old key endorses a new key — valid only if the old key was uncompromised, and NOT a revocation or a rewrite of receipts) and signed revocation lists (only as current and authentic as the list you obtain over a trusted channel with a pinned revoker key; no push, online status lookup, gossip, transparency log or freshness oracle). Nothing here tells you an issuer key was valid at signing time beyond the timestamps the issuer itself wrote and the lists/statements you choose to trust. Signed checkpoints record a head statement but add no log, witness, trusted timestamp or distribution channel. There is still no key-discovery or trust-anchor directory.
- **Freshness and replay are verifier policy.** A receipt is a bearer artefact; it can be copied and presented again. Approval expiry and execution-time ordering are checked inside the receipt, but nothing stops replay of an old valid receipt. Add your own policy (freshness window, unique `id` and `approvalId` tracking, a trusted chain head, `now = execution time` for historical audits). The 0.2 helpers make this easier but persist nothing by default and are process-local without a host store. Clocks are self-asserted and can skew.
- **Chains are continuity, not completeness.** A verified chain shows order and integrity from its first receipt (and, for a slice, from the anchored `prevDigest`) onward. An issuer can omit the tail, build a different fork, or produce a second chain with the same `chainId`; without a trusted head or external anchor you cannot detect that. **Checkpoints (0.3) are that external anchor only if the verifier obtains the checkpoint through a trusted channel and pins its signer key:** then truncation before `checkpoint.seq` and forks at `checkpoint.seq` are detected, while receipts after `checkpoint.seq` are simply not covered. A checkpoint signer can still sign a fork, nothing is published or witnessed, and `chainId` remains a label, not a globally unique registration.
- **Fingerprints are not hiding commitments.** Guessable parameters (a boolean, a small amount, an email address) can be recovered by brute force. Do not fingerprint secrets; no encryption is provided. `display`, `resultSummary`, `errorCode`, `note`, resource names, keys and bundle notes may leak; redaction before calling the issuing helpers is your responsibility.
- **Bundles add convenience, not trust or security.** They expose embedded public keys and any `note`, must be checked for pin matches, and can only be as complete as what the builder put in. A bundle with `ok: true, trusted: false` should not be treated as evidence of provenance.
- **Omni task exports are a derived mapping, not Omni-issued receipts.** `from-omni-task` signs what it maps from the export with the bridge operator's keys; Omni did not sign at action or approval time, the adapter derives approval identity/timestamps/expiry and does not verify Omni's audit chain. The output is only as trustworthy as the export, the operator's key custody and the verifier's pins. See "Using Omni task exports".
- **Schemas, vectors, CLI, helpers are not a certification.** The JSON Schemas are structural tooling aids (the reference library is the normative validator). The conformance vectors are a self-check of interoperability; they are not an audit and do not cover security, side channels, resource limits or key management. Conformance levels are self-certified; there is no certification authority. **Two implementation paths in this repository now pass the receipt-v1 suite (80 cases) and the checkpoint-v1 suite (50 cases)** — the reference browser-safe WebCrypto library and the independent Node/OpenSSL (node:crypto) verifier in `tools/` — but both are same-author work: this is cross-crypto-stack evidence, **not** a third-party implementation or an independent audit. Rotation statements and revocation lists are not in either conformance suite and are not cross-checked by the independent path; they have reference unit tests and structural schemas only. No third-party implementation, external audit or transparency log exists yet (see [`ROADMAP.md`](ROADMAP.md)).
- **Scope of the code.** No policy engine, sandbox, credential store, approval UI, storage, transport or network code. The replay helper is an in-memory/pluggable-store primitive, not a database. The receipt format records a decision; it does not make one. The CLI reads/writes local files only and is not a hardened signing service. Its signing commands are the bulk-import `from-omni-task` adapter, `checkpoint create`, `rotation create` and `revocation create` — convenience commands that read local private key files; there are still no general commands for issuing arbitrary receipts/approvals.
- **Preview and portability.** `0.4.x` is an early, unaudited proposed format; the API and (via a version bump with migration notes) the format may change before 1.0. Format v1 wire compatibility with 0.1.0 is preserved. The test suite runs on Node 24; the library deliberately uses only standard ECMAScript, `TextEncoder` and WebCrypto so it *can* run in browsers and edge workers after TypeScript stripping/bundling, and a test enforces that library modules contain no `node:*` imports, `Buffer` or `process` — but browser execution itself is not exercised by this preview's CI.
- **Not a standard.** No standards body has adopted this; no production deployment is claimed. It is an open proposal for discussion and implementation. Governance is one open-source project, not a standards body; no vendor lock-in is claimed or created by the format, and none is prevented by it either if tooling and trust anchors stay centralised.

## Relationship to Omni and other packages

`omni-receipt` is an independent package in the same project family as [Omni](https://github.com/jiangyilun666/omni), a self-hosted desktop fleet of digital employees. It takes Omni's approval-fingerprint idea and its audit-chain habits and extends them into a portable, two-party artifact:

- [**omni**](https://github.com/jiangyilun666/omni) — the host application. Its approval snapshots use the same `fingerprint(step.input)` and its audit log uses the same canonical JSON / SHA-256 approach; `auditAnchor` can carry the host's last audit event hash or chain root.
- [**omni-guard**](https://github.com/jiangyilun666/omni-guard) — a drop-in trust guard for AI tool calls: closed action catalog with conservative defaults (unknown actions are high-risk/irreversible and need approval), hard red lines, bounded previews, human approval bound to exact parameters and a masked hash-chained audit log. It is the enforcement/approval side; a receipt is the portable record handed to a third party.
- [**omni-trust**](https://github.com/jiangyilun666/omni-trust) — policy kernel, red lines, URL safety and the append-only audit chain whose head can be referenced by `auditAnchor`.
- [**omni-model-sign**](https://github.com/jiangyilun666/omni-model-sign) — provenance signatures for model files using the same ECDSA P-256 / SHA-256 / IEEE-P1363 pattern (via `node:crypto`). `omni-receipt` uses WebCrypto instead so verification can live in a browser.
- [**omni-connector-contract**](https://github.com/jiangyilun666/omni-connector-contract) — connector protocol and the approval fingerprint that this format builds on.

No dependencies run in either direction between `omni-receipt` and those packages; the relationship is conceptual and format-level. The optional `from-omni-task` bridge (0.3) consumes Omni's `omni.task.v1` export JSON; it is a non-normative adapter — Omni does not sign receipts or approvals at action/approval time, and the bridge operator's keys sign the derived mapping.

**Non-affiliation:** `omni-receipt` is an independent open-source project and is not affiliated with, endorsed by, or associated with The Omni Group.

## Development

```bash
node --test                                  # all tests (Node >= 22.18 / 24, no install)
node src/cli.ts conformance                  # all committed suites (receipt-v1 + checkpoint-v1) with reference WebCrypto
node src/cli.ts conformance --suite checkpoint-v1 --implementation openssl
node src/cli.ts conformance --implementation openssl   # 80 + 50 cases through the independent node:crypto verifier
node tools/generate-vectors.ts               # regenerate vectors/receipt-v1 (review the diff; rewrites signatures)
node tools/generate-checkpoint-vectors.ts    # regenerate vectors/checkpoint-v1 (review the diff; rewrites signatures)
```

Node ≥ 22.18 (CI uses Node 24) is required. There are no install or build steps. The library source contains no network access and no `node:*` imports; only `src/cli.ts` and the Node-only test/tool files use `node:fs`/`node:path`, and `tools/openssl-verifier.ts` uses `node:crypto` for the independent implementation. Tests use `node:test` / `node:assert/strict`. Locally on Node v24.21.0: **144 tests, 144 pass**; conformance CLI: **80/80 receipt-v1 + 50/50 checkpoint-v1 cases pass** with both `--implementation reference` and `--implementation openssl`.

Optional strict type-check (not required by CI; TypeScript is not a dependency of this package): with a local TypeScript 5.x and `@types/node` available, run `tsc -p tsconfig.json --noEmit --typeRoots <path-to>/@types`. The library, CLI, tests and tools are written to be strict-clean; `tsconfig.json` exists for that check and does not affect runtime.

The normative format, verification order and error vocabulary are in [`SPEC.md`](SPEC.md). Conformance suites: [`vectors/receipt-v1/README.md`](vectors/receipt-v1/README.md) and [`vectors/checkpoint-v1/README.md`](vectors/checkpoint-v1/README.md). Governance, versioning and levels: [`GOVERNANCE.md`](GOVERNANCE.md). Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md). Backlog and v1.0 criteria: [`ROADMAP.md`](ROADMAP.md). Changes: [`CHANGELOG.md`](CHANGELOG.md). Security reporting and scope: [`SECURITY.md`](SECURITY.md). Licensed under Apache-2.0; see [`LICENSE`](LICENSE).
