# omni-receipt evidence-v1 fixture

This directory holds the committed **Unified Evidence Pack (evidenceVersion 1)** fixture used by
`test/evidence-chain.test.ts` and documented for other implementations. An evidence pack ties
together three artefacts from three sibling repositories:

- **supply** — an agent-supply `Supply Attestation` (`attestationVersion` 1): an **unsigned**,
  self-describing skill-audit result, protected only by its `attestationDigest`;
- **guard** — an omni-guard append-only audit chain and its root (last event hash, or 64 zeros for
  an empty chain): an **unauthenticated**, hash-chained log;
- **receipt** — an omni-receipt issuer-signed receipt whose `auditAnchor` is the guard root and whose
  `action.paramsFingerprint` is the fingerprint of the executed call's parameters.

The shared identity is the evidence id (contract §1):

```
evidenceId = sha256Hex(canonicalJson({ action, paramsFingerprint, supplyDigest }))
```

where `supplyDigest` is the supply attestation's `attestationDigest`. The guard event for the
executed call carries `evidenceId`; the verifier recomputes the id from the receipt action and the
supply digest.

**This is test data, not a certification.** A pack that verifies is *consistent under the pinned
keys and the verifier's rules* — it is not proof that the skill was safe, that the guard ran, or
that the parameters listed were the parameters executed. See "Threat model" below.

## Files

| Path | What it is |
| --- | --- |
| `evidence-pack.json` | The approval-bearing pack: `email.send` with params `{ "to": "alice@example.com", "subject": "hello" }`, an embedded omni-receipt approval attestation whose `approvalId` equals the executed guard event's `approvalId`, and a three-event guard chain (`approval_requested`, `approval_approved`, `executed`/`success`). |
| `evidence-pack-auto.json` | The approval-less (auto-allowed) pack: `file.read` with params `{ "path": "/work/config/app.json" }` (allowed by the guard with `allowedRoots: ["/work"]`), one `executed`/`success` guard event with no `approvalId` and with `fingerprint`, a receipt with decision `auto-approved` and no embedded approval. Same supply attestation, different evidence id. |
| `demo-skill/` | The small benign skill audited by agent-supply to produce the supply attestation: `manifest.json` (with self-declared digest) and `skill.py`. Committed so the attestation can be regenerated deterministically. |
| `keys/` | The **fixed test-only** P-256 keys for this fixture (public and private halves). |

The expected verification options in tests are: pinned issuer key `test-evidence-issuer-key`, pinned
approver key `test-evidence-approver-key`, evaluation time `now = 2026-12-17T00:01:00.000Z` (the
approval is valid `2026-12-17T00:00:05.000Z` .. `2026-12-17T00:05:00.000Z`, execution started
`2026-12-17T00:00:10.000Z`).

## ⚠ Test-only keys — never use in production

The keys in [`keys/`](keys) are **public, fixed, test-only** P-256 keys. Their private halves are
committed on purpose so this fixture can be regenerated and so the negative tests can re-sign
tampered receipts and approvals. Each key file carries `"testOnly": true` and a warning.

| Name | Role | Key fingerprint (`SHA-256(canonicalJson({crv,kty,x,y}))`) |
| --- | --- | --- |
| `test-evidence-issuer-key` | fixture receipt issuer | `8b513411f8f7857e185bcdaa2b4828a99b3ec4bd5df7a85d8cb9879255e961c9` |
| `test-evidence-approver-key` | fixture approver | `2729df0f24c34bca89c1453add8c9e840545db0aab8dc46d4a3c56820e4d8a21` |
| `test-evidence-other-key` | wrong / foreign key | `c46be530cc07ce3c82e00a451507ccaa27a8c1e4402ba93454edbfbba9579ff4` |

**Never use these keys in production, never accept value signed by them, never trust them as pinned
keys.** They are separate from the `vectors/receipt-v1/keys` keys on purpose so that an evidence
fixture cannot be confused with a receipt conformance fixture. Key ids (`test-evidence-issuer-key`,
...) are labels only; trust comes from the pinned key material or its fingerprint.

## Test vector A (evidence identity)

Computed independently in Node and Python (both implementations agree); asserted in
`test/evidence-chain.test.ts`:

| Input | Value |
| --- | --- |
| `action` | `email.send` |
| params | `{ "to": "alice@example.com", "subject": "hello" }` → `paramsFingerprint` = `245994f028e1c68dd5102a28099721227e01326cedbb20d10686fb610c3ceb83` |
| supply body (contract §1, no `attestationDigest`) | `{"attestationVersion":1,"kind":"agent-supply.skill-audit","issuedAt":"2026-12-17T00:00:00.000Z","skill":{"files":[],"name":"demo-skill","version":"0.1.0"},"verdict":"pass","summary":{"errors":0,"info":0,"warnings":0},"findings":[]}` → `supplyDigest` = `e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95` |
| canonical preimage | `{"action":"email.send","paramsFingerprint":"245994f028e1c68dd5102a28099721227e01326cedbb20d10686fb610c3ceb83","supplyDigest":"e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95"}` |
| **evidenceId** | **`60cf4258bd00e11c0cc790117b6f89eb9cd0410703ac509f0dca2428aa4177b9`** |

The fixtures' own identities are different because the supply attestation lists the demo skill's
files and findings: `supplyDigest = f68494111c8ecdd9ba7d98488c1e4889ae573c4a4a6233f586ead67302759d5b`,
approval pack `evidenceId = 9a5d9d8db31b034fcf90742180d284dbbb8ee1f41b784741471c9007e38cbf90`
(`email.send`), auto pack `evidenceId = 98784ac6c0393ec5977467b7c3b3cceed3acdbf5c64daf652b1f7a614ad5dc2e`
(`file.read`, same supply digest).

## Provenance

Generated from the repositories' real code by `tools/generate-evidence-vector.ts`; no hash or
signature in the fixture is hand-written. Commits used for the committed fixture:

- **agent-supply `a5a2fe5`** (v5.0.0; `build_supply_attestation` added in `deca590`): the embedded
  `supply` object is the builder's exact output for `demo-skill/` with
  `issued_at="2026-12-17T00:00:00.000Z"`. Verdict `pass`; summary `{errors: 0, warnings: 0, info: 1}`;
  one `info` finding `ast-audit-clean`; `skill.files` = `manifest.json` and `skill.py` with SHA-256
  over raw bytes, sorted by path; `attestationDigest =
  f68494111c8ecdd9ba7d98488c1e4889ae573c4a4a6233f586ead67302759d5b`.
- **omni-guard `6e803ec`** (0.2.0). Events come from a real
  `createGuard({ agent: 'agent-evidence-demo', actor: 'agent-evidence-demo', now })` clocked at
  `2026-12-17T00:00:00.000Z`: `guard.call('email.send', params, handler, { evidenceId, requestId })`
  → `approval_required`, `guard.approve(approvalId, 'human-approver-maya')` at +5 s,
  `guard.execute(approvalId, handler, undefined, { evidenceId, requestId })` at +10 s. The
  `approval_requested` and `executed` events carry `evidenceId`; `approval_approved` does not
  (it is written by `approve`, not by the call/execute). The auto pack comes from a second guard
  (`createGuard({ ..., allowedRoots: ['/work'] })`, same clock base) running
  `guard.call('file.read', { path: '/work/config/app.json' }, handler, { evidenceId, requestId })`
  at +1 s, which takes the direct allow path: one `executed`/`success` event with `fingerprint`,
  no `approvalId`. `guard.root` is the last event hash in each pack.
- **omni-receipt** — the commit that contains this fixture (0.5.0 release candidate; the receipt
  format modules `src/receipt.ts`, `src/approval.ts`, `src/keys.ts`, `src/hash.ts`, `src/time.ts`
  are unchanged from `c0c49e0`; the evidence verifier, schema, tests and fixture were added in
  commits `cc3e852`.. this one). The approval is a real `issueApprovalAttestation` (approver
  `human-approver-maya`, key id `test-evidence-approver-key`, `approvalId` copied from the guard
  approval request, `approvedAt` +5 s, `expiresAt` +5 min, same actor/service/action/resource/params);
  the receipt is a real `issueReceipt` (issuer `test-evidence-issuer-key`, `auditAnchor = guard.root`,
  decision `approved`, risk `high`, reversibility `irreversible`, outcome `succeeded`
  +10 s..+10.001 s, issued +10.002 s). `action.paramsFingerprint` is the same `245994f0…`
  fingerprint the guard event carries.
- **Test-only**: the two key pairs, the `demo-skill` example, the fixed timestamps, the handler's
  return value, and the `requestId`/actor labels. **Real**: the supply attestation (its audit
  findings, file hashes and digest come from agent-supply's builder), the guard event
  shapes/hashes/chain, the approval and receipt signatures and digests.

Regeneration record (2026-12-17, the run that produced the committed files):

- `supplyDigest = f68494111c8ecdd9ba7d98488c1e4889ae573c4a4a6233f586ead67302759d5b` (same in both packs)
- approval pack: `evidenceId = 9a5d9d8db31b034fcf90742180d284dbbb8ee1f41b784741471c9007e38cbf90`,
  `guard.root = 0ac5f97e6b125c49d7bda8db62372cba672dc552e6cacbfa612f8f8aee1b2f47` (3 events),
  guard `approvalId = apr-4c28985c-5e06-41d4-9f43-633c17344bea`
- auto pack: `evidenceId = 98784ac6c0393ec5977467b7c3b3cceed3acdbf5c64daf652b1f7a614ad5dc2e`,
  `guard.root = ff53a8be32f9bc7b35cf3479a2ad19bcb96a9394b5c5ae2c33677738f432ecf4` (1 event)

`supplyDigest` and `evidenceId` are deterministic given the audited skill, action, params and
timestamps. Signatures are ECDSA P-256 and are randomized, and the guard generates a fresh random
`approvalId`; regenerating therefore changes the approvalId, the event hashes/roots that depend on
it, and all signature bytes. The committed fixture is a snapshot, not a deterministic byte-for-byte
output.

## How to regenerate

In the workspace (with `../omni-guard` and `../agent-supply` checked out next to `omni-receipt`), run

```
node tools/generate-evidence-vector.ts
```

from the omni-receipt repository root. The tool reuses the committed test-only keys (never
overwriting them), calls agent-supply's `build_supply_attestation`, the real omni-guard
`createGuard`, and omni-receipt's `issueApprovalAttestation` / `issueReceipt`, then rewrites
`evidence-pack.json` and `evidence-pack-auto.json` and prints the digests, roots, evidence ids and
event summaries to record here. It requires the sibling checkouts, so it is a workspace maintenance
helper (not part of the published library API). Record the three commit hashes plus the command
output in this README, then re-run `node --test test/evidence-chain.test.ts`.

The tool performs these steps:

1. `agent-supply`: build the attestation for `omni-receipt/vectors/evidence-v1/demo-skill` with
   `build_supply_attestation(skill_path, issued_at="2026-12-17T00:00:00.000Z")` (Python 3.10+,
   `PYTHONPATH=agent-supply/src`). This is the authoritative `supply` object, including
   `attestationDigest` and `skill.files`.
2. `omni-guard`: with a guard clocked at `T0 = Date.parse('2026-12-17T00:00:00.000Z')`, compute
   `evidenceId = computeEvidenceId({ action: 'email.send', paramsFingerprint: fingerprint(params), supplyDigest: supply.attestationDigest })`
   and run the approval flow above (`call` → `approve` → `execute`, passing `{ evidenceId, requestId }`
   as context to `call`/`execute`). Take `guard.audit()` and `root = audit[audit.length - 1].hash`.
3. `omni-receipt` (approval pack): issue the approval with `issueApprovalAttestation` (fields
   above, `approvalId` = the guard approval id, `approvedAt` = +5 s, `expiresAt` = +5 min,
   params = the same params) and the receipt with `issueReceipt` (fields above, `issuedAt` =
   +10.002 s, `auditAnchor` = root, `id: 'rcpt-evidence-approval-1'`). Assemble
   `{ evidenceVersion: 1, evidenceId, supply, guard: { audit, root }, receipt }` and write it as
   `evidence-pack.json` (2-space JSON, trailing newline).
4. `omni-receipt` (auto pack): same supply, `evidenceId = computeEvidenceId({ action: 'file.read',
   paramsFingerprint: fingerprint({ path: '/work/config/app.json' }), supplyDigest })`; issue the
   receipt with `issueReceipt` (action `file`/`file.read`/resource `/work/config/app.json`, decision
   `auto-approved`, risk `low`, reversibility `reversible`, outcome `succeeded` at +1 s..+1.001 s,
   `issuedAt` = +1.002 s, `id: 'rcpt-evidence-auto-1'`, `auditAnchor` = auto guard root, no
   approval) and write `evidence-pack-auto.json`. Keys are loaded from `keys/`; do not regenerate
   the key files unless you intend to replace every fixture.
5. Re-run `node --test test/evidence-chain.test.ts` and update the commit hashes/digests above. The
   full suite (`node --test`) also checks `schema/evidence-pack.schema.json` against the fixture.

The fixture keys were created once with the repository's `generateKeyPair()` / WebCrypto (the same
method as `tools/init-test-keys.ts`); private halves are committed only because these keys are
test-only.

## Threat model — what verification proves and does not prove

`verifyEvidencePack(pack, options)` returns seven checks: `supply`, `evidenceId`, `guardAudit`,
`guardRoot`, `guardEvent`, `receipt`, `receiptAnchor`, and `ok` is true iff all seven pass and no
errors were recorded.

What it proves (all offline, against the **pinned** issuer key and — when an approval is embedded —
the **pinned** approver key):

- the supply attestation has the expected structure, its `attestationDigest` recomputes over the
  canonical JSON of the attestation body, and its `verdict` satisfies `requireSupplyVerdict`
  (default: must be `pass`);
- `pack.evidenceId` is exactly `sha256Hex(canonicalJson({ action, paramsFingerprint, supplyDigest }))`
  computed from the receipt's `action.action` / `action.paramsFingerprint` and the supply's
  `attestationDigest`;
- the guard audit chain is internally valid (starts at seq 1 with the 64-zero genesis previous hash,
  seq increments by one, each `prevHash` links to the previous event's `hash`, each event's
  `hash` equals the recomputed hash of its hashed fields — the omni-guard algorithm, including the
  optional `evidenceId` key only when present), `guard.root` equals the last event's hash (or the
  genesis hash for an empty chain), and the chain contains an `executed`/`success` event whose
  `evidenceId`, `action`, `service` and `fingerprint` match the pack evidence id and receipt action;
- the approval link holds: when the receipt embeds an approval, that event's `approvalId` equals the
  approval payload's `approvalId`; when it embeds none, the event carries no `approvalId`;
- the receipt passes `verifyReceipt` with the pinned keys and supplied options (structure, canonical
  digest, issuer ES256 signature, key ids, outcome time order, `expectedParams`, approval signature
  and binding, approval window and freshness, `requireApproval`), and
  `receipt.body.auditAnchor === guard.root`.

What it does **not** prove:

- **Honesty at issuance.** The supply attestation is unsigned; its digest is only a content hash.
  The guard audit chain is unauthenticated; anyone who can rewrite the chain (or the host) can
  generate a fresh consistent one, and the evidence id is a content hash that anyone can recompute.
  A host or issuer that controls issuance can produce a pack that verifies perfectly while
  misrepresenting the skill audit, the guard events or the parameters. Verification proves
  consistency of the three artefacts under the pinned keys; it does not prove the supply audit or
  the guard were honest, that the skill audited is the skill that ran, or that the parameters
  hashed to `paramsFingerprint` are the "real" parameters. The receipt's `auditAnchor` binds the
  issuer's signature to the guard root the issuer chose to sign; without an independently witnessed
  root, a host controlling guard + issuer key can invent a consistent fictional history.
- **What the guard did not record.** The `id` field of a guard event is a display label and is not
  part of omni-guard's hashed object (and unknown extra event members are ignored by the hash), so
  renaming `id` or adding an extra member to an event does not break the chain check. Only the
  hashed fields listed above are covered. The verifier does not cross-check guard event `ts`,
  `actor`, `verdict`, `riskLevel`, `paramsMasked` or the other non-matched fields against the
  receipt's timestamps/actor/decision/outcome, and it does not require the chain to contain no
  events besides the matching one (other events may be present and are only covered by the chain
  hash and the root).
- **Supply internal consistency beyond the digest.** `summary` counts are only checked to be
  non-negative integers; they are not cross-checked against `findings`. `verdict` is not
  recomputed from findings; the verdict rule is the caller's `requireSupplyVerdict` choice.
- **Anchoring/status/freshness beyond the pack.** No receipt-chain continuity, revocation list, key
  rotation, witness/quorum, timestamp or public-log check is performed here; those are separate
  omni-receipt features and are not consulted by `verifyEvidencePack`. `now` is used for approval
  freshness only.
- **Identity/key labels.** `expectedIssuerKeyId` / `expectedApproverKeyId` and the ids inside the
  artefacts are label checks; trust comes from the pinned keys. A key id is not a trust anchor.

## How the tests use the fixture

`test/evidence-chain.test.ts` loads `evidence-pack.json` and the key files, verifies the valid pack
and derives every in-test negative case from it (supply digest/verdict/content edits, wrong
`evidenceId`, every hashed guard-event field, seq/prevHash/dropped/reordered events, root and
`auditAnchor` mismatches, wrong action/service/fingerprint/`evidenceId` on the executed event,
approval-link mismatches, receipt edits with and without re-signing using the test-only issuer key,
wrong keys, options validation, malformed inputs, no-throw fuzzing, schema checks). An approval-less
(auto-allowed) pack is both committed (`evidence-pack-auto.json`, real allow-path guard output) and
constructed in-test from the approval fixture's executed event (approval removed, the event's
`fingerprint` set, chain rebuilt, receipt re-signed with the test-only issuer key) for tamper
variants. All negative-case generation uses only the committed test-only keys.
