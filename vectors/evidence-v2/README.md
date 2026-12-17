# omni-receipt evidence-v2 fixture (signed supply + guard anchor + witness quorum + timestamp)

This directory holds the committed **Unified Evidence Pack v2 (`evidenceVersion: 2`) fixture**, used by
`test/evidence-v2-fixture.test.ts` and by other implementations (demo, independent verifier). It is
generated from **real sibling-repository outputs** by
[`tools/generate-evidence-v2-vector.ts`](../../tools/generate-evidence-v2-vector.ts); no hash or
signature in the fixture is hand-written.

> **Test data, not a certification.** A pack that verifies is consistent under the pinned keys and the
> verifier's rules. It is **not** proof that the skill was safe, that the guard ran, or that the listed
> parameters were the ones executed. A colluding quorum of the pinned witness keys, or a compromised
> supply/guard/issuer key, can endorse a fabricated pack.

## Provenance

Generated on 2026-12-17 from the sibling working trees at these commits:

| Component | Commit | What came from it |
| --- | --- | --- |
| **agent-supply 5.1.0** | `87e90ff` | `python -m agent_supply keygen` (test-only Ed25519 supply key pair) and `build_supply_attestation` + `sign_supply_attestation` for `demo-skill/`, issued at `2026-12-17T00:00:00.000Z`. **Real signed supply attestation** (Ed25519 over `agent-supply-v1:attestation:<attestationDigest>`). |
| **omni-guard 0.3.0** | `b831882` | A real `createGuard` with an injected clock runs `call('email.send')` → `approve` → `execute` with `context.evidenceId`; the three audit events (`approval_requested`, `approval_approved`, `executed`/`success`) and root are the guard's own output. |
| **omni-receipt 0.6.0** | the commit that adds this fixture | Real `issueApprovalAttestation`, `issueReceipt` (`auditAnchor = guard root`, embedded approval), `createGuardAuditAnchor`, three `createEvidenceWitnessStatement`s, and local-TSA `TimeStampToken` + `createTimestampEvidence`. |

Regeneration record (the run that produced the committed files):

- `evidenceId` = `74ec5a14ebd2b3f0edb64033f1953d4c5e98a9145680ab882223d27c676d5721`
- supply digest = `f68494111c8ecdd9ba7d98488c1e4889ae573c4a4a6233f586ead67302759d5b` (signature keyId `sha256:f8320f1a8bb03f04a945125d11da38b22703707ebe6799e9baf9d09d2bc56d69`)
- guard root = `843789ae57a1e90d4e0e1dd78ffd0d1296d33cedff4fd3f55378b1c3180ff125`, chain length 3
- receipt id `rcpt-evidence-v2-approval-1`, receiptDigest `3dbb77a780dfab2bca2371b3d1d54c7b8daf21423428b1f8a4daecfc74b50204`
- approvalId = `apr-df81fdde-2228-4f16-bcf6-4f56bcc031e4` (guard-generated, random per run; `manifest.json` → `expected.approvalId`)
- All values above are exactly `manifest.json` → `expected`; the committed pack is authoritative if a regeneration note ever drifts.
- witness threshold 2 of 3 (`test-evidence-v2-witness-1/2/3`), timestamp genTime `2026-12-17T00:00:25.000Z`, serial 1

The guard-generated `approvalId`, ECDSA signatures and the local-TSA/Ed25519 signatures are randomized
per run (Ed25519 with the fixed seed is deterministic given the body, but the body includes the
approval id only in receipt/guard events, not in the supply), so regenerating changes ids/signature
bytes. The committed fixture is a snapshot. Update the commit hashes and this record when regenerating.

## Files

| Path | What it is |
| --- | --- |
| `evidence-pack.json` | The `evidenceVersion: 2` pack: `evidenceId`, `supply` (signed Ed25519 attestation), `guard` (`audit` 3 events, `root`, `anchor`), `receipt` (approval-bearing), `witnesses` (3 statements, threshold 2), `timestamp` (local-TSA `timestampVersion: 1` evidence) |
| `manifest.json` | `fixtureVersion`, `evidenceVersion: 2`, `testOnly`, `siblingCommits` (agent-supply + omni-guard commit and dirty flag), `verifyAt` (`now`), `expected` values (evidenceId, supplyDigest, guardRoot, receiptDigest, keyIds, genTime, approvalId), `verificationInputs` (key file paths + inline `supplyPublicKeyJwk`) |
| `demo-params.json` | The action parameters hashed in the receipt (`{ "to": "bob@example.com", "subject": "hello evidence v2" }`), for `--expected-params` |
| `demo-skill/` | The benign skill audited by agent-supply to produce the supply attestation (`manifest.json`, `skill.py`) |
| `keys/test-evidence-v2-supply` — see `test-supply-signing.*` | **agent-supply** test-only Ed25519 key files: `test-supply-signing.key` (private seed), `test-supply-signing.pub` (public: `key_id`, `public_key` unpadded base64url), and `test-supply-signing.public.jwk.json` (a JWK wrapper `{kty:'OKP',crv:'Ed25519',x}` for the omni-receipt CLI `--supply-key`) |
| `keys/test-evidence-v2-{issuer,approver,guard-anchor,witness-1,witness-2,witness-3}-key.*.json` | **Test-only** P-256 keys (public + private halves, labelled `testOnly: true`) for the receipt issuer, embedded approver, guard audit anchor signer and the three witnesses |
| `keys/test-evidence-v2-tsa-key.{public,private}.json` | **Test-only** P-256 TSA key used by the local test-only TSA (`tools/local-tsa.ts`); not a trusted timestamp authority |

### ⚠ Test-only keys — never use in production

Every key in [`keys/`](keys) is a public, fixed **test-only** key; private halves are committed on
purpose so the fixture can be regenerated and so the demo/negative tests can re-sign tampers.
**Never use these keys in production, never accept value signed or stamped by them, never trust them as
pinned keys.** `test-supply-signing.*` is an agent-supply key file with a fixed test seed; the local-TSA
token is not a trusted timestamp (`genTime` is TSA-asserted; no X.509 validation is performed).

## Verify it yourself

```bash
node src/cli.ts evidence verify vectors/evidence-v2/evidence-pack.json \
  --issuer-key   vectors/evidence-v2/keys/test-evidence-v2-issuer-key.public.json \
  --approver-key vectors/evidence-v2/keys/test-evidence-v2-approver-key.public.json \
  --supply-key   vectors/evidence-v2/keys/test-supply-signing.public.jwk.json \
  --guard-key    vectors/evidence-v2/keys/test-evidence-v2-guard-anchor-key.public.json \
  --witness-key  test-evidence-v2-witness-1=vectors/evidence-v2/keys/test-evidence-v2-witness-1.public.json \
  --witness-key  test-evidence-v2-witness-2=vectors/evidence-v2/keys/test-evidence-v2-witness-2.public.json \
  --witness-key  test-evidence-v2-witness-3=vectors/evidence-v2/keys/test-evidence-v2-witness-3.public.json \
  --witness-threshold 2 \
  --tsa-key      vectors/evidence-v2/keys/test-evidence-v2-tsa-key.public.json \
  --now 2026-12-17T00:01:00.000Z --require-approval \
  --expected-params vectors/evidence-v2/demo-params.json --json
```

(`--expected-params` is optional; the fixture is also verified without it by the tests. `--supply-key`
must be the JWK wrapper or a raw JWK — agent-supply's own `.pub` file is not a JWK.)

`test/evidence-v2-fixture.test.ts` checks:

- the pack verifies with `verifyEvidencePack`: `ok: true`, `evidenceVersion: 2`, all 13 checks true,
  `assurance` = `{ selfConsistent, supplySigned, guardAnchored, witnessed, timestamped: true,
  witnesses: { threshold: 2, distinct: 3, keyIds: [witness-1, witness-2, witness-3] } }`;
- manifest `expected` values equal the recomputed values (supply digest with signature excluded,
  evidenceId, guard root/chain length, receipt digest, witness keyIds, timestamp genTime);
- independent recomputation of the supply digest with `canonicalJson` excluding `attestationDigest`
  AND `signature`, and that `signature.keyId` equals the agent-supply `key_id` in
  `keys/test-supply-signing.pub`;
- the guard events are the real flow (`approval_requested` → `approval_approved` → `executed`/`success`)
  with ids `evt-000001`..`evt-000003`, and the anchor binds `guard.root` + length 3;
- tamper cases: flipped supply signature (`supply-signature-invalid`), edited guard event
  (`guard-chain-invalid`), edited receipt (`receipt-invalid` + `evidence-id-mismatch` +
  `guard-event-missing` + `evidence-witness-quorum-failed` + `timestamp-invalid`), witnesses trimmed to
  1 (`evidence-witness-quorum-failed`), anchor replaced by an anchor signed by another key
  (`guard-anchor-signature-invalid`), tampered timestamp token (`timestamp-invalid`), and timestamp
  removed (still `ok: true`, `timestampPresent: false`, `timestamped: false`);
- CLI end-to-end with the v2 flags (success and failure exits).

## What a verified v2 pack proves — and does not

Proves (under the pinned keys): the supply digest recomputes and was signed by the pinned Ed25519
supply key; the evidenceId recomputes and matches; the guard audit chain is self-consistent with strict
`evt-NNNNNN` ids and known members, ends at `guard.root`, and `guard.root` + chain length were endorsed
by the pinned guard/host key; the receipt is validly signed, anchored at that root and its approval
link matches the executed guard event; at least 2 of 3 **distinct** pinned witness keys signed the
exact evidenceId/supplyDigest/guardRoot/receiptDigest; and (when present) the timestamp token verifies
against the pinned TSA key and binds the receipt digest.

Does **not** prove: that the supply audit or the guard were honest (a host controlling the supply key
or a colluding witness quorum can endorse a fabricated pack); that the skill was safe; that the listed
parameters are the "real" ones; any real-world timestamp authority or X.509 trust (the TSA is a local
test tool); or anything about the world outside the pack.
