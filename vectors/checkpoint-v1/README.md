# omni-receipt checkpoint-v1 conformance test vectors

This directory is the committed **conformance suite for signed chain checkpoints**
(`checkpointVersion: 1`) of omni-receipt format version 1, as defined in
[`SPEC.md`](../../SPEC.md) §16. A checkpoint is a separate signed statement — never embedded in
a receipt — that a signer states the head of receipt chain `chainId` at seq `seq`. The suite
tests checkpoint verification, checkpoint issuance and chain-against-checkpoint verification.

- Suite name: `omni-receipt-checkpoint-conformance` · suite version `1.0.0` · suite format
  version `1` · `checkpointVersion: 1`
- Manifest: [`manifest.json`](manifest.json) (keys, cases, expectations, schema expectations)
- Fixtures: [`cases/`](cases) — checkpoints under `cases/checkpoint/`, receipt chains under
  `cases/chain/`
- Keys: [`keys/`](keys)
- Reference runners: `runCheckpointConformanceVectors()`, `runAllConformanceSuites()` or
  `node src/cli.ts conformance --suite checkpoint-v1`
- Structural JSON Schema for tooling: [`../../schema/chain-checkpoint.schema.json`](../../schema/chain-checkpoint.schema.json)

The suite is **test data, not a certification**. Passing it means an implementation agrees with
the committed expectations on these cases under the documented pass criteria. It does not mean
the implementation is secure, complete, or endorsed. `omni-receipt` is a proposed open primitive,
not an adopted standard.

The receipt-v1 suite in [`../receipt-v1/`](../receipt-v1) is unchanged (80 cases, suite `1.0.0`);
the checkpoint suite is a separate suite. Rotation statements (`src/rotation.ts`) and revocation
lists (`src/revocation.ts`) have unit tests and structural schemas but are **not** in either
committed vector suite (see "Not covered here").

## ⚠ Test-only keys — never use in production

The keys in [`keys/`](keys) are **public, fixed, test-only** P-256 keys. Their private halves are
committed on purpose so fixtures can be regenerated and other implementations can reproduce
issuance. `test-issuer-key` and `test-other-key` are copies of the receipt-v1 test keys (so the
receipt-chain fixtures stay compatible); `test-checkpoint-key` and `test-checkpoint-other-key`
are the checkpoint signers. Each key file carries `"testOnly": true` and a warning.

**Never use these keys in production, never accept value signed by them, never trust them as
pinned keys.** Key labels (for example `test-checkpoint-key`) are labels carried in signed data;
trust comes from key material or its fingerprint.

## What "passes the vectors" means

An implementation may say **"passes Omni Receipt checkpoint-v1 test vectors"** only if it runs
this committed suite (`suite: omni-receipt-checkpoint-conformance`, `suiteVersion: 1.0.0`) as it
is in the repository and every case matches its `expect` block under the pass criteria below.
The receipt-v1 suite and its claim rules are separate (see
[`../receipt-v1/README.md`](../receipt-v1/README.md)).

### Pass criteria

Messages and checks not listed here are informational. Error **order is not significant**;
duplicate codes collapse to a set.

| Case kind | Pass criteria |
| --- | --- |
| `checkpoint` | `verifyChainCheckpoint(input, options).ok === expect.ok`; the set of distinct error codes equals `expect.errorCodes`; `trusted === expect.trusted` when recorded; `digest === expect.digest` when recorded. |
| `issue-checkpoint` | `createChainCheckpoint(...)` (with the private key named by `options.signerKey`) must not throw; the canonical digest of the issued checkpoint body (the issued object without its `signature`) must equal `expect.digest`; the issued checkpoint must then verify with the same signer key options as a `checkpoint` case (`ok`, error-code set, optional `trusted`). Signatures are randomized and never compared byte-for-byte. |
| `chain-checkpoint` | `verifyChainAgainstCheckpoint(receipts, checkpoint, options)`: `ok`, distinct error-code set (checkpoint errors plus chain errors), `trusted` when recorded, `receiptsChecked` when recorded, `checkpointSeq` when recorded, and the first error's `index` (`firstErrorIndex`) and optional `seq` (`firstErrorSeq`) when recorded. |

A failing case (`expect.ok === false`) **must** list at least one expected error code; a case
that expects success must list none. The runner reports violations of this rule as failed cases.
Suite defects (duplicate case ids, wrong `formatVersion`/`checkpointVersion`, missing fixtures)
throw or are reported as failed cases; see the reference runner.

For `chain-checkpoint`, error placement follows SPEC §16.5: chain errors keep the receipt
`index`/`seq` placement of §7; `chain-behind-checkpoint` for a chain shorter than the checkpoint
carries `index = receipts.length`, `seq = checkpoint.seq`; `checkpoint-fork` carries
`index = checkpoint.seq - 1`, `seq = checkpoint.seq`; `checkpoint-chain-mismatch` carries no
index. An empty receipt chain yields `chain-behind-checkpoint` (no index).

### Running the suite

```bash
# All committed suites (receipt-v1 + checkpoint-v1), reference implementation:
node src/cli.ts conformance
# Only the checkpoint suite:
node src/cli.ts conformance --suite checkpoint-v1
node src/cli.ts conformance --suite checkpoint-v1 --json
# The independent Node/OpenSSL implementation (its own checkpoint code in tools/openssl-verifier.ts):
node src/cli.ts conformance --suite checkpoint-v1 --implementation openssl
node src/cli.ts conformance --implementation openssl --json
# A custom vectors directory (suite kind inferred from the manifest name):
node src/cli.ts conformance --suite checkpoint-v1 --vectors DIR
```

In this repository, **two implementation paths pass all 50 checkpoint-v1 cases**: the
reference browser-safe WebCrypto library (`src/checkpoint.ts`) and the independent Node/OpenSSL
(`node:crypto`) implementation in `tools/openssl-verifier.ts`, which implements its own
checkpoint canonical JSON/SHA-256/ES256 and verification/issuance logic. Both are same-author
work: this is cross-crypto-stack, cross-code-path evidence, **not** a third-party implementation
or audit. External implementers are invited to run the suite and report results.

Library runners (browser-safe, no I/O):

```ts
import {
  runCheckpointConformanceVectors,
  runAllConformanceSuites,
  referenceCheckpointConformanceImplementation,
} from 'omni-receipt';

const report = await runCheckpointConformanceVectors({ manifest, files }); // reference implementation
const other = await runCheckpointConformanceVectors({ manifest, files }, {
  implementation: {
    canonicalJson, fingerprint,                 // your deterministic JSON + SHA-256
    verifyChainCheckpoint,                      // (checkpoint, options) => { ok, trusted, digest?, errors }
    verifyChainAgainstCheckpoint,               // (receipts, checkpoint, options) => { ok, trusted, receiptsChecked, checkpointSeq?, errors }
    createChainCheckpoint,                      // optional, needed only for issue-checkpoint cases
  },
});
report.ok; // true iff every case matches its expectation

// Or run both committed suites with cumulative totals:
const all = await runAllConformanceSuites({
  'receipt-v1': receiptVectors,
  'checkpoint-v1': checkpointVectors,
});
all.ok; all.total; all.passed; all.failed; all.cumulative; all.suites; // per-suite reports
```

## Manifest format

The manifest has the same outer shape as receipt-v1 plus `checkpointVersion`:

```jsonc
{
  "suite": "omni-receipt-checkpoint-conformance",
  "suiteVersion": "1.0.0",
  "formatVersion": 1,            // suite format version (validated by the runner)
  "checkpointVersion": 1,        // the checkpoint surface under test (validated by the runner)
  "description": "...",
  "specification": "SPEC.md §16 and vectors/checkpoint-v1/README.md",
  "passCriteria": "...",
  "keys": [ /* test-only keys: name, role, keyId, keyFingerprint, publicKey, privateKey, testOnly, warning */ ],
  "schemaExpectations": { "cases/checkpoint/valid.json": true, "...": false },
  "cases": [
    {
      "id": "checkpoint-valid",
      "kind": "checkpoint",
      "description": "...",
      "input": "cases/checkpoint/valid.json",
      "options": { "signerKey": "test-checkpoint-key", "now": "2026-12-16T10:01:30.000Z", "maxAgeMs": 60000 },
      "expect": { "ok": true, "errorCodes": [], "trusted": true, "digest": "<64-hex>" }
    }
  ]
}
```

Paths in `publicKey`, `privateKey`, `input` and `schemaExpectations` are relative to this
directory. `input` shapes by kind:

- `checkpoint`: a fixture path;
- `issue-checkpoint`: an array of receipt fixture paths forming a contiguous chain from seq 1;
- `chain-checkpoint`: `{ "receipts": [ <fixture paths...> ], "checkpoint": "<fixture path>" }`.
  A non-array `receipts` value is passed through unchanged as the raw input (used for malformed
  cases); `[]` passes an empty chain.

### Options reference

`<keyName>` always means a manifest key `name`; `null` omits a key pin; `*PublicKeyJwk` / raw
fields allow inline JWKs.

| Kind | Options |
| --- | --- |
| `checkpoint` | `signerKey` (manifest key name; `null` omits the pin) or `signerPublicKeyJwk`; `now`; `maxAgeMs`; `expectedSignerKeyId`. |
| `issue-checkpoint` | `signerKey` (required; selects the private key used to sign, and the public key used to verify); `signerKeyId` (defaults to the key entry's `keyId`); `signer` (`{ id?, name? }`); `issuedAt` (creation); `chainId`; `now` (used for a default `issuedAt` and for verification); `maxAgeMs`; `expectedSignerKeyId`. |
| `chain-checkpoint` | receipt-chain options `issuerKey` / `issuerPublicKeyJwk`, `approverKey` / `approverPublicKeyJwk`, `now`, `requireApproval`, `expectedIssuerKeyId`, `expectedApproverKeyId`; checkpoint options `signerKey` / `signerPublicKeyJwk` (`null` omits the pin), `expectedSignerKeyId`, `maxAgeMs`. |

The vector timeline is fixed: checkpoints are issued at `2026-12-16T10:01:00.000Z`, evaluation is
`now = 2026-12-16T10:01:30.000Z` unless a case overrides it, and `maxAgeMs = 60000` means a
checkpoint is fresh while `now - issuedAt <= 60000` (the boundary is inclusive; expired starts at
`60001` ms).

### Error codes

`expect.errorCodes` uses the checkpoint vocabulary of SPEC §16.7:
`invalid-checkpoint`, `checkpoint-unsupported-version`, `checkpoint-invalid-signature`,
`checkpoint-invalid-options`, `checkpoint-signer-key-missing`, `checkpoint-signer-key-invalid`,
`checkpoint-signer-key-id-mismatch`, `checkpoint-signature-invalid`, `checkpoint-not-yet-valid`,
`checkpoint-expired`, `checkpoint-chain-mismatch`, `chain-behind-checkpoint`,
`checkpoint-fork`, plus the receipt/chain codes surfaced by the chain step of
`verifyChainAgainstCheckpoint` (`signature-invalid`, `invalid-chain`, `invalid-receipt`,
`chain-seq-mismatch`, `chain-prev-mismatch`, ...). The runner compares the set of distinct codes.

## Fixture families and why they exist

- `cases/chain/` — copies of the committed receipt-v1 chain fixtures (`receipt-1/2/3`,
  `receipt-2-tampered`, `receipt-seq-gap`, `receipt-bad-prev`, `receipt-other-chain-id`) plus a
  non-receipt object. They are signed by the fixed `test-issuer-key` and carry no approval. They
  are copied byte-for-byte from `../receipt-v1/cases/chain/` and are never modified here.
- `cases/checkpoint/valid.json` — a valid checkpoint over the 3-receipt chain, signed by
  `test-checkpoint-key` with `signer = { keyId: "test-checkpoint-key", id: "checkpoint-service",
  name: "Test checkpoint service" }`, issued at `2026-12-16T10:01:00.000Z`.
- `valid-seq2.json` — a valid checkpoint at seq 2 (used for "extra receipts after checkpoint.seq
  are allowed").
- `valid-with-extra-member.json` — a validly signed checkpoint with an extra signed member
  (extra members other than `signature` are covered by the signature and digest).
- `valid-relabelled-signer.json` — validly signed by `test-checkpoint-key` but with a different
  `signer.keyId` label: trust comes from the pinned key, not the label.
- `tampered-*.json` — copies of `valid.json` with one signed field (or the signature bytes, or
  an added member) changed after signing: each must fail as `checkpoint-signature-invalid`.
- `malformed-signature-{alg,encoding}.json`, `unsupported-version.json`,
  `malformed-{missing-signer,bad-head-digest,bad-issued-at,seq-zero,empty-chain-id}.json` and
  `not-a-checkpoint.json` — structural / envelope / version failures with their expected code
  sets.
- `fork-head-digest.json`, `fork-head-receipt-id.json` — validly signed checkpoints that disagree
  with the chain at `checkpoint.seq` (digest or recorded `headReceiptId`): `checkpoint-fork`.
- `chain-mismatch.json` — validly signed for a different `chainId`: `checkpoint-chain-mismatch`.
- `seq-beyond.json` — validly signed checkpoint at seq 4 for a 3-receipt chain:
  `chain-behind-checkpoint`.

The manifest includes `schemaExpectations` for every checkpoint and chain fixture; the repository
schema test checks them against `schema/chain-checkpoint.schema.json` and
`schema/receipt.schema.json`. As always the schemas are structural only: a tampered checkpoint
still passes the schema, and the normative verifier rejects it.

## Adding cases or regenerating

Edit `tools/generate-checkpoint-vectors.ts` (fixtures and **hand-written** expectations), run
`node tools/generate-checkpoint-vectors.ts`, review the diff, then run `node --test` and
`node src/cli.ts conformance` (and with `--implementation openssl`). Regenerating rewrites
signature bytes but not the deterministic body digests (signature excluded) or head digests.
Do not derive error expectations from the reference implementation: they come from SPEC §16.
The fixed test keys are created once by `tools/init-checkpoint-test-keys.ts` (refuses to
overwrite).

## Not covered here

- Receipts, approvals, chains, bundles and issuance remain covered by the unchanged 80-case
  [`receipt-v1`](../receipt-v1) suite.
- **Key rotation statements** (`src/rotation.ts`, `schema/key-rotation.schema.json`) and
  **revocation lists** (`src/revocation.ts`, `schema/revocation-list.schema.json`) are 0.4.0
  library/CLI surfaces with unit tests and structural schemas, but they are **not** in this
  committed suite or in receipt-v1. No suite/claim should be read as covering them.
- Checkpoints do not provide a transparency log, witness, trusted timestamp, publication channel
  or signer-key distribution. See SPEC §16.6. A valid checkpoint signature says a key holder
  signed the checkpoint; it does not prove the receipts' issuer signatures or that the chain is
  the only one ever produced.
