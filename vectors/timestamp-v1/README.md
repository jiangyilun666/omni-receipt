# omni-receipt timestamp-v1 fixtures (RFC 3161 anchoring, test-only TSA)

This directory holds **test-only fixtures** for the additive `timestampVersion: 1` timestamp
evidence artefact described in [`SPEC.md`](../../SPEC.md) §25: one receipt, its RFC 3161
`TimeStampReq`, and two RFC 3161 `TimeStampToken`s (CMS SignedData wrapping a TSTInfo) over the
receipt's message imprint — one signed with ECDSA P-256 + SHA-256 (ES256) and one with RSA PKCS#1
v1.5 + SHA-256 (RS256).

> **The tokens were produced by the TEST-ONLY local TSA in [`tools/local-tsa.ts`](../../tools/local-tsa.ts)
> with the committed test-only keys in [`tsa-keys/`](tsa-keys). No public or production timestamp
> authority was contacted. These are not trusted timestamps, are not qualified timestamps, and must
> never be used to make trust decisions.** No X.509 certificate is issued or included; the token
> is a bare CMS SignedData with a self-asserted issuer name. Interoperability with any production
> TSA or validator is not claimed (OpenSSL is not available in the build environment, so the DER
> was not cross-checked with it either).

- Manifest: [`manifest.json`](manifest.json) — `testOnly: true`, `verifyAt` policy (`now`,
  `maxAgeMs`), `receiptDigest`, `imprint`, `genTime`, expected `policyOid`, file list
- Regeneration: `node tools/generate-timestamp-fixture.ts` (signatures are randomized; signed
  content and TSTInfo fields are deterministic). The receipt is signed with the committed
  test-only issuer key from [`../receipt-v1/keys/`](../receipt-v1/keys).

## Exact binding (SPEC §25)

The receipt digest is `receiptDigest(receipt) = SHA-256(canonicalJson(receipt.body))`
(64-char lowercase hex). The TSA is asked to timestamp

```
messageImprint.hashedMessage = SHA-256(UTF-8(receiptDigest))
```

i.e. the SHA-256 of the 64-character hex digest **string** (`timestampImprint(receiptDigest)`), with
`hashAlgorithm` = SHA-256 (OID `2.16.840.1.101.3.4.2.1`). The token's TSTInfo carries that 32-byte
imprint; the evidence file repeats `receiptDigest` and the base64 DER token.

## Files

| Path | What it is |
| --- | --- |
| `manifest.json` | Fixture metadata: `testOnly`, TSA policy OID, key file paths, `verifyAt` (`now`, `maxAgeMs`), `receiptDigest`, `imprint`, `genTime`, file list |
| `receipt.json` | One format-v1 receipt (`pr.merge` on `acme/web#73`) signed with the committed test-only issuer key; digest `c2b8397c…0337`, imprint `8317475f…1424` |
| `request.json` | `receiptDigest`, `imprint`, nonce `20261217`, and the base64 DER `TimeStampReq` (reproducible from the receipt and nonce with `createReceiptTimestampRequest`) |
| `evidence-es256.json` | `timestampVersion: 1` evidence with the ECDSA P-256 token (serialNumber `1`) |
| `evidence-rs256.json` | `timestampVersion: 1` evidence with the RSA PKCS#1 v1.5 token (serialNumber `2`) |
| `tsa-keys/test-tsa-es256.{public,private}.json` | Test-only P-256 TSA key (`testOnly: true`); public JWK is the pin, private JWK is committed only for fixture regeneration |
| `tsa-keys/test-tsa-rs256.{public,private}.json` | Test-only RSA-2048 TSA key (`testOnly: true`) |

`tsa-keys/*.private.json` are **test-only** private keys, committed on purpose so the tokens can be
regenerated and so the local TSA can be exercised. Never use them as production keys, never accept
tokens signed by them, and never pin them as trusted TSA keys.

## How the fixtures are checked

`test/timestamp.test.ts`:

- parses both tokens and checks TSTInfo version 1, policy OID, SHA-256 message imprint, serial
  numbers, `genTime` (`2026-12-17T10:00:05.000Z`), signedAttrs `messageDigest` == SHA-256(eContent)
  and `contentType` == id-ct-TSTInfo, and the signature algorithm OIDs;
- verifies the signatures with the pinned test TSA keys through `verifyTimestampToken` **and**
  independently cross-checks them with `node:crypto` `verify` over the DER SET OF signedAttrs
  (tag `0x31`) located by a separate test-side walker (and checks that the `[0]` IMPLICIT bytes
  and eContent are not what was signed);
- verifies both evidence files with `verifyReceiptTimestamp` at `verifyAt.now` with
  `maxAgeMs: 600000` (and checks the receipt itself with `verifyReceipt` against the test issuer
  key);
- exercises stale/future `genTime`, wrong receipts, tampered evidence digests/tokens/signatures,
  wrong or private keys, malformed evidence, and truncations/trailing bytes/other malformed DER
  (which must fail without throwing); and
- checks the fixtures against `schema/timestamp-evidence.schema.json` in
  `test/anchor-vectors.test.ts`.

## What a verified timestamp proves — and what it does not

- With a **pinned TSA public key**, a verified evidence artefact proves that the holder of that key
  signed a TimeStampToken whose TSTInfo carries the expected message imprint (binding the receipt
  digest) and the asserted `genTime`.
- **No X.509 validation of any kind** is done: no certificate chain, validity period, key usage, TSA
  name, policy or CRL/OCSP check. Any embedded certificates are ignored; none are required.
- **`genTime` is TSA-asserted**, not independently observed. A TSA key holder can assert any time
  (backdating is not detectable from the token); `now`/`maxAgeMs` only bound how old or new the
  assertion is allowed to be, and a future `genTime` is rejected.
- The verify API does not verify the receipt itself; run `verifyReceipt` / `verifyReceiptChain`
  separately. Timestamp evidence binds the receipt **digest**, so verify that the receipt you hold
  hashes to `evidence.receiptDigest`.
- The local TSA in `tools/local-tsa.ts` is a test helper, not a timestamp authority: it issues no
  certificate, enforces no policy and is not a hardened signing service.
