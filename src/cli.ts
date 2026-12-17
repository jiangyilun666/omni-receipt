#!/usr/bin/env node
/**
 * omni-receipt reference CLI.
 *
 * This is the ONLY Node-only entry point in the package: it imports node:fs,
 * node:path and node:process. The library (src/index.ts and everything it
 * exports) stays browser-safe (WebCrypto, no node:* imports, no Buffer).
 *
 * Exit codes: 0 = success / verified; 1 = verification failed, trust required
 * but absent, or inspect/digest could not evaluate the input; 2 = usage error,
 * I/O error or unexpected internal error.
 */
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  approvalDigest,
  bundleFromOmniTaskExport,
  checkRevocation,
  createApprovalQuorum,
  createChainCheckpoint,
  createKeyRotation,
  createReceiptTimestampRequest,
  createRevocationList,
  createTimestampEvidence,
  createWitnessStatement,
  generateKeyPair,
  keyIdFromPublicKeyJwk,
  paramsFingerprint,
  receiptDigest,
  runAllConformanceSuites,
  verifyApprovalQuorum,
  verifyChainAgainstCheckpoint,
  verifyChainCheckpoint,
  verifyEvidencePack,
  verifyKeyRotation,
  verifyReceipt,
  verifyReceiptBundle,
  verifyReceiptChain,
  verifyReceiptTimestamp,
  verifyRevocationList,
  verifyWitnessQuorum,
  verifyWitnessStatement,
} from './index.ts';
import type {
  ApprovalPayload, CheckpointConformanceImplementation, ConformanceImplementation, ConformanceManifest,
  ConformanceReport, ConformanceVectors, Ed25519PublicKeyJwk, OmniTaskBridgeResult,
  PrivateKeyJwk, PublicKeyJwk, Receipt, TimestampPublicKeyJwk, VerifyChainAgainstCheckpointResult, VerifyCheckpointResult,
  VerifyRevocationListResult, VerifyReceiptBundleOptions, VerifyReceiptBundleResult, VerifyReceiptChainOptions,
  VerifyReceiptChainResult, VerifyReceiptOptions, VerifyReceiptResult,
} from './index.ts';

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const hasOwn = (v: object, key: string): boolean => Object.prototype.hasOwnProperty.call(v, key);
const errorText = (error: unknown): string => (error instanceof Error ? error.message : String(error));

/** Error with an explicit process exit code. */
class CliError extends Error {
  readonly exitCode: number;
  constructor(message: string, exitCode: number) {
    super(message);
    this.exitCode = exitCode;
  }
}

function usageError(message: string): CliError {
  return new CliError(message, 2);
}

const USAGE = `omni-receipt — reference CLI for Agent Action Receipts (format version 1)

USAGE
  omni-receipt <command> [options]

COMMANDS
  keygen [--out-dir DIR] [--role issuer|approver|both] [--force] [--json]
      Generate P-256 key pairs. Writes <role>.public.json and <role>.private.json
      into DIR (default: ./omni-receipt-keys). Refuses to overwrite existing key
      files unless --force is given. Prints file paths only, never key material.

  verify <receipt.json> --issuer <public-key.json> [--approver <public-key.json>]
         [--params <params.json>] [--now <iso-time>] [--require-approval]
         [--expected-issuer-key-id ID] [--expected-approver-key-id ID] [--json]
      Verify one receipt against pinned public key(s).

  verify-chain <receipts.json> --issuer-key <public-key.json>
         [--approver-key <public-key.json>] [--start N] [--prev <digest>]
         [--now <iso-time>] [--require-approval]
         [--checkpoint <checkpoint.json> --checkpoint-key <public-key.json>
          [--checkpoint-key-id ID] [--checkpoint-max-age-ms N]] [--require-trusted] [--json]
      Verify an ordered receipt chain (JSON array, or { "receipts": [...] }).
      A slice starting after seq 1 requires --start N --prev <digest of seq N-1>.
      With --checkpoint, runs verifyChainAgainstCheckpoint over the full chain
      from seq 1 (cannot be combined with --start/--prev); the checkpoint signer
      key is a separate pin (--checkpoint-key), never the receipt issuer key.

  verify-bundle <bundle.json> [--issuer-key <public-key.json>]...
         [--approver-key <public-key.json>]... [--now <iso-time>]
         [--require-approval] [--require-trusted]
         [--checkpoint <checkpoint.json> --checkpoint-key <public-key.json>
          [--checkpoint-key-id ID] [--checkpoint-max-age-ms N]] [--json]
      Verify a portable bundle against its embedded keys, then check trust
      against the pinned keys you pass. Without pinned keys the result is
      reported as trusted: false (a warning is printed to stderr).
      With --checkpoint, additionally runs verifyChainAgainstCheckpoint over the
      bundled receipts: requires exactly one pinned --issuer-key (and at most
      one --approver-key), a full chain from seq 1, and a separate pinned
      --checkpoint-key. ok/trusted become the conjunction; details are under
      "checkpoint"; --require-trusted then requires both to be trusted.

  inspect <receipt.json> [--json]
      Print the receipt's contents and canonical digest WITHOUT verifying it.

  digest <receipt.json>
      Print the canonical SHA-256 digest of the receipt body.

  conformance [--suite receipt-v1|checkpoint-v1|all] [--vectors DIR]
         [--implementation reference|openssl] [--json]
      Run the committed conformance suites (default: all; receipt-v1 is the
      80-case format-v1 suite, checkpoint-v1 is the checkpointVersion 1 suite).
      --implementation openssl runs the independent Node/OpenSSL (node:crypto)
      implementations in tools/. --vectors DIR runs one vector directory
      (default suite selection by manifest name when --suite is omitted; cannot
      be combined with --suite all). Exits 1 on any case mismatch.

  checkpoint create --receipts <receipts.json> --signer-key <private-key.json>
         [--signer-key-id ID] [--signer-name NAME] [--signer-id ID]
         [--chain-id ID] [--issued-at <iso-time>] --out <checkpoint.json> [--json]
      Create and sign a chain checkpoint from a contiguous receipt chain that
      starts at seq 1 (receipts.json: array or { "receipts": [...] }). Does NOT
      verify receipt signatures; run verify-chain --checkpoint afterwards.

  verify-checkpoint <checkpoint.json> --signer-key <public-key.json>
         [--now <iso-time>] [--max-age-ms N] [--expected-signer-key-id ID] [--json]
      Verify one signed checkpoint against a pinned signer public key.

  rotation create --old-key <private-key.json> --new-key <public-key.json>
         [--old-key-id ID] [--new-key-id ID] [--issued-at <iso-time>]
         [--not-before <iso-time>] [--reason TEXT] --out <statement.json> [--json]
      Sign a key-rotation statement: the OLD key endorses the NEW key. Does not
      revoke the old key and does not rewrite receipts.

  verify-rotation <statement.json> (--old-key <public-key.json> |
         --old-key-fingerprint <64-hex>) [--old-key-id ID] [--now <iso-time>] [--json]
      Verify a rotation statement against a pinned OLD key (or its fingerprint).

  revocation create --entries <entries.json> --signer-key <private-key.json>
         [--signer-key-id ID] [--signer-id ID] [--signer-name NAME] [--list-id ID]
         [--issued-at <iso-time>] [--next-update-at <iso-time>]
         --out <list.json> [--json]
      Create and sign a revocation list. entries.json is an array (or
      { "entries": [...] }) of { kind: 'receipt'|'approval'|'key', id,
      digest?, fingerprint?, revokedAt?, reason? }.

  verify-revocation <list.json> --revoker-key <public-key.json>
         [--now <iso-time>] [--max-age-ms N] [--require-fresh] [--json]
      Verify a signed revocation list against a pinned revoker public key and
      the freshness policy.

  check-revocation (--receipt <receipt.json> | --bundle <bundle.json> |
         --approval <approval.json>) --list <list.json>... --revoker-key <public-key.json>...
         [--issuer-key-id ID] [--approver-key-id ID]
         [--issuer-key-fingerprint <64-hex>] [--approver-key-fingerprint <64-hex>]
         [--now <iso-time>] [--max-age-ms N] [--require-fresh] [--json]
      Verify the supplied lists against the pinned revoker key(s), then check
      whether the subject matches a revocation entry. Exits 0 when the check ran
      and the subject is NOT revoked; 1 when revoked, or a list failed
      authentication/freshness/shape checks; 2 on usage/IO errors.

  from-omni-task <export.json> --issuer-key <private.jwk.json>
         [--issuer-key-id ID] [--issuer-name NAME]
         [--approver-key <private.jwk.json>] [--approver-key-id ID]
         [--approver-name NAME] [--approver-id ID] [--out <bundle.json>]
         [--now <iso-time>] [--json]
      Bridge an Omni omni.task.v1 export to a receipt bundle: one receipt per
      settled step (done/failed/skipped), approval attestations co-signed from
      exported approved Approval records when --approver-key is supplied.
      Writes the bundle to --out and prints a summary; never prints key material.
      This is a bulk-import adapter, not an Omni-issued receipt: Omni did not
      sign at approval time. Read the caveats in the README first.

  witness sign --receipts <receipts.json> --witness-key <private-key.json>
         [--witness-key-id ID] [--witness-id ID] [--witness-name NAME]
         [--issued-at <iso-time>] --out <witness.json> [--json]
      Create and sign a witnessVersion 1 statement over a contiguous receipt
      chain from seq 1. Does NOT verify receipt signatures; run verify-chain
      first if the witness is expected to check them. No gossip/log transport.

  witness verify <statement.json> --witness-key <public-key.json>
         [--expected-key-id ID] [--chain-id ID] [--tree-size N]
         [--root-hash <64-hex>] [--now <iso-time>] [--max-age-ms N] [--json]
      Verify a witness statement against a pinned witness public key.

  witness quorum <statements.json> --witness-key <public-key.json>...
         --threshold N [--chain-id ID] [--tree-size N] [--root-hash <64-hex>]
         [--now <iso-time>] [--max-age-ms N] [--json]
      Verify that at least N DISTINCT pinned witnesses signed the same
      chainId/treeSize/rootHash. statements.json is an array or
      { "statements": [...] }. Duplicate signers, unpinned keys, invalid
      statements or conflicting heads fail the quorum. A quorum is only as
      strong as the pinned keys (a colluding quorum can fork).

  approval-quorum create --signers <signers.json> (--params <params.json> |
         --params-fingerprint <64-hex>) --actor ID --service S --action A
         --resource R --threshold N [--approved-at <iso-time>]
         [--expires-at <iso-time>] [--now <iso-time>] --out <quorum.json> [--json]
      Create an m-of-n MULTI-SIGNATURE approval quorum (not an aggregated
      threshold signature): every signer signs one ApprovalAttestation and all
      signatures travel in the artefact. signers.json is an array (or
      { "signers": [...] }) of { approver, privateKeyFile, approverKeyId?,
      approverName?, approvedAt?, expiresAt?, approvalId?, note? }. Private
      key files are read locally and never printed.

  approval-quorum verify <quorum.json> --approver-key <public-key.json>...
         --threshold N [--actor ID] [--service S] [--action A] [--resource R]
         [--params <params.json> | --params-fingerprint <64-hex>]
         [--now <iso-time>] [--started-at <iso-time>] [--json]
      Verify an m-of-n approval quorum: pinned approver keys, the quorum's own
      threshold >= --threshold, distinct approvers/keys/approvalIds, validity
      windows (with startedAt: approvedAt <= startedAt < expiresAt), freshness
      at --now, and expected action identity. --approver-key files are mapped
      by their keyId field (keygen output) or by the key fingerprint.

  timestamp request <receipt.json> [--nonce <integer>] [--cert-req]
         [--out <request.der>] [--json]
      Build a DER RFC 3161 TimeStampReq whose SHA-256 message imprint is
      SHA-256(UTF-8(receiptDigest(receipt))). Nothing is sent to a TSA and no
      network is used; deliver the request to a TSA yourself.

  timestamp evidence <receipt.json> --token <file> [--token-format der|base64]
         --out <evidence.json> [--json]
      Build timestampVersion 1 evidence binding the receipt digest to a DER
      TimeStampToken you already obtained (from a TSA, or the TEST-ONLY
      tools/local-tsa.ts). Does not verify the token; run timestamp verify.

  timestamp verify <receipt.json> <evidence.json> --tsa-key <public-key.json>
         [--now <iso-time>] [--max-age-ms N] [--json]
      Verify timestamp evidence against a pinned TSA public key (P-256 EC or
      RSA): DER/CMS structure, signature, messageImprint == SHA-256(UTF-8(
      receiptDigest)), genTime not in the future and within --max-age-ms. No
      X.509 chain/CRL/name validation; genTime is TSA-asserted.

  evidence verify <pack.json> --issuer-key <public-key.json>
         [--approver-key <public-key.json>] [--now <iso-time>]
         [--require-approval] [--expected-params <params.json>]
         [--require-supply-verdict pass|any] [--expected-issuer-key-id ID]
         [--expected-approver-key-id ID]
         [--supply-key <ed25519-public-key.json>] [--guard-key <public-key.json>]
         [--witness-key keyId=FILE]... [--witness-threshold N]
         [--tsa-key <public-key.json>]
         [--expected-supply-key-id ID] [--expected-guard-key-id ID] [--json]
      Verify a unified Evidence Pack (evidenceVersion 1 or 2; auto-detected).
      v1: unsigned supply attestation + unauthenticated guard audit chain +
      issuer-signed receipt — consistency under the pinned keys, not honesty.
      v2 additionally requires --supply-key (Ed25519 supply signature),
      --guard-key (guard audit anchor), --witness-key keyId=FILE (repeatable)
      with --witness-threshold N (independent witness quorum), and --tsa-key
      iff the pack carries a timestamp. --witness-key pins the key whose file is
      named, under the statement witness.keyId "keyId". A verified v2 pack also
      carries an assurance block (supplySigned/guardAnchored/witnessed/
      timestamped); it still does not prove the supply audit or guard were
      honest (see SPEC.md). v1 packs reject the v2-only flags as unknown
      options.

GLOBAL
  --help, -h     Show this help (or command help: omni-receipt <command> --help)
  --version      Print the package version

EXIT CODES
  0  success / verified
  1  verification failed, --require-trusted not satisfied, or inspect/digest
     could not evaluate the input
  2  usage error, I/O error, malformed input file, or unexpected internal error

Public key files may be a JWK object, a keygen output file ({ "publicKeyJwk": ... }),
or { "keyId": ..., "keyFingerprint": ..., "publicKeyJwk": ... }. Private key
material is rejected in public-key arguments and never printed.
`;

const COMMAND_USAGE: Record<string, string> = {
  keygen: `USAGE
  omni-receipt keygen [--out-dir DIR] [--role issuer|approver|both] [--force] [--json]

Writes issuer.public.json, issuer.private.json, approver.public.json and
approver.private.json (according to --role) into DIR (default ./omni-receipt-keys).
Refuses to overwrite existing files unless --force is passed. Prints paths only.
`,
  verify: `USAGE
  omni-receipt verify <receipt.json> --issuer <public-key.json> [--approver <public-key.json>]
    [--params <params.json>] [--now <iso-time>] [--require-approval]
    [--expected-issuer-key-id ID] [--expected-approver-key-id ID] [--json]

--issuer is the pinned issuer public key. --approver is required whenever the receipt
embeds an approval. --params makes the verifier check the canonical fingerprint of
that JSON file against action.paramsFingerprint.
`,
  'verify-chain': `USAGE
  omni-receipt verify-chain <receipts.json> --issuer-key <public-key.json>
    [--approver-key <public-key.json>] [--start N] [--prev <digest>]
    [--now <iso-time>] [--require-approval]
    [--checkpoint <checkpoint.json> --checkpoint-key <public-key.json>
     [--checkpoint-key-id ID] [--checkpoint-max-age-ms N]] [--require-trusted] [--json]

receipts.json is an ordered JSON array (or { "receipts": [...] }). A slice that
starts after seq 1 must be anchored with --start N --prev <64-hex digest>.

With --checkpoint, the chain is verified together with the checkpoint using
verifyChainAgainstCheckpoint: the chain must be complete from seq 1 (--start and
--prev cannot be combined with --checkpoint), the checkpoint signer key must be
pinned separately with --checkpoint-key, and the result reports checkpoint
checks/errors/trust. --require-trusted then exits 1 unless the combined result
is trusted (it requires --checkpoint).
`,
  'verify-bundle': `USAGE
  omni-receipt verify-bundle <bundle.json> [--issuer-key <public-key.json>]...
    [--approver-key <public-key.json>]... [--now <iso-time>] [--require-approval]
    [--require-trusted] [--json]

Keys embedded in a bundle are self-declared. Pass the public keys you actually pin
(repeatable --issuer-key / --approver-key) to establish trust. Without pins the
bundle is only checked for internal consistency and reported trusted: false.
--require-trusted makes the command exit 1 unless the bundle is trusted.
`,
  checkpoint: `USAGE
  omni-receipt checkpoint create --receipts <receipts.json> --signer-key <private-key.json>
    [--signer-key-id ID] [--signer-name NAME] [--signer-id ID] [--chain-id ID]
    [--issued-at <iso-time>] --out <checkpoint.json> [--json]

Builds and signs a checkpoint over a contiguous receipt chain starting at seq 1.
The checkpoint signer key is read from a private JWK file and never printed.
Does NOT verify the receipt signatures. Exit 0 created; 1 the receipts are not a
checkpointable chain; 2 usage, I/O or key-file error.
`,
  'verify-checkpoint': `USAGE
  omni-receipt verify-checkpoint <checkpoint.json> --signer-key <public-key.json>
    [--now <iso-time>] [--max-age-ms N] [--expected-signer-key-id ID] [--json]

Verifies the checkpoint structure, signature and optional freshness policy
against the pinned signer public key. Exit 0 verified; 1 verification failed;
2 usage/I/O error.
`,
  rotation: `USAGE
  omni-receipt rotation create --old-key <private-key.json> --new-key <public-key.json>
    [--old-key-id ID] [--new-key-id ID] [--issued-at <iso-time>]
    [--not-before <iso-time>] [--reason TEXT] --out <statement.json> [--json]

Signs a rotation statement with the OLD private key endorsing the NEW public key.
Key ids default to the key file's keyId or the key fingerprint. A rotation proves
the old key holder endorsed the new key IF the old key was uncompromised; it does
not revoke the old key and does not rewrite existing receipts.
`,
  'verify-rotation': `USAGE
  omni-receipt verify-rotation <statement.json> (--old-key <public-key.json> |
    --old-key-fingerprint <64-hex>) [--old-key-id ID] [--now <iso-time>] [--json]

Verifies a rotation statement against a pinned OLD public key or its fingerprint.
Exit 0 verified; 1 verification failed; 2 usage/I/O error.
`,
  revocation: `USAGE
  omni-receipt revocation create --entries <entries.json> --signer-key <private-key.json>
    [--signer-key-id ID] [--signer-id ID] [--signer-name NAME] [--list-id ID]
    [--issued-at <iso-time>] [--next-update-at <iso-time>] --out <list.json> [--json]

Signs a revocation list. entries.json is an array (or { "entries": [...] }) of
{ kind: 'receipt'|'approval'|'key', id, digest?, fingerprint?, revokedAt?, reason? }.
Exit 0 created; 1 invalid entries/options; 2 usage/I/O/key-file error.
`,
  'verify-revocation': `USAGE
  omni-receipt verify-revocation <list.json> --revoker-key <public-key.json>
    [--now <iso-time>] [--max-age-ms N] [--require-fresh] [--json]

Verifies a revocation list signature against the pinned revoker key and applies
the freshness policy (nextUpdateAt, maxAgeMs, requireFresh). Exit 0 verified;
1 verification failed; 2 usage/I/O error.
`,
  'check-revocation': `USAGE
  omni-receipt check-revocation (--receipt <receipt.json> | --bundle <bundle.json> |
    --approval <approval.json>) --list <list.json>... --revoker-key <public-key.json>...
    [--issuer-key-id ID] [--approver-key-id ID]
    [--issuer-key-fingerprint <64-hex>] [--approver-key-fingerprint <64-hex>]
    [--now <iso-time>] [--max-age-ms N] [--require-fresh] [--json]

Each list is verified against the pinned revoker key(s) and freshness policy;
lists that fail verification are NOT used for matching. Then the subject is
checked against the verified lists (receipt id / approval id / key ids). Exit 0:
check ran and the subject is NOT revoked; 1: revoked, or a list failed
verification/freshness; 2: usage/I/O error. Revocation is only as current as the
lists you supply.
`,
  'from-omni-task': `USAGE
  omni-receipt from-omni-task <export.json> --issuer-key <private.jwk.json>
    [--issuer-key-id ID] [--issuer-name NAME]
    [--approver-key <private.jwk.json>] [--approver-key-id ID]
    [--approver-name NAME] [--approver-id ID] --out <bundle.json>
    [--now <iso-time>] [--json]

Maps an Omni omni.task.v1 export to format-v1 receipts (one per settled step:
done/failed/skipped) and writes a portable bundle to --out. With --approver-key,
matching approved Approval records are co-signed into approval attestations.

CAVEAT: Omni did not sign these receipts or approvals at action/approval time.
The bridge operator's issuer key signs the mapping; the approver key signs the
derived attestation now. Omni's own audit chain is not verified by this command.
Private keys are read from the named files, used locally and never printed.
Exit codes: 0 bridge succeeded; 1 export/options invalid or nothing to bundle;
2 usage or I/O error.
`,
  witness: `USAGE
  omni-receipt witness sign --receipts <receipts.json> --witness-key <private-key.json>
    [--witness-key-id ID] [--witness-id ID] [--witness-name NAME]
    [--issued-at <iso-time>] --out <witness.json> [--json]
  omni-receipt witness verify <statement.json> --witness-key <public-key.json>
    [--expected-key-id ID] [--chain-id ID] [--tree-size N] [--root-hash <64-hex>]
    [--now <iso-time>] [--max-age-ms N] [--json]
  omni-receipt witness quorum <statements.json> --witness-key <public-key.json>...
    --threshold N [--chain-id ID] [--tree-size N] [--root-hash <64-hex>]
    [--now <iso-time>] [--max-age-ms N] [--json]

A witness statement (witnessVersion 1) is a signed claim by a witness key that a
receipt chain has a given Merkle root at treeSize. sign checks chain contiguity
(chainId, seq 1..n, prevReceipt links) but NOT receipt signatures. verify/quorum
check structure, signature, optional expectations and freshness (issuedAt not in
the future, within --max-age-ms). quorum requires at least --threshold DISTINCT
pinned witnesses (by keyId and witness.id) on one head; duplicates, unpinned keys
and conflicting heads fail it. There is no gossip transport or public log: a
quorum is only as strong as the keys you pinned, and a colluding quorum can fork.
Exit 0 verified/created; 1 verification failed or the chain is not witnessable;
2 usage/I/O/key-file error.
`,
  'approval-quorum': `USAGE
  omni-receipt approval-quorum create --signers <signers.json>
    (--params <params.json> | --params-fingerprint <64-hex>)
    --actor ID --service S --action A --resource R --threshold N
    [--approved-at <iso-time>] [--expires-at <iso-time>] [--now <iso-time>]
    --out <quorum.json> [--json]
  omni-receipt approval-quorum verify <quorum.json> --approver-key <public-key.json>...
    --threshold N [--actor ID] [--service S] [--action A] [--resource R]
    [--params <params.json> | --params-fingerprint <64-hex>]
    [--now <iso-time>] [--started-at <iso-time>] [--json]

This is an m-of-n MULTI-SIGNATURE CERTIFICATE (each signer's ES256 approval
attestation travels in approvals[]; threshold enforced at verification), NOT a
compact/single aggregated threshold signature (not FROST/BLS/MuSig). The container
is unsigned; verify checks every approval's signature with pinned approver keys
(mapped by key file keyId or fingerprint), binding to the shared payload, expected
action fields, distinct approver.id/keyId/approvalId (duplicates are rejected),
approvedAt < expiresAt, approvedAt <= now < expiresAt and, with --started-at,
approvedAt <= startedAt < expiresAt. The quorum's declared threshold must be >=
--threshold. Exit 0 verified/created; 1 verification failed or invalid signers;
2 usage/I/O/key-file error.
`,
  timestamp: `USAGE
  omni-receipt timestamp request <receipt.json> [--nonce <integer>] [--cert-req]
    [--out <request.der>] [--json]
  omni-receipt timestamp evidence <receipt.json> --token <file>
    [--token-format der|base64] --out <evidence.json> [--json]
  omni-receipt timestamp verify <receipt.json> <evidence.json>
    --tsa-key <public-key.json> [--now <iso-time>] [--max-age-ms N] [--json]

The message imprint sent to the TSA is SHA-256(UTF-8(receiptDigest)); the token's
messageImprint.hashedMessage must equal it. request builds a DER TimeStampReq and
sends nothing (no network). evidence wraps a DER TimeStampToken (or its base64) in
timestampVersion 1 evidence without verifying it. verify checks DER/CMS SignedData
structure, the token signature against the pinned TSA key (P-256 EC or RSA), the
imprint, and genTime (not in the future; within maxAgeMs when given). NO X.509
certificate chain, CRL/OCSP or TSA-name validation is performed; genTime is only
TSA-asserted; no public TSA was contacted by this tool. The committed fixture TSA
is a TEST-ONLY local tool. Exit 0 verified/created; 1 verification failed;
2 usage/I/O/key-file error.
`,
  evidence: `USAGE
  omni-receipt evidence verify <pack.json> --issuer-key <public-key.json>
    [--approver-key <public-key.json>] [--now <iso-time>] [--require-approval]
    [--expected-params <params.json>] [--require-supply-verdict pass|any]
    [--expected-issuer-key-id ID] [--expected-approver-key-id ID]
    [--supply-key <ed25519-public-key.json>] [--guard-key <public-key.json>]
    [--witness-key keyId=FILE]... [--witness-threshold N]
    [--tsa-key <public-key.json>]
    [--expected-supply-key-id ID] [--expected-guard-key-id ID] [--json]

Verifies an Evidence Pack; evidenceVersion 1 and 2 are auto-detected.
v1: unsigned supply attestation + unauthenticated guard audit chain + issuer-signed
receipt; consistency under pinned keys, not honesty.
v2 additionally requires the pinned Ed25519 supply key (--supply-key), the pinned
guard/host key that signed guard.anchor (--guard-key), independent witness keys
(--witness-key keyId=FILE, repeatable; the keyId must equal the statement's
witness.keyId) with --witness-threshold N >= 1, and --tsa-key iff pack.timestamp
is present. v2 checks: structure, supply, supplySignature, evidenceId, guardAudit,
guardRoot, guardAnchor, guardEvent, receipt, receiptAnchor, witnessQuorum,
timestamp (+ timestampPresent). --json prints the full result including
evidenceVersion, checks, assurance and errors.
A verified pack is consistent under the pinned keys and the verifier's rules; it
does not prove the supply audit or guard were honest. Exit 0 verified; 1
verification failed; 2 usage/I/O/key-file error.
`,
  conformance: `USAGE
  omni-receipt conformance [--suite receipt-v1|checkpoint-v1|all] [--vectors DIR]
    [--implementation reference|openssl] [--json]

Runs the committed conformance suites (default --suite all: receipt-v1 and
checkpoint-v1) and reports per-case pass/fail, per-suite summaries and cumulative
totals. --vectors DIR runs a single vector directory; without --suite the suite
kind is chosen from the manifest (checkpoint suite if the manifest name is
omni-receipt-checkpoint-conformance, otherwise receipt-v1). --vectors cannot be
combined with --suite all. --implementation reference (default) uses the
browser-safe WebCrypto library; --implementation openssl uses the independent
Node/OpenSSL (node:crypto) implementations in tools/openssl-verifier.ts. Exits 1
on any mismatch, 2 when a suite cannot be loaded or is malformed or the
implementation/suite name is unknown.
`,
  inspect: `USAGE
  omni-receipt inspect <receipt.json> [--json]

Reads a receipt and prints its fields and canonical digest. Does not verify signatures.
`,
  digest: `USAGE
  omni-receipt digest <receipt.json>

Prints the canonical SHA-256 digest of the receipt body (receiptDigest).
`,
};

// ---------------------------------------------------------------------------
// Argument parsing
// ---------------------------------------------------------------------------

interface CommandSpec {
  value?: string[];
  flags?: string[];
  repeatable?: string[];
  aliases?: Record<string, string>;
}

interface ParsedArgs {
  positionals: string[];
  values: Record<string, string[]>;
  flags: Set<string>;
}

function parseArgs(argv: string[], spec: CommandSpec): ParsedArgs {
  const valueSet = new Set(spec.value ?? []);
  const flagSet = new Set(spec.flags ?? []);
  const repeatable = new Set(spec.repeatable ?? []);
  const aliases = spec.aliases ?? {};
  const values: Record<string, string[]> = {};
  const flags = new Set<string>();
  const positionals: string[] = [];
  let endOfOptions = false;
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i] as string;
    if (endOfOptions) {
      positionals.push(token);
      continue;
    }
    if (token === '--') {
      endOfOptions = true;
      continue;
    }
    if (!token.startsWith('-') || token === '-') {
      positionals.push(token);
      continue;
    }
    if (!token.startsWith('--')) throw usageError(`unknown option "${token}"`);
    const eq = token.indexOf('=');
    const rawName = eq >= 0 ? token.slice(2, eq) : token.slice(2);
    const inlineValue = eq >= 0 ? token.slice(eq + 1) : undefined;
    const name = aliases[rawName] ?? rawName;
    if (flagSet.has(name)) {
      if (inlineValue !== undefined) throw usageError(`option --${rawName} does not take a value`);
      flags.add(name);
      continue;
    }
    if (!valueSet.has(name)) throw usageError(`unknown option --${rawName}`);
    let value: string;
    if (inlineValue !== undefined) {
      value = inlineValue;
    } else {
      const next = argv[i + 1];
      if (next === undefined || (next.startsWith('--') && next.length > 2)) {
        throw usageError(`option --${rawName} requires a value`);
      }
      value = next;
      i += 1;
    }
    const list = (values[name] ??= []);
    if (list.length > 0 && !repeatable.has(name)) throw usageError(`option --${rawName} was given more than once`);
    list.push(value);
  }
  return { positionals, values, flags };
}

function single(parsed: ParsedArgs, name: string): string | undefined {
  return parsed.values[name]?.[0];
}

function many(parsed: ParsedArgs, name: string): string[] {
  return parsed.values[name] ?? [];
}

// ---------------------------------------------------------------------------
// I/O helpers
// ---------------------------------------------------------------------------

function readJsonFile(path: string, label: string): unknown {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (error) {
    throw new CliError(`cannot read ${label} "${path}": ${errorText(error)}`, 2);
  }
  try {
    return JSON.parse(text) as unknown;
  } catch (error) {
    throw new CliError(`cannot parse ${label} "${path}" as JSON: ${errorText(error)}`, 2);
  }
}

interface LoadedPublicKey {
  jwk: PublicKeyJwk;
  keyId?: string;
}

/** Load a public key from a JWK file or a keygen-style wrapper. Rejects private key material. */
function loadPublicKeyFile(path: string, label: string): LoadedPublicKey {
  const parsed = readJsonFile(path, label);
  if (!isRecord(parsed)) throw new CliError(`${label} "${path}" must contain a JSON object`, 2);
  let jwk: unknown;
  if (hasOwn(parsed, 'privateKeyJwk')) {
    throw new CliError(`${label} "${path}" is a private key file; pass the matching public key file instead`, 2);
  }
  if (isRecord(parsed.publicKeyJwk)) jwk = parsed.publicKeyJwk;
  else if (typeof parsed.kty === 'string') jwk = parsed;
  else throw new CliError(`${label} "${path}" is not a public key file (expected a JWK or { "publicKeyJwk": ... })`, 2);
  if (!isRecord(jwk) || typeof jwk.kty !== 'string') throw new CliError(`${label} "${path}" does not contain a JWK`, 2);
  if (hasOwn(jwk, 'd')) throw new CliError(`${label} "${path}" contains private key material ("d"); only public keys are accepted here`, 2);
  const keyId = typeof parsed.keyId === 'string' && parsed.keyId.length > 0 ? parsed.keyId : undefined;
  return { jwk: jwk as unknown as PublicKeyJwk, ...(keyId !== undefined ? { keyId } : {}) };
}

interface LoadedPrivateKey {
  jwk: PrivateKeyJwk;
  keyId?: string;
}

/**
 * Load a private P-256 JWK from a raw JWK or a keygen-style wrapper. Public key
 * files are refused. Error messages contain the path and a generic reason only;
 * key material is never echoed.
 */
function loadPrivateKeyFile(path: string, label: string): LoadedPrivateKey {
  const parsed = readJsonFile(path, label);
  if (!isRecord(parsed)) throw new CliError(`${label} "${path}" must contain a JSON object`, 2);
  let jwk: unknown;
  if (isRecord(parsed.privateKeyJwk)) {
    jwk = parsed.privateKeyJwk;
  } else if (typeof parsed.kty === 'string') {
    jwk = parsed;
  } else if (isRecord(parsed.publicKeyJwk)) {
    throw new CliError(`${label} "${path}" is a public key file; a private key file is required`, 2);
  } else {
    throw new CliError(`${label} "${path}" is not a private key file (expected a private JWK or { "privateKeyJwk": ... })`, 2);
  }
  if (!isRecord(jwk) || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.d !== 'string' || jwk.d.length === 0
    || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    throw new CliError(`${label} "${path}" is not a P-256 EC private JWK`, 2);
  }
  const keyId = typeof parsed.keyId === 'string' && parsed.keyId.length > 0 ? parsed.keyId : undefined;
  return { jwk: jwk as unknown as PrivateKeyJwk, ...(keyId !== undefined ? { keyId } : {}) };
}

/** Essential public part of a validated P-256 private JWK (no `d`). */
function publicJwkOf(privateKeyJwk: PrivateKeyJwk): PublicKeyJwk {
  return { kty: 'EC', crv: 'P-256', x: privateKeyJwk.x, y: privateKeyJwk.y };
}

function parseNowArg(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  if (!Number.isFinite(Date.parse(value))) throw usageError(`--now "${value}" is not a parseable time`);
  return value;
}

function parseIntegerArg(value: string | undefined, flag: string): number | undefined {
  if (value === undefined) return undefined;
  if (!/^-?\d+$/.test(value)) throw usageError(`--${flag} "${value}" must be an integer`);
  return Number(value);
}

function printJson(value: unknown): void {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

function printIssues(issues: Array<{ code: string; message: string; path?: string }>, indent = '  '): void {
  for (const issue of issues) {
    process.stdout.write(`${indent}error ${issue.code}${issue.path !== undefined ? ` at ${issue.path}` : ''}: ${issue.message}\n`);
  }
}

// ---------------------------------------------------------------------------
// keygen
// ---------------------------------------------------------------------------

async function cmdKeygen(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length > 0) throw usageError('keygen takes no positional arguments');
  const role = single(parsed, 'role') ?? 'both';
  if (role !== 'issuer' && role !== 'approver' && role !== 'both') {
    throw usageError('--role must be issuer, approver or both');
  }
  const outDir = resolve(process.cwd(), single(parsed, 'out-dir') ?? 'omni-receipt-keys');
  const roles: Array<'issuer' | 'approver'> = role === 'both' ? ['issuer', 'approver'] : [role];
  const targets = roles.map((name) => ({
    role: name,
    publicPath: join(outDir, `${name}.public.json`),
    privatePath: join(outDir, `${name}.private.json`),
  }));
  const existing = targets.flatMap((target) => [target.publicPath, target.privatePath]).filter((path) => existsSync(path));
  if (existing.length > 0 && !parsed.flags.has('force')) {
    throw new CliError(
      `refusing to overwrite existing key file(s) without --force:\n  ${existing.join('\n  ')}`,
      2,
    );
  }
  try {
    mkdirSync(outDir, { recursive: true });
  } catch (error) {
    throw new CliError(`cannot create output directory "${outDir}": ${errorText(error)}`, 2);
  }
  const files: Array<{ role: string; keyId: string; publicKey: string; privateKey: string }> = [];
  for (const target of targets) {
    const pair = await generateKeyPair();
    const { kty, crv, x, y } = pair.publicKeyJwk;
    const publicKeyJwk = { kty, crv, x, y };
    const privateKeyJwk = { ...publicKeyJwk, d: pair.privateKeyJwk.d };
    const common = { format: 'omni-receipt-key-v1', role: target.role, keyId: pair.keyId };
    try {
      writeFileSync(
        target.publicPath,
        `${JSON.stringify({
          ...common,
          warning: 'Public key. Pin this key at verifiers; it is not secret.',
          publicKeyJwk,
        }, null, 2)}\n`,
        { mode: 0o644 },
      );
      writeFileSync(
        target.privatePath,
        `${JSON.stringify({
          ...common,
          warning: 'PRIVATE KEY — keep it secret; never commit, share or paste it. Anyone holding it can sign as you.',
          privateKeyJwk,
        }, null, 2)}\n`,
        { mode: 0o600 },
      );
      try {
        chmodSync(target.privatePath, 0o600);
      } catch {
        /* best effort on filesystems without POSIX modes (e.g. Windows) */
      }
    } catch (error) {
      throw new CliError(`cannot write key files in "${outDir}": ${errorText(error)}`, 2);
    }
    files.push({ role: target.role, keyId: pair.keyId, publicKey: target.publicPath, privateKey: target.privatePath });
  }
  if (parsed.flags.has('json')) {
    printJson({ outDir, files });
  } else {
    for (const file of files) {
      process.stdout.write(`${file.role} (keyId ${file.keyId}):\n  public  ${file.publicKey}\n  private ${file.privateKey}  (keep secret)\n`);
    }
  }
  return 0;
}

// ---------------------------------------------------------------------------
// verify
// ---------------------------------------------------------------------------

function printReceiptResult(result: VerifyReceiptResult): void {
  process.stdout.write(`receipt: ${result.ok ? 'OK (verified against the pinned key(s))' : 'FAILED'}\n`);
  if (result.digest !== undefined) process.stdout.write(`digest: ${result.digest}\n`);
  const checks = Object.entries(result.checks).map(([name, value]) => `${name}=${value}`).join(' ');
  process.stdout.write(`checks: ${checks}\n`);
  printIssues(result.errors);
}

async function cmdVerify(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length !== 1) throw usageError('verify requires exactly one receipt file');
  const issuerPath = single(parsed, 'issuer-key');
  if (issuerPath === undefined) throw usageError('verify requires --issuer <public-key.json>');
  const receipt = readJsonFile(parsed.positionals[0] as string, 'receipt');
  const issuer = loadPublicKeyFile(issuerPath, 'issuer key');
  const approverPath = single(parsed, 'approver-key');
  const approver = approverPath !== undefined ? loadPublicKeyFile(approverPath, 'approver key') : undefined;
  const paramsPath = single(parsed, 'params');
  const now = parseNowArg(single(parsed, 'now'));
  const options: VerifyReceiptOptions = {
    issuerPublicKeyJwk: issuer.jwk,
    ...(approver !== undefined ? { approverPublicKeyJwk: approver.jwk } : {}),
    ...(paramsPath !== undefined ? { expectedParams: readJsonFile(paramsPath, 'params') } : {}),
    ...(now !== undefined ? { now } : {}),
    ...(parsed.flags.has('require-approval') ? { requireApproval: true } : {}),
    ...(single(parsed, 'expected-issuer-key-id') !== undefined ? { expectedIssuerKeyId: single(parsed, 'expected-issuer-key-id') as string } : {}),
    ...(single(parsed, 'expected-approver-key-id') !== undefined ? { expectedApproverKeyId: single(parsed, 'expected-approver-key-id') as string } : {}),
  };
  const result = await verifyReceipt(receipt, options);
  if (parsed.flags.has('json')) printJson(result);
  else printReceiptResult(result);
  return result.ok ? 0 : 1;
}

// ---------------------------------------------------------------------------
// verify-chain
// ---------------------------------------------------------------------------

function printChainResult(result: VerifyReceiptChainResult): void {
  process.stdout.write(`chain: ${result.ok ? 'OK' : 'FAILED'}\n`);
  process.stdout.write(`checked: ${result.checked}\n`);
  for (const issue of result.errors) {
    process.stdout.write(
      `  error ${issue.code} at index ${issue.index}${issue.seq !== undefined ? ` (seq ${issue.seq})` : ''}${issue.path !== undefined ? ` path ${issue.path}` : ''}: ${issue.message}\n`,
    );
  }
}

function printChainAgainstCheckpointResult(result: VerifyChainAgainstCheckpointResult): void {
  process.stdout.write(`chain + checkpoint: ${result.ok ? 'OK' : 'FAILED'}\n`);
  process.stdout.write(`trusted: ${result.trusted}\n`);
  if (result.chainId !== undefined) process.stdout.write(`chainId: ${result.chainId}\n`);
  if (result.checkpointSeq !== undefined) process.stdout.write(`checkpointSeq: ${result.checkpointSeq}\n`);
  process.stdout.write(`receiptsChecked: ${result.receiptsChecked}\n`);
  const cp = result.checks.checkpoint;
  process.stdout.write(
    `checks: chainOk=${result.checks.chainOk} checkpoint.structure=${cp.structure} checkpoint.signature=${cp.signature} checkpoint.freshness=${cp.freshness}${cp.signerKeyId !== undefined ? ` checkpoint.signerKeyId=${cp.signerKeyId}` : ''}\n`,
  );
  if (result.digest !== undefined) process.stdout.write(`checkpoint digest: ${result.digest}\n`);
  for (const issue of result.errors) {
    process.stdout.write(
      `  error ${issue.code}${issue.index !== undefined ? ` at index ${issue.index}` : ''}${issue.seq !== undefined ? ` (seq ${issue.seq})` : ''}${issue.path !== undefined ? ` path ${issue.path}` : ''}: ${issue.message}\n`,
    );
  }
}

async function cmdVerifyChain(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length !== 1) throw usageError('verify-chain requires exactly one receipts file');
  const issuerPath = single(parsed, 'issuer-key');
  if (issuerPath === undefined) throw usageError('verify-chain requires --issuer-key <public-key.json>');
  const raw = readJsonFile(parsed.positionals[0] as string, 'receipts');
  const receiptsInput = isRecord(raw) && Array.isArray(raw.receipts) ? raw.receipts : raw;
  const issuer = loadPublicKeyFile(issuerPath, 'issuer key');
  const approverPath = single(parsed, 'approver-key');
  const approver = approverPath !== undefined ? loadPublicKeyFile(approverPath, 'approver key') : undefined;
  const now = parseNowArg(single(parsed, 'now'));
  const start = parseIntegerArg(single(parsed, 'start'), 'start');
  const prev = single(parsed, 'prev');
  const checkpointPath = single(parsed, 'checkpoint');
  const checkpointKeyPath = single(parsed, 'checkpoint-key');
  const checkpointKeyId = single(parsed, 'checkpoint-key-id');
  const checkpointMaxAgeMs = parseIntegerArg(single(parsed, 'checkpoint-max-age-ms'), 'checkpoint-max-age-ms');
  const requireTrusted = parsed.flags.has('require-trusted');
  if (checkpointKeyPath !== undefined && checkpointPath === undefined) throw usageError('--checkpoint-key requires --checkpoint <checkpoint.json>');
  if (checkpointPath !== undefined && checkpointKeyPath === undefined) {
    throw usageError('verify-chain --checkpoint requires --checkpoint-key <public-key.json> (a checkpoint embeds no key)');
  }
  if (requireTrusted && checkpointPath === undefined) throw usageError('verify-chain --require-trusted requires --checkpoint');
  if (checkpointPath !== undefined && (start !== undefined || prev !== undefined)) {
    throw usageError('verify-chain --checkpoint cannot be combined with --start/--prev: verifyChainAgainstCheckpoint needs a full chain from seq 1');
  }
  const chainOptions: VerifyReceiptChainOptions = {
    issuerPublicKeyJwk: issuer.jwk,
    ...(approver !== undefined ? { approverPublicKeyJwk: approver.jwk } : {}),
    ...(now !== undefined ? { now } : {}),
    ...(parsed.flags.has('require-approval') ? { requireApproval: true } : {}),
    ...(single(parsed, 'expected-issuer-key-id') !== undefined ? { expectedIssuerKeyId: single(parsed, 'expected-issuer-key-id') as string } : {}),
    ...(single(parsed, 'expected-approver-key-id') !== undefined ? { expectedApproverKeyId: single(parsed, 'expected-approver-key-id') as string } : {}),
    ...(start !== undefined ? { start } : {}),
    ...(prev !== undefined ? { prevDigest: prev } : {}),
  };
  if (checkpointPath === undefined) {
    const result = await verifyReceiptChain(receiptsInput, chainOptions);
    if (parsed.flags.has('json')) printJson(result);
    else printChainResult(result);
    return result.ok ? 0 : 1;
  }
  const checkpoint = readJsonFile(checkpointPath, 'checkpoint');
  const checkpointKey = loadPublicKeyFile(checkpointKeyPath as string, 'checkpoint signer key');
  const checkpointResult = await verifyChainAgainstCheckpoint(receiptsInput, checkpoint, {
    issuerPublicKeyJwk: issuer.jwk,
    ...(approver !== undefined ? { approverPublicKeyJwk: approver.jwk } : {}),
    ...(now !== undefined ? { now } : {}),
    ...(parsed.flags.has('require-approval') ? { requireApproval: true } : {}),
    ...(single(parsed, 'expected-issuer-key-id') !== undefined ? { expectedIssuerKeyId: single(parsed, 'expected-issuer-key-id') as string } : {}),
    ...(single(parsed, 'expected-approver-key-id') !== undefined ? { expectedApproverKeyId: single(parsed, 'expected-approver-key-id') as string } : {}),
    signerPublicKeyJwk: checkpointKey.jwk,
    ...(checkpointKeyId !== undefined ? { expectedSignerKeyId: checkpointKeyId } : {}),
    ...(checkpointMaxAgeMs !== undefined ? { maxAgeMs: checkpointMaxAgeMs } : {}),
  });
  if (parsed.flags.has('json')) printJson(checkpointResult);
  else printChainAgainstCheckpointResult(checkpointResult);
  if (!checkpointResult.ok) return 1;
  if (requireTrusted && !checkpointResult.trusted) {
    if (!parsed.flags.has('json')) process.stdout.write('require-trusted: chain/checkpoint result is not trusted\n');
    return 1;
  }
  return 0;
}

// ---------------------------------------------------------------------------
// verify-bundle
// ---------------------------------------------------------------------------

const UNPINNED_WARNING =
  'warning: no pinned keys supplied; the bundle\'s embedded keys are self-declared, so "ok" only means internally consistent and trusted is false. Pass --issuer-key / --approver-key with the public keys you pin to establish trust.\n';

function printBundleResult(result: VerifyReceiptBundleResult): void {
  process.stdout.write(`bundle: ${result.ok ? 'OK' : 'FAILED'}\n`);
  process.stdout.write(`trusted: ${result.trusted} (${result.trust.reason})\n`);
  if (result.ok && !result.trusted) {
    process.stdout.write('  NOT TRUSTED: verification used the bundle\'s embedded (self-declared) keys only.\n');
  }
  for (const entry of result.receipts) {
    const approval = entry.approverKeyPinned === null ? 'n/a' : String(entry.approverKeyPinned);
    process.stdout.write(
      `  receipt[${entry.index}]: ${entry.ok ? 'OK' : 'FAILED'} trusted=${entry.trusted} issuerKeyPinned=${entry.issuerKeyPinned} approverKeyPinned=${approval}\n`,
    );
    printIssues(entry.errors, '    ');
  }
  printIssues(result.errors);
}

async function cmdVerifyBundle(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length !== 1) throw usageError('verify-bundle requires exactly one bundle file');
  const bundle = readJsonFile(parsed.positionals[0] as string, 'bundle');
  const issuerPins = many(parsed, 'issuer-key').map((path) => loadPublicKeyFile(path, 'pinned issuer key'));
  const approverPins = many(parsed, 'approver-key').map((path) => loadPublicKeyFile(path, 'pinned approver key'));
  const now = parseNowArg(single(parsed, 'now'));
  const chainStart = parseIntegerArg(single(parsed, 'chain-start'), 'chain-start');
  const chainPrev = single(parsed, 'chain-prev');
  const checkpointPath = single(parsed, 'checkpoint');
  const checkpointKeyPath = single(parsed, 'checkpoint-key');
  const checkpointKeyId = single(parsed, 'checkpoint-key-id');
  const checkpointMaxAgeMs = parseIntegerArg(single(parsed, 'checkpoint-max-age-ms'), 'checkpoint-max-age-ms');
  if (checkpointKeyPath !== undefined && checkpointPath === undefined) throw usageError('--checkpoint-key requires --checkpoint <checkpoint.json>');
  if (checkpointPath !== undefined) {
    if (checkpointKeyPath === undefined) throw usageError('verify-bundle --checkpoint requires --checkpoint-key <public-key.json> (a checkpoint embeds no key)');
    if (issuerPins.length !== 1) {
      throw usageError('verify-bundle --checkpoint requires exactly one pinned --issuer-key: verifyChainAgainstCheckpoint checks the chain against one issuer key');
    }
    if (approverPins.length > 1) throw usageError('verify-bundle --checkpoint supports at most one pinned --approver-key');
    if (chainStart !== undefined && chainStart !== 1) throw usageError('verify-bundle --checkpoint verifies the chain from seq 1; --chain-start must be 1 or omitted');
    if (chainPrev !== undefined) throw usageError('verify-bundle --checkpoint cannot be combined with --chain-prev: the chain must start at seq 1');
  }
  const options: VerifyReceiptBundleOptions = {
    ...(issuerPins.length > 0 ? { trustedIssuerKeys: issuerPins.map((key) => key.jwk) } : {}),
    ...(approverPins.length > 0 ? { trustedApproverKeys: approverPins.map((key) => key.jwk) } : {}),
    ...(now !== undefined ? { now } : {}),
    ...(parsed.flags.has('require-approval') ? { requireApproval: true } : {}),
    ...(single(parsed, 'expected-issuer-key-id') !== undefined ? { expectedIssuerKeyId: single(parsed, 'expected-issuer-key-id') as string } : {}),
    ...(single(parsed, 'expected-approver-key-id') !== undefined ? { expectedApproverKeyId: single(parsed, 'expected-approver-key-id') as string } : {}),
    ...(chainStart !== undefined ? { chainStart } : {}),
    ...(chainPrev !== undefined ? { chainPrevDigest: chainPrev } : {}),
  };
  const result = await verifyReceiptBundle(bundle, options);
  if (issuerPins.length === 0 && approverPins.length === 0) process.stderr.write(UNPINNED_WARNING);
  if (checkpointPath === undefined) {
    if (parsed.flags.has('json')) printJson(result);
    else printBundleResult(result);
    if (!result.ok) return 1;
    if (parsed.flags.has('require-trusted') && !result.trusted) {
      if (!parsed.flags.has('json')) process.stdout.write('require-trusted: bundle is not trusted\n');
      return 1;
    }
    return 0;
  }
  const checkpoint = readJsonFile(checkpointPath, 'checkpoint');
  const checkpointKey = loadPublicKeyFile(checkpointKeyPath as string, 'checkpoint signer key');
  const receiptsForCheckpoint = isRecord(bundle) && Array.isArray(bundle.receipts) ? bundle.receipts : [];
  const pinnedIssuer = issuerPins[0] as LoadedPublicKey;
  const pinnedApprover = approverPins[0];
  const checkpointResult = await verifyChainAgainstCheckpoint(receiptsForCheckpoint, checkpoint, {
    issuerPublicKeyJwk: pinnedIssuer.jwk,
    ...(pinnedApprover !== undefined ? { approverPublicKeyJwk: pinnedApprover.jwk } : {}),
    ...(now !== undefined ? { now } : {}),
    ...(parsed.flags.has('require-approval') ? { requireApproval: true } : {}),
    ...(single(parsed, 'expected-issuer-key-id') !== undefined ? { expectedIssuerKeyId: single(parsed, 'expected-issuer-key-id') as string } : {}),
    ...(single(parsed, 'expected-approver-key-id') !== undefined ? { expectedApproverKeyId: single(parsed, 'expected-approver-key-id') as string } : {}),
    signerPublicKeyJwk: checkpointKey.jwk,
    ...(checkpointKeyId !== undefined ? { expectedSignerKeyId: checkpointKeyId } : {}),
    ...(checkpointMaxAgeMs !== undefined ? { maxAgeMs: checkpointMaxAgeMs } : {}),
  });
  const combinedOk = result.ok && checkpointResult.ok;
  const combinedTrusted = result.trusted && checkpointResult.trusted;
  const combined = { ...result, ok: combinedOk, trusted: combinedTrusted, checkpoint: checkpointResult };
  if (parsed.flags.has('json')) printJson(combined);
  else {
    printBundleResult({ ...result, ok: combinedOk, trusted: combinedTrusted });
    printChainAgainstCheckpointResult(checkpointResult);
  }
  if (!combinedOk) return 1;
  if (parsed.flags.has('require-trusted') && !combinedTrusted) {
    if (!parsed.flags.has('json')) process.stdout.write('require-trusted: bundle + checkpoint is not trusted\n');
    return 1;
  }
  return 0;
}

// ---------------------------------------------------------------------------
// checkpoint create / verify-checkpoint
// ---------------------------------------------------------------------------

/** Write a JSON artefact to a path (creating parent directories) and return the absolute path. */
function writeJsonOut(outArg: string, value: unknown, label: string): string {
  const outPath = resolve(process.cwd(), outArg);
  try {
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o644 });
  } catch (error) {
    throw new CliError(`cannot write ${label} "${outPath}": ${errorText(error)}`, 2);
  }
  return outPath;
}

function printCheckpointResult(result: VerifyCheckpointResult): void {
  process.stdout.write(`checkpoint: ${result.ok ? 'OK' : 'FAILED'}\n`);
  process.stdout.write(`trusted: ${result.trusted}\n`);
  if (result.digest !== undefined) process.stdout.write(`digest: ${result.digest}\n`);
  const cp = result.checks;
  process.stdout.write(
    `checks: structure=${cp.structure} signature=${cp.signature} freshness=${cp.freshness}${cp.signerKeyId !== undefined ? ` signerKeyId=${cp.signerKeyId}` : ''}\n`,
  );
  printIssues(result.errors);
}

async function cmdCheckpointCreate(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length > 0) throw usageError('checkpoint create takes no positional arguments');
  const receiptsPath = single(parsed, 'receipts');
  if (receiptsPath === undefined) throw usageError('checkpoint create requires --receipts <receipts.json>');
  const signerPath = single(parsed, 'signer-key');
  if (signerPath === undefined) throw usageError('checkpoint create requires --signer-key <private-key.json>');
  const outArg = single(parsed, 'out');
  if (outArg === undefined) throw usageError('checkpoint create requires --out <checkpoint.json>');
  const raw = readJsonFile(receiptsPath, 'receipts');
  const receiptsInput = isRecord(raw) && Array.isArray(raw.receipts) ? raw.receipts : raw;
  const signer = loadPrivateKeyFile(signerPath, 'signer key');
  const signerKeyId = single(parsed, 'signer-key-id') ?? signer.keyId ?? keyIdFromPublicKeyJwk(publicJwkOf(signer.jwk));
  const issuedAt = parseNowArg(single(parsed, 'issued-at'));
  const chainId = single(parsed, 'chain-id');
  const signerId = single(parsed, 'signer-id');
  const signerName = single(parsed, 'signer-name');
  let checkpoint;
  try {
    checkpoint = await createChainCheckpoint({
      receipts: receiptsInput,
      ...(chainId !== undefined ? { chainId } : {}),
      signerKeyId,
      ...(signerId !== undefined || signerName !== undefined
        ? { signer: { ...(signerId !== undefined ? { id: signerId } : {}), ...(signerName !== undefined ? { name: signerName } : {}) } }
        : {}),
      privateKeyJwk: signer.jwk,
      ...(issuedAt !== undefined ? { issuedAt } : {}),
    });
  } catch (error) {
    throw new CliError(`checkpoint create: ${errorText(error)}`, 1);
  }
  const outPath = writeJsonOut(outArg, checkpoint, 'checkpoint');
  if (parsed.flags.has('json')) {
    printJson({ ok: true, out: outPath, checkpoint });
  } else {
    process.stdout.write('checkpoint: OK (signed; receipt signatures were NOT verified)\n');
    process.stdout.write(`chainId: ${checkpoint.chainId}\n`);
    process.stdout.write(`seq: ${checkpoint.seq}\n`);
    process.stdout.write(`headDigest: ${checkpoint.headDigest}\n`);
    if (checkpoint.headReceiptId !== undefined) process.stdout.write(`headReceiptId: ${checkpoint.headReceiptId}\n`);
    process.stdout.write(`issuedAt: ${checkpoint.issuedAt}\n`);
    process.stdout.write(`signer: ${checkpoint.signer.keyId}\n`);
    process.stdout.write(`checkpoint: ${outPath}\n`);
    process.stdout.write('note: verify receipt signatures separately (verify-chain --checkpoint) and deliver the checkpoint over a trusted channel.\n');
  }
  return 0;
}

async function cmdVerifyCheckpoint(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length !== 1) throw usageError('verify-checkpoint requires exactly one checkpoint file');
  const signerPath = single(parsed, 'signer-key');
  if (signerPath === undefined) throw usageError('verify-checkpoint requires --signer-key <public-key.json>');
  const checkpoint = readJsonFile(parsed.positionals[0] as string, 'checkpoint');
  const signer = loadPublicKeyFile(signerPath, 'checkpoint signer key');
  const now = parseNowArg(single(parsed, 'now'));
  const maxAgeMs = parseIntegerArg(single(parsed, 'max-age-ms'), 'max-age-ms');
  const expectedSignerKeyId = single(parsed, 'expected-signer-key-id');
  const result = await verifyChainCheckpoint(checkpoint, {
    signerPublicKeyJwk: signer.jwk,
    ...(now !== undefined ? { now } : {}),
    ...(maxAgeMs !== undefined ? { maxAgeMs } : {}),
    ...(expectedSignerKeyId !== undefined ? { expectedSignerKeyId } : {}),
  });
  if (parsed.flags.has('json')) printJson(result);
  else printCheckpointResult(result);
  return result.ok ? 0 : 1;
}

// ---------------------------------------------------------------------------
// rotation create / verify-rotation
// ---------------------------------------------------------------------------

async function cmdRotationCreate(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length > 0) throw usageError('rotation create takes no positional arguments');
  const oldPath = single(parsed, 'old-key');
  if (oldPath === undefined) throw usageError('rotation create requires --old-key <private-key.json>');
  const newPath = single(parsed, 'new-key');
  if (newPath === undefined) throw usageError('rotation create requires --new-key <public-key.json>');
  const outArg = single(parsed, 'out');
  if (outArg === undefined) throw usageError('rotation create requires --out <statement.json>');
  const oldKey = loadPrivateKeyFile(oldPath, 'old key');
  const newKey = loadPublicKeyFile(newPath, 'new key');
  const oldKeyId = single(parsed, 'old-key-id') ?? oldKey.keyId ?? keyIdFromPublicKeyJwk(publicJwkOf(oldKey.jwk));
  const newKeyId = single(parsed, 'new-key-id') ?? newKey.keyId ?? keyIdFromPublicKeyJwk(newKey.jwk);
  const issuedAt = parseNowArg(single(parsed, 'issued-at'));
  const notBefore = parseNowArg(single(parsed, 'not-before'));
  const reason = single(parsed, 'reason');
  let statement;
  try {
    statement = await createKeyRotation({
      oldKeyId,
      oldPrivateKeyJwk: oldKey.jwk,
      newKeyId,
      newPublicKeyJwk: newKey.jwk,
      ...(issuedAt !== undefined ? { issuedAt } : {}),
      ...(notBefore !== undefined ? { notBefore } : {}),
      ...(reason !== undefined ? { reason } : {}),
    });
  } catch (error) {
    throw new CliError(`rotation create: ${errorText(error)}`, 1);
  }
  const outPath = writeJsonOut(outArg, statement, 'rotation statement');
  if (parsed.flags.has('json')) {
    printJson({ ok: true, out: outPath, statement });
  } else {
    process.stdout.write('rotation: OK (signed by the OLD key; the old key is NOT revoked)\n');
    process.stdout.write(`oldKey: ${statement.oldKey.keyId}\n`);
    process.stdout.write(`newKey: ${statement.newKey.keyId}\n`);
    process.stdout.write(`issuedAt: ${statement.issuedAt}\n`);
    if (statement.notBefore !== undefined) process.stdout.write(`notBefore: ${statement.notBefore}\n`);
    if (statement.reason !== undefined) process.stdout.write(`reason: ${statement.reason}\n`);
    process.stdout.write(`statement: ${outPath}\n`);
    process.stdout.write('note: a rotation proves the old-key holder endorsed the new key only if the old key was uncompromised; combine with revocation.\n');
  }
  return 0;
}

async function cmdVerifyRotation(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length !== 1) throw usageError('verify-rotation requires exactly one statement file');
  const oldPath = single(parsed, 'old-key');
  const oldFingerprint = single(parsed, 'old-key-fingerprint');
  if (oldPath === undefined && oldFingerprint === undefined) {
    throw usageError('verify-rotation requires --old-key <public-key.json> or --old-key-fingerprint <64-hex>');
  }
  const statement = readJsonFile(parsed.positionals[0] as string, 'rotation statement');
  const oldKey = oldPath !== undefined ? loadPublicKeyFile(oldPath, 'old key') : undefined;
  const expectedOldKeyId = single(parsed, 'old-key-id');
  const now = parseNowArg(single(parsed, 'now'));
  const result = await verifyKeyRotation(statement, {
    ...(oldKey !== undefined ? { expectedOldKeyJwk: oldKey.jwk } : {}),
    ...(oldFingerprint !== undefined ? { expectedOldKeyFingerprint: oldFingerprint } : {}),
    ...(expectedOldKeyId !== undefined ? { expectedOldKeyId } : {}),
    ...(now !== undefined ? { now } : {}),
  });
  if (parsed.flags.has('json')) printJson(result);
  else {
    process.stdout.write(`rotation: ${result.ok ? 'OK' : 'FAILED'}\n`);
    process.stdout.write(`trusted: ${result.trusted}\n`);
    if (result.digest !== undefined) process.stdout.write(`digest: ${result.digest}\n`);
    if (result.oldKeyFingerprint !== undefined) process.stdout.write(`oldKeyFingerprint: ${result.oldKeyFingerprint}\n`);
    if (result.newKeyFingerprint !== undefined) process.stdout.write(`newKeyFingerprint: ${result.newKeyFingerprint}\n`);
    process.stdout.write(
      `checks: structure=${result.checks.structure} oldKey=${result.checks.oldKey} signature=${result.checks.signature} effective=${result.checks.effective}\n`,
    );
    printIssues(result.errors);
  }
  return result.ok ? 0 : 1;
}

// ---------------------------------------------------------------------------
// revocation create / verify-revocation / check-revocation
// ---------------------------------------------------------------------------

function printRevocationResult(result: VerifyRevocationListResult): void {
  process.stdout.write(`revocation list: ${result.ok ? 'OK' : 'FAILED'}\n`);
  process.stdout.write(`trusted: ${result.trusted}\n`);
  if (result.listId !== undefined) process.stdout.write(`listId: ${result.listId}\n`);
  if (result.digest !== undefined) process.stdout.write(`digest: ${result.digest}\n`);
  process.stdout.write(`checks: structure=${result.checks.structure} signature=${result.checks.signature} freshness=${result.checks.freshness}\n`);
  printIssues(result.errors);
}

async function cmdRevocationCreate(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length > 0) throw usageError('revocation create takes no positional arguments');
  const entriesPath = single(parsed, 'entries');
  if (entriesPath === undefined) throw usageError('revocation create requires --entries <entries.json>');
  const signerPath = single(parsed, 'signer-key');
  if (signerPath === undefined) throw usageError('revocation create requires --signer-key <private-key.json>');
  const outArg = single(parsed, 'out');
  if (outArg === undefined) throw usageError('revocation create requires --out <list.json>');
  const rawEntries = readJsonFile(entriesPath, 'entries');
  const entriesInput = Array.isArray(rawEntries)
    ? rawEntries
    : isRecord(rawEntries) && Array.isArray(rawEntries.entries)
      ? rawEntries.entries
      : undefined;
  if (entriesInput === undefined) throw new CliError(`entries file "${entriesPath}" must be an array or { "entries": [...] }`, 2);
  const signer = loadPrivateKeyFile(signerPath, 'signer key');
  const issuerKeyId = single(parsed, 'signer-key-id') ?? signer.keyId ?? keyIdFromPublicKeyJwk(publicJwkOf(signer.jwk));
  const signerId = single(parsed, 'signer-id');
  const signerName = single(parsed, 'signer-name');
  const listId = single(parsed, 'list-id');
  const issuedAt = parseNowArg(single(parsed, 'issued-at'));
  const nextUpdateAt = parseNowArg(single(parsed, 'next-update-at'));
  let list;
  try {
    list = await createRevocationList({
      issuerKeyId,
      ...(signerId !== undefined || signerName !== undefined
        ? { issuer: { ...(signerId !== undefined ? { id: signerId } : {}), ...(signerName !== undefined ? { name: signerName } : {}) } }
        : {}),
      privateKeyJwk: signer.jwk,
      entries: entriesInput,
      ...(issuedAt !== undefined ? { issuedAt } : {}),
      ...(nextUpdateAt !== undefined ? { nextUpdateAt } : {}),
      ...(listId !== undefined ? { listId } : {}),
    });
  } catch (error) {
    throw new CliError(`revocation create: ${errorText(error)}`, 1);
  }
  const outPath = writeJsonOut(outArg, list, 'revocation list');
  if (parsed.flags.has('json')) {
    printJson({ ok: true, out: outPath, list });
  } else {
    process.stdout.write('revocation list: OK (signed)\n');
    process.stdout.write(`listId: ${list.listId}\n`);
    process.stdout.write(`issuer: ${list.issuer.keyId}\n`);
    process.stdout.write(`entries: ${list.entries.length}\n`);
    process.stdout.write(`issuedAt: ${list.issuedAt}\n`);
    if (list.nextUpdateAt !== undefined) process.stdout.write(`nextUpdateAt: ${list.nextUpdateAt}\n`);
    process.stdout.write(`list: ${outPath}\n`);
    process.stdout.write('note: distribute this list over a trusted channel; verifiers pin the revoker key and enforce a freshness policy.\n');
  }
  return 0;
}

async function cmdVerifyRevocation(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length !== 1) throw usageError('verify-revocation requires exactly one list file');
  const revokerPath = single(parsed, 'revoker-key');
  if (revokerPath === undefined) throw usageError('verify-revocation requires --revoker-key <public-key.json>');
  const list = readJsonFile(parsed.positionals[0] as string, 'revocation list');
  const revoker = loadPublicKeyFile(revokerPath, 'revoker key');
  const now = parseNowArg(single(parsed, 'now'));
  const maxAgeMs = parseIntegerArg(single(parsed, 'max-age-ms'), 'max-age-ms');
  const requireFresh = parsed.flags.has('require-fresh');
  const result = await verifyRevocationList(list, {
    signerPublicKeyJwk: revoker.jwk,
    ...(now !== undefined ? { now } : {}),
    ...(maxAgeMs !== undefined ? { maxAgeMs } : {}),
    ...(requireFresh ? { requireFresh: true } : {}),
  });
  if (parsed.flags.has('json')) printJson(result);
  else printRevocationResult(result);
  return result.ok ? 0 : 1;
}

async function cmdCheckRevocation(parsed: ParsedArgs): Promise<number> {
  const receiptPath = single(parsed, 'receipt');
  const bundlePath = single(parsed, 'bundle');
  const approvalPath = single(parsed, 'approval');
  const subjectCount = [receiptPath, bundlePath, approvalPath].filter((value) => value !== undefined).length;
  if (subjectCount !== 1) throw usageError('check-revocation requires exactly one of --receipt, --bundle or --approval');
  const listPaths = many(parsed, 'list');
  if (listPaths.length === 0) throw usageError('check-revocation requires at least one --list <list.json>');
  const revokerPaths = many(parsed, 'revoker-key');
  if (revokerPaths.length === 0) throw usageError('check-revocation requires at least one --revoker-key <public-key.json>');
  const now = parseNowArg(single(parsed, 'now'));
  const maxAgeMs = parseIntegerArg(single(parsed, 'max-age-ms'), 'max-age-ms');
  const requireFresh = parsed.flags.has('require-fresh');
  const subjectKeyFields = {
    ...(single(parsed, 'issuer-key-id') !== undefined ? { issuerKeyId: single(parsed, 'issuer-key-id') as string } : {}),
    ...(single(parsed, 'approver-key-id') !== undefined ? { approverKeyId: single(parsed, 'approver-key-id') as string } : {}),
    ...(single(parsed, 'issuer-key-fingerprint') !== undefined ? { issuerKeyFingerprint: single(parsed, 'issuer-key-fingerprint') as string } : {}),
    ...(single(parsed, 'approver-key-fingerprint') !== undefined ? { approverKeyFingerprint: single(parsed, 'approver-key-fingerprint') as string } : {}),
  };
  for (const [flag, value] of [
    ['issuer-key-fingerprint', subjectKeyFields.issuerKeyFingerprint],
    ['approver-key-fingerprint', subjectKeyFields.approverKeyFingerprint],
  ] as const) {
    if (value !== undefined && !/^[0-9a-f]{64}$/.test(value)) throw usageError(`--${flag} must be 64 lowercase hex characters`);
  }
  const revokers = revokerPaths.map((path) => loadPublicKeyFile(path, 'revoker key'));
  const lists = listPaths.map((path) => readJsonFile(path, 'revocation list'));

  // Authenticate each list against the pinned revoker key(s) before using it.
  const listResults: Array<{ list: string; ok: boolean; listId?: string; results: VerifyRevocationListResult[] }> = [];
  const verifiedLists: unknown[] = [];
  for (let index = 0; index < lists.length; index += 1) {
    const rawList = lists[index];
    const results: VerifyRevocationListResult[] = [];
    let accepted = false;
    for (const revoker of revokers) {
      const result = await verifyRevocationList(rawList, {
        signerPublicKeyJwk: revoker.jwk,
        ...(now !== undefined ? { now } : {}),
        ...(maxAgeMs !== undefined ? { maxAgeMs } : {}),
        ...(requireFresh ? { requireFresh: true } : {}),
      });
      results.push(result);
      if (result.ok) {
        accepted = true;
        break;
      }
    }
    if (accepted) verifiedLists.push(rawList);
    const firstOk = results.find((result) => result.ok);
    const listId = firstOk?.listId ?? (isRecord(rawList) && typeof rawList.listId === 'string' ? rawList.listId : undefined);
    listResults.push({ list: listPaths[index] as string, ok: accepted, ...(listId !== undefined ? { listId } : {}), results });
  }

  const subjectErrors: string[] = [];
  let revoked = false;
  const matches: Array<{ source: string; match: unknown }> = [];
  const checkErrors: Array<{ code: string; message: string; path?: string; listIndex?: number }> = [];
  if (receiptPath !== undefined) {
    const receipt = readJsonFile(receiptPath, 'receipt');
    const check = checkRevocation({ ...subjectKeyFields, receipt }, verifiedLists);
    revoked = revoked || check.revoked;
    for (const match of check.matches) matches.push({ source: receiptPath, match });
    checkErrors.push(...check.errors);
  } else if (approvalPath !== undefined) {
    const approval = readJsonFile(approvalPath, 'approval');
    const check = checkRevocation({ ...subjectKeyFields, approval }, verifiedLists);
    revoked = revoked || check.revoked;
    for (const match of check.matches) matches.push({ source: approvalPath, match });
    checkErrors.push(...check.errors);
  } else if (bundlePath !== undefined) {
    const bundle = readJsonFile(bundlePath, 'bundle');
    if (!isRecord(bundle) || !Array.isArray(bundle.receipts)) {
      subjectErrors.push('bundle file is not a bundle with a receipts array');
    } else {
      for (let index = 0; index < bundle.receipts.length; index += 1) {
        const check = checkRevocation({ ...subjectKeyFields, receipt: bundle.receipts[index] }, verifiedLists);
        revoked = revoked || check.revoked;
        for (const match of check.matches) matches.push({ source: `receipt[${index}]`, match });
        checkErrors.push(...check.errors);
      }
    }
  }

  const listsOk = listResults.every((entry) => entry.ok);
  const ok = listsOk && subjectErrors.length === 0 && checkErrors.length === 0 && !revoked;
  if (parsed.flags.has('json')) {
    printJson({ ok, revoked, matches, lists: listResults, subjectErrors, errors: checkErrors });
  } else {
    for (const entry of listResults) {
      process.stdout.write(`list ${entry.list}: ${entry.ok ? 'VERIFIED' : 'NOT USED (verification failed)'}${entry.listId !== undefined ? ` (${entry.listId})` : ''}\n`);
      if (!entry.ok) {
        for (const result of entry.results) {
          for (const issue of result.errors) {
            process.stdout.write(`  error ${issue.code}${issue.path !== undefined ? ` at ${issue.path}` : ''}: ${issue.message}\n`);
          }
        }
      }
    }
    process.stdout.write(`revocation: ${revoked ? 'REVOKED' : 'no match'}\n`);
    for (const item of matches) {
      const match = item.match as { listId: string; kind: string; id: string; digestMatch?: boolean };
      process.stdout.write(`  match ${item.source}: kind=${match.kind} id=${match.id} list=${match.listId}${match.digestMatch === true ? ' (digest matched)' : ''}\n`);
    }
    for (const message of subjectErrors) process.stdout.write(`  error: ${message}\n`);
    for (const issue of checkErrors) process.stdout.write(`  error ${issue.code}: ${issue.message}\n`);
    if (!listsOk) process.stdout.write('note: at least one list failed authentication/freshness and was NOT used for matching.\n');
    if (revoked) process.stdout.write('note: the subject matches a revocation entry. This is only as current as the lists you supplied.\n');
  }
  return ok ? 0 : 1;
}

// ---------------------------------------------------------------------------
// inspect / digest
// ---------------------------------------------------------------------------

function inspectReceipt(receipt: unknown): Record<string, unknown> {
  if (!isRecord(receipt) || !isRecord(receipt.body)) {
    throw new CliError('inspect: input is not a receipt (no body object)', 1);
  }
  const body = receipt.body;
  let digest: string | null = null;
  let digestError: string | undefined;
  try {
    digest = receiptDigest(receipt as unknown as Receipt);
  } catch (error) {
    digestError = errorText(error);
  }
  let approval: unknown = null;
  if (isRecord(body.approval)) {
    const payload = isRecord(body.approval.payload) ? body.approval.payload : undefined;
    let approvalDigestValue: string | null = null;
    if (payload !== undefined) {
      try {
        approvalDigestValue = approvalDigest(payload as unknown as ApprovalPayload);
      } catch {
        approvalDigestValue = null;
      }
    }
    const signature = isRecord(body.approval.signature) ? body.approval.signature : undefined;
    approval = {
      present: true,
      approvalId: payload !== undefined ? payload.approvalId ?? null : null,
      approver: payload !== undefined && isRecord(payload.approver) ? payload.approver : null,
      approvedAt: payload !== undefined ? payload.approvedAt ?? null : null,
      expiresAt: payload !== undefined ? payload.expiresAt ?? null : null,
      payloadDigest: approvalDigestValue,
      signatureAlg: signature !== undefined ? signature.alg ?? null : null,
    };
  }
  const signature = isRecord(receipt.signature) ? receipt.signature : undefined;
  return {
    verified: false,
    notes: ['inspect does not verify signatures or key binding; run `verify` with pinned public keys'],
    formatVersion: body.version ?? null,
    id: body.id ?? null,
    issuedAt: body.issuedAt ?? null,
    digest,
    ...(digestError !== undefined ? { digestError } : {}),
    issuer: body.issuer ?? null,
    actor: body.actor ?? null,
    action: body.action ?? null,
    decision: body.decision ?? null,
    outcome: body.outcome ?? null,
    approval,
    chain: body.chain ?? null,
    auditAnchor: body.auditAnchor ?? null,
    display: body.display ?? null,
    signature: { alg: signature !== undefined ? signature.alg ?? null : null, present: signature !== undefined },
  };
}

function cmdInspect(parsed: ParsedArgs): number {
  if (parsed.positionals.length !== 1) throw usageError('inspect requires exactly one receipt file');
  const receipt = readJsonFile(parsed.positionals[0] as string, 'receipt');
  const summary = inspectReceipt(receipt);
  if (parsed.flags.has('json')) {
    printJson(summary);
  } else {
    process.stdout.write('receipt (NOT VERIFIED — inspect does not check signatures)\n');
    for (const [key, value] of Object.entries(summary)) {
      if (key === 'notes' || key === 'verified') continue;
      process.stdout.write(`${key}: ${typeof value === 'string' || value === null ? String(value) : JSON.stringify(value)}\n`);
    }
  }
  return 0;
}

function cmdDigest(parsed: ParsedArgs): number {
  if (parsed.positionals.length !== 1) throw usageError('digest requires exactly one receipt file');
  const receipt = readJsonFile(parsed.positionals[0] as string, 'receipt');
  let digest: string;
  try {
    digest = receiptDigest(receipt as Receipt);
  } catch (error) {
    throw new CliError(`digest: cannot compute the canonical receipt digest: ${errorText(error)}`, 1);
  }
  process.stdout.write(`${digest}\n`);
  return 0;
}

// ---------------------------------------------------------------------------
// conformance
// ---------------------------------------------------------------------------

function loadVectorsDir(dir: string): { manifest: unknown; files: Record<string, unknown> } {
  if (!existsSync(dir) || !statSync(dir).isDirectory()) throw new CliError(`vectors directory not found: ${dir}`, 2);
  const manifest = readJsonFile(join(dir, 'manifest.json'), 'vectors manifest');
  const files: Record<string, unknown> = {};
  const walk = (current: string, prefix: string): void => {
    let entries;
    try {
      entries = readdirSync(current, { withFileTypes: true });
    } catch (error) {
      throw new CliError(`cannot list vectors directory "${current}": ${errorText(error)}`, 2);
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      const full = join(current, entry.name);
      const rel = prefix === '' ? entry.name : `${prefix}/${entry.name}`;
      if (entry.isDirectory()) walk(full, rel);
      else if (entry.isFile() && entry.name.endsWith('.json') && rel !== 'manifest.json') {
        files[rel] = readJsonFile(full, `vector file ${rel}`);
      }
    }
  };
  walk(dir, '');
  return { manifest, files };
}

function printConformanceReport(report: ConformanceReport): void {
  for (const entry of report.cases) {
    process.stdout.write(`${entry.passed ? 'PASS' : 'FAIL'} ${entry.id} [${entry.kind}]${entry.levels.length > 0 ? ` levels=${entry.levels.join(',')}` : ''}\n`);
    for (const problem of entry.problems) process.stdout.write(`     ${problem}\n`);
  }
  process.stdout.write(`\n${report.suite} ${report.suiteVersion} (format v${report.formatVersion}): ${report.passed}/${report.total} cases passed, ${report.failed} failed\n`);
  for (const [kind, bucket] of Object.entries(report.byKind)) {
    process.stdout.write(`  ${kind}: ${bucket.passed}/${bucket.total} passed\n`);
  }
  for (const [level, bucket] of Object.entries(report.levels)) {
    process.stdout.write(`  ${level}: ${bucket.passed}/${bucket.total} ${bucket.ok ? 'PASS' : 'FAIL'}\n`);
  }
}

type CliSuiteName = 'receipt-v1' | 'checkpoint-v1';

function defaultVectorsDir(name: CliSuiteName): string {
  return fileURLToPath(new URL(name === 'receipt-v1' ? '../vectors/receipt-v1' : '../vectors/checkpoint-v1', import.meta.url));
}

async function cmdConformance(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length > 0) throw usageError('conformance takes no positional arguments');
  const implementationName = single(parsed, 'implementation') ?? 'reference';
  if (implementationName !== 'reference' && implementationName !== 'openssl') {
    throw usageError('--implementation must be reference or openssl');
  }
  const suiteArg = single(parsed, 'suite');
  if (suiteArg !== undefined && suiteArg !== 'receipt-v1' && suiteArg !== 'checkpoint-v1' && suiteArg !== 'all') {
    throw usageError('--suite must be receipt-v1, checkpoint-v1 or all');
  }
  const dirArg = single(parsed, 'vectors');
  const planned: Array<{ name: CliSuiteName; dir: string }> = [];
  if (dirArg !== undefined) {
    if (suiteArg === 'all') throw usageError('--vectors DIR cannot be combined with --suite all; choose receipt-v1, checkpoint-v1, or omit --suite to select by manifest');
    const dir = resolve(process.cwd(), dirArg);
    let name: CliSuiteName;
    if (suiteArg === 'receipt-v1' || suiteArg === 'checkpoint-v1') {
      name = suiteArg;
    } else {
      // Backwards-compatible single-directory mode: pick the suite from the manifest name.
      const manifest = readJsonFile(join(dir, 'manifest.json'), 'vectors manifest');
      name = isRecord(manifest) && manifest.suite === 'omni-receipt-checkpoint-conformance' ? 'checkpoint-v1' : 'receipt-v1';
    }
    planned.push({ name, dir });
  } else if (suiteArg === 'receipt-v1') {
    planned.push({ name: 'receipt-v1', dir: defaultVectorsDir('receipt-v1') });
  } else if (suiteArg === 'checkpoint-v1') {
    planned.push({ name: 'checkpoint-v1', dir: defaultVectorsDir('checkpoint-v1') });
  } else {
    planned.push({ name: 'receipt-v1', dir: defaultVectorsDir('receipt-v1') });
    planned.push({ name: 'checkpoint-v1', dir: defaultVectorsDir('checkpoint-v1') });
  }

  const selection: { 'receipt-v1'?: ConformanceVectors; 'checkpoint-v1'?: ConformanceVectors } = {};
  for (const item of planned) {
    let loaded: { manifest: unknown; files: Record<string, unknown> };
    try {
      loaded = loadVectorsDir(item.dir);
    } catch (error) {
      if (error instanceof CliError) throw error;
      throw new CliError(`cannot load the ${item.name} suite from "${item.dir}": ${errorText(error)}`, 2);
    }
    selection[item.name] = { manifest: loaded.manifest as ConformanceManifest, files: loaded.files };
  }

  let receiptImplementation: Partial<ConformanceImplementation> | undefined;
  let checkpointImplementation: Partial<CheckpointConformanceImplementation> | undefined;
  if (implementationName === 'openssl') {
    try {
      const module = await import('../tools/openssl-verifier.ts');
      receiptImplementation = module.opensslConformanceImplementation;
      checkpointImplementation = module.opensslCheckpointConformanceImplementation;
    } catch (error) {
      throw new CliError(`cannot load the openssl implementation: ${errorText(error)}`, 2);
    }
  }
  let report;
  try {
    report = await runAllConformanceSuites(selection, {
      ...(receiptImplementation !== undefined ? { receiptImplementation } : {}),
      ...(checkpointImplementation !== undefined ? { checkpointImplementation } : {}),
    });
  } catch (error) {
    throw new CliError(`cannot run the conformance suite(s) in ${planned.map((item) => `"${item.dir}"`).join(', ')}: ${errorText(error)}`, 2);
  }

  if (parsed.flags.has('json')) {
    const single = report.suites.length === 1 ? report.suites[0] : undefined;
    if (single !== undefined) {
      // Backwards-friendly single-suite report: the suite's own fields at the top level plus cumulative totals and all suites.
      printJson({ ...single, cumulative: report.cumulative, suites: report.suites });
    } else {
      printJson({
        ok: report.ok,
        suite: report.suite,
        total: report.total,
        passed: report.passed,
        failed: report.failed,
        cumulative: report.cumulative,
        suites: report.suites,
      });
    }
  } else {
    process.stdout.write(`implementation: ${implementationName}\n`);
    for (const suite of report.suites) {
      process.stdout.write(`\n=== ${suite.name} ===\n`);
      printConformanceReport(suite);
    }
    if (report.suites.length > 1) {
      process.stdout.write(`\nTOTAL: ${report.passed}/${report.total} cases passed, ${report.failed} failed\n`);
    }
  }
  return report.ok ? 0 : 1;
}

// ---------------------------------------------------------------------------
// from-omni-task (Omni omni.task.v1 export -> receipt bundle)
// ---------------------------------------------------------------------------

function printOmniBridgeErrors(result: OmniTaskBridgeResult): void {
  process.stdout.write(`omni-task bridge: FAILED\n`);
  for (const issue of result.errors) {
    process.stdout.write(`  error ${issue.code}${issue.path !== undefined ? ` at ${issue.path}` : ''}: ${issue.message}\n`);
  }
}

function printOmniBridgeSummary(result: OmniTaskBridgeResult, outPath: string): void {
  const summary = result.summary;
  process.stdout.write('omni-task bridge: OK\n');
  if (summary !== null) {
    process.stdout.write(`task: ${summary.taskId}${summary.taskStatus !== undefined ? ` (${summary.taskStatus})` : ''}\n`);
    process.stdout.write(`receipts: ${summary.receiptCount} issued, ${summary.skippedCount} step(s) skipped\n`);
    process.stdout.write(`approvals: ${summary.approvalsMatched} matched, ${summary.approvalsAttested} co-signed into attestations\n`);
  }
  process.stdout.write(`bundle: ${outPath}\n`);
  for (const skipped of result.skipped) {
    process.stdout.write(`  skipped step[${skipped.index}] ${skipped.stepId} (${skipped.status}): ${skipped.reason}\n`);
  }
  for (const warning of result.warnings) {
    process.stdout.write(`  warning ${warning.code}${warning.path !== undefined ? ` at ${warning.path}` : ''}: ${warning.message}\n`);
  }
  process.stdout.write('note: receipts/approvals are CO-SIGNED by this bridge from the export record; Omni did not sign them at action/approval time. Verify the bundle with pinned keys.\n');
}

async function cmdFromOmniTask(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length !== 1) throw usageError('from-omni-task requires exactly one Omni task export file');
  const issuerPath = single(parsed, 'issuer-key');
  if (issuerPath === undefined) throw usageError('from-omni-task requires --issuer-key <private.jwk.json>');
  const outArg = single(parsed, 'out');
  if (outArg === undefined) throw usageError('from-omni-task requires --out <bundle.json>');
  const exportValue = readJsonFile(parsed.positionals[0] as string, 'Omni task export');
  const issuer = loadPrivateKeyFile(issuerPath, 'issuer key');
  const approverPath = single(parsed, 'approver-key');
  const approver = approverPath !== undefined ? loadPrivateKeyFile(approverPath, 'approver key') : undefined;

  const issuerKeyId = single(parsed, 'issuer-key-id') ?? issuer.keyId ?? keyIdFromPublicKeyJwk(publicJwkOf(issuer.jwk));
  const approverKeyId = approver !== undefined
    ? single(parsed, 'approver-key-id') ?? approver.keyId ?? keyIdFromPublicKeyJwk(publicJwkOf(approver.jwk))
    : undefined;
  const issuerName = single(parsed, 'issuer-name');
  const approverName = single(parsed, 'approver-name');
  const approverId = single(parsed, 'approver-id');
  const now = parseNowArg(single(parsed, 'now'));

  const result = await bundleFromOmniTaskExport(exportValue, {
    privateKeyJwk: issuer.jwk,
    issuerKeyId,
    ...(issuerName !== undefined ? { issuer: { name: issuerName } } : {}),
    ...(approver !== undefined ? { approverPrivateKeyJwk: approver.jwk } : {}),
    ...(approverKeyId !== undefined ? { approverKeyId } : {}),
    ...(approverName !== undefined ? { approverName } : {}),
    ...(approverId !== undefined ? { approverId } : {}),
    ...(now !== undefined ? { now } : {}),
  });

  const outPath = resolve(process.cwd(), outArg);
  if (!result.ok || result.bundle === undefined) {
    if (parsed.flags.has('json')) printJson(result);
    else printOmniBridgeErrors(result);
    return 1;
  }
  try {
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, `${JSON.stringify(result.bundle, null, 2)}\n`, { mode: 0o644 });
  } catch (error) {
    throw new CliError(`cannot write bundle "${outPath}": ${errorText(error)}`, 2);
  }
  if (parsed.flags.has('json')) {
    printJson({
      ok: true,
      out: outPath,
      summary: result.summary,
      skipped: result.skipped,
      warnings: result.warnings,
      errors: result.errors,
    });
  } else {
    printOmniBridgeSummary(result, outPath);
  }
  return 0;
}

// ---------------------------------------------------------------------------
// 0.5.0 additive artefacts: witness, approval quorum, timestamp, evidence
// ---------------------------------------------------------------------------

function receiptsFromFile(value: unknown, label: string): unknown[] {
  if (Array.isArray(value)) return value;
  if (isRecord(value) && Array.isArray(value.receipts)) return value.receipts;
  throw new CliError(`${label} must be a JSON array of receipts or { "receipts": [...] }`, 2);
}

function witnessStatementsFromFile(value: unknown, label: string): unknown[] {
  if (Array.isArray(value)) return value;
  if (isRecord(value) && Array.isArray(value.statements)) return value.statements;
  throw new CliError(`${label} must be a JSON array of witness statements or { "statements": [...] }`, 2);
}

function parseNonNegativeIntArg(value: string | undefined, flag: string): number | undefined {
  const parsed = parseIntegerArg(value, flag);
  if (parsed !== undefined && parsed < 0) throw usageError(`--${flag} must be a non-negative integer`);
  return parsed;
}

function parsePositiveIntArg(value: string | undefined, flag: string): number | undefined {
  const parsed = parseIntegerArg(value, flag);
  if (parsed !== undefined && parsed < 1) throw usageError(`--${flag} must be a positive integer`);
  return parsed;
}

function parseHexArg(value: string | undefined, flag: string): string | undefined {
  if (value === undefined) return undefined;
  if (!/^[0-9a-f]{64}$/.test(value)) throw usageError(`--${flag} must be 64 lowercase hex characters`);
  return value;
}

function pinnedKeyId(loaded: LoadedPublicKey): string {
  return loaded.keyId ?? keyIdFromPublicKeyJwk(loaded.jwk);
}

/** Load repeatable public-key files into a keyId -> JWK map (keyId from the file or the key fingerprint). */
function loadPinnedKeyMap(parsed: ParsedArgs, flag: string): Record<string, PublicKeyJwk> {
  const map: Record<string, PublicKeyJwk> = {};
  for (const path of many(parsed, flag)) {
    const loaded = loadPublicKeyFile(path, `--${flag}`);
    const id = pinnedKeyId(loaded);
    if (hasOwn(map, id)) throw usageError(`--${flag} pins more than one key with keyId "${id}"`);
    map[id] = loaded.jwk;
  }
  return map;
}

function writeOutputJson(pathArg: string, value: unknown): string {
  const outPath = resolve(process.cwd(), pathArg);
  try {
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o644 });
  } catch (error) {
    throw new CliError(`cannot write "${outPath}": ${errorText(error)}`, 2);
  }
  return outPath;
}

function checkIsoTimeArg(value: string | undefined, flag: string): string | undefined {
  if (value === undefined) return undefined;
  if (!Number.isFinite(Date.parse(value))) throw usageError(`--${flag} "${value}" is not a parseable time`);
  return value;
}

async function cmdWitnessSign(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length !== 0) throw usageError('witness sign takes no positional arguments');
  const receiptsPath = single(parsed, 'receipts');
  if (receiptsPath === undefined) throw usageError('witness sign requires --receipts <receipts.json>');
  const keyPath = single(parsed, 'witness-key');
  if (keyPath === undefined) throw usageError('witness sign requires --witness-key <private-key.json>');
  const outArg = single(parsed, 'out');
  if (outArg === undefined) throw usageError('witness sign requires --out <witness.json>');
  const issuedAt = checkIsoTimeArg(single(parsed, 'issued-at'), 'issued-at');
  const key = loadPrivateKeyFile(keyPath, 'witness key');
  const receipts = receiptsFromFile(readJsonFile(receiptsPath, 'receipts'), 'receipts');
  const witnessId = single(parsed, 'witness-id');
  const witnessName = single(parsed, 'witness-name');
  const keyId = single(parsed, 'witness-key-id') ?? key.keyId ?? keyIdFromPublicKeyJwk(publicJwkOf(key.jwk));
  let statement: any;
  try {
    statement = await createWitnessStatement({
      receipts: receipts as never, privateKeyJwk: key.jwk, witness: { keyId, ...(witnessId !== undefined ? { id: witnessId } : {}), ...(witnessName !== undefined ? { name: witnessName } : {}) },
      ...(issuedAt !== undefined ? { issuedAt } : {}),
    });
  } catch (error) {
    throw new CliError(`cannot create witness statement: ${errorText(error)}`, 1);
  }
  const outPath = writeOutputJson(outArg, statement);
  const summary = {
    ok: true, out: outPath, witnessVersion: statement.witnessVersion, chainId: statement.chainId, treeSize: statement.treeSize,
    rootHash: statement.rootHash, issuedAt: statement.issuedAt, witness: statement.witness,
  };
  if (parsed.flags.has('json')) printJson(summary);
  else process.stdout.write(`witness statement: ${outPath}\n  chain ${statement.chainId} treeSize ${statement.treeSize} root ${statement.rootHash}\n`);
  return 0;
}

async function cmdWitnessVerify(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length !== 1) throw usageError('witness verify requires exactly one witness statement file');
  const keyPath = single(parsed, 'witness-key');
  if (keyPath === undefined) throw usageError('witness verify requires --witness-key <public-key.json>');
  const loaded = loadPublicKeyFile(keyPath, 'witness key');
  const statement = readJsonFile(parsed.positionals[0] as string, 'witness statement');
  const expectedKeyId = single(parsed, 'expected-key-id');
  const chainId = single(parsed, 'chain-id');
  const treeSize = parsePositiveIntArg(single(parsed, 'tree-size'), 'tree-size');
  const rootHash = parseHexArg(single(parsed, 'root-hash'), 'root-hash');
  const now = parseNowArg(single(parsed, 'now'));
  const maxAgeMs = parseNonNegativeIntArg(single(parsed, 'max-age-ms'), 'max-age-ms');
  const result = await verifyWitnessStatement(statement, {
    witnessPublicKeyJwk: loaded.jwk,
    ...(expectedKeyId !== undefined ? { expectedKeyId } : {}),
    ...(chainId !== undefined ? { expectedChainId: chainId } : {}),
    ...(treeSize !== undefined ? { expectedTreeSize: treeSize } : {}),
    ...(rootHash !== undefined ? { expectedRootHash: rootHash } : {}),
    ...(now !== undefined ? { now } : {}),
    ...(maxAgeMs !== undefined ? { maxAgeMs } : {}),
  });
  if (parsed.flags.has('json')) printJson(result);
  else {
    process.stdout.write(`witness statement: ${result.ok ? 'OK' : 'FAILED'}${result.digest !== undefined ? ` (digest ${result.digest})` : ''}\n`);
    printIssues(result.errors);
  }
  return result.ok ? 0 : 1;
}

async function cmdWitnessQuorum(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length !== 1) throw usageError('witness quorum requires exactly one statements file');
  const threshold = parsePositiveIntArg(single(parsed, 'threshold'), 'threshold');
  if (threshold === undefined) throw usageError('witness quorum requires --threshold N');
  const witnessKeys = loadPinnedKeyMap(parsed, 'witness-key');
  if (Object.keys(witnessKeys).length === 0) throw usageError('witness quorum requires at least one --witness-key <public-key.json>');
  const statements = witnessStatementsFromFile(readJsonFile(parsed.positionals[0] as string, 'witness statements'), 'witness statements');
  const chainId = single(parsed, 'chain-id');
  const treeSize = parsePositiveIntArg(single(parsed, 'tree-size'), 'tree-size');
  const rootHash = parseHexArg(single(parsed, 'root-hash'), 'root-hash');
  const now = parseNowArg(single(parsed, 'now'));
  const maxAgeMs = parseNonNegativeIntArg(single(parsed, 'max-age-ms'), 'max-age-ms');
  const result = await verifyWitnessQuorum(statements, {
    witnessKeys, threshold,
    ...(chainId !== undefined ? { expectedChainId: chainId } : {}),
    ...(treeSize !== undefined ? { expectedTreeSize: treeSize } : {}),
    ...(rootHash !== undefined ? { expectedRootHash: rootHash } : {}),
    ...(now !== undefined ? { now } : {}),
    ...(maxAgeMs !== undefined ? { maxAgeMs } : {}),
  });
  if (parsed.flags.has('json')) printJson(result);
  else {
    process.stdout.write(`witness quorum: ${result.ok ? 'OK' : 'FAILED'} (${result.count}/${result.threshold} distinct witnesses)${result.rootHash !== undefined ? ` root ${result.rootHash}` : ''}\n`);
    printIssues(result.errors);
  }
  return result.ok ? 0 : 1;
}

async function cmdApprovalQuorumCreate(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length !== 0) throw usageError('approval-quorum create takes no positional arguments');
  const signersPath = single(parsed, 'signers');
  if (signersPath === undefined) throw usageError('approval-quorum create requires --signers <signers.json>');
  const outArg = single(parsed, 'out');
  if (outArg === undefined) throw usageError('approval-quorum create requires --out <quorum.json>');
  const threshold = parsePositiveIntArg(single(parsed, 'threshold'), 'threshold');
  if (threshold === undefined) throw usageError('approval-quorum create requires --threshold N');
  for (const field of ['actor', 'service', 'action', 'resource'] as const) {
    if (single(parsed, field) === undefined || single(parsed, field) === '') throw usageError(`approval-quorum create requires --${field} <value>`);
  }
  const paramsPath = single(parsed, 'params');
  const paramsFingerprintArg = parseHexArg(single(parsed, 'params-fingerprint'), 'params-fingerprint');
  if (paramsPath !== undefined && paramsFingerprintArg !== undefined) throw usageError('approval-quorum create takes --params or --params-fingerprint, not both');
  if (paramsPath === undefined && paramsFingerprintArg === undefined) throw usageError('approval-quorum create requires --params <params.json> or --params-fingerprint <64-hex>');
  for (const flag of ['approved-at', 'expires-at', 'now'] as const) checkIsoTimeArg(single(parsed, flag), flag);

  const signersValue = readJsonFile(signersPath, 'signers');
  const rawSigners = Array.isArray(signersValue) ? signersValue : isRecord(signersValue) && Array.isArray(signersValue.signers) ? signersValue.signers : null;
  if (rawSigners === null) throw new CliError('signers must be a JSON array or { "signers": [...] }', 2);
  const signers: Array<Record<string, unknown>> = [];
  for (let i = 0; i < rawSigners.length; i += 1) {
    const entry = rawSigners[i];
    if (!isRecord(entry)) throw new CliError(`signers[${i}] must be an object`, 2);
    if (hasOwn(entry, 'privateKeyJwk')) throw new CliError(`signers[${i}] must not embed privateKeyJwk; reference privateKeyFile instead`, 2);
    const keyFile = entry.privateKeyFile;
    if (typeof keyFile !== 'string' || keyFile.length === 0) throw new CliError(`signers[${i}].privateKeyFile must be a path to a private key file`, 2);
    if (typeof entry.approver !== 'string' || entry.approver.length === 0) throw new CliError(`signers[${i}].approver must be a non-empty string`, 2);
    for (const field of ['approverName', 'approvalId', 'note'] as const) {
      if (entry[field] !== undefined && typeof entry[field] !== 'string') throw new CliError(`signers[${i}].${field} must be a string`, 2);
    }
    const loaded = loadPrivateKeyFile(resolve(process.cwd(), keyFile), `signers[${i}] key`);
    const approverKeyId = typeof entry.approverKeyId === 'string' && entry.approverKeyId.length > 0
      ? entry.approverKeyId
      : loaded.keyId ?? keyIdFromPublicKeyJwk(publicJwkOf(loaded.jwk));
    if (typeof entry.approverKeyId === 'string' && entry.approverKeyId.length === 0) throw new CliError(`signers[${i}].approverKeyId must be non-empty when supplied`, 2);
    signers.push({
      approver: entry.approver, approverKeyId, privateKeyJwk: loaded.jwk,
      ...(entry.approverName !== undefined ? { approverName: entry.approverName } : {}),
      ...(typeof entry.approvedAt === 'string' ? { approvedAt: entry.approvedAt } : {}),
      ...(typeof entry.expiresAt === 'string' ? { expiresAt: entry.expiresAt } : {}),
      ...(typeof entry.approvalId === 'string' ? { approvalId: entry.approvalId } : {}),
      ...(typeof entry.note === 'string' ? { note: entry.note } : {}),
    });
  }
  const paramsValue = paramsPath !== undefined ? readJsonFile(paramsPath, 'params') : undefined;
  let quorum: any;
  try {
    quorum = await createApprovalQuorum({
      actor: single(parsed, 'actor') as string, service: single(parsed, 'service') as string,
      action: single(parsed, 'action') as string, resource: single(parsed, 'resource') as string,
      ...(paramsPath !== undefined ? { params: paramsValue } : { paramsFingerprint: paramsFingerprintArg }),
      signers: signers as never, threshold,
      ...(single(parsed, 'approved-at') !== undefined ? { approvedAt: single(parsed, 'approved-at') as string } : {}),
      ...(single(parsed, 'expires-at') !== undefined ? { expiresAt: single(parsed, 'expires-at') as string } : {}),
      ...(single(parsed, 'now') !== undefined ? { now: single(parsed, 'now') as string } : {}),
    });
  } catch (error) {
    throw new CliError(`cannot create approval quorum: ${errorText(error)}`, 1);
  }
  const outPath = writeOutputJson(outArg, quorum);
  const summary = {
    ok: true, out: outPath, approvalQuorumVersion: quorum.approvalQuorumVersion, threshold: quorum.threshold,
    payload: quorum.payload, approvals: quorum.approvals.length, approverIds: quorum.approvals.map((a: any) => a.payload.approver.id),
    approvalIds: quorum.approvals.map((a: any) => a.payload.approvalId),
    note: 'm-of-n multi-signature certificate: all approval signatures travel in the artefact; not an aggregated threshold signature',
  };
  if (parsed.flags.has('json')) printJson(summary);
  else process.stdout.write(`approval quorum: ${outPath}\n  threshold ${quorum.threshold} of ${quorum.approvals.length} approvals; paramsFingerprint ${quorum.payload.paramsFingerprint}\n`);
  return 0;
}

async function cmdApprovalQuorumVerify(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length !== 1) throw usageError('approval-quorum verify requires exactly one quorum file');
  const threshold = parsePositiveIntArg(single(parsed, 'threshold'), 'threshold');
  if (threshold === undefined) throw usageError('approval-quorum verify requires --threshold N');
  const approverKeys = loadPinnedKeyMap(parsed, 'approver-key');
  if (Object.keys(approverKeys).length === 0) throw usageError('approval-quorum verify requires at least one --approver-key <public-key.json>');
  const paramsPath = single(parsed, 'params');
  const paramsFingerprintArg = parseHexArg(single(parsed, 'params-fingerprint'), 'params-fingerprint');
  if (paramsPath !== undefined && paramsFingerprintArg !== undefined) throw usageError('approval-quorum verify takes --params or --params-fingerprint, not both');
  let expectedParamsFingerprint = paramsFingerprintArg;
  if (paramsPath !== undefined) {
    try {
      expectedParamsFingerprint = paramsFingerprint(readJsonFile(paramsPath, 'params'));
    } catch {
      throw new CliError(`params file "${paramsPath}" is not valid JSON data for fingerprinting`, 2);
    }
  }
  const now = parseNowArg(single(parsed, 'now'));
  const startedAt = parseNowArg(single(parsed, 'started-at'));
  for (const flag of ['actor', 'service', 'action', 'resource'] as const) {
    if (single(parsed, flag) === '') throw usageError(`--${flag} must not be empty`);
  }
  const quorum = readJsonFile(parsed.positionals[0] as string, 'approval quorum');
  const result = await verifyApprovalQuorum(quorum, {
    approverKeys, threshold,
    ...(single(parsed, 'actor') !== undefined ? { expectedActor: single(parsed, 'actor') as string } : {}),
    ...(single(parsed, 'service') !== undefined ? { expectedService: single(parsed, 'service') as string } : {}),
    ...(single(parsed, 'action') !== undefined ? { expectedAction: single(parsed, 'action') as string } : {}),
    ...(single(parsed, 'resource') !== undefined ? { expectedResource: single(parsed, 'resource') as string } : {}),
    ...(expectedParamsFingerprint !== undefined ? { expectedParamsFingerprint } : {}),
    ...(now !== undefined ? { now } : {}),
    ...(startedAt !== undefined ? { startedAt } : {}),
  });
  if (parsed.flags.has('json')) printJson(result);
  else {
    process.stdout.write(`approval quorum: ${result.ok ? 'OK' : 'FAILED'} (${result.count} valid distinct approvals, threshold ${result.threshold})\n`);
    printIssues(result.errors);
  }
  return result.ok ? 0 : 1;
}

async function cmdTimestampRequest(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length !== 1) throw usageError('timestamp request requires exactly one receipt file');
  const nonce = single(parsed, 'nonce');
  if (nonce !== undefined && !/^\d+$/.test(nonce)) throw usageError('--nonce must be a non-negative decimal integer');
  const receipt = readJsonFile(parsed.positionals[0] as string, 'receipt');
  let request: ReturnType<typeof createReceiptTimestampRequest>;
  try {
    request = createReceiptTimestampRequest(receipt as never, { ...(nonce !== undefined ? { nonce } : {}), ...(parsed.flags.has('cert-req') ? { certReq: true } : {}) });
  } catch (error) {
    throw new CliError(`cannot build timestamp request: ${errorText(error)}`, 2);
  }
  let outPath: string | undefined;
  const outArg = single(parsed, 'out');
  if (outArg !== undefined) {
    outPath = resolve(process.cwd(), outArg);
    try {
      mkdirSync(dirname(outPath), { recursive: true });
      writeFileSync(outPath, request.der);
    } catch (error) {
      throw new CliError(`cannot write "${outPath}": ${errorText(error)}`, 2);
    }
  }
  const summary = {
    requestVersion: request.requestVersion, hashAlgorithm: request.hashAlgorithm, hashAlgorithmOid: request.hashAlgorithmOid,
    hashedMessage: request.hashedMessage, receiptDigest: request.receiptDigest, imprint: request.imprint,
    ...(request.nonce !== undefined ? { nonce: request.nonce } : {}), requestBase64: request.base64,
    ...(outPath !== undefined ? { out: outPath } : {}),
  };
  if (parsed.flags.has('json')) printJson(summary);
  else {
    process.stdout.write(`receiptDigest: ${request.receiptDigest}\nimprint: ${request.imprint}\ntimeStampReq (base64): ${request.base64}\n`);
    if (outPath !== undefined) process.stdout.write(`request DER: ${outPath}\n`);
  }
  return 0;
}

async function cmdTimestampEvidence(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length !== 1) throw usageError('timestamp evidence requires exactly one receipt file');
  const tokenPath = single(parsed, 'token');
  if (tokenPath === undefined) throw usageError('timestamp evidence requires --token <file>');
  const outArg = single(parsed, 'out');
  if (outArg === undefined) throw usageError('timestamp evidence requires --out <evidence.json>');
  const format = single(parsed, 'token-format') ?? 'der';
  if (format !== 'der' && format !== 'base64') throw usageError('--token-format must be der or base64');
  const receipt = readJsonFile(parsed.positionals[0] as string, 'receipt');
  let tokenValue: Uint8Array | string;
  try {
    if (format === 'der') tokenValue = new Uint8Array(readFileSync(tokenPath));
    else tokenValue = readFileSync(tokenPath, 'utf8').trim();
  } catch (error) {
    throw new CliError(`cannot read token "${tokenPath}": ${errorText(error)}`, 2);
  }
  let evidence: ReturnType<typeof createTimestampEvidence>;
  try {
    evidence = createTimestampEvidence(receipt as never, tokenValue);
  } catch (error) {
    throw new CliError(`cannot create timestamp evidence: ${errorText(error)}`, 2);
  }
  const outPath = writeOutputJson(outArg, evidence);
  const summary = { ok: true, out: outPath, timestampVersion: evidence.timestampVersion, receiptDigest: evidence.receiptDigest };
  if (parsed.flags.has('json')) printJson(summary);
  else process.stdout.write(`timestamp evidence: ${outPath}\n  receiptDigest ${evidence.receiptDigest}\n`);
  return 0;
}

async function cmdTimestampVerify(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length !== 2) throw usageError('timestamp verify requires <receipt.json> <evidence.json>');
  const keyPath = single(parsed, 'tsa-key');
  if (keyPath === undefined) throw usageError('timestamp verify requires --tsa-key <public-key.json>');
  const key = loadPublicKeyFile(keyPath, 'TSA key');
  const receipt = readJsonFile(parsed.positionals[0] as string, 'receipt');
  const evidence = readJsonFile(parsed.positionals[1] as string, 'timestamp evidence');
  const now = parseNowArg(single(parsed, 'now'));
  const maxAgeMs = parseNonNegativeIntArg(single(parsed, 'max-age-ms'), 'max-age-ms');
  const result = await verifyReceiptTimestamp(receipt, evidence, {
    tsaPublicKeyJwk: key.jwk as unknown as TimestampPublicKeyJwk,
    ...(now !== undefined ? { now } : {}),
    ...(maxAgeMs !== undefined ? { maxAgeMs } : {}),
  });
  if (parsed.flags.has('json')) printJson(result);
  else {
    process.stdout.write(`timestamp evidence: ${result.ok ? 'OK' : 'FAILED'}${result.genTime !== undefined ? ` (genTime ${result.genTime})` : ''}\n`);
    printIssues(result.errors);
  }
  return result.ok ? 0 : 1;
}

async function cmdEvidenceVerify(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length !== 1) throw usageError('evidence verify requires exactly one evidence pack file');
  const issuerPath = single(parsed, 'issuer-key');
  if (issuerPath === undefined) throw usageError('evidence verify requires --issuer-key <public-key.json>');
  const issuer = loadPublicKeyFile(issuerPath, 'issuer key');
  const approverPath = single(parsed, 'approver-key');
  const approver = approverPath !== undefined ? loadPublicKeyFile(approverPath, 'approver key') : undefined;
  const now = parseNowArg(single(parsed, 'now'));
  const expectedParamsPath = single(parsed, 'expected-params');
  const expectedParams = expectedParamsPath !== undefined ? readJsonFile(expectedParamsPath, 'expected params') : undefined;
  const expectedIssuerKeyId = single(parsed, 'expected-issuer-key-id');
  const expectedApproverKeyId = single(parsed, 'expected-approver-key-id');
  const verdict = single(parsed, 'require-supply-verdict') ?? 'pass';
  if (verdict !== 'pass' && verdict !== 'any') throw usageError('--require-supply-verdict must be pass or any');

  // evidenceVersion 2 keys and policy flags (optional here; v2 packs fail closed without them).
  const supplyPath = single(parsed, 'supply-key');
  const supply = supplyPath !== undefined ? loadPublicKeyFile(supplyPath, 'supply key') : undefined;
  const guardPath = single(parsed, 'guard-key');
  const guard = guardPath !== undefined ? loadPublicKeyFile(guardPath, 'guard key') : undefined;
  const tsaPath = single(parsed, 'tsa-key');
  const tsa = tsaPath !== undefined ? loadPublicKeyFile(tsaPath, 'TSA key') : undefined;
  const witnessKeys: Record<string, PublicKeyJwk> = {};
  for (const entry of many(parsed, 'witness-key')) {
    const eq = entry.indexOf('=');
    if (eq <= 0 || eq === entry.length - 1) throw usageError('--witness-key must be keyId=FILE (e.g. --witness-key witness-1=witness-1.public.json)');
    const keyId = entry.slice(0, eq);
    const path = entry.slice(eq + 1);
    if (hasOwn(witnessKeys, keyId)) throw usageError(`--witness-key pins more than one key for keyId "${keyId}"`);
    const loaded = loadPublicKeyFile(resolve(process.cwd(), path), `witness key "${keyId}"`);
    witnessKeys[keyId] = loaded.jwk;
  }
  const witnessThreshold = parsePositiveIntArg(single(parsed, 'witness-threshold'), 'witness-threshold');
  const expectedSupplyKeyId = single(parsed, 'expected-supply-key-id');
  const expectedGuardKeyId = single(parsed, 'expected-guard-key-id');
  if (expectedSupplyKeyId === '') throw usageError('--expected-supply-key-id must not be empty');
  if (expectedGuardKeyId === '') throw usageError('--expected-guard-key-id must not be empty');
  const hasWitnessKeys = Object.keys(witnessKeys).length > 0;

  const pack = readJsonFile(parsed.positionals[0] as string, 'evidence pack');
  const result = await verifyEvidencePack(pack, {
    issuerPublicKeyJwk: issuer.jwk,
    ...(approver !== undefined ? { approverPublicKeyJwk: approver.jwk } : {}),
    ...(now !== undefined ? { now } : {}),
    requireApproval: parsed.flags.has('require-approval'),
    ...(expectedParamsPath !== undefined ? { expectedParams } : {}),
    ...(expectedIssuerKeyId !== undefined ? { expectedIssuerKeyId } : {}),
    ...(expectedApproverKeyId !== undefined ? { expectedApproverKeyId } : {}),
    requireSupplyVerdict: verdict,
    ...(supply !== undefined ? { supplyPublicKeyJwk: supply.jwk as unknown as Ed25519PublicKeyJwk } : {}),
    ...(guard !== undefined ? { guardPublicKeyJwk: guard.jwk } : {}),
    ...(hasWitnessKeys ? { witnessKeys } : {}),
    ...(witnessThreshold !== undefined ? { witnessThreshold } : {}),
    ...(tsa !== undefined ? { tsaPublicKeyJwk: tsa.jwk as unknown as TimestampPublicKeyJwk } : {}),
    ...(expectedSupplyKeyId !== undefined ? { expectedSupplyKeyId } : {}),
    ...(expectedGuardKeyId !== undefined ? { expectedGuardKeyId } : {}),
  });
  if (parsed.flags.has('json')) printJson(result);
  else {
    process.stdout.write(`evidence pack: ${result.ok ? 'OK' : 'FAILED'}${result.evidenceVersion !== undefined ? ` (evidenceVersion ${result.evidenceVersion})` : ''}${result.evidenceId !== undefined ? ` (evidenceId ${result.evidenceId})` : ''}\n`);
    if (result.assurance !== undefined) {
      const a = result.assurance;
      process.stdout.write(`  assurance: selfConsistent=${a.selfConsistent} supplySigned=${a.supplySigned} guardAnchored=${a.guardAnchored} witnessed=${a.witnessed} timestamped=${a.timestamped}\n`);
    }
    printIssues(result.errors);
  }
  return result.ok ? 0 : 1;
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

function readVersion(): string {
  try {
    const parsed = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as unknown;
    return isRecord(parsed) && typeof parsed.version === 'string' ? parsed.version : '0.0.0';
  } catch {
    return '0.0.0';
  }
}

const ALIASES = { issuer: 'issuer-key', approver: 'approver-key' } as const;

async function dispatch(command: string, args: string[]): Promise<number> {
  if (args.includes('--help') || args.includes('-h')) {
    const text = COMMAND_USAGE[command];
    if (text !== undefined) {
      process.stdout.write(text);
      return 0;
    }
  }
  switch (command) {
    case 'keygen':
      return cmdKeygen(parseArgs(args, { value: ['out-dir', 'role'], flags: ['force', 'json'] }));
    case 'verify':
      return cmdVerify(parseArgs(args, {
        value: ['issuer-key', 'approver-key', 'params', 'now', 'expected-issuer-key-id', 'expected-approver-key-id'],
        flags: ['require-approval', 'json'],
        aliases: ALIASES,
      }));
    case 'verify-chain':
      return cmdVerifyChain(parseArgs(args, {
        value: [
          'issuer-key', 'approver-key', 'now', 'start', 'prev', 'expected-issuer-key-id', 'expected-approver-key-id',
          'checkpoint', 'checkpoint-key', 'checkpoint-key-id', 'checkpoint-max-age-ms',
        ],
        flags: ['require-approval', 'require-trusted', 'json'],
        aliases: { ...ALIASES, 'prev-digest': 'prev' },
      }));
    case 'verify-bundle':
      return cmdVerifyBundle(parseArgs(args, {
        value: [
          'issuer-key', 'approver-key', 'now', 'expected-issuer-key-id', 'expected-approver-key-id', 'chain-start', 'chain-prev',
          'checkpoint', 'checkpoint-key', 'checkpoint-key-id', 'checkpoint-max-age-ms',
        ],
        repeatable: ['issuer-key', 'approver-key'],
        flags: ['require-approval', 'require-trusted', 'json'],
        aliases: ALIASES,
      }));
    case 'inspect':
      return cmdInspect(parseArgs(args, { flags: ['json'] }));
    case 'digest':
      return cmdDigest(parseArgs(args, {}));
    case 'conformance':
      return cmdConformance(parseArgs(args, { value: ['vectors', 'implementation', 'suite'], flags: ['json'] }));
    case 'checkpoint': {
      const sub = args[0];
      if (sub === 'create') {
        return cmdCheckpointCreate(parseArgs(args.slice(1), {
          value: ['receipts', 'signer-key', 'signer-key-id', 'signer-name', 'signer-id', 'chain-id', 'issued-at', 'out'],
          flags: ['json'],
        }));
      }
      throw usageError('unknown checkpoint subcommand (expected: checkpoint create)');
    }
    case 'verify-checkpoint':
      return cmdVerifyCheckpoint(parseArgs(args, {
        value: ['signer-key', 'now', 'max-age-ms', 'expected-signer-key-id'],
        flags: ['json'],
      }));
    case 'rotation': {
      const sub = args[0];
      if (sub === 'create') {
        return cmdRotationCreate(parseArgs(args.slice(1), {
          value: ['old-key', 'new-key', 'old-key-id', 'new-key-id', 'issued-at', 'not-before', 'reason', 'out'],
          flags: ['json'],
        }));
      }
      if (sub === 'verify') return cmdVerifyRotation(parseArgs(args.slice(1), {
        value: ['old-key', 'old-key-fingerprint', 'old-key-id', 'now'],
        flags: ['json'],
      }));
      throw usageError('unknown rotation subcommand (expected: rotation create or rotation verify)');
    }
    case 'verify-rotation':
      return cmdVerifyRotation(parseArgs(args, {
        value: ['old-key', 'old-key-fingerprint', 'old-key-id', 'now'],
        flags: ['json'],
      }));
    case 'revocation': {
      const sub = args[0];
      if (sub === 'create') {
        return cmdRevocationCreate(parseArgs(args.slice(1), {
          value: ['entries', 'signer-key', 'signer-key-id', 'signer-id', 'signer-name', 'list-id', 'issued-at', 'next-update-at', 'out'],
          flags: ['json'],
        }));
      }
      if (sub === 'verify') return cmdVerifyRevocation(parseArgs(args.slice(1), {
        value: ['revoker-key', 'now', 'max-age-ms'],
        flags: ['require-fresh', 'json'],
      }));
      throw usageError('unknown revocation subcommand (expected: revocation create; use verify-revocation to verify a list)');
    }
    case 'verify-revocation':
      return cmdVerifyRevocation(parseArgs(args, {
        value: ['revoker-key', 'now', 'max-age-ms'],
        flags: ['require-fresh', 'json'],
      }));
    case 'check-revocation':
      return cmdCheckRevocation(parseArgs(args, {
        value: [
          'receipt', 'bundle', 'approval', 'list', 'revoker-key', 'now', 'max-age-ms',
          'issuer-key-id', 'approver-key-id', 'issuer-key-fingerprint', 'approver-key-fingerprint',
        ],
        repeatable: ['list', 'revoker-key'],
        flags: ['require-fresh', 'json'],
      }));
    case 'from-omni-task':
      return cmdFromOmniTask(parseArgs(args, {
        value: ['issuer-key', 'issuer-key-id', 'issuer-name', 'approver-key', 'approver-key-id', 'approver-name', 'approver-id', 'out', 'now'],
        flags: ['json'],
        aliases: ALIASES,
      }));
    case 'witness': {
      const sub = args[0];
      if (sub === 'sign') {
        return cmdWitnessSign(parseArgs(args.slice(1), {
          value: ['receipts', 'witness-key', 'witness-key-id', 'witness-id', 'witness-name', 'issued-at', 'out'],
          flags: ['json'], aliases: { 'witness-key-file': 'witness-key' },
        }));
      }
      if (sub === 'verify') {
        return cmdWitnessVerify(parseArgs(args.slice(1), {
          value: ['witness-key', 'expected-key-id', 'chain-id', 'tree-size', 'root-hash', 'now', 'max-age-ms'],
          flags: ['json'], aliases: { 'witness-key-file': 'witness-key' },
        }));
      }
      if (sub === 'quorum') {
        return cmdWitnessQuorum(parseArgs(args.slice(1), {
          value: ['witness-key', 'threshold', 'chain-id', 'tree-size', 'root-hash', 'now', 'max-age-ms'],
          repeatable: ['witness-key'], flags: ['json'], aliases: { 'witness-key-file': 'witness-key' },
        }));
      }
      throw usageError('unknown witness subcommand (expected: witness sign, witness verify or witness quorum)');
    }
    case 'approval-quorum': {
      const sub = args[0];
      if (sub === 'create') {
        return cmdApprovalQuorumCreate(parseArgs(args.slice(1), {
          value: ['signers', 'params', 'params-fingerprint', 'actor', 'service', 'action', 'resource', 'threshold', 'approved-at', 'expires-at', 'now', 'out'],
          flags: ['json'],
        }));
      }
      if (sub === 'verify') {
        return cmdApprovalQuorumVerify(parseArgs(args.slice(1), {
          value: ['approver-key', 'threshold', 'actor', 'service', 'action', 'resource', 'params', 'params-fingerprint', 'now', 'started-at'],
          repeatable: ['approver-key'], flags: ['json'],
        }));
      }
      throw usageError('unknown approval-quorum subcommand (expected: approval-quorum create or approval-quorum verify)');
    }
    case 'timestamp': {
      const sub = args[0];
      if (sub === 'request') {
        return cmdTimestampRequest(parseArgs(args.slice(1), { value: ['nonce', 'out'], flags: ['cert-req', 'json'] }));
      }
      if (sub === 'evidence') {
        return cmdTimestampEvidence(parseArgs(args.slice(1), { value: ['token', 'token-format', 'out'], flags: ['json'] }));
      }
      if (sub === 'verify') {
        return cmdTimestampVerify(parseArgs(args.slice(1), {
          value: ['tsa-key', 'now', 'max-age-ms'], flags: ['json'], aliases: { 'tsa-public-key': 'tsa-key' },
        }));
      }
      throw usageError('unknown timestamp subcommand (expected: timestamp request, timestamp evidence or timestamp verify)');
    }
    case 'evidence': {
      const sub = args[0];
      if (sub === 'verify') {
        return cmdEvidenceVerify(parseArgs(args.slice(1), {
          value: [
            'issuer-key', 'approver-key', 'now', 'expected-params', 'require-supply-verdict', 'expected-issuer-key-id', 'expected-approver-key-id',
            'supply-key', 'guard-key', 'witness-key', 'witness-threshold', 'tsa-key', 'expected-supply-key-id', 'expected-guard-key-id',
          ],
          repeatable: ['witness-key'],
          flags: ['require-approval', 'json'], aliases: ALIASES,
        }));
      }
      throw usageError('unknown evidence subcommand (expected: evidence verify)');
    }
    default:
      throw usageError(`unknown command "${command}" (run omni-receipt --help)`);
  }
}

async function main(argv: string[]): Promise<number> {
  if (argv.length === 0) {
    process.stderr.write(USAGE);
    return 2;
  }
  const first = argv[0] as string;
  if (first === '--help' || first === '-h' || first === 'help') {
    process.stdout.write(USAGE);
    return 0;
  }
  if (first === '--version' || first === '-v') {
    process.stdout.write(`${readVersion()}\n`);
    return 0;
  }
  return dispatch(first, argv.slice(1));
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    if (error instanceof CliError) {
      process.stderr.write(`omni-receipt: ${error.message}\n`);
      process.exitCode = error.exitCode;
    } else {
      process.stderr.write(`omni-receipt: unexpected error: ${errorText(error)}\n`);
      process.exitCode = 2;
    }
  },
);
