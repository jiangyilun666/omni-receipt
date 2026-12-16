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
  generateKeyPair,
  keyIdFromPublicKeyJwk,
  receiptDigest,
  runConformanceVectors,
  verifyReceipt,
  verifyReceiptBundle,
  verifyReceiptChain,
} from './index.ts';
import type {
  ApprovalPayload, ConformanceImplementation, ConformanceManifest, ConformanceReport, OmniTaskBridgeResult,
  PrivateKeyJwk, PublicKeyJwk, Receipt, VerifyReceiptBundleOptions, VerifyReceiptBundleResult,
  VerifyReceiptChainOptions, VerifyReceiptChainResult, VerifyReceiptOptions, VerifyReceiptResult,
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
         [--now <iso-time>] [--require-approval] [--json]
      Verify an ordered receipt chain (JSON array, or { "receipts": [...] }).
      A slice starting after seq 1 requires --start N --prev <digest of seq N-1>.

  verify-bundle <bundle.json> [--issuer-key <public-key.json>]...
         [--approver-key <public-key.json>]... [--now <iso-time>]
         [--require-approval] [--require-trusted] [--json]
      Verify a portable bundle against its embedded keys, then check trust
      against the pinned keys you pass. Without pinned keys the result is
      reported as trusted: false (a warning is printed to stderr).

  inspect <receipt.json> [--json]
      Print the receipt's contents and canonical digest WITHOUT verifying it.

  digest <receipt.json>
      Print the canonical SHA-256 digest of the receipt body.

  conformance [--vectors DIR] [--implementation reference|openssl] [--json]
      Run the committed OMNI-receipt v1 conformance vector suite (default:
      vectors/receipt-v1 next to this package). --implementation openssl runs the
      independent Node/OpenSSL (node:crypto) implementation in tools/. Exits 1
      on any case mismatch.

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
    [--now <iso-time>] [--require-approval] [--json]

receipts.json is an ordered JSON array (or { "receipts": [...] }). A slice that
starts after seq 1 must be anchored with --start N --prev <64-hex digest>.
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
  conformance: `USAGE
  omni-receipt conformance [--vectors DIR] [--implementation reference|openssl] [--json]

Runs the vector suite in DIR (default: vectors/receipt-v1 of this package) and
reports per-case pass/fail with a summary by kind and by conformance level.
--implementation reference (default) uses the browser-safe WebCrypto library;
--implementation openssl uses the independent Node/OpenSSL (node:crypto) verifier
in tools/openssl-verifier.ts. Exits 1 on any mismatch, 2 when the suite cannot be
loaded or is malformed or the implementation name is unknown.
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
  const options: VerifyReceiptChainOptions = {
    issuerPublicKeyJwk: issuer.jwk,
    ...(approver !== undefined ? { approverPublicKeyJwk: approver.jwk } : {}),
    ...(now !== undefined ? { now } : {}),
    ...(parsed.flags.has('require-approval') ? { requireApproval: true } : {}),
    ...(single(parsed, 'expected-issuer-key-id') !== undefined ? { expectedIssuerKeyId: single(parsed, 'expected-issuer-key-id') as string } : {}),
    ...(single(parsed, 'expected-approver-key-id') !== undefined ? { expectedApproverKeyId: single(parsed, 'expected-approver-key-id') as string } : {}),
    ...(start !== undefined ? { start } : {}),
    ...(prev !== undefined ? { prevDigest: prev } : {}),
  };
  const result = await verifyReceiptChain(receiptsInput, options);
  if (parsed.flags.has('json')) printJson(result);
  else printChainResult(result);
  return result.ok ? 0 : 1;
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
  if (parsed.flags.has('json')) printJson(result);
  else printBundleResult(result);
  if (!result.ok) return 1;
  if (parsed.flags.has('require-trusted') && !result.trusted) {
    if (!parsed.flags.has('json')) process.stdout.write('require-trusted: bundle is not trusted\n');
    return 1;
  }
  return 0;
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

async function cmdConformance(parsed: ParsedArgs): Promise<number> {
  if (parsed.positionals.length > 0) throw usageError('conformance takes no positional arguments');
  const implementationName = single(parsed, 'implementation') ?? 'reference';
  if (implementationName !== 'reference' && implementationName !== 'openssl') {
    throw usageError('--implementation must be reference or openssl');
  }
  const dirArg = single(parsed, 'vectors');
  const dir = dirArg !== undefined ? resolve(process.cwd(), dirArg) : fileURLToPath(new URL('../vectors/receipt-v1', import.meta.url));
  const loaded = loadVectorsDir(dir);
  let implementation: ConformanceImplementation | undefined;
  if (implementationName === 'openssl') {
    try {
      const module = await import('../tools/openssl-verifier.ts');
      implementation = module.opensslConformanceImplementation;
    } catch (error) {
      throw new CliError(`cannot load the openssl implementation: ${errorText(error)}`, 2);
    }
  }
  let report: ConformanceReport;
  try {
    report = await runConformanceVectors(
      { manifest: loaded.manifest as ConformanceManifest, files: loaded.files },
      implementation !== undefined ? { implementation } : {},
    );
  } catch (error) {
    throw new CliError(`cannot run the conformance suite in "${dir}": ${errorText(error)}`, 2);
  }
  if (parsed.flags.has('json')) printJson(report);
  else {
    process.stdout.write(`implementation: ${implementationName}\n`);
    printConformanceReport(report);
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
        value: ['issuer-key', 'approver-key', 'now', 'start', 'prev', 'expected-issuer-key-id', 'expected-approver-key-id'],
        flags: ['require-approval', 'json'],
        aliases: { ...ALIASES, 'prev-digest': 'prev' },
      }));
    case 'verify-bundle':
      return cmdVerifyBundle(parseArgs(args, {
        value: ['issuer-key', 'approver-key', 'now', 'expected-issuer-key-id', 'expected-approver-key-id', 'chain-start', 'chain-prev'],
        repeatable: ['issuer-key', 'approver-key'],
        flags: ['require-approval', 'require-trusted', 'json'],
        aliases: ALIASES,
      }));
    case 'inspect':
      return cmdInspect(parseArgs(args, { flags: ['json'] }));
    case 'digest':
      return cmdDigest(parseArgs(args, {}));
    case 'conformance':
      return cmdConformance(parseArgs(args, { value: ['vectors', 'implementation'], flags: ['json'] }));
    case 'from-omni-task':
      return cmdFromOmniTask(parseArgs(args, {
        value: ['issuer-key', 'issuer-key-id', 'issuer-name', 'approver-key', 'approver-key-id', 'approver-name', 'approver-id', 'out', 'now'],
        flags: ['json'],
        aliases: ALIASES,
      }));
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
