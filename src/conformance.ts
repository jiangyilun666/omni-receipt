/**
 * Conformance runner for the omni-receipt v1 test vectors.
 *
 * The runner is browser-safe: it takes the already-parsed manifest and fixture
 * files (relative path -> parsed JSON) and performs no file or network I/O. The
 * CLI's `conformance` command loads a vectors directory from disk and calls it.
 *
 * Pass criteria (normative; also stated in vectors/receipt-v1/README.md):
 *
 * - canonical cases: canonicalJson(value) equals the recorded canonical JSON and
 *   fingerprint(value) (SHA-256 of canonical JSON) equals the recorded hash;
 * - receipt / approval / bundle / issue cases: `ok` equals the recorded value and
 *   the SET of distinct error codes equals the recorded `errorCodes` (order is not
 *   significant, duplicates collapse); failure cases MUST list at least one code;
 * - chain cases: additionally `checked`, the first error's `index` and optionally
 *   its `seq` must match;
 * - bundle cases: additionally `trusted` and `trust.reason` must match when
 *   recorded;
 * - recorded digests must match when present.
 *
 * Anything else (warnings, messages, check flags) is informational and not
 * compared. An implementation may call itself "passes Omni Receipt v1
 * conformance vectors" at a given level only if it runs this committed suite
 * with these criteria and every case at that level passes.
 */
import { issueApprovalAttestation, verifyApproval } from './approval.ts';
import type { IssueApprovalInput } from './approval.ts';
import { verifyReceiptBundle } from './bundle.ts';
import type { VerifyReceiptBundleOptions } from './bundle.ts';
import { canonicalJson, fingerprint } from './hash.ts';
import { issueReceipt, verifyReceipt, verifyReceiptChain } from './receipt.ts';
import type { IssueReceiptInput } from './receipt.ts';
import type {
  ApprovalAttestation, PrivateKeyJwk, PublicKeyJwk, Receipt, VerifyApprovalOptions, VerifyReceiptChainOptions,
  VerifyReceiptOptions,
} from './types.ts';

export type ConformanceLevel = 'L1' | 'L2' | 'L3' | 'L4' | 'L5';
export const CONFORMANCE_LEVELS: readonly ConformanceLevel[] = ['L1', 'L2', 'L3', 'L4', 'L5'];

export type ConformanceCaseKind =
  | 'canonical' | 'receipt' | 'approval' | 'chain' | 'bundle' | 'issue-receipt' | 'issue-approval';

/** A public key entry in the manifest. Public keys are resolved for verification options. */
export interface ConformanceKeyEntry {
  name: string;
  role?: string;
  /** Label carried in receipts (issuer.keyId / approver.keyId). */
  keyId?: string;
  /** SHA-256 of canonical {crv,kty,x,y}. */
  keyFingerprint?: string;
  /** Relative path of a key file carrying `publicKeyJwk` (and, for TEST keys only, `privateKeyJwk`). */
  publicKey?: string;
  privateKey?: string;
  /** Inline alternatives to the file references. */
  publicKeyJwk?: PublicKeyJwk;
  privateKeyJwk?: PrivateKeyJwk;
  testOnly?: boolean;
  warning?: string;
}

export interface ConformanceExpect {
  ok?: boolean;
  /** Expected SET of distinct error codes (order and duplicates are ignored). */
  errorCodes?: string[];
  /** Expected digest: receiptDigest(body) for receipts, approvalDigest(payload) for approvals, canonical body digest for issued receipts. */
  digest?: string;
  /** Bundle cases: expected overall trust flag and reason. */
  trusted?: boolean;
  trustReason?: string;
  /** Chain cases: expected fully-verified count and first error placement. */
  checked?: number;
  firstErrorIndex?: number;
  firstErrorSeq?: number;
}

export interface ConformanceCase {
  id: string;
  kind: ConformanceCaseKind;
  description?: string;
  /** Conformance levels this case belongs to (see GOVERNANCE.md). Defaults to none. */
  levels?: string[];
  /**
   * Input: inline data for canonical cases and inline issue inputs; a relative
   * fixture path for receipt / approval / bundle cases; an array of relative
   * fixture paths for chain cases.
   */
  input: unknown;
  /** Kind-specific options; see vectors/receipt-v1/README.md. */
  options?: Record<string, unknown>;
  expect?: ConformanceExpect;
}

export interface ConformanceManifest {
  suite: string;
  suiteVersion: string;
  formatVersion: number;
  description?: string;
  keys?: ConformanceKeyEntry[];
  cases: ConformanceCase[];
  [member: string]: unknown;
}

/** Parsed vectors: the manifest plus every fixture file keyed by posix-style relative path. */
export interface ConformanceVectors {
  manifest: ConformanceManifest;
  files: Record<string, unknown>;
}

/** The operations a conformance runner needs. Supply your own to run the suite against another implementation. */
export interface ConformanceImplementation {
  canonicalJson(value: unknown): string;
  fingerprint(value: unknown): string;
  verifyReceipt(receipt: unknown, options: VerifyReceiptOptions): Promise<{
    ok: boolean; digest?: string; errors: Array<{ code: string }>;
  }>;
  verifyApproval(attestation: unknown, options: VerifyApprovalOptions): Promise<{
    ok: boolean; digest?: string; errors: Array<{ code: string }>;
  }>;
  verifyReceiptChain(receipts: unknown, options: VerifyReceiptChainOptions): Promise<{
    ok: boolean; checked: number; errors: Array<{ code: string; index?: number; seq?: number }>;
  }>;
  verifyReceiptBundle(bundle: unknown, options: VerifyReceiptBundleOptions): Promise<{
    ok: boolean; trusted: boolean; trust: { reason: string };
    errors: Array<{ code: string }>;
    receipts: Array<{ ok: boolean; trusted?: boolean; errors: Array<{ code: string }> }>;
  }>;
  issueReceipt?(input: IssueReceiptInput): Promise<Receipt>;
  issueApprovalAttestation?(input: IssueApprovalInput): Promise<ApprovalAttestation>;
}

/** The reference implementation, wired to the suite runner. */
export const referenceConformanceImplementation: ConformanceImplementation = {
  canonicalJson,
  fingerprint,
  verifyReceipt,
  verifyApproval,
  verifyReceiptChain,
  verifyReceiptBundle,
  issueReceipt,
  issueApprovalAttestation,
};

export interface ConformanceCaseReport {
  id: string;
  kind: string;
  levels: string[];
  passed: boolean;
  problems: string[];
}

export interface ConformanceLevelReport {
  total: number;
  passed: number;
  failed: number;
  ok: boolean;
}

export interface ConformanceReport {
  suite: string;
  suiteVersion: string;
  formatVersion: number;
  /** True iff every case passed. */
  ok: boolean;
  total: number;
  passed: number;
  failed: number;
  byKind: Record<string, { total: number; passed: number; failed: number }>;
  /** Per-level summary; levels are cumulative (Ln covers cases tagged L1..Ln). */
  levels: Partial<Record<ConformanceLevel, ConformanceLevelReport>>;
  cases: ConformanceCaseReport[];
}

export interface RunConformanceOptions {
  /** Replace any subset of the reference operations, e.g. with another implementation. */
  implementation?: Partial<ConformanceImplementation>;
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const hasOwn = (v: object, key: string): boolean => Object.prototype.hasOwnProperty.call(v, key);

function distinctSorted(codes: Iterable<string>): string[] {
  return [...new Set(codes)].sort();
}

function sameSet(actual: Iterable<string>, expected: string[]): boolean {
  const a = distinctSorted(actual);
  const b = distinctSorted(expected);
  return a.length === b.length && a.every((code, index) => code === b[index]);
}

function suiteError(message: string): Error {
  return new Error(`conformance suite: ${message}`);
}

/** Resolve a manifest-level key entry to its public JWK. Throws on a suite defect. */
function publicKeyFor(manifest: ConformanceManifest, files: Record<string, unknown>, name: string): PublicKeyJwk {
  const entry = (manifest.keys ?? []).find((key) => key.name === name);
  if (!entry) throw suiteError(`unknown key name "${name}"`);
  if (entry.publicKeyJwk !== undefined) return entry.publicKeyJwk;
  if (entry.publicKey !== undefined) {
    const file = files[entry.publicKey];
    if (!isRecord(file) || !isRecord(file.publicKeyJwk)) {
      throw suiteError(`key file "${entry.publicKey}" for "${name}" has no publicKeyJwk object`);
    }
    return file.publicKeyJwk as unknown as PublicKeyJwk;
  }
  throw suiteError(`key "${name}" has no public key (publicKeyJwk or publicKey file)`);
}

function privateKeyFor(manifest: ConformanceManifest, files: Record<string, unknown>, name: string): PrivateKeyJwk {
  const entry = (manifest.keys ?? []).find((key) => key.name === name);
  if (!entry) throw suiteError(`unknown key name "${name}"`);
  if (entry.privateKeyJwk !== undefined) return entry.privateKeyJwk;
  if (entry.privateKey !== undefined) {
    const file = files[entry.privateKey];
    if (!isRecord(file) || !isRecord(file.privateKeyJwk)) {
      throw suiteError(`key file "${entry.privateKey}" for "${name}" has no privateKeyJwk object`);
    }
    return file.privateKeyJwk as unknown as PrivateKeyJwk;
  }
  throw suiteError(`key "${name}" has no private key (privateKeyJwk or privateKey file); needed only by issue-* cases`);
}

/** Resolve an option that may be a raw JWK (`<raw>Jwk`) or a key name (`<name>Key`). */
function resolveJwkOption(
  manifest: ConformanceManifest,
  files: Record<string, unknown>,
  options: Record<string, unknown>,
  nameField: string,
  rawField: string,
): PublicKeyJwk | undefined {
  if (hasOwn(options, rawField)) return options[rawField] as PublicKeyJwk;
  const ref = options[nameField];
  if (ref === undefined || ref === null) return undefined;
  if (typeof ref !== 'string') throw suiteError(`option ${nameField} must be a key name, null or omitted`);
  return publicKeyFor(manifest, files, ref);
}

function resolveFile(files: Record<string, unknown>, ref: unknown, label: string): unknown {
  if (typeof ref !== 'string') throw suiteError(`${label} must be a fixture path string`);
  if (!hasOwn(files, ref)) throw suiteError(`missing fixture file "${ref}"`);
  return files[ref];
}

function receiptOptions(
  manifest: ConformanceManifest,
  files: Record<string, unknown>,
  options: Record<string, unknown>,
): VerifyReceiptOptions {
  const issuer = resolveJwkOption(manifest, files, options, 'issuerKey', 'issuerPublicKeyJwk');
  const approver = resolveJwkOption(manifest, files, options, 'approverKey', 'approverPublicKeyJwk');
  const out: VerifyReceiptOptions = { issuerPublicKeyJwk: issuer as PublicKeyJwk };
  if (approver !== undefined) out.approverPublicKeyJwk = approver;
  if (options.now !== undefined) out.now = options.now as VerifyReceiptOptions['now'];
  if (options.requireApproval !== undefined) out.requireApproval = options.requireApproval as boolean;
  if (options.expectedIssuerKeyId !== undefined) out.expectedIssuerKeyId = options.expectedIssuerKeyId as string;
  if (options.expectedApproverKeyId !== undefined) out.expectedApproverKeyId = options.expectedApproverKeyId as string;
  if (hasOwn(options, 'expectedParams')) out.expectedParams = options.expectedParams;
  return out;
}

function approvalOptions(
  manifest: ConformanceManifest,
  files: Record<string, unknown>,
  options: Record<string, unknown>,
): VerifyApprovalOptions {
  const approver = resolveJwkOption(manifest, files, options, 'approverKey', 'approverPublicKeyJwk');
  const out: VerifyApprovalOptions = {};
  if (approver !== undefined) out.approverPublicKeyJwk = approver;
  if (options.now !== undefined) out.now = options.now as VerifyApprovalOptions['now'];
  if (options.expectedApproverKeyId !== undefined) out.expectedApproverKeyId = options.expectedApproverKeyId as string;
  return out;
}

function bundleOptions(
  manifest: ConformanceManifest,
  files: Record<string, unknown>,
  options: Record<string, unknown>,
): VerifyReceiptBundleOptions {
  const readPins = (field: string): Array<PublicKeyJwk | string> | undefined => {
    if (options[field] === undefined) return undefined;
    const raw = options[field];
    if (!Array.isArray(raw)) throw suiteError(`option ${field} must be an array`);
    return raw.map((entry) => {
      if (typeof entry === 'string' && entry.startsWith('@')) return publicKeyFor(manifest, files, entry.slice(1));
      return entry as PublicKeyJwk | string;
    });
  };
  const out: VerifyReceiptBundleOptions = {};
  const issuers = readPins('trustedIssuerKeys');
  const approvers = readPins('trustedApproverKeys');
  if (issuers !== undefined) out.trustedIssuerKeys = issuers;
  if (approvers !== undefined) out.trustedApproverKeys = approvers;
  if (options.now !== undefined) out.now = options.now as VerifyReceiptBundleOptions['now'];
  if (options.requireApproval !== undefined) out.requireApproval = options.requireApproval as boolean;
  if (options.expectedIssuerKeyId !== undefined) out.expectedIssuerKeyId = options.expectedIssuerKeyId as string;
  if (options.expectedApproverKeyId !== undefined) out.expectedApproverKeyId = options.expectedApproverKeyId as string;
  if (options.chainStart !== undefined) out.chainStart = options.chainStart as number;
  if (hasOwn(options, 'chainPrevDigest')) out.chainPrevDigest = options.chainPrevDigest as string | null;
  return out;
}

async function runCase(
  manifest: ConformanceManifest,
  files: Record<string, unknown>,
  testCase: ConformanceCase,
  impl: ConformanceImplementation,
): Promise<string[]> {
  const problems: string[] = [];
  const expect = (testCase.expect ?? {}) as ConformanceExpect;
  const options = (testCase.options ?? {}) as Record<string, unknown>;
  if (!isRecord(testCase)) return ['suite defect: case must be an object'];
  if (typeof testCase.id !== 'string' || testCase.id.length === 0) return ['suite defect: case id must be a non-empty string'];

  if (testCase.kind === 'canonical') {
    if (!isRecord(testCase.input)) return ['suite defect: canonical input must be an object {value|valueFile, canonicalJson, sha256Hex}'];
    // Canonical cases are positive vectors: the expect block is uniform metadata, not a comparison.
    if (expect.ok !== undefined && expect.ok !== true) return ['suite defect: canonical cases must declare expect.ok true'];
    if (Array.isArray(expect.errorCodes) && expect.errorCodes.length > 0) return ['suite defect: canonical cases must not declare error codes'];
    const input = testCase.input;
    let value: unknown;
    if (hasOwn(input, 'valueFile')) value = resolveFile(files, input.valueFile, 'canonical valueFile');
    else if (hasOwn(input, 'value')) value = input.value;
    else return ['suite defect: canonical input has neither value nor valueFile'];
    if (typeof input.canonicalJson !== 'string') return ['suite defect: canonical input.canonicalJson must be a string'];
    if (typeof input.sha256Hex !== 'string') return ['suite defect: canonical input.sha256Hex must be a string'];
    const actualCanonical = impl.canonicalJson(value);
    if (actualCanonical !== input.canonicalJson) {
      problems.push(`canonicalJson mismatch: expected ${JSON.stringify(input.canonicalJson)}, got ${JSON.stringify(actualCanonical)}`);
    }
    const actualHash = impl.fingerprint(value);
    if (actualHash !== input.sha256Hex) problems.push(`fingerprint mismatch: expected ${input.sha256Hex}, got ${actualHash}`);
    return problems;
  }

  if (typeof expect.ok !== 'boolean') return ['suite defect: expect.ok must be a boolean'];
  if (expect.ok === false && (!Array.isArray(expect.errorCodes) || expect.errorCodes.length === 0)) {
    return ['suite defect: a failing case must list at least one expected errorCode'];
  }
  const expectedCodes = Array.isArray(expect.errorCodes) ? expect.errorCodes : [];
  if (expect.ok === true && expectedCodes.length > 0) {
    problems.push(`suite defect: expect.ok is true but expect.errorCodes is non-empty (${JSON.stringify(expectedCodes)})`);
  }
  const compareCommon = (actualOk: boolean, actualCodes: Iterable<string>): void => {
    if (actualOk !== expect.ok) problems.push(`ok mismatch: expected ${String(expect.ok)}, got ${String(actualOk)}`);
    if (!sameSet(actualCodes, expectedCodes)) {
      const got = distinctSorted(actualCodes);
      problems.push(`error code set mismatch: expected ${JSON.stringify(distinctSorted(expectedCodes))}, got ${JSON.stringify(got)}`);
    }
  };

  switch (testCase.kind) {
    case 'receipt': {
      const receiptValue = resolveFile(files, testCase.input, 'receipt input');
      const result = await impl.verifyReceipt(receiptValue, receiptOptions(manifest, files, options));
      compareCommon(result.ok, result.errors.map((issue) => issue.code));
      if (expect.digest !== undefined && result.digest !== expect.digest) {
        problems.push(`digest mismatch: expected ${expect.digest}, got ${String(result.digest)}`);
      }
      break;
    }
    case 'approval': {
      const approvalValue = resolveFile(files, testCase.input, 'approval input');
      const result = await impl.verifyApproval(approvalValue, approvalOptions(manifest, files, options));
      compareCommon(result.ok, result.errors.map((issue) => issue.code));
      if (expect.digest !== undefined && result.digest !== expect.digest) {
        problems.push(`digest mismatch: expected ${expect.digest}, got ${String(result.digest)}`);
      }
      break;
    }
    case 'chain': {
      if (!Array.isArray(testCase.input)) return ['suite defect: chain input must be an array of fixture paths'];
      const receipts = testCase.input.map((ref, index) => resolveFile(files, ref, `chain input[${index}]`));
      const issuer = resolveJwkOption(manifest, files, options, 'issuerKey', 'issuerPublicKeyJwk');
      const approver = resolveJwkOption(manifest, files, options, 'approverKey', 'approverPublicKeyJwk');
      const chainOptions: VerifyReceiptChainOptions = { issuerPublicKeyJwk: issuer as PublicKeyJwk };
      if (approver !== undefined) chainOptions.approverPublicKeyJwk = approver;
      if (options.now !== undefined) chainOptions.now = options.now as VerifyReceiptChainOptions['now'];
      if (options.requireApproval !== undefined) chainOptions.requireApproval = options.requireApproval as boolean;
      if (options.expectedIssuerKeyId !== undefined) chainOptions.expectedIssuerKeyId = options.expectedIssuerKeyId as string;
      if (options.expectedApproverKeyId !== undefined) chainOptions.expectedApproverKeyId = options.expectedApproverKeyId as string;
      if (options.start !== undefined) chainOptions.start = options.start as number;
      if (hasOwn(options, 'prevDigest')) chainOptions.prevDigest = options.prevDigest as string | null;
      const result = await impl.verifyReceiptChain(receipts, chainOptions);
      compareCommon(result.ok, result.errors.map((issue) => issue.code));
      if (expect.checked !== undefined && result.checked !== expect.checked) {
        problems.push(`checked mismatch: expected ${expect.checked}, got ${result.checked}`);
      }
      const first = result.errors[0];
      if (expect.firstErrorIndex !== undefined && first?.index !== expect.firstErrorIndex) {
        problems.push(`first error index mismatch: expected ${expect.firstErrorIndex}, got ${String(first?.index)}`);
      }
      if (expect.firstErrorSeq !== undefined && first?.seq !== expect.firstErrorSeq) {
        problems.push(`first error seq mismatch: expected ${expect.firstErrorSeq}, got ${String(first?.seq)}`);
      }
      break;
    }
    case 'bundle': {
      const bundleValue = resolveFile(files, testCase.input, 'bundle input');
      const result = await impl.verifyReceiptBundle(bundleValue, bundleOptions(manifest, files, options));
      const codes = [
        ...result.errors.map((issue) => issue.code),
        ...result.receipts.flatMap((entry) => entry.errors.map((issue) => issue.code)),
      ];
      compareCommon(result.ok, codes);
      if (expect.trusted !== undefined && result.trusted !== expect.trusted) {
        problems.push(`trusted mismatch: expected ${expect.trusted}, got ${result.trusted}`);
      }
      if (expect.trustReason !== undefined && result.trust?.reason !== expect.trustReason) {
        problems.push(`trust.reason mismatch: expected ${expect.trustReason}, got ${String(result.trust?.reason)}`);
      }
      break;
    }
    case 'issue-receipt': {
      if (typeof impl.issueReceipt !== 'function') return ['implementation does not provide issueReceipt'];
      if (!isRecord(testCase.input)) return ['suite defect: issue-receipt input must be an object'];
      const input: Record<string, unknown> = { ...testCase.input };
      const issuerKeyName = options.issuerKey;
      if (typeof issuerKeyName !== 'string') return ['suite defect: issue-receipt options.issuerKey must name a manifest key'];
      if (hasOwn(input, 'approval') && typeof input.approval === 'string') {
        input.approval = resolveFile(files, input.approval, 'issue-receipt approval');
      }
      const issuerEntry = (manifest.keys ?? []).find((key) => key.name === issuerKeyName);
      const issuerKeyId = issuerEntry?.keyId ?? issuerKeyName;
      let issued: Receipt;
      try {
        issued = await impl.issueReceipt({
          ...(input as unknown as IssueReceiptInput),
          privateKeyJwk: privateKeyFor(manifest, files, issuerKeyName),
          issuerKeyId,
        });
      } catch (error) {
        problems.push(`issueReceipt threw: ${error instanceof Error ? error.message : String(error)}`);
        break;
      }
      const bodyDigest = isRecord(issued) && isRecord(issued.body) ? impl.fingerprint(issued.body) : undefined;
      if (expect.digest !== undefined && bodyDigest !== expect.digest) {
        problems.push(`issued body digest mismatch: expected ${expect.digest}, got ${String(bodyDigest)}`);
      }
      const verifyOptions = receiptOptions(manifest, files, { issuerKey: issuerKeyName, ...options });
      const result = await impl.verifyReceipt(issued, verifyOptions);
      compareCommon(result.ok, result.errors.map((issue) => issue.code));
      break;
    }
    case 'issue-approval': {
      if (typeof impl.issueApprovalAttestation !== 'function') return ['implementation does not provide issueApprovalAttestation'];
      if (!isRecord(testCase.input)) return ['suite defect: issue-approval input must be an object'];
      const approverKeyName = options.approverKey;
      if (typeof approverKeyName !== 'string') return ['suite defect: issue-approval options.approverKey must name a manifest key'];
      const approverEntry = (manifest.keys ?? []).find((key) => key.name === approverKeyName);
      const approverKeyId = approverEntry?.keyId ?? approverKeyName;
      let issued: ApprovalAttestation;
      try {
        issued = await impl.issueApprovalAttestation({
          ...(testCase.input as unknown as IssueApprovalInput),
          privateKeyJwk: privateKeyFor(manifest, files, approverKeyName),
          approverKeyId,
        });
      } catch (error) {
        problems.push(`issueApprovalAttestation threw: ${error instanceof Error ? error.message : String(error)}`);
        break;
      }
      const payloadDigest = isRecord(issued) && isRecord(issued.payload) ? impl.fingerprint(issued.payload) : undefined;
      if (expect.digest !== undefined && payloadDigest !== expect.digest) {
        problems.push(`issued approval payload digest mismatch: expected ${expect.digest}, got ${String(payloadDigest)}`);
      }
      const result = await impl.verifyApproval(issued, approvalOptions(manifest, files, { approverKey: approverKeyName, ...options }));
      compareCommon(result.ok, result.errors.map((issue) => issue.code));
      break;
    }
    default:
      return [`suite defect: unknown case kind ${JSON.stringify((testCase as { kind?: unknown }).kind)}`];
  }
  return problems;
}

function validateManifest(manifest: unknown): asserts manifest is ConformanceManifest {
  if (!isRecord(manifest)) throw suiteError('manifest must be an object');
  if (typeof manifest.suite !== 'string' || manifest.suite.length === 0) throw suiteError('manifest.suite must be a non-empty string');
  if (typeof manifest.suiteVersion !== 'string' || manifest.suiteVersion.length === 0) throw suiteError('manifest.suiteVersion must be a non-empty string');
  if (manifest.formatVersion !== 1) throw suiteError(`unsupported manifest.formatVersion ${String(manifest.formatVersion)}; this runner implements format version 1`);
  if (!Array.isArray(manifest.cases)) throw suiteError('manifest.cases must be an array');
  if (manifest.keys !== undefined && !Array.isArray(manifest.keys)) throw suiteError('manifest.keys must be an array when present');
  const seen = new Set<string>();
  for (const [index, entry] of manifest.cases.entries()) {
    if (!isRecord(entry)) throw suiteError(`cases[${index}] must be an object`);
    if (typeof entry.id !== 'string' || entry.id.length === 0) throw suiteError(`cases[${index}].id must be a non-empty string`);
    if (seen.has(entry.id)) throw suiteError(`duplicate case id "${entry.id}"`);
    seen.add(entry.id);
    if (entry.levels !== undefined && (!Array.isArray(entry.levels) || entry.levels.some((level) => typeof level !== 'string'))) {
      throw suiteError(`cases[${index}].levels must be an array of strings when present`);
    }
  }
}

/**
 * Run the committed (or any compatible) vector suite against an implementation
 * and report per-case results. Throws only for a malformed suite (bad manifest,
 * duplicate case ids, missing fixture referenced by a case's options) — a case
 * mismatch or a throwing implementation is reported as a failed case instead.
 * Never performs I/O.
 */
export async function runConformanceVectors(
  vectors: ConformanceVectors,
  options: RunConformanceOptions = {},
): Promise<ConformanceReport> {
  if (!isRecord(vectors)) throw suiteError('vectors must be an object {manifest, files}');
  validateManifest(vectors.manifest);
  const manifest = vectors.manifest;
  if (!isRecord(vectors.files)) throw suiteError('vectors.files must be an object mapping relative paths to parsed JSON');
  const files = vectors.files;
  const impl: ConformanceImplementation = { ...referenceConformanceImplementation, ...(options.implementation ?? {}) };

  const cases: ConformanceCaseReport[] = [];
  for (const testCase of manifest.cases) {
    let problems: string[];
    try {
      problems = await runCase(manifest, files, testCase, impl);
    } catch (error) {
      problems = [`suite/runner error: ${error instanceof Error ? error.message : String(error)}`];
    }
    cases.push({
      id: testCase.id,
      kind: testCase.kind,
      levels: Array.isArray(testCase.levels) ? testCase.levels : [],
      passed: problems.length === 0,
      problems,
    });
  }

  const byKind: Record<string, { total: number; passed: number; failed: number }> = {};
  for (const entry of cases) {
    const bucket = (byKind[entry.kind] ??= { total: 0, passed: 0, failed: 0 });
    bucket.total += 1;
    if (entry.passed) bucket.passed += 1;
    else bucket.failed += 1;
  }
  // Levels are cumulative: Ln covers every case tagged with any level L1..Ln.
  const levels: Partial<Record<ConformanceLevel, ConformanceLevelReport>> = {};
  for (let index = 0; index < CONFORMANCE_LEVELS.length; index += 1) {
    const level = CONFORMANCE_LEVELS[index] as ConformanceLevel;
    const included = new Set(CONFORMANCE_LEVELS.slice(0, index + 1));
    const tagged = cases.filter((entry) => entry.levels.some((tag) => included.has(tag as ConformanceLevel)));
    if (tagged.length === 0) continue;
    const passed = tagged.filter((entry) => entry.passed).length;
    levels[level] = { total: tagged.length, passed, failed: tagged.length - passed, ok: passed === tagged.length };
  }
  const passed = cases.filter((entry) => entry.passed).length;
  return {
    suite: manifest.suite,
    suiteVersion: manifest.suiteVersion,
    formatVersion: manifest.formatVersion,
    ok: passed === cases.length,
    total: cases.length,
    passed,
    failed: cases.length - passed,
    byKind,
    levels,
    cases,
  };
}
