/**
 * Guard audit-chain verification for Evidence Packs.
 *
 * This is a dependency-free, browser-safe port of omni-guard's audit hashing and
 * chain verifier (`guardEventHash` / `verifyGuardAudit` in omni-guard
 * `src/audit.ts`, omni-guard 0.2.0). It exists so an Evidence Pack can be checked
 * offline against the audit chain the host produced, without depending on
 * omni-guard at runtime.
 *
 * Hash rule (must stay byte-identical to omni-guard):
 *   hash = sha256Hex(canonicalJson(P))
 * where P contains exactly these keys, with absent optional strings contributing
 * `''`: seq, prevHash, ts, type, actor, agent, action, service, resource,
 * riskLevel, verdict, result, paramsMasked, reasonKeys, requestId, errorCode,
 * approvalId, approver, fingerprint, note. `evidenceId` is appended ONLY when
 * `event.evidenceId !== undefined` (omni-guard 0.2.0 hash-compatibility rule);
 * events without it hash exactly as they did in omni-guard 0.1.0.
 *
 * `id` and `hash` are not part of the hashed object, and unknown extra members
 * are ignored by default, exactly as in omni-guard 0.2.0. The chain is
 * tamper-EVIDENT, not tamper-proof: it is unsigned and a host that can rewrite
 * every event can recompute a fresh consistent chain. Evidence Packs make that
 * harder to hide by binding the chain root into an issuer-signed receipt, but a
 * dishonest issuer or guard can still lie at issuance. See `src/evidence-chain.ts`.
 *
 * Optional hardening (used by Evidence Pack v2 only; off by default so the v1
 * Evidence Pack path keeps its documented 0.5.0 behaviour):
 *   - `strictIds: true` requires each event's unhashed display id to equal
 *     `"evt-" + String(seq).padStart(6, '0')` (omni-guard 0.3.0's `id-mismatch`
 *     check). Failing events report reason/code `id-mismatch`.
 *   - `strictMembers: true` rejects any event member outside the known event
 *     member set listed in `GUARD_AUDIT_EVENT_KEYS` (error code/reason
 *     `invalid-event`). omni-guard 0.3.0 itself still ignores unknown members;
 *     this is an omni-receipt Evidence Pack v2 rule.
 * Neither option changes the hashing rule: `id` and `hash` stay outside the
 * hash, and `evidenceId` is still appended only when present.
 *
 * Chain validation semantics match omni-guard's `verifyGuardAudit`: the chain
 * must start at seq 1 with the 64-zero genesis previous hash, seq must increment
 * by one, each prevHash must equal the previous event's hash, and each event's
 * recomputed hash must equal its stored `hash`. An empty chain is a valid empty
 * chain with the genesis root (Evidence Packs additionally require an executed
 * event, which an empty chain cannot contain). `expectedRoot` is an additive
 * option that compares the verified root with a caller-supplied root.
 *
 * Stricter than omni-guard: hashing uses this package's canonicalJson, which
 * rejects non-JSON values (undefined members, NaN/Infinity, non-plain objects)
 * instead of coercing them, so such events fail hash verification closed.
 * omni-guard's own canonicalizer would also reject them in practice (their
 * stored hash could not match), so no well-formed chain verifies differently.
 */
import { canonicalJson, isSha256Hex, sha256Hex } from './hash.ts';

/** Previous-hash value of the first event in a guard audit chain (64 zeros). */
export const GUARD_GENESIS_HASH = '0'.repeat(64);

/**
 * Shape of one guard audit event as far as this package inspects it. Events are
 * untrusted input: every member is optional at the type level so callers can pass
 * parsed JSON without casting; {@link guardEventHash} fails closed when a hashed
 * member is missing or not JSON data.
 */
export interface GuardAuditEvent {
  id?: string;
  seq?: number;
  prevHash?: string;
  hash?: string;
  ts?: number;
  type?: string;
  actor?: string;
  agent?: string;
  action?: string;
  service?: string;
  resource?: string;
  riskLevel?: string;
  verdict?: string;
  result?: string;
  paramsMasked?: unknown;
  reasonKeys?: unknown;
  requestId?: string;
  errorCode?: string;
  approvalId?: string;
  approver?: string;
  fingerprint?: string;
  note?: string;
  /** Optional evidence identity bound by omni-guard 0.2.0+; hashed only when present. */
  evidenceId?: string;
  [member: string]: unknown;
}

export interface GuardAuditChainOptions {
  /**
   * If supplied, the verified root (last event hash, or the genesis hash for an
   * empty chain) must equal this 64-hex value. A malformed value fails closed.
   */
  expectedRoot?: string;
  /**
   * Evidence Pack v2 hardening (default false): require each event's unhashed
   * `id` to equal `"evt-" + String(seq).padStart(6, '0')`. Failure reason/code:
   * `id-mismatch`. Default false keeps the v1 Evidence Pack path (documented as
   * not integrity-checking the unhashed display id) unchanged.
   */
  strictIds?: boolean;
  /**
   * Evidence Pack v2 hardening (default false): reject event members outside
   * `GUARD_AUDIT_EVENT_KEYS`. Failure code/reason: `invalid-event`.
   */
  strictMembers?: boolean;
}

/**
 * Known guard audit event members (all that omni-guard writes and hashes, plus the
 * optional strings). Evidence Pack v2 strict member validation allows exactly
 * these; omni-guard 0.3.0 itself ignores unknown members.
 */
export const GUARD_AUDIT_EVENT_KEYS = [
  'id', 'seq', 'prevHash', 'hash', 'ts', 'type', 'actor', 'agent', 'action', 'service', 'resource', 'riskLevel',
  'verdict', 'result', 'paramsMasked', 'reasonKeys', 'requestId', 'errorCode', 'approvalId', 'approver', 'fingerprint',
  'note', 'evidenceId',
] as const;

/** Closed error vocabulary for guard audit verification. */
export const GUARD_AUDIT_ERROR_CODES = [
  'invalid-options',
  'invalid-chain',
  'invalid-event',
  'sequence-gap',
  'id-mismatch',
  'prev-mismatch',
  'hash-mismatch',
  'root-mismatch',
] as const;
export type GuardAuditErrorCode = (typeof GUARD_AUDIT_ERROR_CODES)[number];

/** Short machine-readable failure reason, aligned with omni-guard's AuditVerdict. */
export type GuardAuditFailureReason =
  | 'sequence-gap'
  | 'id-mismatch'
  | 'prev-mismatch'
  | 'hash-mismatch'
  | 'root-mismatch'
  | 'invalid-event'
  | 'invalid-chain'
  | 'invalid-options';

export interface GuardAuditChainIssue {
  code: GuardAuditErrorCode;
  message: string;
  /** Index of the offending event, when applicable. */
  index?: number;
  /** Expected 1-based sequence number at the failure, when applicable. */
  seq?: number;
}

export interface VerifyGuardAuditChainResult {
  ok: boolean;
  /** Number of events verified before the first failure (all of them on success). */
  checked: number;
  /**
   * Verified chain root: the last event's hash, or the genesis hash for an empty
   * chain. Empty string when no root could be verified.
   */
  root: string;
  /** Expected sequence number at the failure, when applicable. */
  brokenAtSeq?: number;
  reason?: GuardAuditFailureReason;
  errors: GuardAuditChainIssue[];
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * Recompute the hash of one guard audit event. The returned value is exactly
 * what omni-guard's `guardEventHash` returns for the same event.
 *
 * Throws TypeError when the event is not an object or a hashed member is not
 * unambiguous JSON data (see module comment); callers verifying untrusted input
 * catch this and treat it as a hash mismatch.
 */
export function guardEventHash(event: unknown): string {
  if (!isRecord(event)) throw new TypeError('guardEventHash: event must be an object');
  const payload: Record<string, unknown> = {
    seq: event.seq,
    prevHash: event.prevHash,
    ts: event.ts,
    type: event.type,
    actor: event.actor,
    agent: event.agent,
    action: event.action,
    service: event.service,
    resource: event.resource,
    riskLevel: event.riskLevel,
    verdict: event.verdict,
    result: event.result,
    paramsMasked: event.paramsMasked,
    reasonKeys: event.reasonKeys,
    requestId: event.requestId ?? '',
    errorCode: event.errorCode ?? '',
    approvalId: event.approvalId ?? '',
    approver: event.approver ?? '',
    fingerprint: event.fingerprint ?? '',
    note: event.note ?? '',
  };
  // Hash-compatibility rule: the key exists only when the event carries a value.
  // `undefined` (absent or explicitly undefined) leaves it out; any other value,
  // including null, is hashed as-is.
  if (event.evidenceId !== undefined) payload.evidenceId = event.evidenceId;
  return sha256Hex(canonicalJson(payload));
}

function describe(value: unknown): string {
  if (typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number' || typeof value === 'boolean' || value === null) return String(value);
  return typeof value;
}

function verifyInner(events: unknown, options: unknown): VerifyGuardAuditChainResult {
  const error = (code: GuardAuditErrorCode, message: string): VerifyGuardAuditChainResult => ({
    ok: false,
    checked: 0,
    root: '',
    reason: code === 'invalid-event' ? 'hash-mismatch' : code,
    errors: [{ code, message }],
  });

  // Options: undefined/null mean "no options"; anything else must be an object.
  let expectedRoot: string | undefined;
  let strictIds = false;
  let strictMembers = false;
  if (options !== undefined && options !== null) {
    if (!isRecord(options)) return error('invalid-options', 'options must be an object when provided');
    for (const key of Object.keys(options)) {
      if (key !== 'expectedRoot' && key !== 'strictIds' && key !== 'strictMembers') return error('invalid-options', `unknown option "${key}"`);
    }
    if (options.expectedRoot !== undefined) {
      if (!isSha256Hex(options.expectedRoot)) return error('invalid-options', 'expectedRoot must be 64 lowercase hex characters');
      expectedRoot = options.expectedRoot;
    }
    if (options.strictIds !== undefined) {
      if (typeof options.strictIds !== 'boolean') return error('invalid-options', 'strictIds must be a boolean when provided');
      strictIds = options.strictIds;
    }
    if (options.strictMembers !== undefined) {
      if (typeof options.strictMembers !== 'boolean') return error('invalid-options', 'strictMembers must be a boolean when provided');
      strictMembers = options.strictMembers;
    }
  }

  if (!Array.isArray(events)) return error('invalid-chain', 'guard audit must be an array');

  if (events.length === 0) {
    if (expectedRoot !== undefined && expectedRoot !== GUARD_GENESIS_HASH) {
      return {
        ok: false,
        checked: 0,
        root: GUARD_GENESIS_HASH,
        reason: 'root-mismatch',
        errors: [{ code: 'root-mismatch', message: 'empty guard audit has the genesis root, which does not equal expectedRoot' }],
      };
    }
    return { ok: true, checked: 0, root: GUARD_GENESIS_HASH, errors: [] };
  }

  let expectedPrev = GUARD_GENESIS_HASH;
  let expectedSeq = 1;
  let lastHash: string | undefined;
  for (let index = 0; index < events.length; index += 1) {
    const event: unknown = events[index];
    const checked = expectedSeq - 1;
    const failure = (
      code: GuardAuditErrorCode,
      reason: GuardAuditFailureReason,
      message: string,
    ): VerifyGuardAuditChainResult => ({
      ok: false,
      checked,
      root: '',
      brokenAtSeq: expectedSeq,
      reason,
      errors: [{ code, message, index, seq: expectedSeq }],
    });

    if (!isRecord(event)) return failure('invalid-event', 'hash-mismatch', `guard audit event at index ${index} is not an object`);

    if (event.seq !== expectedSeq) {
      return failure('sequence-gap', 'sequence-gap', `expected guard audit seq ${expectedSeq}, found ${describe(event.seq)}`);
    }
    if (strictIds) {
      const expectedId = `evt-${String(expectedSeq).padStart(6, '0')}`;
      if (event.id !== expectedId) {
        return failure('id-mismatch', 'id-mismatch', `event seq ${expectedSeq} id must be ${describe(expectedId)}, found ${describe(event.id)}`);
      }
    }
    if (strictMembers) {
      for (const key of Object.keys(event)) {
        if (!(GUARD_AUDIT_EVENT_KEYS as readonly string[]).includes(key)) {
          return failure('invalid-event', 'invalid-event', `event seq ${expectedSeq} has unknown member "${key}"`);
        }
      }
    }
    if (event.prevHash !== expectedPrev) {
      return failure('prev-mismatch', 'prev-mismatch', `event seq ${expectedSeq} prevHash does not equal the previous event hash (or the genesis hash)`);
    }
    let recomputed: string;
    try {
      recomputed = guardEventHash(event);
    } catch {
      return failure('hash-mismatch', 'hash-mismatch', `event seq ${expectedSeq} contains a member that is not canonical JSON data and cannot be hashed`);
    }
    if (recomputed !== event.hash) {
      return failure('hash-mismatch', 'hash-mismatch', `event seq ${expectedSeq} hash does not match the recomputed hash of its hashed fields`);
    }
    expectedPrev = recomputed;
    lastHash = recomputed;
    expectedSeq += 1;
  }

  const root = lastHash as string;
  if (expectedRoot !== undefined && expectedRoot !== root) {
    return {
      ok: false,
      checked: events.length,
      root,
      reason: 'root-mismatch',
      errors: [{ code: 'root-mismatch', message: 'verified guard audit root does not equal expectedRoot', seq: events.length }],
    };
  }
  return { ok: true, checked: events.length, root, errors: [] };
}

/**
 * Verify a guard audit chain: seq from 1, genesis previous hash, hash chaining
 * and per-event recomputed hashes. Never throws; malformed input fails closed.
 * An empty chain verifies with `checked: 0` and the genesis root; callers that
 * need an executed event (Evidence Packs) must check for one separately.
 */
export function verifyGuardAuditChain(events: unknown, options?: GuardAuditChainOptions): VerifyGuardAuditChainResult {
  try {
    return verifyInner(events, options);
  } catch {
    return {
      ok: false,
      checked: 0,
      root: '',
      reason: 'hash-mismatch',
      errors: [{ code: 'hash-mismatch', message: 'guard audit chain could not be read' }],
    };
  }
}
