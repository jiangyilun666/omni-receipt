/**
 * Replay and freshness helpers — VERIFIER POLICY, not properties of a signature.
 *
 * A receipt is a bearer artefact: anyone holding it can present it again. The
 * receipt format's approval window and execution-time checks live inside the
 * signed data, but nothing in the signature stops a verifier from accepting the
 * same valid receipt twice, or an old receipt years later. Those decisions use
 * state (what this verifier has already accepted) and a clock (what "now" is),
 * both of which are outside the receipt and under the verifier's control.
 *
 * This module offers small, dependency-free building blocks:
 *
 * - `createReplayGuard(options)`: tracks consumed receipt ids and approval ids in
 *   an in-memory store by default, or in a host-supplied store with `has`/`add`.
 *   There is NO default persistence and no network access; durable, cross-process
 *   single-use requires the host to supply a persistent store.
 * - `checkFreshness(receipt, options)` / `isFresh(receipt, options)`: compares an
 *   issuer-signed timestamp with the verifier's clock and a maximum age.
 *
 * Both helpers are advisory: they do not verify signatures. Run `verifyReceipt`
 * first, then apply replay/freshness policy to a receipt you already accept.
 * Browser-safe: no node:* imports, no Buffer.
 */
import { isCanonicalTimestamp, resolveNow } from './time.ts';
import type { TimeInput } from './types.ts';

export const DEFAULT_REPLAY_KEY_PREFIX = 'omni-receipt-v1:';

/** Storage the replays guard reads and writes. May be in-memory or host-persisted; methods may be async. */
export interface ReplayStore {
  /** True when the key has already been consumed. */
  has(key: string): boolean | Promise<boolean>;
  /** Record the key as consumed. */
  add(key: string): void | Promise<void>;
}

export type ReplayErrorCode = 'replay-detected' | 'invalid-replay-input' | 'replay-store-error';

export interface ReplayIssue {
  code: ReplayErrorCode;
  message: string;
  /** The consumed or offending key, when one is available. */
  key?: string;
}

export interface ReplayGuardOptions {
  /** Backing store. Defaults to a fresh in-memory store private to this guard. */
  store?: ReplayStore;
  /** Keys already consumed before this guard was created (e.g. loaded from the host's database). */
  seen?: Iterable<string>;
  /**
   * Optional host persistence hook, called once per newly consumed key after it
   * has been added to the store. If it throws, the guard reports `replay-store-error`.
   */
  persist?: (key: string) => void | Promise<void>;
  /** Namespace used by `consumeReceipt` keys. Defaults to `omni-receipt-v1:`. */
  keyPrefix?: string;
}

export interface ReplayCheck {
  /** True when every key was new and has been consumed (or there was nothing to consume). */
  ok: boolean;
  /** True when at least one key had already been consumed. */
  replayed: boolean;
  /** All keys this call considered, in order. */
  keys: string[];
  /** The subset of `keys` that were already consumed before this call. */
  replayedKeys: string[];
  errors: ReplayIssue[];
}

export interface ReplayGuard {
  readonly keyPrefix: string;
  /**
   * True when the literal key has already been consumed. Rejects if the backing
   * store fails or the key is invalid (it does not fail open).
   */
  isConsumed(key: string): Promise<boolean>;
  /** Check and consume one literal key. A key that was already consumed is left untouched. */
  consume(key: string): Promise<ReplayCheck>;
  /**
   * Check and consume the keys implied by a receipt: `receipt:<body.id>` and, when
   * an embedded approval carries a readable `approvalId`, `approval:<approvalId>`.
   * A receipt with no readable `body.id` is rejected as `invalid-replay-input`.
   * Keys are consumed together: if any was already consumed, NONE are added and the
   * call reports `replay-detected` for the replayed ones.
   */
  consumeReceipt(receipt: unknown): Promise<ReplayCheck>;
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0;

function memoryStore(initial?: Iterable<string>): ReplayStore {
  const set = new Set<string>(initial ?? []);
  return {
    has: (key) => set.has(key),
    add: (key) => { set.add(key); },
  };
}

/** Keys a receipt contributes to the replay guard, or null when no receipt id is readable. */
export function receiptReplayKeys(receipt: unknown, keyPrefix: string = DEFAULT_REPLAY_KEY_PREFIX): string[] | null {
  if (!isRecord(receipt) || !isRecord(receipt.body)) return null;
  const id = receipt.body.id;
  if (!nonEmpty(id)) return null;
  const keys = [`${keyPrefix}receipt:${id}`];
  const approval = receipt.body.approval;
  if (isRecord(approval) && isRecord(approval.payload) && nonEmpty(approval.payload.approvalId)) {
    keys.push(`${keyPrefix}approval:${approval.payload.approvalId}`);
  }
  return keys;
}

function result(keys: string[], replayedKeys: string[], errors: ReplayIssue[]): ReplayCheck {
  return { ok: errors.length === 0, replayed: replayedKeys.length > 0, keys, replayedKeys, errors };
}

/**
 * Create an in-memory replay guard. `store` and `persist` let the host plug in
 * durable storage; without them the memory is process-local and lost on restart.
 * Throws TypeError only for a structurally invalid `options`.
 */
export function createReplayGuard(options: ReplayGuardOptions = {}): ReplayGuard {
  const raw: unknown = options;
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new TypeError('createReplayGuard: options must be an object');
  }
  const record = raw as Record<string, unknown>;
  let store: ReplayStore | undefined;
  const rawStore = record.store;
  if (rawStore !== undefined) {
    if (rawStore === null || typeof rawStore !== 'object') {
      throw new TypeError('createReplayGuard: store must provide has() and add()');
    }
    const candidate = rawStore as Partial<ReplayStore>;
    if (typeof candidate.has !== 'function' || typeof candidate.add !== 'function') {
      throw new TypeError('createReplayGuard: store must provide has() and add()');
    }
    store = rawStore as ReplayStore;
  }
  let persist: ((key: string) => void | Promise<void>) | undefined;
  const rawPersist = record.persist;
  if (rawPersist !== undefined && typeof rawPersist !== 'function') {
    throw new TypeError('createReplayGuard: persist must be a function when provided');
  }
  if (rawPersist !== undefined) persist = rawPersist as (key: string) => void | Promise<void>;
  let seen: Iterable<string> | undefined;
  const rawSeen = record.seen;
  if (rawSeen !== undefined) {
    if (rawSeen === null || typeof (rawSeen as { [Symbol.iterator]?: unknown })[Symbol.iterator] !== 'function') {
      throw new TypeError('createReplayGuard: seen must be an iterable of strings');
    }
    seen = rawSeen as Iterable<string>;
  }
  const rawPrefix = record.keyPrefix;
  if (rawPrefix !== undefined && !nonEmpty(rawPrefix)) throw new TypeError('createReplayGuard: keyPrefix must be a non-empty string');
  const keyPrefix = rawPrefix === undefined ? DEFAULT_REPLAY_KEY_PREFIX : (rawPrefix as string);
  const backing: ReplayStore = store ?? memoryStore(seen);

  async function isConsumed(key: string): Promise<boolean> {
    if (!nonEmpty(key)) throw new TypeError('replay guard: key must be a non-empty string');
    return (await backing.has(key)) === true;
  }

  async function checkAndConsume(keys: string[]): Promise<ReplayCheck> {
    const replayedKeys: string[] = [];
    try {
      for (const key of keys) {
        if ((await backing.has(key)) === true) replayedKeys.push(key);
      }
    } catch (error) {
      return result(keys, [], [{
        code: 'replay-store-error',
        message: `replay store failed while checking: ${error instanceof Error ? error.message : String(error)}`,
      }]);
    }
    if (replayedKeys.length > 0) {
      return result(
        keys,
        replayedKeys,
        replayedKeys.map((key) => ({ code: 'replay-detected' as const, key, message: 'receipt or approval was already consumed by this verifier' })),
      );
    }
    for (const key of keys) {
      try {
        await backing.add(key);
      } catch (error) {
        return result(keys, [], [{
          code: 'replay-store-error',
          key,
          message: `replay store failed while recording: ${error instanceof Error ? error.message : String(error)}`,
        }]);
      }
    }
    if (persist !== undefined) {
      for (const key of keys) {
        try {
          await persist(key);
        } catch (error) {
          return result(keys, [], [{
            code: 'replay-store-error',
            key,
            message: `replay persist hook failed: ${error instanceof Error ? error.message : String(error)}`,
          }]);
        }
      }
    }
    return result(keys, [], []);
  }

  return {
    keyPrefix,
    isConsumed,
    async consume(key: string): Promise<ReplayCheck> {
      if (!nonEmpty(key)) {
        return { ok: false, replayed: false, keys: [], replayedKeys: [], errors: [{ code: 'invalid-replay-input', message: 'key must be a non-empty string' }] };
      }
      return checkAndConsume([key]);
    },
    async consumeReceipt(receipt: unknown): Promise<ReplayCheck> {
      const keys = receiptReplayKeys(receipt, keyPrefix);
      if (keys === null) {
        return {
          ok: false,
          replayed: false,
          keys: [],
          replayedKeys: [],
          errors: [{ code: 'invalid-replay-input', message: 'receipt.body.id must be a non-empty string' }],
        };
      }
      return checkAndConsume(keys);
    },
  };
}

// ---------------------------------------------------------------------------
// Freshness
// ---------------------------------------------------------------------------

/** Which signed timestamp freshness is measured from. Defaults to `issuedAt`. */
export type FreshnessBasis = 'issuedAt' | 'outcome.startedAt' | 'outcome.finishedAt';

export interface FreshnessOptions {
  /** Verifier evaluation time. Defaults to the current clock. */
  now?: TimeInput;
  /** Maximum accepted age in milliseconds. Required, finite and >= 0. */
  maxAgeMs: number;
  /** Signed timestamp to compare with `now`. Defaults to `issuedAt`. */
  basis?: FreshnessBasis;
  /** Tolerated amount by which the signed timestamp may be in the future of `now`. Defaults to 0. */
  maxClockSkewMs?: number;
}

export type FreshnessErrorCode = 'invalid-freshness-options' | 'invalid-receipt' | 'stale-receipt' | 'future-dated-receipt';

export interface FreshnessIssue {
  code: FreshnessErrorCode;
  message: string;
}

export interface FreshnessResult {
  /** True only when there are no errors. */
  fresh: boolean;
  /** `now - timestamp` in milliseconds, when both could be read. Positive means the timestamp is in the past. */
  ageMs?: number;
  basis?: FreshnessBasis;
  /** The signed timestamp that was evaluated. */
  timestamp?: string;
  errors: FreshnessIssue[];
}

const FRESHNESS_BASES: readonly FreshnessBasis[] = ['issuedAt', 'outcome.startedAt', 'outcome.finishedAt'];

/**
 * Evaluate receipt freshness against the verifier's clock and `maxAgeMs`.
 * Fresh iff `-maxClockSkewMs <= now - timestamp <= maxAgeMs`, where `timestamp`
 * is the signed field selected by `basis` (default `issuedAt`). The timestamp is
 * an issuer assertion, not independently attested time; this helper does not
 * verify any signature and should be applied to a receipt that already verified.
 * Never throws.
 */
export function checkFreshness(receipt: unknown, options: FreshnessOptions): FreshnessResult {
  const errors: FreshnessIssue[] = [];
  const partial: { timestamp?: string; basis?: FreshnessBasis } = {};
  const fail = (code: FreshnessErrorCode, message: string): FreshnessResult => ({
    fresh: false,
    ...(partial.timestamp !== undefined ? { timestamp: partial.timestamp } : {}),
    ...(partial.basis !== undefined ? { basis: partial.basis } : {}),
    errors: [...errors, { code, message }],
  });
  try {
    const opts: Partial<FreshnessOptions> = isRecord(options) ? (options as Partial<FreshnessOptions>) : {};
    const basis = opts.basis ?? 'issuedAt';
    if (!FRESHNESS_BASES.includes(basis)) return fail('invalid-freshness-options', `basis must be one of ${FRESHNESS_BASES.join(', ')}`);
    partial.basis = basis;
    const maxAgeMs = opts.maxAgeMs;
    if (typeof maxAgeMs !== 'number' || !Number.isFinite(maxAgeMs) || maxAgeMs < 0) {
      return fail('invalid-freshness-options', 'maxAgeMs must be a finite number >= 0');
    }
    const skew = opts.maxClockSkewMs ?? 0;
    if (typeof skew !== 'number' || !Number.isFinite(skew) || skew < 0) {
      return fail('invalid-freshness-options', 'maxClockSkewMs must be a finite number >= 0');
    }
    let nowMs: number;
    try {
      nowMs = resolveNow(opts.now);
    } catch {
      return fail('invalid-freshness-options', 'now must be a valid time');
    }
    const body = isRecord(receipt) && isRecord(receipt.body) ? receipt.body : undefined;
    if (body === undefined) return fail('invalid-receipt', 'receipt.body must be an object');
    let timestamp: unknown;
    if (basis === 'issuedAt') timestamp = body.issuedAt;
    else {
      const outcome = isRecord(body.outcome) ? body.outcome : undefined;
      timestamp = outcome === undefined ? undefined : basis === 'outcome.startedAt' ? outcome.startedAt : outcome.finishedAt;
    }
    if (!isCanonicalTimestamp(timestamp)) {
      return fail('invalid-receipt', `receipt.body.${basis} must be a canonical UTC timestamp (Date#toISOString)`);
    }
    partial.timestamp = timestamp;
    const timestampMs = Date.parse(timestamp);
    const ageMs = nowMs - timestampMs;
    if (ageMs > maxAgeMs) {
      errors.push({ code: 'stale-receipt', message: `receipt is older than maxAgeMs (${basis} is ${ageMs} ms before now; max ${maxAgeMs} ms)` });
    } else if (ageMs < -skew) {
      errors.push({ code: 'future-dated-receipt', message: `receipt is dated ${-ageMs} ms in the future of now (tolerated skew ${skew} ms)` });
    }
    return {
      fresh: errors.length === 0,
      ageMs,
      basis,
      timestamp,
      errors,
    };
  } catch {
    return { fresh: false, errors: [{ code: 'invalid-freshness-options', message: 'freshness check failed unexpectedly' }] };
  }
}

/** Boolean convenience wrapper around `checkFreshness`; false on any invalid input. */
export function isFresh(receipt: unknown, options: FreshnessOptions): boolean {
  return checkFreshness(receipt, options).fresh;
}
