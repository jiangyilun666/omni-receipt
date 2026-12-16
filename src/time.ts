/**
 * Timestamp rules.
 *
 * Stored timestamps are canonical UTC ISO 8601 with millisecond precision — the
 * exact output of `Date#toISOString()` (`YYYY-MM-DDTHH:mm:ss.sssZ`). Verification
 * accepts nothing else: offsets, date-only strings and variable precision would
 * make ordering and cross-language comparison needlessly ambiguous in v0.1.
 * Issuing helpers accept Date objects, epoch milliseconds or any string Date can
 * parse, and normalize to the canonical form.
 */
import type { TimeInput } from './types.ts';

const TIMESTAMP_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

/** True only for the canonical UTC form produced by Date#toISOString(). */
export function isCanonicalTimestamp(value: unknown): value is string {
  if (typeof value !== 'string' || !TIMESTAMP_PATTERN.test(value)) return false;
  const ms = Date.parse(value);
  return Number.isFinite(ms) && new Date(ms).toISOString() === value;
}

/** Parse an issuing-time input into epoch milliseconds, rejecting unparseable values. */
export function timeToMs(value: TimeInput, label = 'time'): number {
  let ms: number;
  if (value instanceof Date) ms = value.getTime();
  else if (typeof value === 'number') ms = value;
  else if (typeof value === 'string') ms = Date.parse(value);
  else throw new TypeError(`${label}: expected a Date, epoch-millisecond number or ISO string`);
  if (!Number.isFinite(ms)) throw new RangeError(`${label}: invalid time`);
  return ms;
}

/** Normalize an issuing-time input to the canonical stored timestamp form. */
export function toCanonicalTimestamp(value: TimeInput, label = 'time'): string {
  return new Date(timeToMs(value, label)).toISOString();
}

/** Evaluation time for verification: defaults to the current clock. */
export function resolveNow(now?: TimeInput): number {
  return now === undefined ? Date.now() : timeToMs(now, 'now');
}
