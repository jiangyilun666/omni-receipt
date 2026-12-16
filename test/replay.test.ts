import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_REPLAY_KEY_PREFIX,
  checkFreshness,
  createReplayGuard,
  generateKeyPair,
  isFresh,
  issueApprovalAttestation,
  issueReceipt,
  receiptReplayKeys,
} from '../src/index.ts';
import type { IssueReceiptInput, ReplayStore, Receipt } from '../src/index.ts';

const issuer = await generateKeyPair();
const approver = await generateKeyPair();
const PARAMS = { repo: 'acme/web', pullNumber: 73, mergeMethod: 'squash' };

const approval = await issueApprovalAttestation({
  approver: 'human-maya', approverKeyId: approver.keyId, privateKeyJwk: approver.privateKeyJwk, actor: 'agent-ada',
  service: 'github', action: 'pr.merge', resource: 'acme/web#73', params: PARAMS,
  approvedAt: '2026-12-16T10:00:00.000Z', expiresAt: '2026-12-16T10:15:00.000Z', approvalId: 'appr-replay-0001',
});

async function makeReceipt(id: string, options: { approval?: boolean; issuedAt?: string } = {}): Promise<Receipt> {
  return issueReceipt({
    privateKeyJwk: issuer.privateKeyJwk, issuerKeyId: issuer.keyId, actor: { type: 'agent', id: 'agent-ada' },
    action: { service: 'github', action: 'pr.merge', resource: 'acme/web#73' }, params: PARAMS,
    decision: { decision: 'approved', risk: 'high', reversibility: 'compensable' },
    outcome: { status: 'succeeded', startedAt: '2026-12-16T10:00:30.000Z', finishedAt: '2026-12-16T10:00:31.000Z' },
    issuedAt: options.issuedAt ?? '2026-12-16T10:00:32.000Z',
    id,
    ...(options.approval === false ? {} : { approval }),
  } as IssueReceiptInput);
}

const receiptA = await makeReceipt('rcpt-replay-A');
const receiptB = await makeReceipt('rcpt-replay-B');
const receiptPlain = await makeReceipt('rcpt-replay-plain', { approval: false });
const prefix = DEFAULT_REPLAY_KEY_PREFIX;

test('replay guard consumes receipt and approval keys and detects replays without partial consumption', async () => {
  const guard = createReplayGuard();
  assert.equal(guard.keyPrefix, 'omni-receipt-v1:');
  assert.deepEqual(receiptReplayKeys(receiptA), [`${prefix}receipt:rcpt-replay-A`, `${prefix}approval:appr-replay-0001`]);
  assert.deepEqual(receiptReplayKeys(receiptPlain), [`${prefix}receipt:rcpt-replay-plain`]);
  assert.equal(receiptReplayKeys(null), null);

  const first = await guard.consumeReceipt(receiptA);
  assert.equal(first.ok, true, JSON.stringify(first));
  assert.equal(first.replayed, false);
  assert.deepEqual(first.keys, [`${prefix}receipt:rcpt-replay-A`, `${prefix}approval:appr-replay-0001`]);
  assert.deepEqual(first.replayedKeys, []);
  assert.deepEqual(first.errors, []);
  assert.equal(await guard.isConsumed(`${prefix}receipt:rcpt-replay-A`), true);
  assert.equal(await guard.isConsumed(`${prefix}approval:appr-replay-0001`), true);
  assert.equal(await guard.isConsumed(`${prefix}receipt:rcpt-replay-B`), false);

  // Same receipt presented again.
  const again = await guard.consumeReceipt(receiptA);
  assert.equal(again.ok, false);
  assert.equal(again.replayed, true);
  assert.deepEqual(again.replayedKeys, [`${prefix}receipt:rcpt-replay-A`, `${prefix}approval:appr-replay-0001`]);
  assert.deepEqual(again.errors.map((issue) => issue.code), ['replay-detected', 'replay-detected']);
  assert.ok(again.errors.every((issue) => issue.key !== undefined));

  // A different receipt reusing the same approval: the approval key is replayed and the new receipt id
  // must NOT be consumed (no partial consumption of the new keys).
  assert.equal((await guard.consumeReceipt(receiptB)).ok, false);
  assert.equal(await guard.isConsumed(`${prefix}receipt:rcpt-replay-B`), false);
  assert.equal(await guard.isConsumed(`${prefix}approval:appr-replay-0001`), true);

  // A receipt with no approval only consumes its receipt id.
  const plain = await guard.consumeReceipt(receiptPlain);
  assert.equal(plain.ok, true);
  assert.deepEqual(plain.keys, [`${prefix}receipt:rcpt-replay-plain`]);
  assert.equal((await guard.consumeReceipt(receiptPlain)).replayed, true);

  // A fresh guard does not share memory with another guard.
  const secondGuard = createReplayGuard();
  assert.equal(await secondGuard.isConsumed(`${prefix}receipt:rcpt-replay-A`), false);
  assert.equal((await secondGuard.consumeReceipt(receiptA)).ok, true);
});

test('the replay guard supports literal keys, validates input and can be seeded with seen keys', async () => {
  const guard = createReplayGuard({ seen: ['already-seen'] });
  assert.equal(await guard.isConsumed('already-seen'), true);
  const consumed = await guard.consume('fresh-key');
  assert.deepEqual(consumed, { ok: true, replayed: false, keys: ['fresh-key'], replayedKeys: [], errors: [] });
  const again = await guard.consume('fresh-key');
  assert.equal(again.ok, false);
  assert.equal(again.replayed, true);
  assert.deepEqual(again.errors.map((issue) => issue.code), ['replay-detected']);

  const empty = await guard.consume('');
  assert.equal(empty.ok, false);
  assert.equal(empty.replayed, false);
  assert.deepEqual(empty.errors.map((issue) => issue.code), ['invalid-replay-input']);
  await assert.rejects(() => guard.isConsumed(''));

  const malformed = await guard.consumeReceipt({ body: {} });
  assert.equal(malformed.ok, false);
  assert.deepEqual(malformed.errors.map((issue) => issue.code), ['invalid-replay-input']);
  const noBody = await guard.consumeReceipt(42);
  assert.deepEqual(noBody.errors.map((issue) => issue.code), ['invalid-replay-input']);

  // Custom key prefix.
  const custom = createReplayGuard({ keyPrefix: 'verifier-a:' });
  assert.deepEqual(receiptReplayKeys(receiptPlain, custom.keyPrefix), ['verifier-a:receipt:rcpt-replay-plain']);
  assert.equal((await custom.consumeReceipt(receiptPlain)).ok, true);
});

test('replay guard accepts a host store and persist hook; store failures are structured errors', async () => {
  const backing = new Map<string, string>();
  const persisted: string[] = [];
  const calls: string[] = [];
  const store: ReplayStore = {
    has(key) {
      calls.push(`has:${key}`);
      return backing.has(key);
    },
    add(key) {
      calls.push(`add:${key}`);
      backing.set(key, '1');
    },
  };
  const guard = createReplayGuard({
    store,
    persist: async (key) => { persisted.push(key); },
  });
  const result = await guard.consumeReceipt(receiptA);
  assert.equal(result.ok, true);
  assert.deepEqual(persisted, [`${prefix}receipt:rcpt-replay-A`, `${prefix}approval:appr-replay-0001`]);
  assert.ok(calls.includes(`has:${prefix}receipt:rcpt-replay-A`));
  assert.ok(calls.includes(`add:${prefix}approval:appr-replay-0001`));

  // A new guard over the same durable store sees the consumed keys.
  const secondGuard = createReplayGuard({ store });
  const replayed = await secondGuard.consumeReceipt(receiptA);
  assert.equal(replayed.ok, false);
  assert.equal(replayed.replayed, true);
  assert.equal(persisted.length, 2);

  // Store that fails while checking.
  const failingHas = createReplayGuard({
    store: {
      has: async () => { throw new Error('db down'); },
      add: async () => {},
    },
  });
  const hasError = await failingHas.consume('some-key');
  assert.equal(hasError.ok, false);
  assert.equal(hasError.replayed, false);
  assert.deepEqual(hasError.errors.map((issue) => issue.code), ['replay-store-error']);
  assert.match(hasError.errors[0]?.message ?? '', /db down/);

  // Store that fails while recording.
  const failingAdd = createReplayGuard({ store: { has: async () => false, add: async () => { throw new Error('disk full'); } } });
  const addError = await failingAdd.consumeReceipt(receiptPlain);
  assert.equal(addError.ok, false);
  assert.deepEqual(addError.errors.map((issue) => issue.code), ['replay-store-error']);

  // Persist hook failure is reported; the key stays in the store (no transaction is implied).
  const persistFails = createReplayGuard({ persist: async () => { throw new Error('fsync failed'); } });
  const persistError = await persistFails.consume('key-with-failing-persist');
  assert.equal(persistError.ok, false);
  assert.equal(persistError.replayed, false);
  assert.deepEqual(persistError.errors.map((issue) => issue.code), ['replay-store-error']);
  assert.match(persistError.errors[0]?.message ?? '', /fsync failed/);
  assert.equal(await persistFails.isConsumed('key-with-failing-persist'), true);
});

test('createReplayGuard rejects structurally invalid options', () => {
  assert.throws(() => createReplayGuard(null as never), /options must be an object/);
  assert.throws(() => createReplayGuard({ store: {} as never }), /must provide has\(\) and add\(\)/);
  assert.throws(() => createReplayGuard({ store: { has: () => false } as never }), /must provide has\(\) and add\(\)/);
  assert.throws(() => createReplayGuard({ persist: 'nope' as never }), /persist must be a function/);
  assert.throws(() => createReplayGuard({ seen: 42 as never }), /seen must be an iterable/);
  assert.throws(() => createReplayGuard({ keyPrefix: '' }), /keyPrefix must be a non-empty string/);
});

test('freshness helper measures the chosen signed timestamp against the verifier clock and max age', async () => {
  const base = { now: '2026-12-16T10:01:02.000Z', maxAgeMs: 30_000 };
  const fresh = checkFreshness(receiptA, base);
  assert.equal(fresh.fresh, true);
  assert.equal(fresh.ageMs, 30_000);
  assert.equal(fresh.basis, 'issuedAt');
  assert.equal(fresh.timestamp, '2026-12-16T10:00:32.000Z');
  assert.deepEqual(fresh.errors, []);

  const stale = checkFreshness(receiptA, { ...base, maxAgeMs: 29_999 });
  assert.equal(stale.fresh, false);
  assert.equal(stale.ageMs, 30_000);
  assert.deepEqual(stale.errors.map((issue) => issue.code), ['stale-receipt']);

  // Exactly maxAgeMs old is still fresh; exactly maxAgeMs + 1ms is stale.
  assert.equal(isFresh(receiptA, { ...base, maxAgeMs: 30_000 }), true);
  assert.equal(isFresh(receiptA, { ...base, maxAgeMs: 30_001 }), true);
  assert.equal(isFresh(receiptA, { now: '2026-12-16T10:01:02.001Z', maxAgeMs: 30_000 }), false);

  // Future-dated timestamps are rejected beyond the tolerated clock skew.
  const future = checkFreshness(receiptA, { now: '2026-12-16T10:00:31.000Z', maxAgeMs: 30_000 });
  assert.equal(future.fresh, false);
  assert.equal(future.ageMs, -1000);
  assert.deepEqual(future.errors.map((issue) => issue.code), ['future-dated-receipt']);
  const skewed = checkFreshness(receiptA, { now: '2026-12-16T10:00:31.000Z', maxAgeMs: 30_000, maxClockSkewMs: 1000 });
  assert.equal(skewed.fresh, true);
  assert.equal(skewed.ageMs, -1000);

  // Other signed timestamps can be chosen as the basis.
  const started = checkFreshness(receiptA, { now: '2026-12-16T10:00:40.000Z', maxAgeMs: 10_000, basis: 'outcome.startedAt' });
  assert.equal(started.fresh, true);
  assert.equal(started.basis, 'outcome.startedAt');
  assert.equal(started.ageMs, 10_000);
  const finished = checkFreshness(receiptA, { now: '2026-12-16T10:00:40.000Z', maxAgeMs: 8_999, basis: 'outcome.finishedAt' });
  assert.equal(finished.fresh, false);
  assert.equal(finished.ageMs, 9_000);

  // Default `now` uses the current clock; a timestamp far in the past is stale either way.
  const oldReceipt = await makeReceipt('rcpt-old', { approval: false, issuedAt: '2020-01-01T00:00:00.000Z' });
  assert.equal(isFresh(oldReceipt, { maxAgeMs: 60_000 }), false);
});

test('freshness options and inputs are validated and never throw; the helper does not verify signatures', async () => {
  const invalidOptions: unknown[] = [
    null, 42, 'options', [], {},
    { maxAgeMs: -1 }, { maxAgeMs: Number.NaN }, { maxAgeMs: Number.POSITIVE_INFINITY }, { maxAgeMs: '1000' },
    { maxAgeMs: 1000, basis: 'signedAt' }, { maxAgeMs: 1000, now: 'not-a-time' }, { maxAgeMs: 1000, maxClockSkewMs: -1 },
  ];
  for (const options of invalidOptions) {
    const result = checkFreshness(receiptA, options as never);
    assert.equal(result.fresh, false, JSON.stringify(options));
    assert.ok(result.errors.length > 0);
    assert.equal(isFresh(receiptA, options as never), false);
  }
  assert.equal(checkFreshness(null, { maxAgeMs: 1000 }).errors[0]?.code, 'invalid-receipt');
  assert.equal(checkFreshness({ body: {} }, { maxAgeMs: 1000 }).errors[0]?.code, 'invalid-receipt');
  assert.equal(checkFreshness({ body: { issuedAt: '2026-12-16 10:00:32' } }, { maxAgeMs: 1000 }).errors[0]?.code, 'invalid-receipt');
  assert.equal(checkFreshness({ body: { issuedAt: '2026-12-16T10:00:32.000Z', outcome: 'nope' } }, { maxAgeMs: 1000, basis: 'outcome.startedAt' }).errors[0]?.code, 'invalid-receipt');

  // The helper only reads a field: a tampered (unverified) receipt still gets a freshness verdict.
  // Apply verifyReceipt first; this helper is verifier policy about a timestamp, not authentication.
  const tampered = JSON.parse(JSON.stringify(receiptA)) as Receipt;
  tampered.body.issuedAt = '2026-12-16T10:00:00.000Z';
  const result = checkFreshness(tampered, { now: '2026-12-16T10:01:02.000Z', maxAgeMs: 30_000 });
  assert.equal(result.fresh, false);
  assert.equal(result.ageMs, 62_000);
});
