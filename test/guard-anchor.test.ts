import test from 'node:test';
import assert from 'node:assert/strict';
import {
  GUARD_ANCHOR_SIGNATURE_PREFIX, GUARD_ANCHOR_VERSION, createGuardAuditAnchor, generateKeyPair, guardAnchorDigest,
  guardAnchorSigningMessage, validateGuardAuditAnchor, verifyGuardAuditAnchor, verifyMessage,
} from '../src/index.ts';
import type { GuardAnchorErrorCode, GuardAuditAnchor } from '../src/index.ts';

const guardKey = await generateKeyPair();
const otherKey = await generateKeyPair();
const ROOT = 'ab'.repeat(32);
const ISSUED_AT = '2026-12-17T10:00:00.000Z';
const NOW = Date.parse('2026-12-17T10:01:00.000Z');
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;
const codes = (result: { errors: { code: GuardAnchorErrorCode }[] }): GuardAnchorErrorCode[] => result.errors.map((issue) => issue.code);

const anchor = await createGuardAuditAnchor({
  auditRoot: ROOT, chainLength: 3, signerKeyId: 'guard-anchor-key', signer: { id: 'host-1', name: 'Guard Host' },
  privateKeyJwk: guardKey.privateKeyJwk, issuedAt: ISSUED_AT,
});
const verifyOptions = { guardPublicKeyJwk: guardKey.publicKeyJwk, now: NOW };

test('createGuardAuditAnchor signs the anchor body with the guard-anchor prefix', async () => {
  assert.equal(GUARD_ANCHOR_VERSION, 1);
  assert.equal(GUARD_ANCHOR_SIGNATURE_PREFIX, 'omni-receipt-v1:guard-anchor:');
  assert.equal(anchor.anchorVersion, 1);
  assert.equal(anchor.auditRoot, ROOT);
  assert.equal(anchor.chainLength, 3);
  assert.equal(anchor.issuedAt, ISSUED_AT);
  assert.deepEqual(anchor.signer, { keyId: 'guard-anchor-key', id: 'host-1', name: 'Guard Host' });
  assert.equal(anchor.signature.alg, 'ES256');
  assert.equal(validateGuardAuditAnchor(anchor).length, 0);
  const digest = guardAnchorDigest(anchor);
  assert.equal(guardAnchorSigningMessage(digest), `omni-receipt-v1:guard-anchor:${digest}`);
  assert.deepEqual(await verifyMessage(guardAnchorSigningMessage(digest), anchor.signature.value, guardKey.publicKeyJwk), { ok: true });
  assert.equal((await verifyMessage(guardAnchorSigningMessage(digest), anchor.signature.value, otherKey.publicKeyJwk)).ok, false);
  // Optional labels: omitted id/name stay absent; an empty chain (chainLength 0) is allowed.
  const empty = await createGuardAuditAnchor({ auditRoot: '0'.repeat(64), chainLength: 0, signerKeyId: 'k', privateKeyJwk: guardKey.privateKeyJwk, now: '2026-12-17T10:00:00.000Z' });
  assert.deepEqual(empty.signer, { keyId: 'k' });
  assert.equal(empty.chainLength, 0);
  assert.equal(empty.issuedAt, ISSUED_AT);
  const verifiedEmpty = await verifyGuardAuditAnchor(empty, { guardPublicKeyJwk: guardKey.publicKeyJwk, now: NOW, expectedRoot: '0'.repeat(64), expectedChainLength: 0 });
  assert.equal(verifiedEmpty.ok, true, JSON.stringify(verifiedEmpty.errors));
});

test('createGuardAuditAnchor rejects bad input', async () => {
  const base = { auditRoot: ROOT, chainLength: 3, signerKeyId: 'k', privateKeyJwk: guardKey.privateKeyJwk } as const;
  await assert.rejects(() => createGuardAuditAnchor(null as never), /input/);
  await assert.rejects(() => createGuardAuditAnchor({ ...base, auditRoot: 'xyz' }), /auditRoot/);
  await assert.rejects(() => createGuardAuditAnchor({ ...base, auditRoot: 'AB'.repeat(32) }), /auditRoot/);
  await assert.rejects(() => createGuardAuditAnchor({ ...base, chainLength: -1 }), /chainLength/);
  await assert.rejects(() => createGuardAuditAnchor({ ...base, chainLength: 1.5 }), /chainLength/);
  await assert.rejects(() => createGuardAuditAnchor({ ...base, signerKeyId: '' }), /signerKeyId/);
  await assert.rejects(() => createGuardAuditAnchor({ ...base, privateKeyJwk: guardKey.publicKeyJwk as never }), /private JWK/);
  await assert.rejects(() => createGuardAuditAnchor({ ...base, signer: { id: 'x', extra: 'y' } as never }), /unknown signer member/);
  await assert.rejects(() => createGuardAuditAnchor({ ...base, signer: { id: 5 as never } }), /signer.id/);
  await assert.rejects(() => createGuardAuditAnchor({ ...base, issuedAt: 'not-a-time' }), /issuedAt/);
});

test('verifyGuardAuditAnchor checks pinned key, expectations and freshness', async () => {
  const expected = {
    guardPublicKeyJwk: guardKey.publicKeyJwk, expectedRoot: ROOT, expectedChainLength: 3, expectedSignerKeyId: 'guard-anchor-key',
    now: NOW, maxAgeMs: 10 * 60 * 1000,
  };
  const ok = await verifyGuardAuditAnchor(anchor, expected);
  assert.equal(ok.ok, true, JSON.stringify(ok.errors));
  assert.equal(ok.trusted, true);
  assert.deepEqual(ok.errors, []);
  assert.deepEqual(ok.checks, { structure: true, signature: true, keyId: true, root: true, chainLength: true, freshness: true });
  assert.equal(ok.digest, guardAnchorDigest(anchor));

  for (const [override, code] of [
    [{ expectedRoot: '11'.repeat(32) }, 'guard-anchor-root-mismatch'],
    [{ expectedChainLength: 4 }, 'guard-anchor-chain-length-mismatch'],
    [{ expectedSignerKeyId: 'other-key' }, 'guard-anchor-key-id-mismatch'],
    [{ now: '2026-12-17T09:59:59.000Z' }, 'guard-anchor-issued-in-future'],
    [{ maxAgeMs: 59_999 }, 'guard-anchor-stale'],
    [{ guardPublicKeyJwk: otherKey.publicKeyJwk }, 'guard-anchor-signature-invalid'],
    [{ guardPublicKeyJwk: guardKey.privateKeyJwk }, 'guard-anchor-key-invalid'],
    [{ guardPublicKeyJwk: { kty: 'RSA', n: 'x', e: 'AQAB' } }, 'guard-anchor-key-invalid'],
  ] as const) {
    const bad = await verifyGuardAuditAnchor(anchor, { ...expected, ...override });
    assert.equal(bad.ok, false, JSON.stringify(override));
    assert.equal(bad.trusted, false);
    assert.ok(codes(bad).includes(code), `expected ${code}, got ${codes(bad).join(',')}`);
  }
  // Boundary: exactly maxAgeMs old is accepted; one ms more is stale.
  assert.equal((await verifyGuardAuditAnchor(anchor, { guardPublicKeyJwk: guardKey.publicKeyJwk, now: NOW, maxAgeMs: 60_000 })).ok, true);
  assert.equal((await verifyGuardAuditAnchor(anchor, { guardPublicKeyJwk: guardKey.publicKeyJwk, now: NOW + 1, maxAgeMs: 60_000 })).ok, false);
  // Missing pinned key; bad option values; unknown options.
  assert.ok(codes(await verifyGuardAuditAnchor(anchor, { now: NOW } as never)).includes('guard-anchor-key-missing'));
  assert.ok(codes(await verifyGuardAuditAnchor(anchor, { ...expected, expectedRoot: 'xyz' })).includes('guard-anchor-invalid-options'));
  assert.ok(codes(await verifyGuardAuditAnchor(anchor, { ...expected, expectedChainLength: -1 })).includes('guard-anchor-invalid-options'));
  assert.ok(codes(await verifyGuardAuditAnchor(anchor, { ...expected, maxAgeMs: -1 })).includes('guard-anchor-invalid-options'));
  assert.ok(codes(await verifyGuardAuditAnchor(anchor, { ...expected, now: 'garbage' })).includes('guard-anchor-invalid-options'));
  for (const typo of ['expectedAuditRoot', 'maxAge', 'key', 'guardKey']) {
    const typoResult = await verifyGuardAuditAnchor(anchor, { ...expected, [typo]: 'x' } as never);
    assert.equal(typoResult.ok, false);
    assert.ok(typoResult.errors.some((issue) => issue.code === 'guard-anchor-invalid-options' && issue.path === typo), typo);
    assert.equal(typoResult.checks.structure, false);
  }
  assert.equal((await verifyGuardAuditAnchor(anchor, null as never)).ok, false);
});

test('verifyGuardAuditAnchor rejects tampering, unknown members and malformed input without throwing', async () => {
  // Any signed member change breaks the signature unless re-signed with the guard key.
  for (const [label, mutate] of [
    ['auditRoot', (c: Record<string, any>) => { c.auditRoot = 'cd'.repeat(32); }],
    ['chainLength', (c: Record<string, any>) => { c.chainLength = 4; }],
    ['issuedAt', (c: Record<string, any>) => { c.issuedAt = '2026-12-17T10:00:01.000Z'; }],
    ['signer.keyId', (c: Record<string, any>) => { c.signer.keyId = 'someone-else'; }],
    ['signer.id', (c: Record<string, any>) => { c.signer.id = 'someone-else'; }],
    ['signer.name', (c: Record<string, any>) => { c.signer.name = 'Mallory'; }],
    ['extra member', (c: Record<string, any>) => { c.extra = true; }],
    ['extra signer member', (c: Record<string, any>) => { c.signer.extra = 'x'; }],
    ['extra signature member', (c: Record<string, any>) => { c.signature.extra = 'x'; }],
    ['signature bytes', (c: Record<string, any>) => { c.signature.value = otherKey.publicKeyJwk.x; }],
    ['anchorVersion', (c: Record<string, any>) => { c.anchorVersion = 2; }],
  ] as const) {
    const copy = clone(anchor) as unknown as Record<string, any>;
    mutate(copy);
    const result = await verifyGuardAuditAnchor(copy, verifyOptions);
    assert.equal(result.ok, false, `${label} must not verify`);
    assert.ok(result.errors.length > 0);
    if (label === 'extra member' || label === 'extra signer member') {
      assert.ok(codes(result).includes('guard-anchor-malformed'), `${label}: ${codes(result).join(',')}`);
    }
    if (label === 'extra signature member') assert.ok(codes(result).includes('guard-anchor-invalid-signature'));
    if (label === 'anchorVersion') assert.ok(codes(result).includes('guard-anchor-unsupported-version'));
    // Re-signing the tampered body with the guard key makes it valid again for body changes (all members are signed).
    if (!['anchorVersion', 'signature bytes', 'extra signature member'].includes(label)) {
      const unsigned = { ...copy } as Record<string, any>;
      delete unsigned.signature;
      const { signMessage } = await import('../src/index.ts');
      const value = await signMessage(guardAnchorSigningMessage(guardAnchorDigest(unsigned as never)), guardKey.privateKeyJwk);
      const resigned = { ...unsigned, signature: { alg: 'ES256', value } } as unknown as GuardAuditAnchor;
      const resignedResult = await verifyGuardAuditAnchor(resigned, verifyOptions);
      if (label === 'extra member' || label === 'extra signer member') {
        assert.equal(resignedResult.ok, false, `${label}: unknown members are rejected even when signed`);
      } else {
        assert.equal(resignedResult.ok, true, `${label}: re-signed anchor verifies`);
      }
    }
  }
  // Malformed shapes never throw.
  for (const bad of [
    null, undefined, 42, 'anchor', [], {},
    { ...anchor, auditRoot: 'xyz' }, { ...anchor, chainLength: -1 }, { ...anchor, chainLength: '3' },
    { ...anchor, issuedAt: 'not-a-time' }, { ...anchor, signer: null }, { ...anchor, signer: { keyId: '' } },
    { ...anchor, signature: null }, { ...anchor, signature: { alg: 'ES256', value: 'short' } },
    { ...anchor, signature: { alg: 'RS256', value: anchor.signature.value } },
  ]) {
    const result = await verifyGuardAuditAnchor(bad as never, verifyOptions);
    assert.equal(result.ok, false, JSON.stringify(bad));
    assert.equal(result.checks.structure, false);
    assert.ok(result.errors.length > 0);
  }
});
