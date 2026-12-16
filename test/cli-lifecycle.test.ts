import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const CLI = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const RV = fileURLToPath(new URL('../vectors/receipt-v1', import.meta.url));
const CV = fileURLToPath(new URL('../vectors/checkpoint-v1', import.meta.url));

const ISSUER_PUB = join(RV, 'keys', 'test-issuer-key.public.json');
const ISSUER_PRIV = join(RV, 'keys', 'test-issuer-key.private.json');
const OTHER_PUB = join(RV, 'keys', 'test-other-key.public.json');
const CP_PUB = join(CV, 'keys', 'test-checkpoint-key.public.json');
const CP_PRIV = join(CV, 'keys', 'test-checkpoint-key.private.json');
const CP_OTHER_PUB = join(CV, 'keys', 'test-checkpoint-other-key.public.json');
const NOW = '2026-12-16T10:01:30.000Z';
const CHAIN = [1, 2, 3].map((step) => join(CV, 'cases', 'chain', `receipt-${step}.json`));

const tempRoots: string[] = [];
function tempDir(prefix = 'omni-receipt-lifecycle-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempRoots.push(dir);
  return dir;
}
after(() => {
  for (const dir of tempRoots) rmSync(dir, { recursive: true, force: true });
});

function run(args: string[], cwd: string = REPO) {
  const result = spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: 'utf8', timeout: 60_000 });
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

function jsonFile(path: string): any {
  return JSON.parse(readFileSync(path, 'utf8'));
}

function writeReceipts(dir: string, name: string, steps: number[]): string {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(steps.map((step) => jsonFile(join(CV, 'cases', 'chain', `receipt-${step}.json`)))));
  return path;
}

function makeBundle(dir: string): string {
  const script = join(dir, 'make-bundle.mjs');
  const bundlePath = join(dir, 'bundle.json');
  const indexUrl = pathToFileURL(join(REPO, 'src', 'index.ts')).href;
  writeFileSync(script, [
    `import { readFileSync, writeFileSync } from 'node:fs';`,
    `import { createReceiptBundle } from ${JSON.stringify(indexUrl)};`,
    `const chain = ${JSON.stringify(CHAIN)}.map((path) => JSON.parse(readFileSync(path, 'utf8')));`,
    `const issuerPub = JSON.parse(readFileSync(${JSON.stringify(ISSUER_PUB)}, 'utf8'));`,
    `const bundle = createReceiptBundle({ receipts: chain, issuerKeys: [{ keyId: 'test-issuer-key', publicKeyJwk: issuerPub.publicKeyJwk }], createdAt: '2026-12-16T10:02:00.000Z' });`,
    `writeFileSync(${JSON.stringify(bundlePath)}, JSON.stringify(bundle));`,
  ].join('\n'));
  const result = spawnSync(process.execPath, [script], { cwd: dir, encoding: 'utf8', timeout: 60_000 });
  assert.equal(result.status, 0, result.stderr);
  return bundlePath;
}

test('checkpoint create signs a checkpoint from a chain; verify-checkpoint verifies it against the pinned signer key', () => {
  const dir = tempDir();
  const receipts = writeReceipts(dir, 'receipts.json', [1, 2, 3]);
  const cpPath = join(dir, 'checkpoint.json');
  const created = run([
    'checkpoint', 'create', '--receipts', receipts, '--signer-key', CP_PRIV,
    '--signer-key-id', 'test-checkpoint-key', '--signer-name', 'Test checkpoint service',
    '--issued-at', '2026-12-16T10:01:00.000Z', '--out', cpPath, '--json',
  ]);
  assert.equal(created.status, 0, created.stderr);
  const createdJson = JSON.parse(created.stdout);
  assert.equal(createdJson.ok, true);
  assert.equal(createdJson.out, cpPath);
  assert.equal(createdJson.checkpoint.checkpointVersion, 1);
  assert.equal(createdJson.checkpoint.chainId, 'chain-acme-2026-12');
  assert.equal(createdJson.checkpoint.seq, 3);
  assert.equal(createdJson.checkpoint.headReceiptId, 'chain-receipt-0003');
  assert.equal(createdJson.checkpoint.signer.keyId, 'test-checkpoint-key');
  assert.equal(createdJson.checkpoint.signer.name, 'Test checkpoint service');
  // Private key material is never printed or embedded.
  assert.equal(created.stdout.includes('"d"'), false);
  assert.equal(created.stdout.includes('privateKeyJwk'), false);
  assert.equal(JSON.stringify(jsonFile(cpPath)).includes('"d"'), false);

  const verified = run(['verify-checkpoint', cpPath, '--signer-key', CP_PUB, '--now', NOW, '--max-age-ms', '60000', '--expected-signer-key-id', 'test-checkpoint-key', '--json']);
  assert.equal(verified.status, 0, verified.stderr);
  const verifiedJson = JSON.parse(verified.stdout);
  assert.equal(verifiedJson.ok, true);
  assert.equal(verifiedJson.trusted, true);
  assert.equal(verifiedJson.checks.signature, true);
  assert.equal(verifiedJson.checks.signerKeyId, true);

  const human = run(['verify-checkpoint', cpPath, '--signer-key', CP_PUB, '--now', NOW]);
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, /checkpoint: OK/);
  assert.match(human.stdout, /trusted: true/);

  // Wrong signer key / expired freshness fail with exit 1.
  assert.equal(run(['verify-checkpoint', cpPath, '--signer-key', CP_OTHER_PUB, '--json']).status, 1);
  const expired = run(['verify-checkpoint', cpPath, '--signer-key', CP_PUB, '--now', '2026-12-16T10:02:00.001Z', '--max-age-ms', '60000', '--json']);
  assert.equal(expired.status, 1);
  assert.equal(JSON.parse(expired.stdout).errors[0].code, 'checkpoint-expired');

  // Tampered checkpoint fails.
  const tamperedPath = join(dir, 'checkpoint-tampered.json');
  const tampered = jsonFile(cpPath);
  tampered.headDigest = 'f'.repeat(64);
  writeFileSync(tamperedPath, JSON.stringify(tampered));
  const tamperedResult = run(['verify-checkpoint', tamperedPath, '--signer-key', CP_PUB, '--json']);
  assert.equal(tamperedResult.status, 1);
  assert.equal(JSON.parse(tamperedResult.stdout).errors[0].code, 'checkpoint-signature-invalid');

  // Private key in public-key position and missing required flags are exit 2.
  const privateAsSigner = run(['verify-checkpoint', cpPath, '--signer-key', CP_PRIV]);
  assert.equal(privateAsSigner.status, 2);
  assert.match(privateAsSigner.stderr, /private key/i);
  assert.equal(run(['verify-checkpoint', cpPath]).status, 2);
  assert.equal(run(['verify-checkpoint']).status, 2);
  assert.equal(run(['checkpoint', 'create', '--receipts', receipts, '--signer-key', CP_PRIV]).status, 2, 'missing --out');
  assert.equal(run(['checkpoint', 'create', '--receipts', receipts, '--signer-key', CP_PRIV, '--out', cpPath, '--bogus']).status, 2);
});

test('checkpoint create rejects non-chains and malformed input with the documented exit codes', () => {
  const dir = tempDir();
  const full = writeReceipts(dir, 'full.json', [1, 2, 3]);
  const slice = writeReceipts(dir, 'slice.json', [2, 3]);
  const gap = join(dir, 'gap.json');
  writeFileSync(gap, JSON.stringify([jsonFile(CHAIN[0] as string), jsonFile(join(CV, 'cases', 'chain', 'receipt-seq-gap.json'))]));
  const out = join(dir, 'out.json');
  for (const receipts of [slice, gap]) {
    const result = run(['checkpoint', 'create', '--receipts', receipts, '--signer-key', CP_PRIV, '--out', out, '--json']);
    assert.equal(result.status, 1, result.stderr);
    assert.equal(existsSync(out), false, 'no checkpoint should be written for an invalid chain');
  }
  // Receipts may be wrapped as { receipts: [...] }.
  const wrapped = join(dir, 'wrapped.json');
  writeFileSync(wrapped, JSON.stringify({ receipts: jsonFile(full) }));
  const wrappedResult = run(['checkpoint', 'create', '--receipts', wrapped, '--signer-key', CP_PRIV, '--out', out, '--json']);
  assert.equal(wrappedResult.status, 0, wrappedResult.stderr);
  // Unreadable / malformed files and private keys in public-key positions are exit 2.
  assert.equal(run(['checkpoint', 'create', '--receipts', join(dir, 'missing.json'), '--signer-key', CP_PRIV, '--out', out]).status, 2);
  const broken = join(dir, 'broken.json');
  writeFileSync(broken, '{not json');
  assert.equal(run(['checkpoint', 'create', '--receipts', broken, '--signer-key', CP_PRIV, '--out', out]).status, 2);
  const publicAsPrivate = run(['checkpoint', 'create', '--receipts', full, '--signer-key', CP_PUB, '--out', out]);
  assert.equal(publicAsPrivate.status, 2);
  assert.match(publicAsPrivate.stderr, /public key file|private key/i);
  assert.equal(run(['checkpoint', 'create', 'positional']).status, 2);
  assert.equal(run(['checkpoint', 'nope']).status, 2);
});

test('verify-chain --checkpoint verifies the chain and checkpoint together and detects truncation and forks', () => {
  const dir = tempDir();
  const full = writeReceipts(dir, 'full.json', [1, 2, 3]);
  const truncated = writeReceipts(dir, 'truncated.json', [1, 2]);
  const validCp = join(CV, 'cases', 'checkpoint', 'valid.json');
  const forkCp = join(CV, 'cases', 'checkpoint', 'fork-head-digest.json');
  const base = ['--issuer-key', ISSUER_PUB, '--now', NOW];

  const ok = run(['verify-chain', full, ...base, '--checkpoint', validCp, '--checkpoint-key', CP_PUB, '--checkpoint-key-id', 'test-checkpoint-key', '--require-trusted', '--json']);
  assert.equal(ok.status, 0, ok.stderr);
  const okJson = JSON.parse(ok.stdout);
  assert.equal(okJson.ok, true);
  assert.equal(okJson.trusted, true);
  assert.equal(okJson.checkpointSeq, 3);
  assert.equal(okJson.receiptsChecked, 3);
  assert.equal(okJson.checks.chainOk, true);
  assert.equal(okJson.checks.checkpoint.signature, true);

  const human = run(['verify-chain', full, ...base, '--checkpoint', validCp, '--checkpoint-key', CP_PUB]);
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, /chain \+ checkpoint: OK/);
  assert.match(human.stdout, /trusted: true/);

  const trunc = run(['verify-chain', truncated, ...base, '--checkpoint', validCp, '--checkpoint-key', CP_PUB, '--json']);
  assert.equal(trunc.status, 1);
  const truncJson = JSON.parse(trunc.stdout);
  assert.equal(truncJson.ok, false);
  assert.equal(truncJson.trusted, false);
  assert.equal(truncJson.errors[0].code, 'chain-behind-checkpoint');
  assert.equal(truncJson.errors[0].index, 2);
  assert.equal(truncJson.chain.ok, true, 'the truncated chain still verifies on its own');

  const fork = run(['verify-chain', full, ...base, '--checkpoint', forkCp, '--checkpoint-key', CP_PUB, '--json']);
  assert.equal(fork.status, 1);
  const forkJson = JSON.parse(fork.stdout);
  assert.equal(forkJson.ok, false);
  assert.equal(forkJson.errors[0].code, 'checkpoint-fork');

  // Wrong checkpoint signer key fails the checkpoint step but the chain still verifies.
  const wrongSigner = run(['verify-chain', full, ...base, '--checkpoint', validCp, '--checkpoint-key', CP_OTHER_PUB, '--json']);
  assert.equal(wrongSigner.status, 1);
  assert.equal(JSON.parse(wrongSigner.stdout).errors[0].code, 'checkpoint-signature-invalid');
  // Expired checkpoint policy fails the combined result.
  const stale = run(['verify-chain', full, ...base, '--checkpoint', validCp, '--checkpoint-key', CP_PUB, '--checkpoint-max-age-ms', '1000', '--json']);
  assert.equal(stale.status, 1);
  assert.equal(JSON.parse(stale.stdout).errors[0].code, 'checkpoint-expired');

  // Option combinations are usage errors (2).
  assert.equal(run(['verify-chain', full, ...base, '--checkpoint', validCp]).status, 2);
  assert.equal(run(['verify-chain', full, ...base, '--checkpoint-key', CP_PUB]).status, 2);
  assert.equal(run(['verify-chain', full, ...base, '--checkpoint', validCp, '--checkpoint-key', CP_PUB, '--start', '2', '--prev', 'a'.repeat(64)]).status, 2);
  assert.equal(run(['verify-chain', full, ...base, '--require-trusted']).status, 2);
  assert.equal(run(['verify-chain', full, ...base, '--checkpoint', validCp, '--checkpoint-key', CP_PRIV]).status, 2);
  // The checkpoint/chain errors are in the JSON; a human run prints the checkpoint errors too.
  const humanTrunc = run(['verify-chain', truncated, ...base, '--checkpoint', validCp, '--checkpoint-key', CP_PUB]);
  assert.equal(humanTrunc.status, 1);
  assert.match(humanTrunc.stdout, /chain-behind-checkpoint/);
});

test('verify-bundle --checkpoint adds the anchoring check; require-trusted requires both the bundle and checkpoint to be trusted', () => {
  const dir = tempDir();
  const bundle = makeBundle(dir);
  const validCp = join(CV, 'cases', 'checkpoint', 'valid.json');
  const forkCp = join(CV, 'cases', 'checkpoint', 'fork-head-digest.json');
  const base = ['--issuer-key', ISSUER_PUB, '--now', NOW, '--require-trusted'];

  const ok = run(['verify-bundle', bundle, ...base, '--checkpoint', validCp, '--checkpoint-key', CP_PUB, '--json']);
  assert.equal(ok.status, 0, ok.stderr);
  const okJson = JSON.parse(ok.stdout);
  assert.equal(okJson.ok, true);
  assert.equal(okJson.trusted, true);
  assert.equal(okJson.checkpoint.ok, true);
  assert.equal(okJson.checkpoint.trusted, true);
  assert.equal(okJson.checkpoint.receiptsChecked, 3);
  assert.equal(okJson.trust.reason, 'all-signing-keys-pinned');

  const human = run(['verify-bundle', bundle, '--issuer-key', ISSUER_PUB, '--now', NOW, '--checkpoint', validCp, '--checkpoint-key', CP_PUB]);
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, /bundle: OK/);
  assert.match(human.stdout, /chain \+ checkpoint: OK/);

  // Fork: the bundle itself still verifies, but the combined result and trust fail.
  const fork = run(['verify-bundle', bundle, '--issuer-key', ISSUER_PUB, '--now', NOW, '--checkpoint', forkCp, '--checkpoint-key', CP_PUB, '--require-trusted', '--json']);
  assert.equal(fork.status, 1);
  const forkJson = JSON.parse(fork.stdout);
  assert.equal(forkJson.ok, false);
  assert.equal(forkJson.trusted, false);
  assert.equal(forkJson.checkpoint.ok, false);
  assert.equal(forkJson.checkpoint.errors[0].code, 'checkpoint-fork');
  // Without --require-trusted the fork is still a verification failure (exit 1).
  assert.equal(run(['verify-bundle', bundle, '--issuer-key', ISSUER_PUB, '--now', NOW, '--checkpoint', forkCp, '--checkpoint-key', CP_PUB]).status, 1);

  // Wrong checkpoint signer key.
  const wrongKey = run(['verify-bundle', bundle, '--issuer-key', ISSUER_PUB, '--now', NOW, '--checkpoint', validCp, '--checkpoint-key', CP_OTHER_PUB, '--json']);
  assert.equal(wrongKey.status, 1);
  assert.equal(JSON.parse(wrongKey.stdout).checkpoint.errors[0].code, 'checkpoint-signature-invalid');

  // --checkpoint requires exactly one pinned issuer key, at most one approver key, and a checkpoint key.
  assert.equal(run(['verify-bundle', bundle, '--now', NOW, '--checkpoint', validCp, '--checkpoint-key', CP_PUB]).status, 2, 'no issuer pin');
  assert.equal(run(['verify-bundle', bundle, '--issuer-key', ISSUER_PUB, '--issuer-key', OTHER_PUB, '--now', NOW, '--checkpoint', validCp, '--checkpoint-key', CP_PUB]).status, 2, 'two issuer pins');
  assert.equal(run(['verify-bundle', bundle, '--issuer-key', ISSUER_PUB, '--now', NOW, '--checkpoint', validCp]).status, 2, 'no checkpoint key');
  assert.equal(run(['verify-bundle', bundle, '--issuer-key', ISSUER_PUB, '--now', NOW, '--checkpoint-key', CP_PUB]).status, 2, 'checkpoint key without checkpoint');
  assert.equal(run(['verify-bundle', bundle, '--issuer-key', ISSUER_PUB, '--now', NOW, '--chain-start', '2', '--chain-prev', 'a'.repeat(64), '--checkpoint', validCp, '--checkpoint-key', CP_PUB]).status, 2, 'chain slice cannot be combined with a checkpoint');
});

test('rotation create / verify-rotation sign and verify a rotation statement with the old key pinned', () => {
  const dir = tempDir();
  const statementPath = join(dir, 'rotation.json');
  const created = run([
    'rotation', 'create', '--old-key', ISSUER_PRIV, '--new-key', OTHER_PUB,
    '--old-key-id', 'test-issuer-key', '--new-key-id', 'test-other-key',
    '--issued-at', '2026-12-16T10:00:00.000Z', '--not-before', '2026-12-16T10:05:00.000Z',
    '--reason', 'routine rotation', '--out', statementPath, '--json',
  ]);
  assert.equal(created.status, 0, created.stderr);
  const createdJson = JSON.parse(created.stdout);
  assert.equal(createdJson.ok, true);
  assert.equal(createdJson.out, statementPath);
  assert.equal(createdJson.statement.rotationVersion, 1);
  assert.equal(createdJson.statement.oldKey.keyId, 'test-issuer-key');
  assert.equal(createdJson.statement.newKey.keyId, 'test-other-key');
  assert.equal(createdJson.statement.notBefore, '2026-12-16T10:05:00.000Z');
  assert.equal(created.stdout.includes('"d"'), false);
  assert.equal(created.stdout.includes('privateKeyJwk'), false);
  assert.equal(JSON.stringify(jsonFile(statementPath)).includes('"d"'), false);

  const verified = run(['verify-rotation', statementPath, '--old-key', ISSUER_PUB, '--old-key-id', 'test-issuer-key', '--now', '2026-12-16T10:06:00.000Z', '--json']);
  assert.equal(verified.status, 0, verified.stderr);
  const verifiedJson = JSON.parse(verified.stdout);
  assert.equal(verifiedJson.ok, true);
  assert.equal(verifiedJson.trusted, true);
  assert.equal(verifiedJson.checks.effective, true);
  // The `rotation verify` spelling is accepted too.
  const alias = run(['rotation', 'verify', statementPath, '--old-key-fingerprint', verifiedJson.oldKeyFingerprint, '--now', '2026-12-16T10:06:00.000Z', '--json']);
  assert.equal(alias.status, 0, alias.stderr);
  assert.equal(JSON.parse(alias.stdout).ok, true);

  // Not yet effective -> exit 1.
  const early = run(['verify-rotation', statementPath, '--old-key', ISSUER_PUB, '--now', '2026-12-16T10:04:00.000Z', '--json']);
  assert.equal(early.status, 1);
  assert.equal(JSON.parse(early.stdout).errors[0].code, 'rotation-not-yet-effective');
  // Wrong pinned old key -> exit 1.
  const wrong = run(['verify-rotation', statementPath, '--old-key', OTHER_PUB, '--json']);
  assert.equal(wrong.status, 1);
  assert.equal(JSON.parse(wrong.stdout).errors[0].code, 'rotation-old-key-mismatch');
  // Missing pin -> exit 2; private key in public position -> exit 2.
  assert.equal(run(['verify-rotation', statementPath]).status, 2);
  const privatePin = run(['verify-rotation', statementPath, '--old-key', ISSUER_PRIV]);
  assert.equal(privatePin.status, 2);
  assert.match(privatePin.stderr, /private key/i);
  // Tampered statement -> exit 1.
  const tamperedPath = join(dir, 'rotation-tampered.json');
  const tampered = jsonFile(statementPath);
  tampered.newKey.keyId = 'attacker-key';
  writeFileSync(tamperedPath, JSON.stringify(tampered));
  const tamperedResult = run(['verify-rotation', tamperedPath, '--old-key', ISSUER_PUB, '--json']);
  assert.equal(tamperedResult.status, 1);
  assert.equal(JSON.parse(tamperedResult.stdout).errors[0].code, 'rotation-signature-invalid');

  // create: same key as new, notBefore before issuedAt, private key as new key -> exit 1/2 as documented.
  assert.equal(run(['rotation', 'create', '--old-key', ISSUER_PRIV, '--new-key', ISSUER_PUB, '--out', join(dir, 'x.json')]).status, 1, 'same key under different ids is rejected');
  assert.equal(run(['rotation', 'create', '--old-key', ISSUER_PRIV, '--new-key', OTHER_PUB, '--issued-at', '2026-12-16T10:00:00.000Z', '--not-before', '2026-12-16T09:00:00.000Z', '--out', join(dir, 'x.json')]).status, 1);
  assert.equal(run(['rotation', 'create', '--old-key', ISSUER_PRIV, '--new-key', ISSUER_PRIV, '--out', join(dir, 'x.json')]).status, 2, 'private key in public-key position');
  assert.equal(run(['rotation', 'create', '--old-key', ISSUER_PRIV, '--new-key', OTHER_PUB]).status, 2, 'missing --out');
  assert.equal(run(['rotation', 'nope']).status, 2);
});

test('revocation create / verify-revocation sign a list and enforce the pinned revoker and freshness policy', () => {
  const dir = tempDir();
  const entries = join(dir, 'entries.json');
  writeFileSync(entries, JSON.stringify([
    { kind: 'receipt', id: 'chain-receipt-0002', revokedAt: '2026-12-16T10:02:00.000Z', reason: 'test' },
    { kind: 'key', id: 'test-other-key', fingerprint: jsonFile(join(RV, 'keys', 'test-other-key.public.json')).keyFingerprint, revokedAt: '2026-12-16T10:02:00.000Z' },
  ]));
  const listPath = join(dir, 'list.json');
  const created = run([
    'revocation', 'create', '--entries', entries, '--signer-key', ISSUER_PRIV, '--signer-key-id', 'test-issuer-key',
    '--list-id', 'list-1', '--issued-at', '2026-12-16T10:03:00.000Z', '--next-update-at', '2026-12-16T11:03:00.000Z',
    '--out', listPath, '--json',
  ]);
  assert.equal(created.status, 0, created.stderr);
  const createdJson = JSON.parse(created.stdout);
  assert.equal(createdJson.ok, true);
  assert.equal(createdJson.list.revocationVersion, 1);
  assert.equal(createdJson.list.listId, 'list-1');
  assert.equal(createdJson.list.entries.length, 2);
  assert.equal(createdJson.list.nextUpdateAt, '2026-12-16T11:03:00.000Z');
  assert.equal(created.stdout.includes('"d"'), false);
  assert.equal(JSON.stringify(jsonFile(listPath)).includes('"d"'), false);

  const verified = run(['verify-revocation', listPath, '--revoker-key', ISSUER_PUB, '--now', '2026-12-16T10:04:00.000Z', '--require-fresh', '--json']);
  assert.equal(verified.status, 0, verified.stderr);
  const verifiedJson = JSON.parse(verified.stdout);
  assert.equal(verifiedJson.ok, true);
  assert.equal(verifiedJson.trusted, true);
  assert.equal(verifiedJson.listId, 'list-1');
  assert.equal(verifiedJson.checks.freshness, true);

  // Wrong revoker key -> exit 1.
  const wrong = run(['verify-revocation', listPath, '--revoker-key', OTHER_PUB, '--now', '2026-12-16T10:04:00.000Z', '--json']);
  assert.equal(wrong.status, 1);
  assert.equal(JSON.parse(wrong.stdout).errors[0].code, 'revocation-signature-invalid');
  // Expired (nextUpdateAt reached) -> exit 1.
  const expired = run(['verify-revocation', listPath, '--revoker-key', ISSUER_PUB, '--now', '2026-12-16T11:03:00.000Z', '--json']);
  assert.equal(expired.status, 1);
  assert.equal(JSON.parse(expired.stdout).errors[0].code, 'revocation-list-expired');
  // Future-dated list -> exit 1.
  const future = run(['verify-revocation', listPath, '--revoker-key', ISSUER_PUB, '--now', '2026-12-16T10:02:00.000Z', '--json']);
  assert.equal(future.status, 1);
  assert.equal(JSON.parse(future.stdout).errors[0].code, 'revocation-list-not-yet-valid');

  // A list with no nextUpdateAt: --require-fresh makes it stale (exit 1); without it, verified.
  const noBoundPath = join(dir, 'no-bound.json');
  const noBoundCreated = run(['revocation', 'create', '--entries', entries, '--signer-key', ISSUER_PRIV, '--list-id', 'no-bound', '--issued-at', '2026-12-16T10:03:00.000Z', '--out', noBoundPath, '--json']);
  assert.equal(noBoundCreated.status, 0, noBoundCreated.stderr);
  assert.equal(run(['verify-revocation', noBoundPath, '--revoker-key', ISSUER_PUB, '--now', '2026-12-16T10:04:00.000Z', '--json']).status, 0);
  const stale = run(['verify-revocation', noBoundPath, '--revoker-key', ISSUER_PUB, '--now', '2026-12-16T10:04:00.000Z', '--require-fresh', '--json']);
  assert.equal(stale.status, 1);
  assert.equal(JSON.parse(stale.stdout).errors[0].code, 'revocation-list-stale');

  // Entries file must be an array or { entries: [...] }; malformed / private key / missing flags -> exit 2.
  const wrapped = join(dir, 'entries-wrapped.json');
  writeFileSync(wrapped, JSON.stringify({ entries: [{ kind: 'receipt', id: 'rcpt-x' }] }));
  assert.equal(run(['revocation', 'create', '--entries', wrapped, '--signer-key', ISSUER_PRIV, '--out', join(dir, 'wrapped-list.json')]).status, 0);
  const badEntries = join(dir, 'entries-bad.json');
  writeFileSync(badEntries, JSON.stringify({ nope: true }));
  assert.equal(run(['revocation', 'create', '--entries', badEntries, '--signer-key', ISSUER_PRIV, '--out', join(dir, 'bad.json')]).status, 2);
  assert.equal(run(['revocation', 'create', '--entries', entries, '--signer-key', ISSUER_PRIV]).status, 2, 'missing --out');
  const privateRevoker = run(['verify-revocation', listPath, '--revoker-key', ISSUER_PRIV]);
  assert.equal(privateRevoker.status, 2);
  assert.match(privateRevoker.stderr, /private key/i);
  assert.equal(run(['verify-revocation', listPath]).status, 2);
  // Duplicate entries and same-kind duplicates are create failures (exit 1).
  const dupEntries = join(dir, 'entries-dup.json');
  writeFileSync(dupEntries, JSON.stringify([{ kind: 'receipt', id: 'same' }, { kind: 'receipt', id: 'same' }]));
  assert.equal(run(['revocation', 'create', '--entries', dupEntries, '--signer-key', ISSUER_PRIV, '--out', join(dir, 'dup.json')]).status, 1);
  assert.equal(run(['revocation', 'nope']).status, 2);
});

test('check-revocation authenticates lists with pinned revoker keys, then matches receipts, approvals and keys', () => {
  const dir = tempDir();
  const entries = join(dir, 'entries.json');
  writeFileSync(entries, JSON.stringify([
    { kind: 'receipt', id: 'chain-receipt-0002', revokedAt: '2026-12-16T10:02:00.000Z' },
    { kind: 'approval', id: 'appr-revocation-1', revokedAt: '2026-12-16T10:02:00.000Z' },
    { kind: 'key', id: 'test-other-key', revokedAt: '2026-12-16T10:02:00.000Z' },
  ]));
  const listPath = join(dir, 'list.json');
  const created = run([
    'revocation', 'create', '--entries', entries, '--signer-key', ISSUER_PRIV, '--signer-key-id', 'test-issuer-key',
    '--list-id', 'list-1', '--issued-at', '2026-12-16T10:03:00.000Z', '--next-update-at', '2026-12-16T11:03:00.000Z',
    '--out', listPath, '--json',
  ]);
  assert.equal(created.status, 0, created.stderr);
  const receipt2 = join(CV, 'cases', 'chain', 'receipt-2.json');
  const receipt1 = join(CV, 'cases', 'chain', 'receipt-1.json');
  const base = ['--list', listPath, '--revoker-key', ISSUER_PUB, '--now', '2026-12-16T10:04:00.000Z'];

  const revoked = run(['check-revocation', '--receipt', receipt2, ...base, '--json']);
  assert.equal(revoked.status, 1);
  const revokedJson = JSON.parse(revoked.stdout);
  assert.equal(revokedJson.ok, false);
  assert.equal(revokedJson.revoked, true);
  assert.equal(revokedJson.lists[0].ok, true);
  assert.equal(revokedJson.matches[0].match.kind, 'receipt');
  assert.equal(revokedJson.matches[0].match.id, 'chain-receipt-0002');

  const notRevoked = run(['check-revocation', '--receipt', receipt1, ...base, '--json']);
  assert.equal(notRevoked.status, 0, notRevoked.stderr);
  const notRevokedJson = JSON.parse(notRevoked.stdout);
  assert.equal(notRevokedJson.ok, true);
  assert.equal(notRevokedJson.revoked, false);
  assert.deepEqual(notRevokedJson.matches, []);

  // A key entry matches the issuer/approver key ids derived from the subject flags.
  const byIssuerKey = run(['check-revocation', '--receipt', receipt1, '--issuer-key-id', 'test-other-key', ...base, '--json']);
  assert.equal(byIssuerKey.status, 1);
  assert.equal(JSON.parse(byIssuerKey.stdout).matches[0].match.kind, 'key');

  // A bundle subject checks every bundled receipt.
  const bundle = makeBundle(dir);
  // The bundle holds chain-receipt-0001..0003, so receipt-2's entry revokes it.
  const bundleCheck = run(['check-revocation', '--bundle', bundle, ...base, '--json']);
  assert.equal(bundleCheck.status, 1);
  const bundleJson = JSON.parse(bundleCheck.stdout);
  assert.equal(bundleJson.revoked, true);
  assert.match(bundleJson.matches[0].source, /^receipt\[\d+\]$/);

  // Approval subject: create a list that revokes the approval id, then check an approval object.
  const approval = issueApprovalViaChild(dir);
  const approvalEntries = join(dir, 'approval-entries.json');
  writeFileSync(approvalEntries, JSON.stringify([{ kind: 'approval', id: approval.payload.approvalId, revokedAt: '2026-12-16T10:02:00.000Z' }]));
  const approvalList = join(dir, 'approval-list.json');
  const approvalCreated = run([
    'revocation', 'create', '--entries', approvalEntries, '--signer-key', ISSUER_PRIV, '--list-id', 'approval-list',
    '--issued-at', '2026-12-16T10:03:00.000Z', '--next-update-at', '2026-12-16T11:03:00.000Z', '--out', approvalList,
  ]);
  assert.equal(approvalCreated.status, 0, approvalCreated.stderr);
  const approvalFile = join(dir, 'approval.json');
  writeFileSync(approvalFile, JSON.stringify(approval));
  const approvalCheck = run(['check-revocation', '--approval', approvalFile, '--list', approvalList, '--revoker-key', ISSUER_PUB, '--now', '2026-12-16T10:04:00.000Z', '--json']);
  assert.equal(approvalCheck.status, 1);
  const approvalJson = JSON.parse(approvalCheck.stdout);
  assert.equal(approvalJson.revoked, true);
  assert.equal(approvalJson.matches[0].match.kind, 'approval');

  // A list signed by an unpinned revoker is NOT used for matching: exit 1, no matches.
  const wrongRevoker = run(['check-revocation', '--receipt', receipt2, '--list', listPath, '--revoker-key', OTHER_PUB, '--now', '2026-12-16T10:04:00.000Z', '--json']);
  assert.equal(wrongRevoker.status, 1);
  const wrongJson = JSON.parse(wrongRevoker.stdout);
  assert.equal(wrongJson.ok, false);
  assert.equal(wrongJson.revoked, false);
  assert.equal(wrongJson.lists[0].ok, false);
  // A list past its nextUpdateAt (stale/expired) is not used for matching either.
  const stale = run(['check-revocation', '--receipt', receipt2, '--list', listPath, '--revoker-key', ISSUER_PUB, '--now', '2026-12-16T11:03:00.000Z', '--json']);
  assert.equal(stale.status, 1);
  assert.equal(JSON.parse(stale.stdout).revoked, false);
  assert.equal(JSON.parse(stale.stdout).lists[0].ok, false);

  // Usage errors.
  assert.equal(run(['check-revocation', '--receipt', receipt2, '--revoker-key', ISSUER_PUB]).status, 2, 'no --list');
  assert.equal(run(['check-revocation', '--receipt', receipt2, '--list', listPath]).status, 2, 'no --revoker-key');
  assert.equal(run(['check-revocation', ...base]).status, 2, 'no subject');
  assert.equal(run(['check-revocation', '--receipt', receipt2, '--bundle', makeBundle(dir), ...base]).status, 2, 'two subjects');
});

function issueApprovalViaChild(dir: string): any {
  // Issue an approval attestation through the library in a child process (the test itself stays synchronous).
  const script = join(dir, 'make-approval.mjs');
  const approvalPath = join(dir, 'approval.json');
  const indexUrl = pathToFileURL(join(REPO, 'src', 'index.ts')).href;
  const approverPriv = join(RV, 'keys', 'test-approver-key.private.json');
  writeFileSync(script, [
    `import { readFileSync, writeFileSync } from 'node:fs';`,
    `import { issueApprovalAttestation } from ${JSON.stringify(indexUrl)};`,
    `const priv = JSON.parse(readFileSync(${JSON.stringify(approverPriv)}, 'utf8'));`,
    `const approval = await issueApprovalAttestation({ approver: 'human-cli', approverKeyId: 'test-approver-key', privateKeyJwk: priv.privateKeyJwk, actor: 'agent-cli', service: 'github', action: 'pr.merge', resource: 'acme/web#7', params: { repo: 'acme/web' }, approvalId: 'appr-revocation-1', approvedAt: '2026-12-16T10:00:00.000Z', expiresAt: '2026-12-16T10:15:00.000Z' });`,
    `writeFileSync(${JSON.stringify(approvalPath)}, JSON.stringify(approval));`,
  ].join('\n'));
  const result = spawnSync(process.execPath, [script], { cwd: dir, encoding: 'utf8', timeout: 60_000 });
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(readFileSync(approvalPath, 'utf8'));
}

test('new commands appear in help and command help, and private key material is never echoed', () => {
  const help = run(['--help']);
  assert.equal(help.status, 0);
  for (const command of ['checkpoint', 'verify-checkpoint', 'rotation', 'verify-rotation', 'revocation', 'verify-revocation', 'check-revocation', '--checkpoint-key']) {
    assert.match(help.stdout, new RegExp(command.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
  }
  for (const command of ['checkpoint', 'verify-checkpoint', 'rotation', 'verify-rotation', 'revocation', 'verify-revocation', 'check-revocation']) {
    const commandHelp = run([command, '--help']);
    assert.equal(commandHelp.status, 0, `${command} --help`);
    assert.match(commandHelp.stdout, /USAGE/);
  }
  // Private key plaintext (the d value) never appears in any output.
  const dir = tempDir();
  const entries = join(dir, 'e.json');
  writeFileSync(entries, JSON.stringify([{ kind: 'receipt', id: 'x' }]));
  const d = jsonFile(ISSUER_PRIV).privateKeyJwk.d as string;
  const commands = [
    ['keygen', '--out-dir', join(dir, 'keys'), '--json'],
    ['checkpoint', 'create', '--receipts', writeReceipts(dir, 'r.json', [1, 2, 3]), '--signer-key', CP_PRIV, '--out', join(dir, 'cp.json'), '--json'],
    ['rotation', 'create', '--old-key', ISSUER_PRIV, '--new-key', OTHER_PUB, '--out', join(dir, 'rot.json'), '--json'],
    ['revocation', 'create', '--entries', entries, '--signer-key', ISSUER_PRIV, '--out', join(dir, 'list.json'), '--json'],
  ];
  for (const command of commands) {
    const result = run(command);
    assert.equal(result.status, 0, `${command.join(' ')}: ${result.stderr}`);
    assert.equal(result.stdout.includes(d), false, `${command[0]} echoed the private key`);
    assert.equal(result.stderr.includes(d), false, `${command[0]} echoed the private key on stderr`);
  }
});
