import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { keyIdFromPublicKeyJwk, receiptDigest } from '../src/index.ts';
import type { Receipt } from '../src/index.ts';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const CLI = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const VECTORS = fileURLToPath(new URL('../vectors/receipt-v1', import.meta.url));
const PKG_VERSION = (JSON.parse(readFileSync(join(REPO, 'package.json'), 'utf8')) as { version: string }).version;
const NOW = '2026-12-16T10:01:00.000Z';

const tempRoots: string[] = [];
function tempDir(prefix = 'omni-receipt-cli-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempRoots.push(dir);
  return dir;
}
after(() => {
  for (const dir of tempRoots) rmSync(dir, { recursive: true, force: true });
});

function run(args: string[], cwd: string = REPO) {
  const result = spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: 'utf8', timeout: 60_000 });
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '', signal: result.signal };
}

function jsonFile(path: string): any {
  return JSON.parse(readFileSync(path, 'utf8'));
}

const vec = (...parts: string[]): string => join(VECTORS, ...parts);
const ISSUER_PUB = vec('keys', 'test-issuer-key.public.json');
const ISSUER_PRIV = vec('keys', 'test-issuer-key.private.json');
const APPROVER_PUB = vec('keys', 'test-approver-key.public.json');
const OTHER_PUB = vec('keys', 'test-other-key.public.json');
const VALID_APPROVAL = vec('cases', 'receipt', 'valid-with-approval.json');
const VALID_PLAIN = vec('cases', 'receipt', 'valid-without-approval.json');
const TAMPERED = vec('cases', 'receipt', 'tampered-outcome.json');

const verifyArgs = ['--issuer', ISSUER_PUB, '--approver', APPROVER_PUB, '--now', NOW, '--require-approval'];

test('keygen writes key files, prints paths only, refuses overwrite without --force and never prints private material', () => {
  const dir = join(tempDir(), 'keys');
  const first = run(['keygen', '--out-dir', dir]);
  assert.equal(first.status, 0, first.stderr);
  assert.match(first.stdout, /issuer/);
  assert.match(first.stdout, /approver/);
  assert.equal(first.stdout.includes('"d"'), false, 'keygen must not print private key material');
  assert.equal(first.stdout.includes('privateKeyJwk'), false, 'keygen must not print private key material');
  assert.match(first.stderr, /^$/);
  const issuer = jsonFile(join(dir, 'issuer.public.json'));
  const issuerPrivate = jsonFile(join(dir, 'issuer.private.json'));
  assert.equal(issuer.role, 'issuer');
  assert.equal(issuer.publicKeyJwk.d, undefined);
  assert.equal(typeof issuerPrivate.privateKeyJwk.d, 'string');
  assert.equal(issuer.keyId, keyIdFromPublicKeyJwk(issuer.publicKeyJwk));
  assert.equal(issuer.keyId, issuerPrivate.keyId);
  assert.match(issuerPrivate.warning, /PRIVATE KEY/);
  for (const name of ['issuer.public.json', 'issuer.private.json', 'approver.public.json', 'approver.private.json']) {
    assert.equal(existsSync(join(dir, name)), true, name);
  }
  const before = readFileSync(join(dir, 'issuer.private.json'), 'utf8');

  // Refuses to overwrite without --force, leaving files untouched.
  const refused = run(['keygen', '--out-dir', dir]);
  assert.equal(refused.status, 2);
  assert.match(refused.stderr, /refusing to overwrite/);
  assert.equal(readFileSync(join(dir, 'issuer.private.json'), 'utf8'), before);

  // --force overwrites with fresh keys.
  const forced = run(['keygen', '--out-dir', dir, '--force', '--json']);
  assert.equal(forced.status, 0, forced.stderr);
  const manifest = JSON.parse(forced.stdout) as { outDir: string; files: Array<{ role: string; keyId: string; publicKey: string; privateKey: string }> };
  assert.equal(manifest.files.length, 2);
  assert.notEqual(manifest.files[0]?.keyId, issuer.keyId);
  assert.notEqual(readFileSync(join(dir, 'issuer.private.json'), 'utf8'), before);

  // --role issuer writes only the issuer pair.
  const issuerOnlyDir = join(tempDir(), 'issuer-only');
  const issuerOnly = run(['keygen', '--out-dir', issuerOnlyDir, '--role', 'issuer']);
  assert.equal(issuerOnly.status, 0, issuerOnly.stderr);
  assert.equal(existsSync(join(issuerOnlyDir, 'issuer.public.json')), true);
  assert.equal(existsSync(join(issuerOnlyDir, 'approver.public.json')), false);

  // Usage errors.
  assert.equal(run(['keygen', '--role', 'robot']).status, 2);
  assert.equal(run(['keygen', 'extra-positional']).status, 2);
  assert.equal(run(['keygen', '--out-dir']).status, 2);
});

test('verify reports OK for a valid receipt and exit 1 with error codes for failures', () => {
  const ok = run(['verify', VALID_APPROVAL, ...verifyArgs, '--json']);
  assert.equal(ok.status, 0, ok.stderr);
  const okResult = JSON.parse(ok.stdout);
  assert.equal(okResult.ok, true);
  assert.equal(okResult.checks.signature, true);
  assert.equal(okResult.checks.approval, true);
  assert.equal(okResult.digest, receiptDigest(jsonFile(VALID_APPROVAL) as Receipt));
  assert.deepEqual(okResult.errors, []);

  const human = run(['verify', VALID_APPROVAL, ...verifyArgs]);
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, /receipt: OK/);
  assert.match(human.stdout, /signature=true/);

  const tampered = run(['verify', TAMPERED, ...verifyArgs, '--json']);
  assert.equal(tampered.status, 1);
  const tamperedResult = JSON.parse(tampered.stdout);
  assert.equal(tamperedResult.ok, false);
  assert.deepEqual(tamperedResult.errors.map((issue: { code: string }) => issue.code), ['signature-invalid']);
  const tamperedHuman = run(['verify', TAMPERED, ...verifyArgs]);
  assert.equal(tamperedHuman.status, 1);
  assert.match(tamperedHuman.stdout, /receipt: FAILED/);
  assert.match(tamperedHuman.stdout, /signature-invalid/);

  const wrongKey = run(['verify', VALID_APPROVAL, '--issuer', OTHER_PUB, '--approver', APPROVER_PUB, '--now', NOW, '--require-approval', '--json']);
  assert.equal(wrongKey.status, 1);
  assert.deepEqual(JSON.parse(wrongKey.stdout).errors.map((issue: { code: string }) => issue.code), ['signature-invalid']);

  const missingApproverKey = run(['verify', VALID_APPROVAL, '--issuer', ISSUER_PUB, '--now', NOW, '--require-approval', '--json']);
  assert.equal(missingApproverKey.status, 1);
  assert.deepEqual(JSON.parse(missingApproverKey.stdout).errors.map((issue: { code: string }) => issue.code), ['approver-key-missing']);

  const missingApproval = run(['verify', VALID_PLAIN, '--issuer', ISSUER_PUB, '--require-approval', '--json']);
  assert.equal(missingApproval.status, 1);
  assert.deepEqual(JSON.parse(missingApproval.stdout).errors.map((issue: { code: string }) => issue.code), ['approval-missing']);

  const expired = run(['verify', VALID_APPROVAL, '--issuer', ISSUER_PUB, '--approver', APPROVER_PUB, '--now', '2026-12-16T10:15:00.000Z', '--require-approval', '--json']);
  assert.equal(expired.status, 1);
  assert.deepEqual(JSON.parse(expired.stdout).errors.map((issue: { code: string }) => issue.code), ['approval-expired']);
});

test('verify supports --params, rejects private key files and invalid usage with exit 2', () => {
  const dir = tempDir();
  const matching = join(dir, 'params-match.json');
  writeFileSync(matching, JSON.stringify({ mergeMethod: 'squash', repo: 'acme/web', pullNumber: 73 }));
  const different = join(dir, 'params-different.json');
  writeFileSync(different, JSON.stringify({ repo: 'acme/web', pullNumber: 74, mergeMethod: 'squash' }));

  const ok = run(['verify', VALID_APPROVAL, ...verifyArgs, '--params', matching, '--json']);
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout).checks.params, true);

  const mismatch = run(['verify', VALID_APPROVAL, ...verifyArgs, '--params', different, '--json']);
  assert.equal(mismatch.status, 1);
  const mismatchResult = JSON.parse(mismatch.stdout);
  assert.deepEqual(mismatchResult.errors.map((issue: { code: string }) => issue.code), ['params-mismatch']);
  assert.equal(mismatchResult.checks.params, false);

  // A private key file is never accepted as a public key argument.
  const privateAsIssuer = run(['verify', VALID_APPROVAL, '--issuer', ISSUER_PRIV, '--approver', APPROVER_PUB, '--now', NOW, '--require-approval']);
  assert.equal(privateAsIssuer.status, 2);
  assert.match(privateAsIssuer.stderr, /private key/i);
  assert.equal(privateAsIssuer.stdout.includes('privateKeyJwk'), false);

  // Usage / IO errors are exit 2, not verification failures.
  assert.equal(run(['verify', VALID_APPROVAL, '--approver', APPROVER_PUB]).status, 2);
  assert.equal(run(['verify', join(dir, 'missing.json'), '--issuer', ISSUER_PUB]).status, 2);
  assert.equal(run(['verify', VALID_APPROVAL, '--issuer', ISSUER_PUB, '--now', 'not-a-time']).status, 2);
  assert.equal(run(['verify', VALID_APPROVAL, '--issuer', ISSUER_PUB, '--bogus-flag']).status, 2);
  assert.equal(run(['verify', '--issuer', ISSUER_PUB]).status, 2);
  assert.equal(run(['verify', VALID_APPROVAL, '--issuer', ISSUER_PUB, '--issuer', OTHER_PUB]).status, 2);
  const brokenJson = join(dir, 'broken.json');
  writeFileSync(brokenJson, '{not json');
  assert.equal(run(['verify', brokenJson, '--issuer', ISSUER_PUB]).status, 2);
});

test('inspect and digest report the signed fields and canonical digest without verifying', () => {
  const inspect = run(['inspect', VALID_APPROVAL, '--json']);
  assert.equal(inspect.status, 0, inspect.stderr);
  const summary = JSON.parse(inspect.stdout);
  const receipt = jsonFile(VALID_APPROVAL) as Receipt;
  assert.equal(summary.verified, false);
  assert.equal(summary.formatVersion, 1);
  assert.equal(summary.id, receipt.body.id);
  assert.equal(summary.digest, receiptDigest(receipt));
  assert.equal(summary.approval.present, true);
  assert.equal(summary.approval.approvalId, receipt.body.approval?.payload.approvalId);
  assert.equal(summary.approval.approver.keyId, receipt.body.approval?.payload.approver.keyId);
  assert.equal(typeof summary.approval.payloadDigest, 'string');
  assert.ok(Array.isArray(summary.notes) && summary.notes.some((note: string) => /does not verify/.test(note)));

  const human = run(['inspect', VALID_APPROVAL]);
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, /NOT VERIFIED/);
  assert.match(human.stdout, new RegExp(receipt.body.id));

  const notAReceipt = run(['inspect', vec('cases', 'receipt', 'not-a-receipt.json')]);
  assert.equal(notAReceipt.status, 1);
  assert.equal(run(['inspect']).status, 2);

  const digest = run(['digest', VALID_APPROVAL]);
  assert.equal(digest.status, 0, digest.stderr);
  assert.equal(digest.stdout.trim(), receiptDigest(receipt));
  assert.equal(run(['digest', join(tempDir(), 'missing.json')]).status, 2);
  // A receipt body alone is also accepted.
  const dir = tempDir();
  const bodyFile = join(dir, 'body.json');
  writeFileSync(bodyFile, JSON.stringify(receipt.body));
  const bodyDigest = run(['digest', bodyFile]);
  assert.equal(bodyDigest.status, 0, bodyDigest.stderr);
  assert.equal(bodyDigest.stdout.trim(), receiptDigest(receipt.body));
});

test('verify-chain verifies complete chains, detects tampering and requires anchors for slices', () => {
  const dir = tempDir();
  const chain = [1, 2, 3].map((step) => jsonFile(vec('cases', 'chain', `receipt-${step}.json`)) as Receipt);
  const chainFile = join(dir, 'chain.json');
  writeFileSync(chainFile, JSON.stringify(chain));
  const tamperedFile = join(dir, 'chain-tampered.json');
  writeFileSync(tamperedFile, JSON.stringify([chain[0], jsonFile(vec('cases', 'chain', 'receipt-2-tampered.json')), chain[2]]));
  const sliceFile = join(dir, 'chain-slice.json');
  writeFileSync(sliceFile, JSON.stringify([chain[1], chain[2]]));
  const wrappedFile = join(dir, 'chain-wrapped.json');
  writeFileSync(wrappedFile, JSON.stringify({ receipts: chain }));

  const ok = run(['verify-chain', chainFile, '--issuer-key', ISSUER_PUB, '--json']);
  assert.equal(ok.status, 0, ok.stderr);
  const okResult = JSON.parse(ok.stdout);
  assert.equal(okResult.ok, true);
  assert.equal(okResult.checked, 3);
  assert.deepEqual(okResult.errors, []);

  const human = run(['verify-chain', chainFile, '--issuer', ISSUER_PUB]);
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, /chain: OK/);
  assert.match(human.stdout, /checked: 3/);

  const wrapped = run(['verify-chain', wrappedFile, '--issuer-key', ISSUER_PUB, '--json']);
  assert.equal(wrapped.status, 0, wrapped.stderr);
  assert.equal(JSON.parse(wrapped.stdout).checked, 3);

  const tampered = run(['verify-chain', tamperedFile, '--issuer-key', ISSUER_PUB, '--json']);
  assert.equal(tampered.status, 1);
  const tamperedResult = JSON.parse(tampered.stdout);
  assert.equal(tamperedResult.ok, false);
  assert.equal(tamperedResult.checked, 1);
  assert.equal(tamperedResult.errors[0].code, 'signature-invalid');
  assert.equal(tamperedResult.errors[0].index, 1);
  assert.equal(tamperedResult.errors[0].seq, 2);

  const unanchored = run(['verify-chain', sliceFile, '--issuer-key', ISSUER_PUB, '--start', '2', '--json']);
  assert.equal(unanchored.status, 1);
  assert.equal(JSON.parse(unanchored.stdout).errors[0].code, 'chain-start-unanchored');

  const anchor = receiptDigest(chain[0]!.body);
  const anchored = run(['verify-chain', sliceFile, '--issuer-key', ISSUER_PUB, '--start', '2', '--prev', anchor, '--json']);
  assert.equal(anchored.status, 0, anchored.stderr);
  assert.equal(JSON.parse(anchored.stdout).checked, 2);

  // prevDigest with start 1 is a chain-level option error (index -1).
  const firstFile = join(dir, 'first.json');
  writeFileSync(firstFile, JSON.stringify(chain.slice(0, 1)));
  const prevAtOne = run(['verify-chain', firstFile, '--issuer-key', ISSUER_PUB, '--prev', anchor, '--json']);
  assert.equal(prevAtOne.status, 1);
  const prevAtOneResult = JSON.parse(prevAtOne.stdout);
  assert.equal(prevAtOneResult.errors[0].code, 'chain-start-invalid');
  assert.equal(prevAtOneResult.errors[0].index, -1);

  // Non-integer --start is a usage error; semantically invalid start is a verification failure.
  assert.equal(run(['verify-chain', chainFile, '--issuer-key', ISSUER_PUB, '--start', 'abc']).status, 2);
  assert.equal(run(['verify-chain', chainFile, '--issuer-key', ISSUER_PUB, '--start', '0']).status, 1);
  assert.equal(run(['verify-chain', chainFile, '--issuer-key', ISSUER_PUB, '--now', 'bad']).status, 2);
  assert.equal(run(['verify-chain', chainFile]).status, 2);
});

test('verify-bundle reports pinned trust, unpinned warning and --require-trusted', () => {
  const bundle = vec('cases', 'bundle', 'valid.bundle.json');
  const pinned = [
    'verify-bundle', bundle, '--issuer-key', ISSUER_PUB, '--approver-key', APPROVER_PUB,
    '--now', NOW, '--require-approval',
  ];
  const ok = run([...pinned, '--json']);
  assert.equal(ok.status, 0, ok.stderr);
  const okResult = JSON.parse(ok.stdout);
  assert.equal(okResult.ok, true);
  assert.equal(okResult.trusted, true);
  assert.equal(okResult.trust.reason, 'all-signing-keys-pinned');

  // Pinned keys are trusted even when supplied in the opposite flag order / repeated.
  const pinnedMulti = run(['verify-bundle', bundle, '--issuer-key', OTHER_PUB, '--issuer-key', ISSUER_PUB, '--approver-key', APPROVER_PUB, '--now', NOW, '--require-approval', '--require-trusted', '--json']);
  assert.equal(pinnedMulti.status, 0, pinnedMulti.stderr);
  assert.equal(JSON.parse(pinnedMulti.stdout).trusted, true);

  // Unpinned: internally consistent but untrusted, with an explicit stderr warning and JSON flag.
  const unpinned = run(['verify-bundle', bundle, '--now', NOW, '--require-approval', '--json']);
  assert.equal(unpinned.status, 0, unpinned.stderr);
  const unpinnedResult = JSON.parse(unpinned.stdout);
  assert.equal(unpinnedResult.ok, true);
  assert.equal(unpinnedResult.trusted, false);
  assert.equal(unpinnedResult.trust.reason, 'no-pinned-keys');
  assert.match(unpinned.stderr, /no pinned keys supplied/);
  assert.match(unpinned.stderr, /self-declared/);

  const unpinnedHuman = run(['verify-bundle', bundle, '--now', NOW, '--require-approval']);
  assert.equal(unpinnedHuman.status, 0, unpinnedHuman.stderr);
  assert.match(unpinnedHuman.stdout, /trusted: false \(no-pinned-keys\)/);
  assert.match(unpinnedHuman.stdout, /NOT TRUSTED/);
  assert.match(unpinnedHuman.stderr, /no pinned keys supplied/);

  const requireTrusted = run(['verify-bundle', bundle, '--now', NOW, '--require-approval', '--require-trusted']);
  assert.equal(requireTrusted.status, 1);
  assert.match(requireTrusted.stdout, /trusted: false/);

  // Wrong pin: verified against embedded keys, but not trusted.
  const wrongPin = run(['verify-bundle', bundle, '--issuer-key', OTHER_PUB, '--approver-key', APPROVER_PUB, '--now', NOW, '--require-approval', '--json']);
  assert.equal(wrongPin.status, 0, wrongPin.stderr);
  const wrongPinResult = JSON.parse(wrongPin.stdout);
  assert.equal(wrongPinResult.ok, true);
  assert.equal(wrongPinResult.trusted, false);
  assert.equal(wrongPinResult.trust.reason, 'issuer-key-unpinned');

  // Tampered bundle fails verification.
  const tampered = run(['verify-bundle', vec('cases', 'bundle', 'tampered.bundle.json'), '--issuer-key', ISSUER_PUB, '--approver-key', APPROVER_PUB, '--now', NOW, '--require-approval', '--json']);
  assert.equal(tampered.status, 1);
  const tamperedResult = JSON.parse(tampered.stdout);
  assert.equal(tamperedResult.ok, false);
  assert.equal(tamperedResult.trusted, false);
  assert.ok(tamperedResult.receipts[0].errors.some((issue: { code: string }) => issue.code === 'signature-invalid'));

  // Error handling.
  assert.equal(run(['verify-bundle', join(tempDir(), 'missing.bundle.json')]).status, 2);
  assert.equal(run(['verify-bundle']).status, 2);
  assert.equal(run(['verify-bundle', bundle, '--issuer-key']).status, 2);
  const privatePin = run(['verify-bundle', bundle, '--issuer-key', ISSUER_PRIV]);
  assert.equal(privatePin.status, 2);
  assert.match(privatePin.stderr, /private key/i);
});

test('conformance runs the committed suites by default and exits 1 for a failing vector suite, 2 for a broken one', () => {
  const ok = run(['conformance', '--json']);
  assert.equal(ok.status, 0, ok.stderr);
  const report = JSON.parse(ok.stdout);
  assert.equal(report.suite, 'all');
  assert.equal(report.ok, true);
  assert.equal(report.failed, 0);
  assert.equal(report.passed, report.total);
  assert.deepEqual(report.cumulative, { total: report.total, passed: report.total, failed: 0, ok: true });
  assert.deepEqual(report.suites.map((suite: { name: string }) => suite.name), ['receipt-v1', 'checkpoint-v1']);
  const receipt = report.suites.find((suite: { name: string }) => suite.name === 'receipt-v1');
  const checkpoint = report.suites.find((suite: { name: string }) => suite.name === 'checkpoint-v1');
  assert.equal(receipt.suite, 'omni-receipt-conformance');
  assert.equal(receipt.formatVersion, 1);
  assert.equal(receipt.total, 80);
  assert.equal(receipt.ok, true);
  assert.equal(receipt.levels.L5.ok, true);
  assert.equal(checkpoint.suite, 'omni-receipt-checkpoint-conformance');
  assert.equal(checkpoint.ok, true);
  assert.ok(checkpoint.total >= 40);
  assert.equal(report.total, receipt.total + checkpoint.total);

  // A single suite still reports its own fields at the top level (backwards-friendly), plus cumulative totals.
  const single = run(['conformance', '--suite', 'receipt-v1', '--json']);
  assert.equal(single.status, 0, single.stderr);
  const singleReport = JSON.parse(single.stdout);
  assert.equal(singleReport.suite, 'omni-receipt-conformance');
  assert.equal(singleReport.formatVersion, 1);
  assert.equal(singleReport.total, 80);
  assert.equal(singleReport.levels.L5.ok, true);
  assert.equal(singleReport.cumulative.total, 80);
  assert.equal(singleReport.suites.length, 1);

  const checkpointOnly = run(['conformance', '--suite', 'checkpoint-v1', '--json']);
  assert.equal(checkpointOnly.status, 0, checkpointOnly.stderr);
  const checkpointReport = JSON.parse(checkpointOnly.stdout);
  assert.equal(checkpointReport.suite, 'omni-receipt-checkpoint-conformance');
  assert.equal(checkpointReport.total, checkpoint.total);
  assert.equal(checkpointReport.cumulative.ok, true);

  const human = run(['conformance']);
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, new RegExp(`TOTAL: ${report.total}/${report.total} cases passed, 0 failed`));
  assert.match(human.stdout, /=== receipt-v1 ===/);
  assert.match(human.stdout, /=== checkpoint-v1 ===/);
  assert.match(human.stdout, /L5: \d+\/\d+ PASS/);
  const singleHuman = run(['conformance', '--suite', 'receipt-v1']);
  assert.equal(singleHuman.status, 0, singleHuman.stderr);
  assert.match(singleHuman.stdout, /80\/80 cases passed, 0 failed/);
  assert.equal(run(['conformance', '--suite', 'nope']).status, 2);
  assert.equal(run(['conformance', '--suite', 'all', '--vectors', REPO]).status, 2);

  // A small custom suite with a wrong canonical expectation must fail (exit 1, FAIL line).
  const failingDir = tempDir();
  writeFileSync(join(failingDir, 'manifest.json'), JSON.stringify({
    suite: 'tiny-failing', suiteVersion: '0.0.1', formatVersion: 1,
    keys: [],
    cases: [{
      id: 'bad-canonical', kind: 'canonical', description: 'wrong expectation on purpose', levels: ['L1'],
      input: { value: { b: 1, a: 2 }, canonicalJson: '{"a":2,"b":99}', sha256Hex: '0'.repeat(64) },
      expect: { ok: true, errorCodes: [] },
    }],
  }));
  const failing = run(['conformance', '--vectors', failingDir]);
  assert.equal(failing.status, 1);
  assert.match(failing.stdout, /FAIL bad-canonical/);
  assert.match(failing.stdout, /1 failed/);
  const failingJson = run(['conformance', '--vectors', failingDir, '--json']);
  assert.equal(failingJson.status, 1);
  assert.equal(JSON.parse(failingJson.stdout).failed, 1);

  // Broken suites and missing directories are runner/usage errors (exit 2).
  const emptyDir = tempDir();
  const missingManifest = run(['conformance', '--vectors', emptyDir]);
  assert.equal(missingManifest.status, 2);
  const badVersionDir = tempDir();
  writeFileSync(join(badVersionDir, 'manifest.json'), JSON.stringify({ suite: 'x', suiteVersion: '1', formatVersion: 2, cases: [] }));
  const badVersion = run(['conformance', '--vectors', badVersionDir]);
  assert.equal(badVersion.status, 2);
  assert.match(badVersion.stderr, /conformance suite|cannot run/);
  assert.equal(run(['conformance', '--vectors', join(tempDir(), 'nope')]).status, 2);
  assert.equal(run(['conformance', 'extra']).status, 2);
});

test('global help, version and unknown commands follow the documented exit codes', () => {
  const help = run(['--help']);
  assert.equal(help.status, 0);
  for (const command of [
    'keygen', 'verify', 'verify-chain', 'verify-bundle', 'inspect', 'digest', 'conformance',
    'checkpoint', 'verify-checkpoint', 'rotation', 'verify-rotation', 'revocation', 'verify-revocation', 'check-revocation',
  ]) {
    assert.match(help.stdout, new RegExp(command));
  }
  assert.match(help.stdout, /EXIT CODES/);

  const commandHelp = run(['verify', '--help']);
  assert.equal(commandHelp.status, 0);
  assert.match(commandHelp.stdout, /verify <receipt\.json>/);
  assert.equal(run(['conformance', '--help']).status, 0);

  const version = run(['--version']);
  assert.equal(version.status, 0);
  assert.equal(version.stdout.trim(), PKG_VERSION);
  assert.equal(PKG_VERSION, '0.6.0');

  const noArgs = run([]);
  assert.equal(noArgs.status, 2);
  assert.match(noArgs.stderr, /USAGE/);
  const unknown = run(['frobnicate']);
  assert.equal(unknown.status, 2);
  assert.match(unknown.stderr, /unknown command/);
});

test('key files written by keygen can be used end-to-end to verify a CLI-issued scenario', () => {
  // Generate keys with the CLI, then use the public files as pins for the committed bundle
  // whose embedded keys are the fixed vector keys? No: those differ. Instead generate a fresh
  // receipt via the library with the CLI-generated keys and verify it through the CLI.
  const dir = tempDir();
  const keygen = run(['keygen', '--out-dir', dir, '--json']);
  assert.equal(keygen.status, 0, keygen.stderr);
  const manifest = JSON.parse(keygen.stdout) as { files: Array<{ role: string; keyId: string; publicKey: string; privateKey: string }> };
  const issuerFile = manifest.files.find((file) => file.role === 'issuer')!;
  const approverFile = manifest.files.find((file) => file.role === 'approver')!;
  const receiptPath = join(dir, 'receipt.json');
  const paramsPath = join(dir, 'params.json');
  // Issued through the library from this test process (async top-level would be cleaner, but
  // spawnSync is synchronous; generate via a tiny child script to keep the test synchronous).
  const script = join(dir, 'issue.mjs');
  const indexUrl = pathToFileURL(join(REPO, 'src', 'index.ts')).href;
  writeFileSync(script, [
    `import { readFileSync, writeFileSync } from 'node:fs';`,
    `import { issueApprovalAttestation, issueReceipt } from ${JSON.stringify(indexUrl)};`,
    `const issuerPriv = JSON.parse(readFileSync(${JSON.stringify(issuerFile.privateKey)}, 'utf8')).privateKeyJwk;`,
    `const approverPriv = JSON.parse(readFileSync(${JSON.stringify(approverFile.privateKey)}, 'utf8')).privateKeyJwk;`,
    `const issuerKeyId = JSON.parse(readFileSync(${JSON.stringify(issuerFile.publicKey)}, 'utf8')).keyId;`,
    `const approverKeyId = JSON.parse(readFileSync(${JSON.stringify(approverFile.publicKey)}, 'utf8')).keyId;`,
    `const params = { amount: 42, currency: 'USD', memo: 'cli e2e' };`,
    `const approval = await issueApprovalAttestation({ approver: 'human-cli', approverKeyId, privateKeyJwk: approverPriv, actor: 'agent-cli', service: 'payments', action: 'payout.create', resource: 'acct-1', params, approvedAt: '2026-12-16T10:00:00.000Z', expiresAt: '2026-12-16T10:15:00.000Z', approvalId: 'appr-cli-e2e' });`,
    `const receipt = await issueReceipt({ issuerKeyId, privateKeyJwk: issuerPriv, actor: { type: 'agent', id: 'agent-cli' }, action: { service: 'payments', action: 'payout.create', resource: 'acct-1' }, params, decision: { decision: 'approved', risk: 'high', reversibility: 'irreversible' }, outcome: { status: 'succeeded', startedAt: '2026-12-16T10:00:30.000Z', finishedAt: '2026-12-16T10:00:31.000Z' }, issuedAt: '2026-12-16T10:00:32.000Z', approval });`,
    `writeFileSync(${JSON.stringify(receiptPath)}, JSON.stringify(receipt));`,
    `writeFileSync(${JSON.stringify(paramsPath)}, JSON.stringify(params));`,
  ].join('\n'));
  const issued = spawnSync(process.execPath, [script], { cwd: dir, encoding: 'utf8', timeout: 60_000 });
  assert.equal(issued.status, 0, issued.stderr);

  const verified = run(['verify', receiptPath, '--issuer', issuerFile.publicKey, '--approver', approverFile.publicKey, '--params', paramsPath, '--now', NOW, '--require-approval', '--json']);
  assert.equal(verified.status, 0, verified.stderr);
  assert.equal(JSON.parse(verified.stdout).ok, true);
  assert.equal(JSON.parse(verified.stdout).checks.params, true);

  // The private files must be refused where public keys are expected, and must never be echoed.
  const bad = run(['verify', receiptPath, '--issuer', issuerFile.privateKey, '--approver', approverFile.publicKey, '--now', NOW]);
  assert.equal(bad.status, 2);
  assert.equal(bad.stdout.includes('"d"'), false);
  assert.equal(bad.stderr.includes('"d"'), false);
});
