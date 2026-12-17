import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { base64Decode, base64Encode, paramsFingerprint } from '../src/index.ts';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const CLI = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const PROOFS = fileURLToPath(new URL('../vectors/proofs-v1', import.meta.url));
const TIMESTAMP = fileURLToPath(new URL('../vectors/timestamp-v1', import.meta.url));
const EVIDENCE = fileURLToPath(new URL('../vectors/evidence-v1', import.meta.url));
const PROOFS_MANIFEST = JSON.parse(readFileSync(join(PROOFS, 'manifest.json'), 'utf8')) as any;
const PARAMS = { repo: 'acme/web', pullNumber: 73, mergeMethod: 'squash' };
const NOW = '2026-12-17T10:01:00.000Z';
const VERIFY_AT = '2026-12-17T00:01:00.000Z';

const tempRoots: string[] = [];
function tempDir(prefix = 'omni-receipt-cli-anchor-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempRoots.push(dir);
  return dir;
}
after(() => {
  for (const dir of tempRoots) rmSync(dir, { recursive: true, force: true });
});
function run(args: string[], cwd: string = REPO) {
  const result = spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: 'utf8', timeout: 90_000 });
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}
function writeJson(path: string, value: unknown): string {
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`);
  return path;
}
const readJson = (path: string): any => JSON.parse(readFileSync(path, 'utf8'));
const proofs = (...parts: string[]): string => join(PROOFS, ...parts);
const timestamp = (...parts: string[]): string => join(TIMESTAMP, ...parts);
const witnessPub = (letter: string): string => proofs('keys', `test-witness-${letter}.public.json`);
const witnessPriv = (letter: string): string => proofs('keys', `test-witness-${letter}.private.json`);
const quorumPub = (letter: string): string => proofs('keys', `test-quorum-approver-${letter}.public.json`);
const quorumPriv = (letter: string): string => proofs('keys', `test-quorum-approver-${letter}.private.json`);

test('CLI witness sign / verify / quorum end-to-end, including failure exits', () => {
  const dir = tempDir();
  const out = join(dir, 'witness-cli-a.json');
  const signed = run([
    'witness', 'sign', '--receipts', proofs('chain', 'receipts.json'), '--witness-key', witnessPriv('a'),
    '--witness-key-id', 'test-witness-a', '--witness-id', 'cli-witness-org', '--witness-name', 'CLI Witness',
    '--issued-at', '2026-12-17T10:00:10.000Z', '--out', out, '--json',
  ]);
  assert.equal(signed.status, 0, signed.stderr);
  const summary = JSON.parse(signed.stdout);
  assert.equal(summary.ok, true);
  assert.equal(summary.out, out);
  assert.equal(summary.chainId, 'vector-chain-1');
  assert.equal(summary.treeSize, 4);
  assert.equal(summary.rootHash, PROOFS_MANIFEST.rootHash);
  assert.equal(summary.witness.keyId, 'test-witness-a');
  assert.equal(signed.stdout.includes('"d"'), false, 'signing must not print private key material');
  const statement = readJson(out);
  assert.equal(statement.witnessVersion, 1);
  assert.deepEqual(statement.witness, { keyId: 'test-witness-a', id: 'cli-witness-org', name: 'CLI Witness' });
  assert.equal(statement.issuedAt, '2026-12-17T10:00:10.000Z');
  assert.equal(statement.signature.alg, 'ES256');

  // verify with pinned key and expectations
  const verifyArgs = [
    'witness', 'verify', out, '--witness-key', witnessPub('a'), '--expected-key-id', 'test-witness-a',
    '--chain-id', 'vector-chain-1', '--tree-size', '4', '--root-hash', PROOFS_MANIFEST.rootHash,
    '--now', NOW, '--max-age-ms', '600000', '--json',
  ];
  const verified = run(verifyArgs);
  assert.equal(verified.status, 0, verified.stderr + verified.stdout);
  const verifiedJson = JSON.parse(verified.stdout);
  assert.equal(verifiedJson.ok, true);
  assert.equal(verifiedJson.checks.rootHash, true);
  assert.equal(verifiedJson.checks.signature, true);
  // wrong pinned key → exit 1
  const wrongKey = run(verifyArgs.map((arg) => (arg === witnessPub('a') ? witnessPub('b') : arg)));
  assert.equal(wrongKey.status, 1);
  assert.equal(JSON.parse(wrongKey.stdout).ok, false);
  // wrong expected root → exit 1
  const wrongRoot = run(verifyArgs.map((arg) => (arg === PROOFS_MANIFEST.rootHash ? '00'.repeat(32) : arg)));
  assert.equal(wrongRoot.status, 1);
  assert.equal(JSON.parse(wrongRoot.stdout).checks.rootHash, false);
  // stale state → exit 1
  const stale = run(verifyArgs.map((arg) => (arg === NOW ? '2027-01-01T00:00:00.000Z' : arg)));
  assert.equal(stale.status, 1);
  assert.equal(JSON.parse(stale.stdout).checks.freshness, false);
  // tampered statement → exit 1
  const tamperedPath = join(dir, 'tampered.json');
  writeJson(tamperedPath, { ...statement, rootHash: '11'.repeat(32) });
  const tampered = run(['witness', 'verify', tamperedPath, '--witness-key', witnessPub('a'), '--json']);
  assert.equal(tampered.status, 1);
  assert.equal(JSON.parse(tampered.stdout).ok, false);
  // missing --witness-key is a usage error (exit 2)
  const missingKey = run(['witness', 'verify', out]);
  assert.equal(missingKey.status, 2);
  // non-contiguous receipts cannot be witnessed → exit 1
  const slicePath = writeJson(join(dir, 'slice.json'), { receipts: [readJson(proofs('chain', 'receipts.json')).receipts[1]] });
  const badChain = run(['witness', 'sign', '--receipts', slicePath, '--witness-key', witnessPriv('a'), '--out', join(dir, 'never.json')]);
  assert.equal(badChain.status, 1);
  assert.match(badChain.stderr, /seq 1|contiguous/);
  assert.equal(existsSync(join(dir, 'never.json')), false);

  // quorum: 3 fixture witnesses, threshold 2
  const statementsPath = writeJson(join(dir, 'statements.json'), [readJson(proofs('witness-a.json')), readJson(proofs('witness-b.json')), readJson(proofs('witness-c.json'))]);
  const quorumArgs = [
    'witness', 'quorum', statementsPath, '--witness-key', witnessPub('a'), '--witness-key', witnessPub('b'), '--witness-key', witnessPub('c'),
    '--threshold', '2', '--chain-id', 'vector-chain-1', '--tree-size', '4', '--root-hash', PROOFS_MANIFEST.rootHash, '--now', NOW, '--max-age-ms', '600000', '--json',
  ];
  const quorum = run(quorumArgs);
  assert.equal(quorum.status, 0, quorum.stderr + quorum.stdout);
  const quorumJson = JSON.parse(quorum.stdout);
  assert.equal(quorumJson.ok, true);
  assert.equal(quorumJson.count, 3);
  assert.deepEqual(quorumJson.witnessKeyIds, ['test-witness-a', 'test-witness-b', 'test-witness-c']);
  // threshold 4 cannot be met → exit 1
  const tooHigh = run(quorumArgs.map((arg) => (arg === '2' ? '4' : arg)));
  assert.equal(tooHigh.status, 1);
  assert.ok(JSON.parse(tooHigh.stdout).errors.some((e: any) => e.code === 'witness-quorum-threshold-not-met'));
  // adding the equivocating fork statement breaks the quorum → exit 1
  const splitPath = writeJson(join(dir, 'statements-split.json'), [readJson(proofs('witness-a.json')), readJson(proofs('witness-b.json')), readJson(proofs('witness-c.json')), readJson(proofs('witness-a-fork.json'))]);
  const split = run(quorumArgs.map((arg) => (arg === statementsPath ? splitPath : arg)));
  assert.equal(split.status, 1);
  assert.equal(JSON.parse(split.stdout).ok, false);
  // missing threshold → usage error
  assert.equal(run(['witness', 'quorum', statementsPath, '--witness-key', witnessPub('a')]).status, 2);
  // unknown subcommand → usage error
  assert.equal(run(['witness', 'bogus']).status, 2);
  assert.equal(run(['witness', '--help']).status, 0);
  assert.match(run(['witness', '--help']).stdout, /witness sign/);
});

test('CLI approval-quorum create / verify: multi-signature certificate with pinned keys and windows', () => {
  const dir = tempDir();
  const paramsPath = writeJson(join(dir, 'params.json'), PARAMS);
  const signersPath = writeJson(join(dir, 'signers.json'), [
    { approver: 'human-maya', approverKeyId: 'test-quorum-approver-a', approverName: 'Maya', privateKeyFile: quorumPriv('a'), approvalId: 'cli-approval-a' },
    { approver: 'human-noah', approverKeyId: 'test-quorum-approver-b', privateKeyFile: quorumPriv('b'), approvalId: 'cli-approval-b' },
    { approver: 'human-omar', approverKeyId: 'test-quorum-approver-c', privateKeyFile: quorumPriv('c'), approvalId: 'cli-approval-c' },
  ]);
  const out = join(dir, 'quorum-cli.json');
  const createArgs = [
    'approval-quorum', 'create', '--signers', signersPath, '--params', paramsPath,
    '--actor', 'agent-ada', '--service', 'github', '--action', 'pr.merge', '--resource', 'acme/web#73',
    '--threshold', '2', '--approved-at', '2026-12-17T09:59:00.000Z', '--expires-at', '2026-12-17T10:14:00.000Z',
    '--out', out, '--json',
  ];
  const created = run(createArgs);
  assert.equal(created.status, 0, created.stderr + created.stdout);
  const summary = JSON.parse(created.stdout);
  assert.equal(summary.ok, true);
  assert.equal(summary.threshold, 2);
  assert.equal(summary.approvals, 3);
  assert.equal(summary.payload.paramsFingerprint, paramsFingerprint(PARAMS));
  assert.match(summary.note, /multi-signature/i);
  assert.equal(created.stdout.includes('"d"'), false, 'create must not print private key material');
  const quorum = readJson(out);
  assert.equal(quorum.approvalQuorumVersion, 1);
  assert.equal(quorum.approvals.length, 3);
  assert.equal(quorum.approvals[0].payload.approver.id, 'human-maya');
  assert.equal(quorum.approvals[0].payload.approver.keyId, 'test-quorum-approver-a');
  assert.equal(quorum.approvals[0].payload.approvedAt, '2026-12-17T09:59:00.000Z');
  assert.equal(quorum.approvals[0].payload.expiresAt, '2026-12-17T10:14:00.000Z');
  assert.equal(JSON.stringify(quorum).includes('mergeMethod'), false, 'params are not embedded, only their fingerprint');

  const verifyArgs = [
    'approval-quorum', 'verify', out, '--approver-key', quorumPub('a'), '--approver-key', quorumPub('b'), '--approver-key', quorumPub('c'),
    '--threshold', '2', '--actor', 'agent-ada', '--service', 'github', '--action', 'pr.merge', '--resource', 'acme/web#73',
    '--params', paramsPath, '--now', NOW, '--started-at', '2026-12-17T10:00:00.000Z', '--json',
  ];
  const verified = run(verifyArgs);
  assert.equal(verified.status, 0, verified.stderr + verified.stdout);
  const verifiedJson = JSON.parse(verified.stdout);
  assert.equal(verifiedJson.ok, true);
  assert.equal(verifiedJson.count, 3);
  assert.equal(verifiedJson.checks.distinct, true);
  assert.equal(verifiedJson.checks.expected, true);
  // threshold above the artefact's declared threshold → exit 1
  const tooHigh = run(verifyArgs.map((arg) => (arg === '2' ? '3' : arg)));
  assert.equal(tooHigh.status, 1);
  assert.ok(JSON.parse(tooHigh.stdout).errors.some((e: any) => e.code === 'quorum-threshold-too-low'));
  // wrong expected action → exit 1
  const wrongAction = run(verifyArgs.map((arg) => (arg === 'pr.merge' ? 'pr.close' : arg)));
  assert.equal(wrongAction.status, 1);
  assert.ok(JSON.parse(wrongAction.stdout).errors.some((e: any) => e.code === 'quorum-action-mismatch'));
  // startedAt before approvals → exit 1
  const earlyStart = run(verifyArgs.map((arg) => (arg === '2026-12-17T10:00:00.000Z' ? '2026-12-17T09:58:00.000Z' : arg)));
  assert.equal(earlyStart.status, 1);
  assert.ok(JSON.parse(earlyStart.stdout).errors.some((e: any) => e.code === 'quorum-approval-after-start'));
  // only two of three approver keys pinned → third approval is invalid, errors => exit 1
  const unpinned = run(['approval-quorum', 'verify', out, '--approver-key', quorumPub('a'), '--approver-key', quorumPub('b'), '--threshold', '2', '--now', NOW, '--json']);
  assert.equal(unpinned.status, 1);
  assert.ok(JSON.parse(unpinned.stdout).errors.some((e: any) => e.code === 'quorum-approval-key-missing'));
  // no approver keys → usage error
  assert.equal(run(['approval-quorum', 'verify', out, '--threshold', '2']).status, 2);
  // private key in a public-key position → exit 2
  assert.equal(run(['approval-quorum', 'verify', out, '--approver-key', quorumPriv('a'), '--threshold', '2']).status, 2);

  // create failures: duplicate signer → exit 1; threshold too large → exit 1; embedded private key → exit 2.
  const duplicateSigners = writeJson(join(dir, 'signers-dup.json'), [
    { approver: 'human-maya', approverKeyId: 'test-quorum-approver-a', privateKeyFile: quorumPriv('a') },
    { approver: 'human-maya', approverKeyId: 'test-quorum-approver-b', privateKeyFile: quorumPriv('b') },
  ]);
  const dup = run(['approval-quorum', 'create', '--signers', duplicateSigners, '--params', paramsPath, '--actor', 'a', '--service', 's', '--action', 'x', '--resource', 'r', '--threshold', '1', '--out', join(dir, 'dup.json')]);
  assert.equal(dup.status, 1);
  assert.match(dup.stderr, /duplicate approver/);
  const tooBigThreshold = run(createArgs.map((arg, index, all) => (arg === '2' && all[index - 1] === '--threshold' ? '4' : arg)));
  assert.equal(tooBigThreshold.status, 1);
  const embedded = writeJson(join(dir, 'signers-embedded.json'), [{ approver: 'x', privateKeyFile: quorumPriv('a'), privateKeyJwk: readJson(quorumPriv('a')).privateKeyJwk }]);
  assert.equal(run(['approval-quorum', 'create', '--signers', embedded, '--params', paramsPath, '--actor', 'a', '--service', 's', '--action', 'x', '--resource', 'r', '--threshold', '1', '--out', join(dir, 'embedded.json')]).status, 2);
  // --params and --params-fingerprint together → usage error; missing out → usage error
  assert.equal(run([...createArgs, '--params-fingerprint', 'ab'.repeat(32)]).status, 2);
  assert.equal(run(['approval-quorum', 'create', '--signers', signersPath, '--actor', 'a', '--service', 's', '--action', 'x', '--resource', 'r', '--threshold', '1', '--params', paramsPath]).status, 2);
  assert.equal(run(['approval-quorum', 'verify', out, '--approver-key', quorumPub('a'), '--threshold', '2', '--params', paramsPath, '--params-fingerprint', 'ab'.repeat(32)]).status, 2);
  assert.equal(run(['approval-quorum', '--help']).status, 0);
});

test('CLI timestamp request / evidence / verify with the committed test-only fixture', () => {
  const dir = tempDir();
  const receiptPath = timestamp('receipt.json');
  const requestDerPath = join(dir, 'request.der');
  const requested = run(['timestamp', 'request', receiptPath, '--nonce', '20261217', '--out', requestDerPath, '--json']);
  assert.equal(requested.status, 0, requested.stderr);
  const requestJson = JSON.parse(requested.stdout);
  assert.equal(requestJson.requestVersion, 1);
  assert.equal(requestJson.hashAlgorithm, 'sha256');
  assert.equal(requestJson.receiptDigest, readJson(timestamp('manifest.json')).receiptDigest);
  assert.equal(requestJson.imprint, readJson(timestamp('manifest.json')).imprint);
  assert.equal(requestJson.hashedMessage, requestJson.imprint);
  assert.equal(requestJson.nonce, '20261217');
  assert.equal(requestJson.requestBase64, readJson(timestamp('request.json')).requestBase64, 'request DER is reproducible from the receipt and nonce');
  assert.deepEqual(requestJson.out, requestDerPath);
  assert.deepEqual(new Uint8Array(readFileSync(requestDerPath)), base64Decode(requestJson.requestBase64));

  // Build evidence from the fixture token (base64 → DER file), then compare with the committed evidence.
  const evidenceFixture = readJson(timestamp('evidence-es256.json'));
  const tokenDerPath = join(dir, 'token.der');
  writeFileSync(tokenDerPath, base64Decode(evidenceFixture.token)!);
  const evidenceOut = join(dir, 'evidence-cli.json');
  const evidenceBuilt = run(['timestamp', 'evidence', receiptPath, '--token', tokenDerPath, '--out', evidenceOut, '--json']);
  assert.equal(evidenceBuilt.status, 0, evidenceBuilt.stderr);
  assert.equal(JSON.parse(evidenceBuilt.stdout).ok, true);
  assert.deepEqual(readJson(evidenceOut), evidenceFixture, 'evidence built from the DER token equals the committed fixture evidence');
  // base64 token form
  const tokenB64Path = join(dir, 'token.b64');
  writeFileSync(tokenB64Path, `${evidenceFixture.token}\n`);
  const evidenceOut2 = join(dir, 'evidence-cli-2.json');
  const evidenceBuiltB64 = run(['timestamp', 'evidence', receiptPath, '--token', tokenB64Path, '--token-format', 'base64', '--out', evidenceOut2]);
  assert.equal(evidenceBuiltB64.status, 0, evidenceBuiltB64.stderr);
  assert.deepEqual(readJson(evidenceOut2), evidenceFixture);
  // invalid token file → exit 2
  const badToken = join(dir, 'bad.der');
  writeFileSync(badToken, '');
  assert.equal(run(['timestamp', 'evidence', receiptPath, '--token', badToken, '--out', join(dir, 'x.json')]).status, 2);
  assert.equal(run(['timestamp', 'evidence', receiptPath, '--token', tokenDerPath, '--token-format', 'hex', '--out', join(dir, 'x.json')]).status, 2);

  // verify the committed fixture evidence (ECDSA P-256)
  const verifyArgs = ['timestamp', 'verify', receiptPath, timestamp('evidence-es256.json'), '--tsa-key', timestamp('tsa-keys', 'test-tsa-es256.public.json'), '--now', NOW, '--max-age-ms', '600000', '--json'];
  const verified = run(verifyArgs);
  assert.equal(verified.status, 0, verified.stderr + verified.stdout);
  const verifiedJson = JSON.parse(verified.stdout);
  assert.equal(verifiedJson.ok, true);
  assert.equal(verifiedJson.genTime, '2026-12-17T10:00:05.000Z');
  assert.equal(verifiedJson.serialNumber, '01');
  assert.equal(verifiedJson.checks.signature, true);
  assert.equal(verifiedJson.checks.imprint, true);
  assert.equal(verifiedJson.checks.freshness, true);
  // RSA fixture and RSA key also verify.
  const rsa = run(['timestamp', 'verify', receiptPath, timestamp('evidence-rs256.json'), '--tsa-key', timestamp('tsa-keys', 'test-tsa-rs256.public.json'), '--now', NOW, '--json']);
  assert.equal(rsa.status, 0, rsa.stderr + rsa.stdout);
  assert.equal(JSON.parse(rsa.stdout).serialNumber, '02');
  // wrong key type → exit 1 with key error
  const wrongKey = run(['timestamp', 'verify', receiptPath, timestamp('evidence-es256.json'), '--tsa-key', timestamp('tsa-keys', 'test-tsa-rs256.public.json'), '--now', NOW, '--json']);
  assert.equal(wrongKey.status, 1);
  assert.ok(JSON.parse(wrongKey.stdout).errors.some((e: any) => e.code === 'timestamp-key-invalid'));
  // stale → exit 1
  const stale = run(['timestamp', 'verify', receiptPath, timestamp('evidence-es256.json'), '--tsa-key', timestamp('tsa-keys', 'test-tsa-es256.public.json'), '--now', '2026-12-17T10:20:00.000Z', '--max-age-ms', '600000', '--json']);
  assert.equal(stale.status, 1);
  assert.ok(JSON.parse(stale.stdout).errors.some((e: any) => e.code === 'timestamp-too-old'));
  // evidence for a different receipt → exit 1
  const otherReceipt = writeJson(join(dir, 'other-receipt.json'), { ...readJson(receiptPath), body: { ...readJson(receiptPath).body, id: 'another-receipt' } });
  const mismatch = run(['timestamp', 'verify', otherReceipt, timestamp('evidence-es256.json'), '--tsa-key', timestamp('tsa-keys', 'test-tsa-es256.public.json'), '--now', NOW, '--json']);
  assert.equal(mismatch.status, 1);
  assert.ok(JSON.parse(mismatch.stdout).errors.some((e: any) => e.code === 'timestamp-receipt-digest-mismatch'));
  // missing --tsa-key → exit 2; private key in the TSA key position → exit 2
  assert.equal(run(['timestamp', 'verify', receiptPath, timestamp('evidence-es256.json')]).status, 2);
  assert.equal(run(['timestamp', 'verify', receiptPath, timestamp('evidence-es256.json'), '--tsa-key', timestamp('tsa-keys', 'test-tsa-es256.private.json')]).status, 2);
  assert.equal(run(['timestamp', '--help']).status, 0);
  assert.match(run(['timestamp', '--help']).stdout, /TimeStampReq/);
  assert.equal(run(['timestamp', 'bogus']).status, 2);
});

test('CLI evidence verify wires the evidenceVersion 1 pack verifier', () => {
  const dir = tempDir();
  const pack = join(EVIDENCE, 'evidence-pack.json');
  const autoPack = join(EVIDENCE, 'evidence-pack-auto.json');
  const issuerKey = join(EVIDENCE, 'keys', 'test-evidence-issuer-key.public.json');
  const approverKey = join(EVIDENCE, 'keys', 'test-evidence-approver-key.public.json');
  const verifyArgs = ['evidence', 'verify', pack, '--issuer-key', issuerKey, '--approver-key', approverKey, '--now', VERIFY_AT, '--require-approval', '--json'];
  const ok = run(verifyArgs);
  assert.equal(ok.status, 0, ok.stderr + ok.stdout);
  const okJson = JSON.parse(ok.stdout);
  assert.equal(okJson.ok, true);
  assert.equal(typeof okJson.evidenceId, 'string');
  assert.match(okJson.evidenceId, /^[0-9a-f]{64}$/);
  assert.deepEqual(okJson.checks, { supply: true, evidenceId: true, guardAudit: true, guardRoot: true, guardEvent: true, receipt: true, receiptAnchor: true });
  // Auto-approved pack verifies without an approver key.
  const auto = run(['evidence', 'verify', autoPack, '--issuer-key', issuerKey, '--now', VERIFY_AT, '--json']);
  assert.equal(auto.status, 0, auto.stderr + auto.stdout);
  assert.equal(JSON.parse(auto.stdout).ok, true);
  // require-approval on the auto pack → exit 1
  const autoRequire = run(['evidence', 'verify', autoPack, '--issuer-key', issuerKey, '--now', VERIFY_AT, '--require-approval', '--json']);
  assert.equal(autoRequire.status, 1);
  assert.equal(JSON.parse(autoRequire.stdout).ok, false);

  // expectedParams: correct params pass, wrong params fail with params-mismatch.
  const paramsPath = writeJson(join(dir, 'params.json'), { to: 'alice@example.com', subject: 'hello' });
  const withParams = run(['evidence', 'verify', pack, '--issuer-key', issuerKey, '--approver-key', approverKey, '--now', VERIFY_AT, '--expected-params', paramsPath, '--json']);
  assert.equal(withParams.status, 0, withParams.stderr + withParams.stdout);
  const wrongParamsPath = writeJson(join(dir, 'wrong-params.json'), { to: 'mallory@example.com', subject: 'hello' });
  const wrongParams = run(['evidence', 'verify', pack, '--issuer-key', issuerKey, '--approver-key', approverKey, '--now', VERIFY_AT, '--expected-params', wrongParamsPath, '--json']);
  assert.equal(wrongParams.status, 1);
  assert.ok(JSON.parse(wrongParams.stdout).errors.some((e: any) => e.code === 'receipt-invalid' && /params-mismatch/.test(e.message)));

  // Tampered pack: evidenceId changed → exit 1.
  const tampered = readJson(pack);
  tampered.evidenceId = '00'.repeat(32);
  const tamperedPath = writeJson(join(dir, 'pack-tampered.json'), tampered);
  const tamperedResult = run(['evidence', 'verify', tamperedPath, '--issuer-key', issuerKey, '--approver-key', approverKey, '--now', VERIFY_AT, '--json']);
  assert.equal(tamperedResult.status, 1);
  assert.equal(JSON.parse(tamperedResult.stdout).ok, false);
  // Wrong pinned issuer key → exit 1.
  const otherKey = join(EVIDENCE, 'keys', 'test-evidence-other-key.public.json');
  const wrongKey = run(['evidence', 'verify', pack, '--issuer-key', otherKey, '--approver-key', approverKey, '--now', VERIFY_AT, '--json']);
  assert.equal(wrongKey.status, 1);
  assert.equal(JSON.parse(wrongKey.stdout).ok, false);
  // Missing issuer key → usage error; private key in a public-key position → exit 2.
  assert.equal(run(['evidence', 'verify', pack]).status, 2);
  assert.equal(run(['evidence', 'verify', pack, '--issuer-key', join(EVIDENCE, 'keys', 'test-evidence-issuer-key.private.json')]).status, 2);
  // Unknown subcommand / help.
  assert.equal(run(['evidence', 'bogus']).status, 2);
  assert.equal(run(['evidence', '--help']).status, 0);
  assert.match(run(['evidence', '--help']).stdout, /evidenceVersion 1/);
  // --require-supply-verdict validation.
  assert.equal(run(['evidence', 'verify', pack, '--issuer-key', issuerKey, '--now', VERIFY_AT, '--require-supply-verdict', 'maybe']).status, 2);
});
