import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = fileURLToPath(new URL('..', import.meta.url));
const SRC = join(REPO, 'src');
const pkg = JSON.parse(readFileSync(join(REPO, 'package.json'), 'utf8')) as Record<string, any>;

test('library sources are browser-safe: only the CLI may import node:* or touch Buffer/process', () => {
  const sources = readdirSync(SRC).filter((name) => name.endsWith('.ts')).sort();
  assert.ok(sources.includes('index.ts'));
  assert.ok(sources.includes('cli.ts'));
  assert.ok(sources.length >= 10, `expected the library modules, found ${sources.join(', ')}`);
  for (const name of sources) {
    const text = readFileSync(join(SRC, name), 'utf8');
    if (name === 'cli.ts') {
      assert.match(text.split('\n')[0] ?? '', /^#!\/usr\/bin\/env node$/, 'cli.ts must start with the Node shebang');
      assert.match(text, /from 'node:fs'/, 'cli.ts is expected to be the Node-only entry point');
      continue;
    }
    // Strip block comments and whole-line `//` comments before checking for Node-only globals, so
    // documentation such as "no Buffer" is not mistaken for usage. String literals stay in scope.
    const code = text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
    assert.equal(/from\s+['"]node:/.test(code), false, `${name} must not import node:*`);
    assert.equal(/import\s*\(\s*['"]node:/.test(code), false, `${name} must not dynamically import node:*`);
    assert.equal(/\bBuffer\b/.test(code), false, `${name} must not use Buffer`);
    assert.equal(/\brequire\s*\(/.test(code), false, `${name} must not use require()`);
    assert.equal(/\bprocess\./.test(code), false, `${name} must not use process`);
    assert.equal(/from\s+['"](?:node:)?(?:fs|path|os|child_process|crypto|url)['"]/.test(code), false, `${name} must not import Node built-ins`);
  }
  // Relative imports inside src/ use explicit .ts extensions (native Node 24 type stripping).
  for (const name of sources) {
    const text = readFileSync(join(SRC, name), 'utf8');
    const specifiers = [...text.matchAll(/from\s+['"](\.[^'"]+)['"]/g)].map((match) => match[1] as string);
    for (const specifier of specifiers) {
      assert.match(specifier, /\.ts$/, `${name}: relative import "${specifier}" must end with .ts`);
    }
  }
  // index.ts is the browser/library entry point and must not export the CLI.
  const indexText = readFileSync(join(SRC, 'index.ts'), 'utf8');
  assert.equal(/cli\.ts/.test(indexText), false);
  assert.equal(/export\s+\*\s+from\s+['"]\.\/cli/.test(indexText), false);
});

test('package metadata: zero dependencies, 0.6.0, CLI bin, published files and scripts', () => {
  assert.equal(pkg.name, 'omni-receipt');
  assert.equal(pkg.version, '0.6.0');
  assert.equal(pkg.type, 'module');
  assert.equal(pkg.license, 'Apache-2.0');
  assert.equal(pkg.dependencies, undefined, 'zero runtime dependencies');
  assert.equal(pkg.devDependencies, undefined, 'no devDependencies (tests run on plain Node)');
  assert.equal(pkg.peerDependencies, undefined);
  assert.deepEqual(pkg.bin, { 'omni-receipt': './src/cli.ts' });
  assert.equal(pkg.exports['.'], './src/index.ts');
  assert.equal(pkg.scripts.test, 'node --test');
  assert.equal(typeof pkg.scripts.conformance, 'string');
  for (const required of ['src', 'schema', 'vectors', 'SPEC.md', 'README.md', 'LICENSE', 'GOVERNANCE.md', 'CONTRIBUTING.md', 'ROADMAP.md', 'CHANGELOG.md', 'SECURITY.md']) {
    assert.ok((pkg.files as string[]).includes(required), `package.json files should include ${required}`);
  }
  for (const keyword of ['conformance', 'test-vectors', 'json-schema', 'cli', 'receipts']) {
    assert.ok((pkg.keywords as string[]).includes(keyword), `keywords should include ${keyword}`);
  }
  assert.match(pkg.description, /conformance|CLI|bundle/i);
  assert.equal(existsSync(join(REPO, 'src', 'cli.ts')), true);
});

test('ecosystem documents and machine-readable assets are present', () => {
  for (const path of [
    'GOVERNANCE.md', 'CONTRIBUTING.md', 'ROADMAP.md', 'CHANGELOG.md', 'SECURITY.md', 'SPEC.md', 'README.md',
    'schema/receipt.schema.json', 'schema/approval-attestation.schema.json', 'schema/receipt-bundle.schema.json',
    'schema/chain-checkpoint.schema.json', 'schema/key-rotation.schema.json', 'schema/revocation-list.schema.json',
    'schema/witness-statement.schema.json', 'schema/approval-quorum.schema.json', 'schema/timestamp-evidence.schema.json',
    'schema/evidence-pack.schema.json', 'schema/guard-audit-anchor.schema.json', 'schema/evidence-witness.schema.json',
    'schema/evidence-pack-v2.schema.json',
    'tools/openssl-verifier.ts', 'tools/local-tsa.ts', 'tools/generate-proof-fixtures.ts', 'tools/generate-timestamp-fixture.ts',
    'tools/generate-evidence-v2-vector.ts', 'tools/README.md',
    'vectors/proofs-v1/README.md', 'vectors/proofs-v1/manifest.json', 'vectors/proofs-v1/merkle.json',
    'vectors/proofs-v1/witness-a.json', 'vectors/proofs-v1/quorum-2of3.json',
    'vectors/timestamp-v1/README.md', 'vectors/timestamp-v1/manifest.json', 'vectors/timestamp-v1/receipt.json',
    'vectors/timestamp-v1/evidence-es256.json', 'vectors/timestamp-v1/evidence-rs256.json',
    'vectors/evidence-v1/README.md', 'vectors/evidence-v1/evidence-pack.json',
    'vectors/evidence-v2/README.md', 'vectors/evidence-v2/manifest.json', 'vectors/evidence-v2/evidence-pack.json',
    'vectors/evidence-v2/demo-params.json', 'vectors/evidence-v2/keys/test-supply-signing.pub',
    'vectors/evidence-v2/keys/test-supply-signing.public.jwk.json',
    'vectors/evidence-v2/keys/test-evidence-v2-issuer-key.public.json',
    'vectors/evidence-v2/keys/test-evidence-v2-witness-1.public.json',
    'vectors/evidence-v2/keys/test-evidence-v2-tsa-key.public.json',
    'vectors/receipt-v1/README.md', 'vectors/receipt-v1/manifest.json',
    'vectors/receipt-v1/keys/test-issuer-key.public.json', 'vectors/receipt-v1/keys/test-issuer-key.private.json',
    'vectors/receipt-v1/keys/test-approver-key.public.json', 'vectors/receipt-v1/keys/test-other-key.public.json',
    'vectors/checkpoint-v1/README.md', 'vectors/checkpoint-v1/manifest.json',
    'vectors/checkpoint-v1/keys/test-checkpoint-key.public.json', 'vectors/checkpoint-v1/keys/test-checkpoint-key.private.json',
    'vectors/checkpoint-v1/cases/chain/receipt-1.json',
  ]) {
    assert.equal(existsSync(join(REPO, path)), true, `${path} should exist`);
  }
  const vectorsReadme = readFileSync(join(REPO, 'vectors', 'receipt-v1', 'README.md'), 'utf8');
  assert.match(vectorsReadme, /never use .*production/i);
  assert.match(vectorsReadme, /passes Omni Receipt v1/i);
  const checkpointReadme = readFileSync(join(REPO, 'vectors', 'checkpoint-v1', 'README.md'), 'utf8');
  assert.match(checkpointReadme, /never use .*production/i);
  const evidenceV2Readme = readFileSync(join(REPO, 'vectors', 'evidence-v2', 'README.md'), 'utf8');
  assert.match(evidenceV2Readme, /never use .*production/i);
  assert.match(evidenceV2Readme, /test-only/i);
  const governance = readFileSync(join(REPO, 'GOVERNANCE.md'), 'utf8');
  assert.match(governance, /not an adopted standard/i);
  assert.match(governance, /L1/);
  assert.match(governance, /L5/);
  const ci = readFileSync(join(REPO, '.github', 'workflows', 'ci.yml'), 'utf8');
  assert.match(ci, /node-version: 24/);
  assert.match(ci, /node --test/);
});
