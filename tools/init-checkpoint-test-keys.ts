/**
 * One-off tool: create the FIXED, TEST-ONLY P-256 keys used by the checkpoint-v1
 * conformance vectors. Run from the repository root:
 *
 *   node tools/init-checkpoint-test-keys.ts
 *
 * It copies the fixed test issuer/other keys from vectors/receipt-v1/keys/ (so
 * the checkpoint suite's receipt-chain fixtures stay compatible) and generates
 * two checkpoint-signer keys. The generated files are committed under
 * vectors/checkpoint-v1/keys/. This tool refuses to overwrite an existing key,
 * so it can never silently change the keys existing vectors were signed with.
 * The keys are public, fixed and for testing only; never use them in production.
 */
import { copyFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateKeyPair, keyIdFromPublicKeyJwk } from '../src/index.ts';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SOURCE_DIR = join(ROOT, 'vectors', 'receipt-v1', 'keys');
const KEY_DIR = join(ROOT, 'vectors', 'checkpoint-v1', 'keys');

const COPY = ['test-issuer-key', 'test-other-key'] as const;
const GENERATE = [
  { name: 'test-checkpoint-key', role: 'checkpoint-signer' },
  { name: 'test-checkpoint-other-key', role: 'checkpoint-signer-other' },
] as const;

mkdirSync(KEY_DIR, { recursive: true });

for (const name of COPY) {
  const files = [`${name}.public.json`, `${name}.private.json`];
  const targets = files.map((file) => join(KEY_DIR, file));
  if (targets.some((path) => existsSync(path))) {
    throw new Error(`refusing to overwrite existing test key ${name}; delete both files explicitly if you really mean to`);
  }
  for (const [index, file] of files.entries()) {
    copyFileSync(join(SOURCE_DIR, file), targets[index] as string);
  }
  console.log(`copied ${name} from vectors/receipt-v1/keys`);
}

for (const { name, role } of GENERATE) {
  const publicPath = join(KEY_DIR, `${name}.public.json`);
  const privatePath = join(KEY_DIR, `${name}.private.json`);
  if (existsSync(publicPath) || existsSync(privatePath)) {
    throw new Error(`refusing to overwrite existing test key ${name}; delete both files explicitly if you really mean to`);
  }
  const pair = await generateKeyPair();
  const { kty, crv, x, y } = pair.publicKeyJwk;
  const publicKeyJwk = { kty, crv, x, y };
  const privateKeyJwk = { ...publicKeyJwk, d: pair.privateKeyJwk.d };
  const keyFingerprint = keyIdFromPublicKeyJwk(publicKeyJwk);
  const common = {
    name,
    role,
    keyId: name,
    keyFingerprint,
    testOnly: true,
    warning: 'TEST ONLY — fixed key for omni-receipt checkpoint conformance vectors and local demos. Never use it in production.',
  };
  writeFileSync(publicPath, `${JSON.stringify({ ...common, publicKeyJwk }, null, 2)}\n`);
  writeFileSync(privatePath, `${JSON.stringify({
    ...common,
    warning: 'TEST ONLY — fixed PRIVATE key for omni-receipt checkpoint conformance vectors and local demos. Never use it in production.',
    privateKeyJwk,
  }, null, 2)}\n`);
  console.log(`wrote ${name} (${keyFingerprint})`);
}
