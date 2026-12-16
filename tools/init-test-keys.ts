/**
 * One-off tool: create the FIXED, TEST-ONLY P-256 keys used by the conformance
 * vectors. Run from the repository root:
 *
 *   node tools/init-test-keys.ts
 *
 * The generated key files are committed under vectors/receipt-v1/keys/. This tool
 * refuses to overwrite an existing key, so it can never silently change the keys
 * that existing vectors were signed with. The keys are public, fixed and for
 * testing only; never protect real value with them.
 */
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateKeyPair, keyIdFromPublicKeyJwk } from '../src/index.ts';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const KEY_DIR = join(ROOT, 'vectors', 'receipt-v1', 'keys');

const KEYS = [
  { name: 'test-issuer-key', role: 'issuer' },
  { name: 'test-approver-key', role: 'approver' },
  { name: 'test-other-key', role: 'issuer-or-approver' },
] as const;

mkdirSync(KEY_DIR, { recursive: true });

for (const { name, role } of KEYS) {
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
    warning: 'TEST ONLY — fixed key for omni-receipt conformance vectors and local demos. Never use it in production.',
  };
  writeFileSync(publicPath, `${JSON.stringify({ ...common, publicKeyJwk }, null, 2)}\n`);
  writeFileSync(privatePath, `${JSON.stringify({
    ...common,
    warning: 'TEST ONLY — fixed PRIVATE key for omni-receipt conformance vectors and local demos. Never use it in production.',
    privateKeyJwk,
  }, null, 2)}\n`);
  console.log(`wrote ${name} (${keyFingerprint})`);
}
