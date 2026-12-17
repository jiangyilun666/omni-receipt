/**
 * Regenerate the committed evidence-v1 fixture from REAL sibling-repo outputs.
 *
 *   node tools/generate-evidence-vector.ts          (from the omni-receipt repo root)
 *
 * This tool only works inside the workspace checkout where the sibling
 * repositories `../omni-guard` and `../agent-supply` exist next to
 * `omni-receipt`; it is a maintenance helper for this fixture, not part of the
 * published library API. Steps:
 *
 *   1. agent-supply: `build_supply_attestation` on vectors/evidence-v1/demo-skill
 *      (issued_at fixed at 2026-12-17T00:00:00.000Z) -> the `supply` object.
 *   2. omni-guard: a real `createGuard` with an injected clock runs the approval
 *      flow (`call` -> `approve` -> `execute`) for email.send and the direct
 *      allow flow (`call` for file.read) with `context.evidenceId`, producing the
 *      guard events and roots.
 *   3. omni-receipt: a real `issueApprovalAttestation` (approval pack only) and
 *      `issueReceipt` with `auditAnchor = guard root`, using the committed
 *      TEST-ONLY fixture keys in vectors/evidence-v1/keys.
 *
 * Writes vectors/evidence-v1/evidence-pack.json and evidence-pack-auto.json.
 * The supply-digest / evidenceId values are deterministic given the audited
 * skill and timestamps; ECDSA signatures and the guard-generated approvalId are
 * randomized, so regenerated signature bytes and approval ids differ. Record
 * the sibling commit hashes and the printed summary in vectors/evidence-v1/README.md.
 *
 * The fixture keys are TEST ONLY and must never be used in production. Existing
 * key files are reused; missing ones are generated and written (never overwritten).
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';
import {
  generateKeyPair,
  issueApprovalAttestation,
  issueReceipt,
  keyIdFromPublicKeyJwk,
  paramsFingerprint,
} from '../src/index.ts';
import { computeEvidenceId } from '../src/evidence-chain.ts';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const WORKSPACE = resolve(ROOT, '..');
const GUARD_DIR = join(WORKSPACE, 'omni-guard');
const SUPPLY_DIR = join(WORKSPACE, 'agent-supply');
const VEC = join(ROOT, 'vectors', 'evidence-v1');
const SKILL_DIR = join(VEC, 'demo-skill');
const KEY_DIR = join(VEC, 'keys');
const T0 = Date.parse('2026-12-17T00:00:00.000Z');
const PARAMS = { to: 'alice@example.com', subject: 'hello' };
const AUTO_PARAMS = { path: '/work/config/app.json' };

if (!existsSync(join(GUARD_DIR, 'src', 'guard.ts')) || !existsSync(join(SUPPLY_DIR, 'src', 'agent_supply'))) {
  throw new Error('generate-evidence-vector: sibling checkouts ../omni-guard and ../agent-supply are required');
}

// ---- test-only fixture keys (create if missing, never overwrite) ----
const KEYS = [
  { name: 'test-evidence-issuer-key', role: 'issuer' },
  { name: 'test-evidence-approver-key', role: 'approver' },
  { name: 'test-evidence-other-key', role: 'issuer-or-approver' },
] as const;
mkdirSync(KEY_DIR, { recursive: true });
for (const { name, role } of KEYS) {
  const publicPath = join(KEY_DIR, `${name}.public.json`);
  const privatePath = join(KEY_DIR, `${name}.private.json`);
  if (existsSync(publicPath) || existsSync(privatePath)) continue;
  const pair = await generateKeyPair();
  const { kty, crv, x, y } = pair.publicKeyJwk;
  const publicKeyJwk = { kty, crv, x, y };
  const privateKeyJwk = { ...publicKeyJwk, d: pair.privateKeyJwk.d };
  const common = {
    name, role, keyId: name, keyFingerprint: keyIdFromPublicKeyJwk(publicKeyJwk), testOnly: true,
    warning: 'TEST ONLY — fixed key for omni-receipt evidence-v1 fixture and local demos. Never use it in production.',
  };
  writeFileSync(publicPath, `${JSON.stringify({ ...common, publicKeyJwk }, null, 2)}\n`);
  writeFileSync(privatePath, `${JSON.stringify({
    ...common,
    warning: 'TEST ONLY — fixed PRIVATE key for omni-receipt evidence-v1 fixture and local demos. Never use it in production.',
    privateKeyJwk,
  }, null, 2)}\n`);
  console.log(`created fixture test-only key ${name}`);
}
const loadKey = (file: string): any => JSON.parse(readFileSync(join(KEY_DIR, file), 'utf8'));
const issuer = loadKey('test-evidence-issuer-key.private.json');
const approver = loadKey('test-evidence-approver-key.private.json');

// ---- 1. supply attestation from agent-supply's real builder ----
const python = process.env.PYTHON ?? 'python';
const supplyScript = [
  'import json, sys',
  'try:',
  '    from agent_supply import build_supply_attestation',
  'except ImportError:',
  '    from agent_supply.attest import build_supply_attestation',
  'print(json.dumps(build_supply_attestation(sys.argv[1], issued_at=sys.argv[2]), ensure_ascii=False, sort_keys=True))',
].join('\n');
const produced = spawnSync(python, ['-c', supplyScript, SKILL_DIR, new Date(T0).toISOString()], {
  cwd: SUPPLY_DIR,
  env: { ...process.env, PYTHONPATH: join(SUPPLY_DIR, 'src') },
  encoding: 'utf8',
});
if (produced.status !== 0) {
  throw new Error(`agent-supply build_supply_attestation failed (status ${String(produced.status)}):\n${produced.stderr}\n${produced.stdout}`);
}
const supply = JSON.parse(produced.stdout) as Record<string, any>;
if (supply.kind !== 'agent-supply.skill-audit' || typeof supply.attestationDigest !== 'string') {
  throw new Error('agent-supply returned an unexpected attestation shape');
}

// ---- real omni-guard ----
const guardModule: any = await import(pathToFileURL(join(GUARD_DIR, 'src', 'guard.ts')).href);
const { createGuard } = guardModule;

const approvalEvidenceId = computeEvidenceId({
  action: 'email.send',
  paramsFingerprint: paramsFingerprint(PARAMS),
  supplyDigest: supply.attestationDigest,
});
const autoEvidenceId = computeEvidenceId({
  action: 'file.read',
  paramsFingerprint: paramsFingerprint(AUTO_PARAMS),
  supplyDigest: supply.attestationDigest,
});

async function makeReceipt(input: {
  approval?: any;
  decisionKind: 'approved' | 'auto-approved';
  action: { service: string; action: string; resource: string };
  params: unknown;
  risk: 'low' | 'high';
  reversibility: 'reversible' | 'irreversible';
  root: string;
  startedAt: number;
  finishedAt: number;
  issuedAt: number;
  id: string;
}): Promise<any> {
  return issueReceipt({
    privateKeyJwk: issuer.privateKeyJwk,
    issuerKeyId: issuer.keyId,
    issuer: { id: 'evidence-demo-issuer', name: 'Evidence fixture test-only issuer' },
    actor: { type: 'agent', id: 'agent-evidence-demo', name: 'Evidence Demo Agent' },
    action: input.action,
    params: input.params,
    decision: { decision: input.decisionKind, risk: input.risk, reversibility: input.reversibility },
    outcome: { status: 'succeeded', startedAt: input.startedAt, finishedAt: input.finishedAt, resultSummary: 'fixture handler ran' },
    ...(input.approval !== undefined ? { approval: input.approval } : {}),
    auditAnchor: input.root,
    issuedAt: input.issuedAt,
    id: input.id,
  });
}

// Approval-bearing pack: email.send, guard approves at +5 s and executes at +10 s.
let clock = T0;
const guardApproval = createGuard({ agent: 'agent-evidence-demo', actor: 'agent-evidence-demo', now: () => clock });
const first = await guardApproval.call('email.send', JSON.parse(JSON.stringify(PARAMS)), () => ({ messageId: 'msg-approval-1' }), {
  evidenceId: approvalEvidenceId, requestId: 'req-evidence-approval',
});
if (first.status !== 'approval_required') throw new Error(`expected approval_required from guard.call, got ${first.status}: ${JSON.stringify(first)}`);
const guardApprovalId = first.approvalId as string;
clock = T0 + 5000;
if (!guardApproval.approve(guardApprovalId, 'human-approver-maya').ok) throw new Error('guard.approve failed');
clock = T0 + 10000;
const executedApproval = await guardApproval.execute(guardApprovalId, () => ({ messageId: 'msg-approval-1' }), undefined, {
  evidenceId: approvalEvidenceId, requestId: 'req-evidence-approval',
});
if (executedApproval.status !== 'success') throw new Error(`expected approval execute success, got ${JSON.stringify(executedApproval)}`);
const auditApproval: any[] = guardApproval.audit();
const rootApproval: string = auditApproval[auditApproval.length - 1].hash;
const approvalAttestation = await issueApprovalAttestation({
  privateKeyJwk: approver.privateKeyJwk,
  approverKeyId: approver.keyId,
  approver: 'human-approver-maya',
  approverName: 'Maya (fixture approver)',
  actor: 'agent-evidence-demo',
  service: 'email',
  action: 'email.send',
  resource: 'alice@example.com',
  params: PARAMS,
  approvedAt: T0 + 5000,
  expiresAt: T0 + 300000,
  approvalId: guardApprovalId,
});
const receiptApproval = await makeReceipt({
  approval: approvalAttestation,
  decisionKind: 'approved',
  action: { service: 'email', action: 'email.send', resource: 'alice@example.com' },
  params: PARAMS,
  risk: 'high',
  reversibility: 'irreversible',
  root: rootApproval,
  startedAt: T0 + 10000,
  finishedAt: T0 + 10001,
  issuedAt: T0 + 10002,
  id: 'rcpt-evidence-approval-1',
});

// Approval-less (auto-allowed) pack: file.read inside allowedRoots, direct allow at +1 s.
clock = T0 + 1000;
const guardAuto = createGuard({ agent: 'agent-evidence-demo', actor: 'agent-evidence-demo', now: () => clock, allowedRoots: ['/work'] });
const autoOutcome = await guardAuto.call('file.read', JSON.parse(JSON.stringify(AUTO_PARAMS)), () => ({ content: '{"debug":false}' }), {
  evidenceId: autoEvidenceId, requestId: 'req-evidence-auto',
});
if (autoOutcome.status !== 'success' || autoOutcome.verdict !== 'allow') {
  throw new Error(`expected auto-allowed success from guard.call, got ${autoOutcome.status}/${String((autoOutcome as any).verdict)}: ${JSON.stringify(autoOutcome)}`);
}
const auditAuto: any[] = guardAuto.audit();
const rootAuto: string = auditAuto[auditAuto.length - 1].hash;
const receiptAuto = await makeReceipt({
  decisionKind: 'auto-approved',
  action: { service: 'file', action: 'file.read', resource: '/work/config/app.json' },
  params: AUTO_PARAMS,
  risk: 'low',
  reversibility: 'reversible',
  root: rootAuto,
  startedAt: T0 + 1000,
  finishedAt: T0 + 1001,
  issuedAt: T0 + 1002,
  id: 'rcpt-evidence-auto-1',
});

const packApproval = { evidenceVersion: 1, evidenceId: approvalEvidenceId, supply, guard: { audit: auditApproval, root: rootApproval }, receipt: receiptApproval };
const packAuto = { evidenceVersion: 1, evidenceId: autoEvidenceId, supply, guard: { audit: auditAuto, root: rootAuto }, receipt: receiptAuto };
writeFileSync(join(VEC, 'evidence-pack.json'), `${JSON.stringify(packApproval, null, 2)}\n`);
writeFileSync(join(VEC, 'evidence-pack-auto.json'), `${JSON.stringify(packAuto, null, 2)}\n`);

console.log(JSON.stringify({
  supplyDigest: supply.attestationDigest,
  approvalEvidenceId,
  autoEvidenceId,
  approvalRoot: rootApproval,
  autoRoot: rootAuto,
  approvalEvents: auditApproval.map((event) => `${event.seq}:${event.type}/${event.result}${event.approvalId ? `/approvalId=${event.approvalId}` : ''}${event.evidenceId ? '/evidenceId' : ''}${event.fingerprint ? '/fingerprint' : ''}`),
  autoEvents: auditAuto.map((event) => `${event.seq}:${event.type}/${event.result}${event.approvalId ? `/approvalId=${event.approvalId}` : ''}${event.evidenceId ? '/evidenceId' : ''}${event.fingerprint ? '/fingerprint' : ''}`),
}, null, 2));
