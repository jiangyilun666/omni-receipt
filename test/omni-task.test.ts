import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  OMNI_BRIDGE_APPROVAL_TTL_MS,
  bundleFromOmniTaskExport,
  fingerprint,
  generateKeyPair,
  receiptsFromOmniTaskExport,
  validateOmniTaskExport,
  verifyReceipt,
  verifyReceiptBundle,
} from '../src/index.ts';
import type { OmniTaskBridgeOptions, ReceiptBundle } from '../src/index.ts';

const CLI = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const REPO = fileURLToPath(new URL('..', import.meta.url));

const issuer = await generateKeyPair();
const approver = await generateKeyPair();

const T = (seconds: number): number => Date.parse('2026-12-16T10:00:00.000Z') + seconds * 1000;
const NOW = T(10);
const HOUR = 60 * 60 * 1000;

/* A fixture matching the Omni `omni.task.v1` export shape (task + filtered approvals + audit). */
function omniExport(): Record<string, any> {
  const taskId = 'task-omni-1';
  const step = (index: number, extra: Record<string, unknown>): Record<string, unknown> => ({
    id: `step-${index}`,
    taskId,
    index: index - 1,
    intentId: 'intent-1',
    titleKey: `task.step.${index}`,
    type: 'write',
    tool: 'connector',
    ...extra,
  });
  return {
    schema: 'omni.task.v1',
    exportedAt: new Date(T(9)).toISOString(),
    task: {
      id: taskId,
      sessionId: 'session-1',
      agentId: 'agent-omni',
      title: 'A routine task',
      prompt: 'do the thing',
      status: 'succeeded',
      riskLevel: 'high',
      reversibility: 'compensable',
      createdAt: T(0),
      updatedAt: T(8),
      timeoutAt: T(3600),
      handoffChain: [],
      hasReversibleSideEffects: true,
      hasCompensableSideEffects: false,
      intentId: 'intent-1',
      planId: 'plan-1',
      steps: [
        step(1, {
          service: 'github', action: 'issue.comment',
          input: { repo: 'acme/web', body: 'looks good' },
          status: 'done', riskLevel: 'low', reversibility: 'reversible',
          startedAt: T(1), finishedAt: T(2),
        }),
        step(2, {
          service: 'github', action: 'pr.merge',
          input: { repo: 'acme/web', pullNumber: 73, mergeMethod: 'squash' },
          status: 'done', riskLevel: 'high', reversibility: 'compensable',
          approvalSnapshotId: 'snap-2', startedAt: T(5), finishedAt: T(6),
        }),
        step(3, {
          service: 'email', action: 'send',
          input: { target: 'ops@example.com', subject: 'alert' },
          status: 'failed', riskLevel: 'medium', reversibility: 'irreversible',
          startedAt: T(7), finishedAt: T(8), errorCode: 'SMTP_550',
        }),
        step(4, {
          service: 'github', action: 'issue.close',
          input: { repo: 'acme/web', issue: 12 },
          status: 'awaitingApproval', riskLevel: 'low', reversibility: 'reversible',
        }),
        step(5, {
          service: 'github', action: 'issue.comment',
          input: { repo: 'acme/web', body: 'queued' },
          status: 'pending', riskLevel: 'low', reversibility: 'reversible',
        }),
        step(6, {
          service: 'github', action: 'issue.comment',
          input: { repo: 'acme/web', body: 'in flight' },
          status: 'running', riskLevel: 'low', reversibility: 'reversible',
          startedAt: T(8),
        }),
        step(7, {
          service: 'files', action: 'delete',
          input: { path: '/tmp/scratch.txt' },
          status: 'skipped', riskLevel: 'medium', reversibility: 'compensable',
          startedAt: T(8), finishedAt: T(8),
        }),
      ],
    },
    approvals: [
      {
        id: 'appr-2', taskId, stepId: 'step-2', agentId: 'agent-omni', riskLevel: 'high',
        reversibility: 'compensable', status: 'approved', deadlineAt: T(3600),
        snapshotId: 'snap-2', createdAt: T(4), decidedAt: T(4.5), assigneeId: 'human-owner',
      },
      {
        id: 'appr-4', taskId, stepId: 'step-4', agentId: 'agent-omni', riskLevel: 'low',
        reversibility: 'reversible', status: 'pending', deadlineAt: T(3600),
        snapshotId: 'snap-4', createdAt: T(5),
      },
      {
        id: 'appr-other', taskId: 'some-other-task', stepId: 'step-2', agentId: 'agent-omni',
        riskLevel: 'high', reversibility: 'compensable', status: 'rejected',
        deadlineAt: T(3600), snapshotId: 'snap-2', createdAt: T(1), decidedAt: T(2),
      },
    ],
    audit: [
      { id: 'a1', seq: 1, prevHash: '', hash: 'x', actor: 'agent', agent: 'agent-omni', action: 'github.issue.comment', resource: 'acme/web', paramsMasked: {}, result: 'success', ts: T(1.2), taskId, stepId: 'step-1' },
      { id: 'a2', seq: 2, prevHash: 'x', hash: 'y', actor: 'agent', agent: 'agent-omni', action: 'github.pr.merge', resource: 'acme/web', paramsMasked: {}, result: 'success', ts: T(5.2), taskId, stepId: 'step-2' },
      { id: 'a3', seq: 3, prevHash: 'y', hash: 'z', actor: 'agent', agent: 'agent-omni', action: 'email.send', resource: 'ops@example.com', paramsMasked: {}, result: 'failure', errorCode: 'SMTP_550', ts: T(7.5), taskId, stepId: 'step-3' },
    ],
  };
}

function bridgeOptions(overrides: Partial<OmniTaskBridgeOptions> = {}): OmniTaskBridgeOptions {
  return {
    privateKeyJwk: issuer.privateKeyJwk,
    issuerKeyId: 'bridge-issuer',
    issuer: { id: 'bridge-host', name: 'Bridge host' },
    approverPrivateKeyJwk: approver.privateKeyJwk,
    approverKeyId: 'bridge-approver',
    approverName: 'Maya',
    now: NOW,
    ...overrides,
  };
}

const tempRoots: string[] = [];
function tempDir(prefix = 'omni-receipt-omni-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempRoots.push(dir);
  return dir;
}
after(() => {
  for (const dir of tempRoots) rmSync(dir, { recursive: true, force: true });
});

function runCli(args: string[]) {
  const result = spawnSync(process.execPath, [CLI, ...args], { cwd: REPO, encoding: 'utf8', timeout: 60_000 });
  return { status: result.status, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
}

test('maps settled Omni steps to chained receipts and co-signs a matching approved Approval from the record', async () => {
  const result = await receiptsFromOmniTaskExport(omniExport(), bridgeOptions());
  assert.deepEqual(result.errors, []);
  assert.equal(result.ok, true);

  // done/done/failed/skipped are emitted; awaitingApproval/pending/running are skipped.
  assert.deepEqual(result.receipts.map((receipt) => receipt.body.action.action), ['issue.comment', 'pr.merge', 'send', 'delete']);
  assert.deepEqual(result.skipped.map((entry) => entry.stepId), ['step-4', 'step-5', 'step-6']);
  assert.deepEqual(result.skipped.map((entry) => entry.status), ['awaitingApproval', 'pending', 'running']);
  assert.deepEqual(result.skipped.map((entry) => entry.index), [3, 4, 5]);
  assert.equal(result.summary?.receiptCount, 4);
  assert.equal(result.summary?.skippedCount, 3);
  assert.equal(result.summary?.approvalsMatched, 1);
  assert.equal(result.summary?.approvalsAttested, 1);

  // Chain: stable id from task.id, contiguous seq, prevReceipt links.
  for (let index = 0; index < result.receipts.length; index += 1) {
    const chain = result.receipts[index]!.body.chain!;
    assert.equal(chain.chainId, 'omni-task:task-omni-1');
    assert.equal(chain.seq, index + 1);
    if (index === 0) assert.equal(chain.prevReceipt, null);
    else assert.equal(chain.prevReceipt, fingerprint(result.receipts[index - 1]!.body));
  }

  // step-1: done, no approval -> auto-approved, derived resource from input.repo.
  const first = result.receipts[0]!;
  assert.equal(first.body.actor.type, 'agent');
  assert.equal(first.body.actor.id, 'agent-omni');
  assert.equal(first.body.action.service, 'github');
  assert.equal(first.body.action.resource, 'acme/web');
  assert.equal(first.body.action.paramsFingerprint, fingerprint({ repo: 'acme/web', body: 'looks good' }));
  assert.equal(first.body.decision.decision, 'auto-approved');
  assert.equal(first.body.decision.risk, 'low');
  assert.equal(first.body.decision.reversibility, 'reversible');
  assert.equal(first.body.outcome.status, 'succeeded');
  assert.equal(first.body.outcome.startedAt, new Date(T(1)).toISOString());
  assert.equal(first.body.outcome.finishedAt, new Date(T(2)).toISOString());
  assert.equal(first.body.approval, undefined);
  assert.equal(first.body.issuer.keyId, 'bridge-issuer');
  assert.equal(first.body.issuedAt, new Date(NOW).toISOString());

  // step-2: approved Approval co-signed from the exported record -> decision approved + embedded attestation.
  const second = result.receipts[1]!;
  assert.equal(second.body.decision.decision, 'approved');
  assert.equal(second.body.decision.risk, 'high');
  assert.equal(second.body.decision.reversibility, 'compensable');
  assert.equal(second.body.outcome.status, 'succeeded');
  assert.ok(second.body.approval, 'step-2 should embed an approval attestation');
  const approval = second.body.approval!;
  assert.equal(approval.payload.approvalId, 'appr-2');
  assert.equal(approval.payload.approver.id, 'human-owner');
  assert.equal(approval.payload.approver.keyId, 'bridge-approver');
  assert.equal(approval.payload.approver.name, 'Maya');
  assert.equal(approval.payload.actor, 'agent-omni');
  assert.equal(approval.payload.service, 'github');
  assert.equal(approval.payload.action, 'pr.merge');
  assert.equal(approval.payload.resource, 'acme/web');
  assert.equal(approval.payload.paramsFingerprint, fingerprint({ repo: 'acme/web', pullNumber: 73, mergeMethod: 'squash' }));
  assert.equal(approval.payload.approvedAt, new Date(T(4.5)).toISOString(), 'approvedAt comes from approval.decidedAt');
  assert.equal(
    approval.payload.expiresAt,
    new Date(Math.max(T(4.5) + HOUR, T(5) + HOUR)).toISOString(),
    'expiresAt = max(decidedAt + 1h, startedAt + 1h)',
  );
  assert.ok(Date.parse(approval.payload.expiresAt) - Date.parse(approval.payload.approvedAt) >= OMNI_BRIDGE_APPROVAL_TTL_MS);
  assert.equal(Date.parse(approval.payload.expiresAt), T(5) + HOUR);
  assert.match(approval.payload.note ?? '', /Omni did not sign at approval time/i);
  assert.ok(second.body.display?.summary?.includes('task-omni-1'));
  assert.ok(second.body.display?.summary?.includes('step-2'));

  // step-3: failed, errorCode kept, resource derived from input.target.
  const third = result.receipts[2]!;
  assert.equal(third.body.outcome.status, 'failed');
  assert.equal(third.body.outcome.errorCode, 'SMTP_550');
  assert.equal(third.body.action.resource, 'ops@example.com');
  assert.equal(third.body.decision.decision, 'auto-approved');

  // step-7: skipped -> blocked, resource derived from input.path.
  const fourth = result.receipts[3]!;
  assert.equal(fourth.body.outcome.status, 'blocked');
  assert.equal(fourth.body.action.resource, '/tmp/scratch.txt');

  // All receipts verify against pinned keys; the attestation is valid at execution time.
  for (const receipt of result.receipts) {
    const verified = await verifyReceipt(receipt, {
      issuerPublicKeyJwk: issuer.publicKeyJwk,
      approverPublicKeyJwk: approver.publicKeyJwk,
      expectedIssuerKeyId: 'bridge-issuer',
      now: NOW,
    });
    assert.deepEqual(verified.errors, [], `receipt ${receipt.body.id}`);
    assert.equal(verified.ok, true);
  }
  const approvalResult = await verifyReceipt(result.receipts[1], {
    issuerPublicKeyJwk: issuer.publicKeyJwk,
    approverPublicKeyJwk: approver.publicKeyJwk,
    requireApproval: true,
    now: NOW,
  });
  assert.equal(approvalResult.ok, true);
  assert.equal(approvalResult.checks.approval, true);
});

test('failed and skipped steps are mapped honestly, with timestamp fallbacks and the audit used only for fallback', async () => {
  const sample = omniExport();
  // Strip step timestamps on step-1 (audit fallback), and make step-7 rely on task timestamps.
  sample.task.steps[0].startedAt = undefined;
  sample.task.steps[0].finishedAt = undefined;
  delete sample.task.steps[0].startedAt;
  delete sample.task.steps[0].finishedAt;
  delete sample.task.steps[0].input.startedAt;
  delete sample.task.steps[6].startedAt;
  delete sample.task.steps[6].finishedAt;
  sample.task.updatedAt = T(8.5);

  const result = await receiptsFromOmniTaskExport(sample, bridgeOptions());
  assert.equal(result.ok, true, JSON.stringify(result.errors));

  const first = result.receipts[0]!;
  // startedAt falls back to the earliest audit entry for the step, finishedAt to the latest.
  assert.equal(first.body.outcome.startedAt, new Date(T(1.2)).toISOString());
  assert.equal(first.body.outcome.finishedAt, new Date(T(1.2)).toISOString());

  // Overall outcome statuses: done -> succeeded, failed -> failed, skipped -> blocked.
  assert.deepEqual(result.receipts.map((receipt) => receipt.body.outcome.status), ['succeeded', 'succeeded', 'failed', 'blocked']);

  // A step with no step/audit timestamps falls back to task.updatedAt (>= startedAt) or task.createdAt.
  const skipped = result.receipts[3]!;
  assert.equal(skipped.body.outcome.startedAt, new Date(T(0)).toISOString(), 'falls back to task.createdAt');
  assert.equal(skipped.body.outcome.finishedAt, new Date(T(8.5)).toISOString(), 'falls back to task.updatedAt');
});

test('missing approvals/audit are tolerated, unknown fields are ignored, and no approver key means no approval attestation', async () => {
  const sample = omniExport();
  delete sample.approvals;
  delete sample.audit;
  sample.futureField = { anything: [1, 2, 3] };
  sample.task.futureField = 'ignored';
  sample.task.steps[1].futureField = 'ignored';
  delete sample.task.steps[1].approvalSnapshotId;

  assert.deepEqual(validateOmniTaskExport(sample), []);
  const withoutApprover = await receiptsFromOmniTaskExport(sample, bridgeOptions({ approverPrivateKeyJwk: undefined, approverKeyId: undefined }));
  assert.equal(withoutApprover.ok, true, JSON.stringify(withoutApprover.errors));
  assert.equal(withoutApprover.receipts.length, 4);
  assert.equal(withoutApprover.summary?.approvalsMatched, 0);
  assert.equal(withoutApprover.summary?.approvalsAttested, 0);
  for (const receipt of withoutApprover.receipts) {
    assert.equal(receipt.body.approval, undefined);
    const verified = await verifyReceipt(receipt, { issuerPublicKeyJwk: issuer.publicKeyJwk });
    assert.equal(verified.ok, true);
  }

  // Missing approvals but approvalGranted true still maps the decision to approved (no attestation).
  const granted = omniExport();
  delete granted.approvals;
  granted.task.steps[1].approvalGranted = true;
  const grantedResult = await receiptsFromOmniTaskExport(granted, bridgeOptions({ approverPrivateKeyJwk: undefined }));
  assert.equal(grantedResult.receipts[1]!.body.decision.decision, 'approved');
  assert.equal(grantedResult.receipts[1]!.body.approval, undefined);

  // With an approved record but no approver key, the receipt is issued without an attestation and a warning is recorded.
  const noKey = await receiptsFromOmniTaskExport(omniExport(), bridgeOptions({ approverPrivateKeyJwk: undefined, approverKeyId: undefined }));
  assert.equal(noKey.ok, true);
  assert.equal(noKey.receipts[1]!.body.decision.decision, 'approved');
  assert.equal(noKey.receipts[1]!.body.approval, undefined);
  assert.equal(noKey.summary?.approvalsMatched, 1);
  assert.equal(noKey.summary?.approvalsAttested, 0);
  assert.ok(noKey.warnings.some((warning) => /no approver key/i.test(warning.message)));
});

test('approval matching honours snapshotId, ignores approvals for other tasks, and maps rejected approvals to denied', async () => {
  const sample = omniExport();
  // Match by snapshotId only: the Approval carries a different stepId but the same snapshotId.
  sample.task.steps[1].id = 'step-2-renamed';
  sample.task.steps[1].approvalSnapshotId = 'snap-2';
  sample.approvals = [{
    id: 'appr-snap', taskId: 'task-omni-1', stepId: 'step-2', agentId: 'agent-omni', riskLevel: 'high',
    reversibility: 'compensable', status: 'approved', deadlineAt: T(3600),
    snapshotId: 'snap-2', createdAt: T(4), decidedAt: T(4.5),
  }];
  const matched = await receiptsFromOmniTaskExport(sample, bridgeOptions());
  const bySnapshot = matched.receipts.find((receipt) => receipt.body.action.action === 'pr.merge')!;
  assert.ok(bySnapshot.body.approval, 'snapshotId match should produce an attestation');
  assert.equal(bySnapshot.body.approval!.payload.approvalId, 'appr-snap');
  assert.equal(bySnapshot.body.approval!.payload.approver.id, 'omni-approver', 'default approver id when assigneeId is absent');

  // A rejected approval for the step: decision denied; the skipped/done receipt carries no attestation.
  const rejected = omniExport();
  rejected.approvals = [{
    id: 'appr-rej', taskId: 'task-omni-1', stepId: 'step-2', agentId: 'agent-omni', riskLevel: 'high',
    reversibility: 'compensable', status: 'rejected', deadlineAt: T(3600),
    snapshotId: 'snap-2', createdAt: T(4), decidedAt: T(4.5),
  }];
  const rejectedResult = await receiptsFromOmniTaskExport(rejected, bridgeOptions());
  const denied = rejectedResult.receipts[1]!;
  assert.equal(denied.body.decision.decision, 'denied');
  assert.equal(denied.body.approval, undefined);
  assert.equal(rejectedResult.summary?.approvalsMatched, 1);
  assert.equal(rejectedResult.summary?.approvalsAttested, 0);

  // The rejected approval for "some-other-task" in the default fixture is ignored for task-omni-1.
  const base = await receiptsFromOmniTaskExport(omniExport(), bridgeOptions());
  assert.equal(base.receipts[1]!.body.decision.decision, 'approved');
  assert.equal(base.receipts[1]!.body.approval?.payload.approvalId, 'appr-2');
});

test('an approval decided after the step started is not backdated: no attestation, warning, receipt still issued', async () => {
  const sample = omniExport();
  sample.approvals[0].decidedAt = T(5.5); // after step-2 startedAt (T(5))
  const result = await receiptsFromOmniTaskExport(sample, bridgeOptions());
  assert.equal(result.ok, true);
  const receipt = result.receipts[1]!;
  assert.equal(receipt.body.approval, undefined);
  assert.equal(receipt.body.decision.decision, 'approved');
  assert.equal(result.summary?.approvalsMatched, 1);
  assert.equal(result.summary?.approvalsAttested, 0);
  assert.ok(result.warnings.some((warning) => /after the step started/i.test(warning.message)));
  const verified = await verifyReceipt(receipt, { issuerPublicKeyJwk: issuer.publicKeyJwk, now: NOW });
  assert.equal(verified.ok, true);
});

test('malformed exports return structured issues and never throw; all-unsettled exports produce no bundle', async () => {
  const badInputs: Array<[unknown, string]> = [
    [null, 'invalid-export'],
    ['nope', 'invalid-export'],
    [[], 'invalid-export'],
    [{ schema: 'something.else', task: { id: 't', steps: [] } }, 'unsupported-schema'],
    [{}, 'unsupported-schema'],
    [{ schema: 'omni.task.v1' }, 'invalid-task'],
    [{ schema: 'omni.task.v1', task: { id: '', steps: [] } }, 'invalid-task'],
    [{ schema: 'omni.task.v1', task: { id: 't', steps: 'nope' } }, 'invalid-task'],
    [{ schema: 'omni.task.v1', task: { id: 't', steps: [] }, approvals: 'nope' }, 'invalid-export'],
    [{ schema: 'omni.task.v1', task: { id: 't', steps: [] }, approvals: [null] }, 'invalid-approval'],
    [{ schema: 'omni.task.v1', task: { id: 't', steps: [] }, approvals: [{ id: 'a', status: 'approved' }] }, 'invalid-approval'],
    [{ schema: 'omni.task.v1', task: { id: 't', steps: [] }, audit: 'nope' }, 'invalid-export'],
    [{ schema: 'omni.task.v1', exportedAt: 'not-a-time', task: { id: 't', steps: [] } }, 'invalid-export'],
  ];
  for (const [input, code] of badInputs) {
    const issues = validateOmniTaskExport(input);
    assert.ok(issues.length > 0, JSON.stringify(input));
    assert.equal(issues[0]!.code, code, JSON.stringify(input));
    const result = await receiptsFromOmniTaskExport(input, bridgeOptions());
    assert.equal(result.ok, false);
    assert.equal(result.receipts.length, 0);
    assert.ok(result.errors.some((issue) => issue.code === code), JSON.stringify(result.errors));
    const bundleResult = await bundleFromOmniTaskExport(input, bridgeOptions());
    assert.equal(bundleResult.ok, false);
    assert.equal(bundleResult.bundle, undefined);
  }

  // A step with no service/action is a structured error, not a crash; other steps still map.
  const missingService = omniExport();
  delete missingService.task.steps[0].service;
  const partial = await receiptsFromOmniTaskExport(missingService, bridgeOptions());
  assert.equal(partial.ok, false);
  assert.ok(partial.errors.some((issue) => issue.code === 'invalid-step' && issue.path === 'task.steps[0]'));
  assert.equal(partial.receipts.length, 3, 'other settled steps still produce receipts');

  // All steps unsettled: receipts are empty, no bundle can be built (bundle-empty would be wrong).
  const pendingOnly = omniExport();
  pendingOnly.task.steps = pendingOnly.task.steps.filter((step: { status: string }) => step.status === 'pending');
  const receiptsOnly = await receiptsFromOmniTaskExport(pendingOnly, bridgeOptions());
  assert.equal(receiptsOnly.ok, true);
  assert.equal(receiptsOnly.receipts.length, 0);
  assert.equal(receiptsOnly.skipped.length, 1);
  const bundleOnly = await bundleFromOmniTaskExport(pendingOnly, bridgeOptions());
  assert.equal(bundleOnly.ok, false);
  assert.deepEqual([...new Set(bundleOnly.errors.map((issue) => issue.code))], ['no-settled-steps']);
  assert.equal(bundleOnly.bundle, undefined);

  // Invalid options (bad private key / missing issuer key id / invalid actor) are structured errors.
  for (const overrides of [
    { privateKeyJwk: issuer.publicKeyJwk as never },
    { issuerKeyId: '' },
    { actor: { type: 'robot' as never } },
    { now: 'not-a-time' as never },
  ]) {
    const result = await receiptsFromOmniTaskExport(omniExport(), bridgeOptions(overrides));
    assert.equal(result.ok, false);
    assert.ok(result.errors.length > 0);
    assert.ok(result.errors.every((issue) => issue.code === 'invalid-options'));
  }
});

test('bundleFromOmniTaskExport builds a self-contained bundle with public keys only, trusted only when pinned', async () => {
  const result = await bundleFromOmniTaskExport(omniExport(), bridgeOptions());
  assert.equal(result.ok, true, JSON.stringify(result.errors));
  assert.ok(result.bundle, 'bundle should be present');

  // No private material anywhere in the bundle.
  const text = JSON.stringify(result.bundle);
  assert.equal(text.includes(issuer.privateKeyJwk.d), false, 'issuer private scalar must not appear in the bundle');
  assert.equal(text.includes(approver.privateKeyJwk.d), false, 'approver private scalar must not appear in the bundle');
  assert.equal(/privateKeyJwk/.test(text), false);
  assert.equal(text.includes('"d"'), false);

  assert.equal(result.bundle!.keys.issuers.length, 1);
  assert.equal(result.bundle!.keys.issuers[0]!.keyId, 'bridge-issuer');
  assert.equal(result.bundle!.keys.issuers[0]!.publicKeyJwk.d, undefined);
  assert.equal(result.bundle!.keys.approvers?.length, 1);
  assert.equal(result.bundle!.keys.approvers?.[0]!.keyId, 'bridge-approver');
  assert.equal(result.bundle!.keys.approvers?.[0]!.publicKeyJwk.d, undefined);
  assert.match(result.bundle!.note ?? '', /Omni did not sign them at approval time/i);
  assert.equal(result.bundle!.createdAt, new Date(NOW).toISOString());

  const pinned = await verifyReceiptBundle(result.bundle, {
    trustedIssuerKeys: [issuer.publicKeyJwk],
    trustedApproverKeys: [approver.publicKeyJwk],
    now: NOW,
  });
  assert.equal(pinned.ok, true, JSON.stringify(pinned.errors));
  assert.equal(pinned.trusted, true);
  assert.equal(pinned.trust.reason, 'all-signing-keys-pinned');
  assert.equal(pinned.receipts.length, 4);
  assert.ok(pinned.receipts.every((entry) => entry.ok && entry.trusted));
  assert.equal(pinned.receipts[1]!.approverKeyId, 'bridge-approver');

  const unpinned = await verifyReceiptBundle(result.bundle, { now: NOW });
  assert.equal(unpinned.ok, true);
  assert.equal(unpinned.trusted, false);
  assert.equal(unpinned.trust.reason, 'no-pinned-keys');

  const wrongPin = await verifyReceiptBundle(result.bundle, {
    trustedIssuerKeys: [approver.publicKeyJwk],
    trustedApproverKeys: [issuer.publicKeyJwk],
    now: NOW,
  });
  assert.equal(wrongPin.ok, true);
  assert.equal(wrongPin.trusted, false);
  assert.equal(wrongPin.trust.reason, 'keys-unpinned');
});

test('the co-signed attestation is valid at execution time but expires honestly (not indefinitely)', async () => {
  const result = await receiptsFromOmniTaskExport(omniExport(), bridgeOptions());
  const receipt = result.receipts[1]!;
  const approval = receipt.body.approval!;
  const expiresAt = Date.parse(approval.payload.expiresAt);
  const startedAt = Date.parse(receipt.body.outcome.startedAt);
  assert.equal(expiresAt, startedAt + HOUR);

  // Valid one millisecond before expiry.
  const before = await verifyReceipt(receipt, {
    issuerPublicKeyJwk: issuer.publicKeyJwk,
    approverPublicKeyJwk: approver.publicKeyJwk,
    now: new Date(expiresAt - 1).toISOString(),
    requireApproval: true,
  });
  assert.equal(before.ok, true, JSON.stringify(before.errors));

  // Expired at expiry (now must be before expiresAt).
  const after = await verifyReceipt(receipt, {
    issuerPublicKeyJwk: issuer.publicKeyJwk,
    approverPublicKeyJwk: approver.publicKeyJwk,
    now: new Date(expiresAt).toISOString(),
    requireApproval: true,
  });
  assert.equal(after.ok, false);
  assert.deepEqual([...new Set(after.errors.map((issue) => issue.code))], ['approval-expired']);
});

test('CLI from-omni-task bridges an export, writes a bundle, prints a summary and never prints private key material', () => {
  const dir = tempDir();
  const exportPath = join(dir, 'export.json');
  const issuerPrivatePath = join(dir, 'issuer.private.json');
  const issuerPublicPath = join(dir, 'issuer.public.json');
  const approverPrivatePath = join(dir, 'approver.private.json');
  const approverPublicPath = join(dir, 'approver.public.json');
  const bundlePath = join(dir, 'out', 'bundle.json');
  writeFileSync(exportPath, JSON.stringify(omniExport()));
  writeFileSync(issuerPrivatePath, JSON.stringify({ role: 'issuer', keyId: 'cli-issuer', privateKeyJwk: issuer.privateKeyJwk }));
  writeFileSync(issuerPublicPath, JSON.stringify({ role: 'issuer', keyId: 'cli-issuer', publicKeyJwk: issuer.publicKeyJwk }));
  writeFileSync(approverPrivatePath, JSON.stringify({ role: 'approver', keyId: 'cli-approver', privateKeyJwk: approver.privateKeyJwk }));
  writeFileSync(approverPublicPath, JSON.stringify({ role: 'approver', keyId: 'cli-approver', publicKeyJwk: approver.publicKeyJwk }));
  const nowIso = new Date(NOW).toISOString();

  const bridged = runCli([
    'from-omni-task', exportPath,
    '--issuer-key', issuerPrivatePath,
    '--approver-key', approverPrivatePath,
    '--approver-name', 'Maya',
    '--out', bundlePath,
    '--now', nowIso,
    '--json',
  ]);
  assert.equal(bridged.status, 0, bridged.stderr);
  const summary = JSON.parse(bridged.stdout) as { ok: boolean; out: string; summary: { receiptCount: number; skippedCount: number; approvalsAttested: number }; warnings: unknown[] };
  assert.equal(summary.ok, true);
  assert.equal(summary.out, bundlePath);
  assert.equal(summary.summary.receiptCount, 4);
  assert.equal(summary.summary.skippedCount, 3);
  assert.equal(summary.summary.approvalsAttested, 1);
  assert.deepEqual(summary.warnings, []);

  // Key ids default to the keyId written in the key files.
  const bundleText = readFileSync(bundlePath, 'utf8');
  const bundle = JSON.parse(bundleText) as ReceiptBundle;
  assert.equal(bundle.keys.issuers[0]!.keyId, 'cli-issuer');
  assert.equal(bundle.keys.approvers?.[0]!.keyId, 'cli-approver');
  assert.equal(bundle.receipts.length, 4);
  assert.equal(bundle.receipts[1]!.body.approval?.payload.approver.name, 'Maya');

  // Private key material must never appear in output or in the bundle.
  for (const [label, secret] of [['issuer', issuer.privateKeyJwk.d], ['approver', approver.privateKeyJwk.d]] as const) {
    assert.equal(bridged.stdout.includes(secret), false, `${label} private scalar leaked to stdout`);
    assert.equal(bridged.stderr.includes(secret), false, `${label} private scalar leaked to stderr`);
    assert.equal(bundleText.includes(secret), false, `${label} private scalar leaked to bundle`);
  }
  assert.equal(bridged.stdout.includes('privateKeyJwk'), false);
  assert.equal(bundleText.includes('privateKeyJwk'), false);
  assert.equal(/"d"\s*:/.test(bundleText), false);

  // The written bundle verifies end-to-end through the CLI with pinned public keys.
  const verified = runCli([
    'verify-bundle', bundlePath,
    '--issuer-key', issuerPublicPath,
    '--approver-key', approverPublicPath,
    '--now', nowIso,
    '--require-trusted',
    '--json',
  ]);
  assert.equal(verified.status, 0, verified.stderr);
  const verifiedResult = JSON.parse(verified.stdout) as { ok: boolean; trusted: boolean; trust: { reason: string }; receipts: Array<{ ok: boolean; trusted: boolean }> };
  assert.equal(verifiedResult.ok, true);
  assert.equal(verifiedResult.trusted, true);
  assert.equal(verifiedResult.trust.reason, 'all-signing-keys-pinned');
  assert.equal(verifiedResult.receipts.length, 4);
  assert.ok(verifiedResult.receipts.every((entry) => entry.ok && entry.trusted));

  // Human output prints a summary and the bridge caveat.
  const human = runCli([
    'from-omni-task', exportPath,
    '--issuer-key', issuerPrivatePath,
    '--out', join(dir, 'human-bundle.json'),
    '--now', nowIso,
  ]);
  assert.equal(human.status, 0, human.stderr);
  assert.match(human.stdout, /omni-task bridge: OK/);
  assert.match(human.stdout, /receipts: 4 issued, 3 step\(s\) skipped/);
  assert.match(human.stdout, /approvals: 1 matched, 0 co-signed/);
  assert.match(human.stdout, /CO-SIGNED by this bridge/);
  assert.match(human.stdout, /no approver key/i);
  assert.equal(human.stdout.includes(issuer.privateKeyJwk.d), false);
});

test('CLI from-omni-task exits 1 for malformed exports / nothing to bundle and 2 for usage, I/O and key-file errors', () => {
  const dir = tempDir();
  const issuerPrivatePath = join(dir, 'issuer.private.json');
  const issuerPublicPath = join(dir, 'issuer.public.json');
  writeFileSync(issuerPrivatePath, JSON.stringify({ privateKeyJwk: issuer.privateKeyJwk }));
  writeFileSync(issuerPublicPath, JSON.stringify({ publicKeyJwk: issuer.publicKeyJwk }));
  const outPath = join(dir, 'bundle.json');

  const malformedPath = join(dir, 'malformed.json');
  writeFileSync(malformedPath, JSON.stringify({ schema: 'omni.task.v1', task: { id: 't', steps: 'nope' } }));
  const malformed = runCli(['from-omni-task', malformedPath, '--issuer-key', issuerPrivatePath, '--out', outPath]);
  assert.equal(malformed.status, 1);
  assert.match(malformed.stdout, /omni-task bridge: FAILED/);
  assert.match(malformed.stdout, /invalid-task/);

  const malformedJson = runCli(['from-omni-task', malformedPath, '--issuer-key', issuerPrivatePath, '--out', outPath, '--json']);
  assert.equal(malformedJson.status, 1);
  assert.equal(JSON.parse(malformedJson.stdout).ok, false);

  // A syntactically invalid JSON file is an I/O/parse error (exit 2).
  const brokenPath = join(dir, 'broken.json');
  writeFileSync(brokenPath, '{not json');
  const broken = runCli(['from-omni-task', brokenPath, '--issuer-key', issuerPrivatePath, '--out', outPath]);
  assert.equal(broken.status, 2);

  // A public key file is refused where a private key is required.
  const publicAsPrivate = runCli(['from-omni-task', malformedPath, '--issuer-key', issuerPublicPath, '--out', outPath]);
  assert.equal(publicAsPrivate.status, 2);
  assert.match(publicAsPrivate.stderr, /public key file/);
  assert.equal(publicAsPrivate.stdout.includes(issuer.privateKeyJwk.d), false);
  assert.equal(publicAsPrivate.stderr.includes(issuer.privateKeyJwk.d), false);

  // Usage errors.
  assert.equal(runCli(['from-omni-task', malformedPath, '--issuer-key', issuerPrivatePath]).status, 2);
  assert.equal(runCli(['from-omni-task', malformedPath, '--out', outPath]).status, 2);
  assert.equal(runCli(['from-omni-task']).status, 2);
  assert.equal(runCli(['from-omni-task', malformedPath, '--issuer-key', join(dir, 'missing.json'), '--out', outPath]).status, 2);

  // Nothing settled: exit 1, no bundle written.
  const pendingExport = omniExport();
  pendingExport.task.steps = pendingExport.task.steps.filter((step: { status: string }) => step.status === 'pending');
  const pendingPath = join(dir, 'pending.json');
  writeFileSync(pendingPath, JSON.stringify(pendingExport));
  const pendingOut = join(dir, 'pending-bundle.json');
  const pending = runCli(['from-omni-task', pendingPath, '--issuer-key', issuerPrivatePath, '--out', pendingOut, '--json']);
  assert.equal(pending.status, 1);
  assert.equal(JSON.parse(pending.stdout).ok, false);
  assert.ok(JSON.parse(pending.stdout).errors.some((issue: { code: string }) => issue.code === 'no-settled-steps'));
});

test('CLI help lists from-omni-task and conformance --implementation', () => {
  const help = runCli(['--help']);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /from-omni-task/);
  assert.match(help.stdout, /--implementation reference\|openssl/);
  const commandHelp = runCli(['from-omni-task', '--help']);
  assert.equal(commandHelp.status, 0);
  assert.match(commandHelp.stdout, /omni-receipt from-omni-task/);
  assert.match(commandHelp.stdout, /CAVEAT: Omni did not sign/);
});
