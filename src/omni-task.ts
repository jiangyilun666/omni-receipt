/**
 * Omni task-export bridge (non-normative adapter; browser-safe).
 *
 * Maps an Omni `omni.task.v1` export ({ schema, exportedAt, task, approvals?, audit? })
 * to receipts and a portable proof bundle. It is a CONVENIENCE ADAPTER, not part of
 * the format: receipts it produces are ordinary format v1 receipts.
 *
 * Honest framing (read this before using the output):
 * - Omni did not issue these receipts. The bridge (holding the supplied issuer key)
 *   issues one receipt per settled Omni step, and, when an approved Omni Approval
 *   record matches the step and an approver key is supplied, it CO-SIGNS an approval
 *   attestation now, from the exported record. Omni's approval UI did not sign at
 *   approval time and Omni's Approval record has no identity/decision signature or
 *   expiry; the attestation's approver identity/keyId, approvedAt and expiresAt are
 *   derived by this adapter from the export and the keys you supply.
 * - Everything here is derived from the export as given. The bridge does not verify
 *   Omni's own audit chain or that the export is genuine; the issuer key only says
 *   "the bridge operator signed this mapping of the export".
 * - Missing `approvals` / `audit` is tolerated (no approval attestations; timestamp
 *   fallbacks). Unknown fields are ignored. Malformed exports return structured
 *   issues (`ok: false`) instead of throwing.
 *
 * Mapping (see SPEC §17 and README "Using Omni task exports"):
 * - one receipt per step whose status is `done`, `failed` or `skipped`
 *   (`done` -> outcome `succeeded`, `failed` -> `failed`, `skipped` -> `blocked`);
 *   `pending`, `running`, `awaitingApproval` and unknown statuses are skipped and listed;
 * - action: service = step.service, action = step.action;
 *   resource = first non-empty string among step.input's repo, path, query, target,
 *   service, else `omni-task:<taskId>#step:<stepId>`;
 * - params = step.input (their canonical SHA-256 fingerprint is signed; params are not stored);
 * - decision: matching `rejected` Approval -> `denied`; matching `approved` Approval or
 *   `step.approvalGranted === true` -> `approved`; otherwise `auto-approved`.
 *   This is a derived heuristic: the export carries no policy verdict. risk/reversibility
 *   come from step.riskLevel / step.reversibility, or `unknown` when absent/not recognised;
 * - actor: `{ type: 'agent', id: task.agentId || 'omni-agent' }` (overridable);
 * - timestamps: startedAt = step.startedAt, else earliest audit entry for the step,
 *   else task.createdAt, else exportedAt, else bridge time; finishedAt = step.finishedAt,
 *   else latest audit entry for the step, else task.updatedAt, else startedAt; clamped
 *   to finishedAt >= startedAt; issuedAt = bridge run time; audit entries are used ONLY
 *   for timestamp fallback (auditAnchor is not set);
 * - approval attestation: when the step matches an `approved` Approval (by stepId or
 *   snapshotId, with a matching/absent taskId) AND an approver private key is supplied:
 *   approvedAt = approval.decidedAt, else approval.approvedAt, else approval.createdAt;
 *   expiresAt = max(approvedAt + 1h, startedAt + 1h) (Omni stores no expiry; this window
 *   is chosen so a verifier evaluating at execution time accepts it); approver id =
 *   options.approverId, else approval.assigneeId, else 'omni-approver'; approvalId =
 *   approval.id; the signed note records that the bridge co-signed from an export. If
 *   approvedAt is after startedAt the bridge refuses to co-sign (warning) rather than
 *   backdating;
 * - chain: `omni-task:<taskId>`, seq 1..n over emitted receipts, prevReceipt links via
 *   nextChainLink (skipped steps do not consume a seq).
 *
 * The bundle embeds the issuer and approver PUBLIC keys (derived by stripping `d`);
 * verify it with pinned keys via verifyReceiptBundle. Private keys never leave this
 * module.
 */
import { issueApprovalAttestation } from './approval.ts';
import { createReceiptBundle } from './bundle.ts';
import type { ReceiptBundle } from './bundle.ts';
import { keyIdFromPublicKeyJwk } from './keys.ts';
import { issueReceipt, nextChainLink } from './receipt.ts';
import { resolveNow, toCanonicalTimestamp } from './time.ts';
import { ACTOR_TYPES, REVERSIBILITIES, RISK_LEVELS } from './types.ts';
import type {
  Actor, ActorType, DecisionInfo, PrivateKeyJwk, PublicKeyJwk, Receipt, ReceiptBody, Reversibility, RiskLevel,
  TimeInput,
} from './types.ts';

export const OMNI_TASK_SCHEMA = 'omni.task.v1' as const;
/** Derived approval validity window used by the bridge (Omni Approval records store no expiry). */
export const OMNI_BRIDGE_APPROVAL_TTL_MS = 60 * 60 * 1000;

export type OmniBridgeErrorCode =
  | 'invalid-export'
  | 'unsupported-schema'
  | 'invalid-task'
  | 'invalid-step'
  | 'invalid-approval'
  | 'invalid-options'
  | 'no-settled-steps'
  | 'issuance-failed';

export interface OmniBridgeIssue {
  code: OmniBridgeErrorCode;
  message: string;
  path?: string;
}

export interface OmniBridgeSkippedStep {
  stepId: string;
  index: number;
  status: string;
  reason: string;
}

export interface OmniTaskBridgeOptions {
  /** Issuer private P-256 JWK. Never stored in the result. */
  privateKeyJwk: PrivateKeyJwk;
  /** Label for the issuer key (receipts carry it as body.issuer.keyId). */
  issuerKeyId: string;
  issuer?: { id?: string; name?: string };
  /** When supplied, matching approved approvals are co-signed into attestations. */
  approverPrivateKeyJwk?: PrivateKeyJwk;
  /** Label for the approver key; defaults to the key fingerprint of approverPrivateKeyJwk. */
  approverKeyId?: string;
  approverName?: string;
  /** Approver id in the signed approval payload; defaults to approval.assigneeId or 'omni-approver'. */
  approverId?: string;
  /** Overrides the derived receipt actor. Defaults to { type: 'agent', id: task.agentId || 'omni-agent' }. */
  actor?: { type?: ActorType; id?: string; name?: string };
  /** Clock override for issuedAt / bundle createdAt / approval window. */
  now?: TimeInput;
  /** Bundle createdAt; defaults to the bridge run time (now). */
  createdAt?: TimeInput;
}

export interface OmniTaskBridgeSummary {
  schema: string;
  taskId: string;
  taskStatus?: string;
  receiptCount: number;
  skippedCount: number;
  approvalsMatched: number;
  approvalsAttested: number;
}

export interface OmniTaskBridgeResult {
  /** True when the export was valid and every emitted receipt/bundle was built. */
  ok: boolean;
  errors: OmniBridgeIssue[];
  /** Non-fatal mapping notes (e.g. an approval that was not co-signed). */
  warnings: OmniBridgeIssue[];
  receipts: Receipt[];
  skipped: OmniBridgeSkippedStep[];
  bundle?: ReceiptBundle;
  summary: OmniTaskBridgeSummary | null;
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0;
const oneOf = <T extends string>(values: readonly T[], v: unknown): v is T =>
  typeof v === 'string' && (values as readonly string[]).includes(v);

/** Epoch milliseconds from an Omni number timestamp or a parseable string, else undefined. */
function timeMs(value: unknown): number | undefined {
  if (typeof value === 'number') return Number.isFinite(value) ? value : undefined;
  if (typeof value === 'string' && value.length > 0) {
    const ms = Date.parse(value);
    return Number.isFinite(ms) ? ms : undefined;
  }
  return undefined;
}

function toIso(ms: number): string {
  return new Date(ms).toISOString();
}

/** The public part of a P-256 private JWK, stripped to essential fields (no `d`). */
function publicJwkFromPrivate(jwk: unknown): PublicKeyJwk | null {
  if (!isRecord(jwk) || jwk.kty !== 'EC' || jwk.crv !== 'P-256') return null;
  if (typeof jwk.x !== 'string' || typeof jwk.y !== 'string' || typeof jwk.d !== 'string') return null;
  if (jwk.x.length === 0 || jwk.y.length === 0 || jwk.d.length === 0) return null;
  return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
}

/**
 * Validate an omni.task.v1 export defensively. Returns structured issues (never
 * throws). Missing `approvals`/`audit` is allowed; unknown members are ignored.
 */
export function validateOmniTaskExport(exportValue: unknown): OmniBridgeIssue[] {
  const issues: OmniBridgeIssue[] = [];
  const bad = (code: OmniBridgeErrorCode, path: string | undefined, message: string): void => {
    issues.push({ code, ...(path !== undefined ? { path } : {}), message });
  };
  if (!isRecord(exportValue)) {
    bad('invalid-export', undefined, 'task export must be a JSON object');
    return issues;
  }
  if (exportValue.schema !== OMNI_TASK_SCHEMA) {
    bad('unsupported-schema', 'schema', `expected schema "${OMNI_TASK_SCHEMA}"`);
  }
  if (exportValue.exportedAt !== undefined && timeMs(exportValue.exportedAt) === undefined) {
    bad('invalid-export', 'exportedAt', 'must be a parseable timestamp when present');
  }
  const task = exportValue.task;
  if (!isRecord(task)) {
    bad('invalid-task', 'task', 'task must be an object');
  } else {
    if (!nonEmpty(task.id)) bad('invalid-task', 'task.id', 'must be a non-empty string');
    if (!Array.isArray(task.steps)) bad('invalid-task', 'task.steps', 'must be an array');
  }
  if (exportValue.approvals !== undefined) {
    if (!Array.isArray(exportValue.approvals)) {
      bad('invalid-export', 'approvals', 'approvals must be an array when present');
    } else {
      for (let index = 0; index < exportValue.approvals.length; index += 1) {
        const approval = exportValue.approvals[index];
        const path = `approvals[${index}]`;
        if (!isRecord(approval)) {
          bad('invalid-approval', path, 'approval must be an object');
          continue;
        }
        if (!nonEmpty(approval.id)) bad('invalid-approval', `${path}.id`, 'must be a non-empty string');
        if (approval.taskId !== undefined && typeof approval.taskId !== 'string') bad('invalid-approval', `${path}.taskId`, 'must be a string when present');
        if (!nonEmpty(approval.stepId)) bad('invalid-approval', `${path}.stepId`, 'must be a non-empty string');
        if (!nonEmpty(approval.status)) bad('invalid-approval', `${path}.status`, 'must be a non-empty string');
        if (approval.snapshotId !== undefined && typeof approval.snapshotId !== 'string') bad('invalid-approval', `${path}.snapshotId`, 'must be a string when present');
      }
    }
  }
  if (exportValue.audit !== undefined && !Array.isArray(exportValue.audit)) {
    bad('invalid-export', 'audit', 'audit must be an array when present');
  }
  return issues;
}

interface StepMatch {
  approved?: Record<string, unknown>;
  rejected?: Record<string, unknown>;
}

/** Find matching approved/rejected Approval records for a step (latest decision wins per status). */
function matchStepApprovals(approvals: unknown[], taskId: string, step: Record<string, unknown>): StepMatch {
  const stepId = step.id;
  const snapshotId = nonEmpty(step.approvalSnapshotId) ? step.approvalSnapshotId : undefined;
  let approved: Record<string, unknown> | undefined;
  let approvedAt = -Infinity;
  let rejected: Record<string, unknown> | undefined;
  let rejectedAt = -Infinity;
  for (const entry of approvals) {
    if (!isRecord(entry)) continue;
    if (entry.taskId !== undefined && entry.taskId !== taskId) continue;
    const byStep = entry.stepId === stepId;
    const bySnapshot = snapshotId !== undefined && entry.snapshotId === snapshotId;
    if (!byStep && !bySnapshot) continue;
    const decided = timeMs(entry.decidedAt) ?? timeMs(entry.createdAt) ?? -Infinity;
    if (entry.status === 'approved' && decided >= approvedAt) {
      approved = entry;
      approvedAt = decided;
    } else if (entry.status === 'rejected' && decided >= rejectedAt) {
      rejected = entry;
      rejectedAt = decided;
    }
  }
  return {
    ...(approved !== undefined ? { approved } : {}),
    ...(rejected !== undefined ? { rejected } : {}),
  };
}

function deriveResource(input: unknown, taskId: string, stepId: string): string {
  if (isRecord(input)) {
    for (const key of ['repo', 'path', 'query', 'target', 'service'] as const) {
      const value = input[key];
      if (typeof value === 'string' && value.length > 0) return value;
    }
  }
  return `omni-task:${taskId}#step:${stepId}`;
}

function validateOptions(options: unknown): { issues: OmniBridgeIssue[]; approverKeyId?: string } {
  const issues: OmniBridgeIssue[] = [];
  const bad = (path: string, message: string): void => {
    issues.push({ code: 'invalid-options', path, message });
  };
  if (!isRecord(options)) {
    bad('', 'options must be an object');
    return { issues };
  }
  if (publicJwkFromPrivate(options.privateKeyJwk) === null) bad('privateKeyJwk', 'must be a P-256 EC private JWK');
  if (!nonEmpty(options.issuerKeyId)) bad('issuerKeyId', 'must be a non-empty string');
  if (options.issuer !== undefined) {
    if (!isRecord(options.issuer)) bad('issuer', 'must be an object when present');
    else {
      if (options.issuer.id !== undefined && typeof options.issuer.id !== 'string') bad('issuer.id', 'must be a string');
      if (options.issuer.name !== undefined && typeof options.issuer.name !== 'string') bad('issuer.name', 'must be a string');
    }
  }
  let approverKeyId: string | undefined;
  if (options.approverPrivateKeyJwk !== undefined) {
    const publicJwk = publicJwkFromPrivate(options.approverPrivateKeyJwk);
    if (publicJwk === null) {
      bad('approverPrivateKeyJwk', 'must be a P-256 EC private JWK');
    } else {
      if (options.approverKeyId !== undefined) {
        if (!nonEmpty(options.approverKeyId)) bad('approverKeyId', 'must be a non-empty string when present');
        else approverKeyId = options.approverKeyId;
      } else {
        try {
          approverKeyId = keyIdFromPublicKeyJwk(publicJwk);
        } catch {
          bad('approverPrivateKeyJwk', 'cannot derive a key id from the approver public key');
        }
      }
    }
  } else if (options.approverKeyId !== undefined && !nonEmpty(options.approverKeyId)) {
    bad('approverKeyId', 'must be a non-empty string when present');
  }
  for (const field of ['approverName', 'approverId'] as const) {
    if (options[field] !== undefined && typeof options[field] !== 'string') bad(field, 'must be a string when present');
  }
  if (options.actor !== undefined) {
    if (!isRecord(options.actor)) bad('actor', 'must be an object when present');
    else {
      if (options.actor.type !== undefined && !oneOf(ACTOR_TYPES, options.actor.type)) bad('actor.type', 'must be agent, human or service');
      if (options.actor.id !== undefined && !nonEmpty(options.actor.id)) bad('actor.id', 'must be a non-empty string');
      if (options.actor.name !== undefined && typeof options.actor.name !== 'string') bad('actor.name', 'must be a string');
    }
  }
  for (const field of ['now', 'createdAt'] as const) {
    if (options[field] !== undefined) {
      try {
        resolveNow(options[field] as TimeInput);
      } catch {
        bad(field, 'must be a valid time');
      }
    }
  }
  return { issues, ...(approverKeyId !== undefined ? { approverKeyId } : {}) };
}

interface InternalResult extends OmniTaskBridgeResult {
  /** Issuer/approver public keys derived from the options, when valid. */
  issuerPublicKeyJwk?: PublicKeyJwk;
  approverPublicKeyJwk?: PublicKeyJwk;
  approverKeyId?: string;
}

async function buildReceipts(exportValue: unknown, options: OmniTaskBridgeOptions): Promise<InternalResult> {
  const failures: OmniBridgeIssue[] = [];
  const warnings: OmniBridgeIssue[] = [];
  const skipped: OmniBridgeSkippedStep[] = [];
  const receipts: Receipt[] = [];

  const optionCheck = validateOptions(options);
  if (optionCheck.issues.length > 0) {
    return { ok: false, errors: optionCheck.issues, warnings, receipts, skipped, summary: null };
  }
  const exportIssues = validateOmniTaskExport(exportValue);
  if (exportIssues.length > 0) {
    return { ok: false, errors: exportIssues, warnings, receipts, skipped, summary: null };
  }

  const record = exportValue as Record<string, unknown>;
  const task = record.task as Record<string, unknown>;
  const taskId = task.id as string;
  const steps = task.steps as unknown[];
  const approvals = Array.isArray(record.approvals) ? (record.approvals as unknown[]) : [];
  const audit = Array.isArray(record.audit) ? (record.audit as unknown[]) : [];
  const opts = options as unknown as Record<string, unknown>;
  const issuerPublicKeyJwk = publicJwkFromPrivate(opts.privateKeyJwk) as PublicKeyJwk;
  const approverPublicKeyJwk = opts.approverPrivateKeyJwk !== undefined ? publicJwkFromPrivate(opts.approverPrivateKeyJwk) : null;
  const approverKeyId = approverPublicKeyJwk !== null
    ? (optionCheck.approverKeyId as string)
    : undefined;

  const nowMs = resolveNow(options.now);
  const issuedAt = toCanonicalTimestamp(nowMs);
  const taskCreatedMs = timeMs(task.createdAt);
  const taskUpdatedMs = timeMs(task.updatedAt);
  const exportedAtMs = timeMs(record.exportedAt);

  const actor: Actor = (() => {
    const custom = options.actor;
    const type: ActorType = custom?.type ?? 'agent';
    const id = custom?.id ?? (nonEmpty(task.agentId) ? task.agentId : 'omni-agent');
    const name = custom?.name;
    return { type, id, ...(name !== undefined ? { name } : {}) };
  })();

  const chainId = `omni-task:${taskId}`;
  let previous: Receipt | null = null;
  let approvalsMatched = 0;
  let approvalsAttested = 0;

  for (let index = 0; index < steps.length; index += 1) {
    const step: unknown = steps[index];
    const path = `task.steps[${index}]`;
    if (!isRecord(step)) {
      failures.push({ code: 'invalid-step', path, message: 'step must be an object' });
      continue;
    }
    const stepId = nonEmpty(step.id) ? step.id : `step-${index + 1}`;
    if (!nonEmpty(step.id)) {
      failures.push({ code: 'invalid-step', path: `${path}.id`, message: 'step id must be a non-empty string' });
      continue;
    }
    const status = typeof step.status === 'string' ? step.status : 'unknown';
    if (status === 'pending' || status === 'running' || status === 'awaitingApproval') {
      skipped.push({ stepId, index, status, reason: `status "${status}" is not settled` });
      continue;
    }
    if (status !== 'done' && status !== 'failed' && status !== 'skipped') {
      skipped.push({ stepId, index, status, reason: 'unsupported step status' });
      continue;
    }
    const service = nonEmpty(step.service) ? step.service : undefined;
    const actionName = nonEmpty(step.action) ? step.action : undefined;
    if (service === undefined || actionName === undefined) {
      failures.push({ code: 'invalid-step', path, message: `step ${stepId} must have non-empty service and action strings` });
      continue;
    }

    const outcomeStatus = status === 'done' ? 'succeeded' : status === 'failed' ? 'failed' : 'blocked';
    const params = step.input === undefined ? {} : step.input;
    const resource = deriveResource(step.input, taskId, stepId);
    const risk: RiskLevel = oneOf(RISK_LEVELS, step.riskLevel) ? step.riskLevel : 'unknown';
    const reversibility: Reversibility = oneOf(REVERSIBILITIES, step.reversibility) ? step.reversibility : 'unknown';

    const auditForStep = audit.filter((entry): entry is Record<string, unknown> =>
      isRecord(entry) && entry.stepId === stepId && (entry.taskId === undefined || entry.taskId === taskId));
    const auditTimes = auditForStep.map((entry) => timeMs(entry.ts)).filter((ms): ms is number => ms !== undefined);
    const startedMs =
      timeMs(step.startedAt) ?? (auditTimes.length > 0 ? Math.min(...auditTimes) : undefined) ??
      taskCreatedMs ?? exportedAtMs ?? nowMs;
    let finishedMs =
      timeMs(step.finishedAt) ?? (auditTimes.length > 0 ? Math.max(...auditTimes) : undefined) ??
      (taskUpdatedMs !== undefined && taskUpdatedMs >= startedMs ? taskUpdatedMs : undefined) ?? startedMs;
    if (finishedMs < startedMs) finishedMs = startedMs;

    const decisionMap = matchStepApprovals(approvals, taskId, step);
    const approvalMatched = decisionMap.approved !== undefined || decisionMap.rejected !== undefined;
    if (approvalMatched) approvalsMatched += 1;
    const policyDecision: DecisionInfo['decision'] = decisionMap.rejected !== undefined && decisionMap.approved === undefined
      ? 'denied'
      : decisionMap.approved !== undefined || step.approvalGranted === true
        ? 'approved'
        : 'auto-approved';

    let approvalAttestation: Receipt['body']['approval'];
    const approved = decisionMap.approved;
    if (approved !== undefined && opts.approverPrivateKeyJwk !== undefined) {
      const approvedAtMs = timeMs(approved.decidedAt) ?? timeMs(approved.approvedAt) ?? timeMs(approved.createdAt);
      if (approvedAtMs === undefined) {
        warnings.push({ code: 'invalid-approval', path: `task.steps[${index}]`, message: `approved Approval for step ${stepId} has no usable decidedAt/approvedAt/createdAt; no attestation was co-signed` });
      } else if (approvedAtMs > startedMs) {
        warnings.push({ code: 'invalid-step', path: `task.steps[${index}]`, message: `approved Approval for step ${stepId} was decided after the step started; the bridge refuses to backdate an attestation, so none was co-signed` });
      } else {
        const expiresAtMs = Math.max(approvedAtMs + OMNI_BRIDGE_APPROVAL_TTL_MS, startedMs + OMNI_BRIDGE_APPROVAL_TTL_MS);
        const approverId = nonEmpty(options.approverId)
          ? options.approverId
          : nonEmpty(approved.assigneeId)
            ? approved.assigneeId
            : 'omni-approver';
        try {
          approvalAttestation = await issueApprovalAttestation({
            approver: approverId,
            approverKeyId: approverKeyId as string,
            ...(options.approverName !== undefined ? { approverName: options.approverName } : {}),
            privateKeyJwk: options.approverPrivateKeyJwk as PrivateKeyJwk,
            actor: actor.id,
            service,
            action: actionName,
            resource,
            params,
            approvedAt: toIso(approvedAtMs),
            expiresAt: toIso(expiresAtMs),
            ...(nonEmpty(approved.id) ? { approvalId: approved.id } : {}),
            note: 'Co-signed by the omni-receipt bridge from an omni.task.v1 export record. Omni did not sign at approval time; this attestation is derived from the exported Approval and the approver key supplied to the bridge.',
          });
          approvalsAttested += 1;
        } catch (error) {
          failures.push({
            code: 'issuance-failed',
            path: `task.steps[${index}]`,
            message: `could not co-sign the approval attestation: ${error instanceof Error ? error.message : String(error)}`,
          });
        }
      }
    } else if (approved !== undefined && opts.approverPrivateKeyJwk === undefined) {
      warnings.push({
        code: 'invalid-options',
        path: `task.steps[${index}]`,
        message: `step ${stepId} has an approved Approval record but no approver key was supplied; the receipt is issued without an approval attestation`,
      });
    }

    const chain = nextChainLink(previous, chainId);
    try {
      const receipt = await issueReceipt({
        privateKeyJwk: options.privateKeyJwk,
        issuerKeyId: options.issuerKeyId,
        ...(options.issuer !== undefined ? { issuer: options.issuer } : {}),
        actor,
        action: { service, action: actionName, resource },
        params,
        decision: { decision: policyDecision, risk, reversibility },
        outcome: {
          status: outcomeStatus,
          startedAt: toIso(startedMs),
          finishedAt: toIso(finishedMs),
          ...(nonEmpty(step.errorCode) ? { errorCode: step.errorCode } : {}),
        },
        ...(approvalAttestation !== undefined ? { approval: approvalAttestation } : {}),
        chain,
        display: { summary: `Omni task ${taskId} step ${stepId}: ${service}.${actionName}` },
        issuedAt,
      });
      receipts.push(receipt);
      previous = receipt;
    } catch (error) {
      failures.push({
        code: 'issuance-failed',
        path,
        message: `could not issue a receipt for step ${stepId}: ${error instanceof Error ? error.message : String(error)}`,
      });
    }
  }

  const summary: OmniTaskBridgeSummary = {
    schema: OMNI_TASK_SCHEMA,
    taskId,
    ...(typeof task.status === 'string' ? { taskStatus: task.status } : {}),
    receiptCount: receipts.length,
    skippedCount: skipped.length,
    approvalsMatched,
    approvalsAttested,
  };
  return {
    ok: failures.length === 0,
    errors: failures,
    warnings,
    receipts,
    skipped,
    summary,
    issuerPublicKeyJwk,
    ...(approverPublicKeyJwk !== null && approverKeyId !== undefined
      ? { approverPublicKeyJwk, approverKeyId }
      : {}),
  };
}

/**
 * Map an omni.task.v1 export to receipts (no bundle). Never throws on malformed
 * exports/options: inspect `ok`, `errors`, `warnings`, `receipts`, `skipped`.
 */
export async function receiptsFromOmniTaskExport(
  exportValue: unknown,
  options: OmniTaskBridgeOptions,
): Promise<OmniTaskBridgeResult> {
  try {
    const result = await buildReceipts(exportValue, options);
    return {
      ok: result.ok,
      errors: result.errors,
      warnings: result.warnings,
      receipts: result.receipts,
      skipped: result.skipped,
      ...(result.bundle !== undefined ? { bundle: result.bundle } : {}),
      summary: result.summary,
    };
  } catch {
    return {
      ok: false,
      errors: [{ code: 'issuance-failed', message: 'the Omni task bridge failed unexpectedly' }],
      warnings: [],
      receipts: [],
      skipped: [],
      summary: null,
    };
  }
}

/**
 * Map an omni.task.v1 export to a portable proof bundle containing the receipts
 * plus the issuer/approver PUBLIC keys. Never throws.
 */
export async function bundleFromOmniTaskExport(
  exportValue: unknown,
  options: OmniTaskBridgeOptions,
): Promise<OmniTaskBridgeResult> {
  try {
    const built = await buildReceipts(exportValue, options);
    const base: OmniTaskBridgeResult = {
      ok: built.ok,
      errors: built.errors,
      warnings: built.warnings,
      receipts: built.receipts,
      skipped: built.skipped,
      summary: built.summary,
    };
    if (!built.ok) return base;
    if (built.receipts.length === 0) {
      return {
        ...base,
        ok: false,
        errors: [{ code: 'no-settled-steps', path: 'task.steps', message: 'the export has no settled steps (done/failed/skipped), so there is no receipt to bundle' }],
      };
    }
    const nowMs = resolveNow(options.now);
    const hasApproval = built.receipts.some((receipt) => receipt.body.approval !== undefined);
    const bundle = createReceiptBundle({
      receipts: built.receipts,
      issuerKeys: [{ keyId: options.issuerKeyId, publicKeyJwk: built.issuerPublicKeyJwk as PublicKeyJwk }],
      ...(hasApproval && built.approverPublicKeyJwk !== undefined && built.approverKeyId !== undefined
        ? { approverKeys: [{ keyId: built.approverKeyId, publicKeyJwk: built.approverPublicKeyJwk }] }
        : {}),
      createdAt: options.createdAt !== undefined ? options.createdAt : toCanonicalTimestamp(nowMs),
      note: 'Receipts derived from an Omni omni.task.v1 export by the omni-receipt bridge. Approvals are co-signed from exported Approval records with the supplied approver key; Omni did not sign them at approval time. Not an endorsement by Omni.',
    });
    return { ...base, bundle };
  } catch (error) {
    return {
      ok: false,
      errors: [{
        code: 'issuance-failed',
        message: `could not build the bundle: ${error instanceof Error ? error.message : String(error)}`,
      }],
      warnings: [],
      receipts: [],
      skipped: [],
      summary: null,
    };
  }
}
