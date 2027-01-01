#!/usr/bin/env node
/**
 * CleanImage RBAC Human-in-the-Loop Approval Gate for Tier 3 & Tier 4 Actions
 * Enforces role authorization (`security_lead` / `devops_lead` for Tier 3, `executive` for Tier 4),
 * executes the approved action, and seals the approval in the dual-hash audit ledger.
 */
import fs from 'node:fs';
import { dispatchConcreteAction } from './executor.mjs';
import { appendLedgerEntry } from '../ledger/append.mjs';

const ROLE_CLEARANCE = {
  devops_lead: 3,
  security_lead: 3,
  executive: 4,
};

export async function approveQueuedAction({ actionId, approverRole, approverId, verdict = 'APPROVE', rationale = '' }) {
  const queuePath = 'control-plane/state/pending-approvals.json';
  if (!fs.existsSync(queuePath)) {
    throw new Error('No pending-approvals.json queue exists');
  }
  const pending = JSON.parse(fs.readFileSync(queuePath, 'utf8'));
  const item = pending.find((p) => p.action_id === actionId);
  if (!item) {
    throw new Error(`Queued action not found: ${actionId}`);
  }
  if (item.status !== 'PENDING') {
    throw new Error(`Action ${actionId} is already ${item.status}`);
  }

  const clearance = ROLE_CLEARANCE[approverRole] ?? 0;
  if (clearance < Number(item.tier)) {
    throw new Error(
      `RBAC denial: role "${approverRole}" (clearance Tier ${clearance}) cannot authorize Tier ${item.tier} action "${item.policy_id}" (requires ${item.approver_role})`,
    );
  }

  const nowIso = new Date().toISOString();
  if (verdict === 'REJECT') {
    item.status = 'REJECTED';
    item.reviewed_by = approverId;
    item.reviewed_role = approverRole;
    item.reviewed_at = nowIso;
    item.rationale = rationale;
    fs.writeFileSync(queuePath, `${JSON.stringify(pending, null, 2)}\n`);
    const sealed = appendLedgerEntry({
      event: 'action_rejected',
      action_id: item.action_id,
      policy_id: item.policy_id,
      tier: item.tier,
      approver_id: approverId,
      approver_role: approverRole,
      rationale,
    });
    return { status: 'REJECTED', item, ledger_hash: sealed.hash };
  }

  const outcome = await dispatchConcreteAction(item.action, item);
  item.status = 'APPROVED_AND_EXECUTED';
  item.reviewed_by = approverId;
  item.reviewed_role = approverRole;
  item.reviewed_at = nowIso;
  item.rationale = rationale;
  item.outcome = outcome;
  fs.writeFileSync(queuePath, `${JSON.stringify(pending, null, 2)}\n`);

  const sealed = appendLedgerEntry({
    event: 'action_approved_and_executed',
    action_id: item.action_id,
    policy_id: item.policy_id,
    tier: item.tier,
    action: item.action,
    approver_id: approverId,
    approver_role: approverRole,
    rationale,
    outcome,
  });

  return { status: 'APPROVED_AND_EXECUTED', item, outcome, ledger_hash: sealed.hash };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const actionId = process.argv[2];
  const verdict = (process.argv[3] ?? 'APPROVE').toUpperCase();
  const approverRole = process.env.APPROVER_ROLE ?? '';
  const approverId = process.env.APPROVER_ID ?? '';
  if (!actionId || !approverRole || !approverId) {
    console.error('Usage: APPROVER_ROLE=<role> APPROVER_ID=<id> node control-plane/actions/approve.mjs <action_id> [APPROVE|REJECT]');
    process.exit(2);
  }
  const result = await approveQueuedAction({
    actionId,
    approverRole,
    approverId,
    verdict,
    rationale: process.env.APPROVAL_RATIONALE ?? 'CLI sign-off',
  });
  console.log(JSON.stringify(result, null, 2));
}
