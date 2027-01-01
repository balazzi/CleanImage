#!/usr/bin/env node
/**
 * CleanImage Tier 3/4 Pending Approval Escalation Engine
 * - 15 to <30 minutes pending: Slack warning reminder
 * - 30 to <60 minutes pending: PagerDuty on-call trigger
 * - >=60 minutes pending: Executive critical escalation + audit ledger entry
 */
import fs from 'node:fs';
import { sendSlackAlert } from './slack.mjs';
import { triggerPagerDuty } from './pagerduty.mjs';
import { appendLedgerEntry } from '../ledger/append.mjs';

const queuePath = 'control-plane/state/pending-approvals.json';
if (!fs.existsSync(queuePath)) {
  console.log('✅ No pending approvals queue present');
  process.exit(0);
}

const pending = JSON.parse(fs.readFileSync(queuePath, 'utf8'));
const nowMs = Date.now();
let escalated = 0;

for (const item of pending) {
  if (item.status !== 'PENDING') continue;
  const ageMin = (nowMs - Date.parse(item.queued_at)) / 60000;
  let stage = null;

  if (ageMin >= 60 && item.escalation_level !== 'executive_60m') {
    stage = 'executive_60m';
    await sendSlackAlert({
      title: `EXECUTIVE ESCALATION (>=60m): Tier ${item.tier} ${item.policy_id} awaiting ${item.approver_role}`,
      severity: 'critical',
      details: item,
    });
    await triggerPagerDuty({
      summary: `CRITICAL >=60m unapproved Tier ${item.tier} action: ${item.policy_id}`,
      severity: 'critical',
      dedupKey: `esc-60-${item.action_id}`,
      customDetails: item,
    });
  } else if (ageMin >= 30 && ageMin < 60 && item.escalation_level !== 'pagerduty_30m') {
    stage = 'pagerduty_30m';
    await triggerPagerDuty({
      summary: `Pending >=30m Tier ${item.tier} action: ${item.policy_id}`,
      severity: 'error',
      dedupKey: `esc-30-${item.action_id}`,
      customDetails: item,
    });
  } else if (ageMin >= 15 && ageMin < 30 && !item.escalation_level) {
    stage = 'slack_15m';
    await sendSlackAlert({
      title: `Reminder (>=15m): Tier ${item.tier} ${item.policy_id} awaiting ${item.approver_role}`,
      severity: 'warning',
      details: item,
    });
  }

  if (stage) {
    item.escalation_level = stage;
    item.last_escalated_at = new Date(nowMs).toISOString();
    appendLedgerEntry({
      event: 'approval_escalated',
      action_id: item.action_id,
      policy_id: item.policy_id,
      tier: item.tier,
      stage,
      age_minutes: Number(ageMin.toFixed(1)),
    });
    escalated++;
  }
}

fs.writeFileSync(queuePath, `${JSON.stringify(pending, null, 2)}\n`);
console.log(`✅ Escalation pass complete (${escalated} item(s) escalated)`);
