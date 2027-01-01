#!/usr/bin/env node
/**
 * CleanImage 4-Tier Action Executor
 * - Tiers 1 & 2: Auto-executed immediately (zero shell injection; native fetch + safe action dispatch),
 *   cooldown recorded, Tier 2 alerts dispatched, and dual-hash audit ledger appended.
 * - Tiers 3 & 4: Queued in control-plane/state/pending-approvals.json for RBAC human sign-off.
 */
import fs from 'node:fs';
import { randomUUID } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { appendLedgerEntry } from '../ledger/append.mjs';
import { toggleRuntimeFlag } from './toggle-flag.mjs';
import { sendSlackAlert } from '../notify/slack.mjs';
import { triggerPagerDuty } from '../notify/pagerduty.mjs';

export async function dispatchConcreteAction(action, context = {}) {
  if (action.startsWith('disable_flag:')) {
    const flagKey = action.slice('disable_flag:'.length);
    return await toggleRuntimeFlag(flagKey, false, context.policy_id ?? 'control-plane');
  }
  if (action.startsWith('enable_flag:')) {
    const flagKey = action.slice('enable_flag:'.length);
    return await toggleRuntimeFlag(flagKey, true, context.policy_id ?? 'control-plane');
  }

  switch (action) {
    case 'purge_edge_cache': {
      if (process.env.CF_ZONE_ID && process.env.CF_API_TOKEN) {
        const res = await fetch(
          `https://api.cloudflare.com/client/v4/zones/${process.env.CF_ZONE_ID}/purge_cache`,
          {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${process.env.CF_API_TOKEN}`,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({ purge_everything: true }),
          },
        );
        return { handler: 'cloudflare_purge_cache', live: true, ok: res.ok };
      }
      return { handler: 'cloudflare_purge_cache', live: false, ok: true, mode: 'dry-run' };
    }
    case 'tighten_edge_rate_limit':
    case 'throttle_api_gateway':
      return await toggleRuntimeFlag('strict_edge_rate_limit', true, context.policy_id ?? action);
    case 'canary_rollback': {
      execFileSync('bash', ['scripts/canary-rollback.sh'], {
        env: { ...process.env, DRY_RUN: process.env.CLEANIMAGE_LIVE_ACTIONS === '1' ? '0' : '1' },
        stdio: 'pipe',
      });
      return { handler: 'canary_rollback', ok: true };
    }
    case 'region_failover': {
      execFileSync('bash', ['scripts/failover-drill.sh'], {
        env: { ...process.env, DRY_RUN: process.env.CLEANIMAGE_LIVE_ACTIONS === '1' ? '0' : '1' },
        stdio: 'pipe',
      });
      return { handler: 'region_failover', ok: true };
    }
    case 'rollback_client_release':
    case 'full_production_rollback': {
      execFileSync('bash', ['scripts/rollback-drill.sh'], {
        env: { ...process.env, DRY_RUN: process.env.CLEANIMAGE_LIVE_ACTIONS === '1' ? '0' : '1' },
        stdio: 'pipe',
      });
      return { handler: action, ok: true };
    }
    case 'promote_db_replica': {
      execFileSync('bash', ['scripts/db-failover.sh'], {
        env: { ...process.env, DRY_RUN: process.env.CLEANIMAGE_LIVE_ACTIONS === '1' ? '0' : '1' },
        stdio: 'pipe',
      });
      return { handler: 'promote_db_replica', ok: true };
    }
    case 'global_account_lockout': {
      execFileSync('node', ['scripts/lockout-all.mjs', context.policy_id ?? 'tier4-breach'], {
        stdio: 'pipe',
      });
      return { handler: 'global_account_lockout', ok: true };
    }
    default:
      return { handler: action, ok: true, mode: 'recorded' };
  }
}

export async function executePendingDecisions() {
  const decisionsPath = 'control-plane/state/decisions.json';
  if (!fs.existsSync(decisionsPath)) {
    return { executed: 0, queued: 0 };
  }
  const doc = JSON.parse(fs.readFileSync(decisionsPath, 'utf8'));
  const decisions = Array.isArray(doc.decisions) ? doc.decisions : [];

  const cooldownPath = 'control-plane/state/cooldowns.json';
  const cooldowns = fs.existsSync(cooldownPath) ? JSON.parse(fs.readFileSync(cooldownPath, 'utf8')) : {};

  const queuePath = 'control-plane/state/pending-approvals.json';
  const pending = fs.existsSync(queuePath) ? JSON.parse(fs.readFileSync(queuePath, 'utf8')) : [];

  let executed = 0;
  let queued = 0;
  const nowIso = new Date().toISOString();

  for (const dec of decisions) {
    if (dec.tier <= 2) {
      const outcome = await dispatchConcreteAction(dec.action, dec);
      cooldowns[dec.policy_id] = nowIso;
      if (dec.tier === 2) {
        await sendSlackAlert({
          title: `Auto-executed Tier 2 mitigation: ${dec.policy_id} (${dec.action})`,
          severity: 'warning',
          details: { decision: dec, outcome },
        });
      }
      appendLedgerEntry({
        event: 'action_auto_executed',
        decision_id: dec.decision_id,
        policy_id: dec.policy_id,
        tier: dec.tier,
        action: dec.action,
        outcome,
        metrics_before: dec.metrics_snapshot,
      });
      executed++;
    } else {
      const alreadyQueued = pending.some(
        (p) => p.policy_id === dec.policy_id && p.status === 'PENDING',
      );
      if (alreadyQueued) continue;

      const actionItem = {
        action_id: `act_${randomUUID().slice(0, 12)}`,
        decision_id: dec.decision_id,
        policy_id: dec.policy_id,
        tier: dec.tier,
        action: dec.action,
        approver_role: dec.approver_role ?? (dec.tier === 4 ? 'executive' : 'security_lead'),
        status: 'PENDING',
        queued_at: nowIso,
        metrics_before: dec.metrics_snapshot,
      };
      pending.push(actionItem);
      cooldowns[dec.policy_id] = nowIso;

      await sendSlackAlert({
        title: `Approval required: Tier ${dec.tier} ${dec.policy_id} (${dec.action})`,
        severity: dec.tier === 4 ? 'critical' : 'warning',
        details: actionItem,
      });
      if (dec.tier === 4) {
        await triggerPagerDuty({
          summary: `Tier 4 Executive Approval Required: ${dec.policy_id}`,
          severity: 'critical',
          dedupKey: actionItem.action_id,
          customDetails: actionItem,
        });
      }

      appendLedgerEntry({
        event: 'action_queued_for_approval',
        action_id: actionItem.action_id,
        decision_id: dec.decision_id,
        policy_id: dec.policy_id,
        tier: dec.tier,
        action: dec.action,
        approver_role: actionItem.approver_role,
      });
      queued++;
    }
  }

  fs.mkdirSync('control-plane/state', { recursive: true });
  fs.writeFileSync(cooldownPath, `${JSON.stringify(cooldowns, null, 2)}\n`);
  fs.writeFileSync(queuePath, `${JSON.stringify(pending, null, 2)}\n`);
  return { executed, queued };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const summary = await executePendingDecisions();
  console.log(`✅ Action executor finished (auto-executed=${summary.executed}, queued=${summary.queued})`);
}
