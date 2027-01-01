#!/usr/bin/env node
/**
 * CleanImage Zero-Eval Policy Evaluator
 * Evaluates all 12 policies in control-plane/policies/rules.yml against control-plane/state/snapshot.json
 * using the Recursive-Descent AST evaluator (zero eval / zero new Function) and enforces cooldown windows.
 */
import fs from 'node:fs';
import { randomUUID } from 'node:crypto';
import { parseYamlOrJson, evaluatePolicyCondition } from '../../scripts/lib/zero-dep-governance.mjs';

const rulesDoc = parseYamlOrJson(fs.readFileSync('control-plane/policies/rules.yml', 'utf8'));
const policies = Array.isArray(rulesDoc.policies) ? rulesDoc.policies : [];
if (policies.length < 12) {
  console.error(`❌ Expected 12 policies in control-plane/policies/rules.yml, found ${policies.length}`);
  process.exit(1);
}

const snapshotPath = process.env.SNAPSHOT_PATH ?? 'control-plane/state/snapshot.json';
if (!fs.existsSync(snapshotPath)) {
  console.error(`❌ Telemetry snapshot not found: ${snapshotPath}`);
  process.exit(1);
}
const snapshot = JSON.parse(fs.readFileSync(snapshotPath, 'utf8'));
const cooldownPath = 'control-plane/state/cooldowns.json';
const cooldowns = fs.existsSync(cooldownPath) ? JSON.parse(fs.readFileSync(cooldownPath, 'utf8')) : {};

const nowMs = Date.now();
const decisions = [];
const skippedCooldown = [];

for (const policy of policies) {
  const matched = evaluatePolicyCondition(policy.when, { metrics: snapshot.metrics ?? {} });
  if (!matched) continue;

  const lastTriggeredIso = cooldowns[policy.id];
  const cooldownMs = Number(policy.cooldown_minutes ?? 15) * 60 * 1000;
  if (lastTriggeredIso && nowMs - Date.parse(lastTriggeredIso) < cooldownMs) {
    skippedCooldown.push(policy.id);
    continue;
  }

  decisions.push({
    decision_id: `dec_${randomUUID().slice(0, 12)}`,
    policy_id: policy.id,
    tier: Number(policy.tier),
    action: policy.action,
    approver_role: policy.approver_role ?? (Number(policy.tier) === 4 ? 'executive' : Number(policy.tier) === 3 ? 'security_lead' : null),
    cooldown_minutes: Number(policy.cooldown_minutes ?? 15),
    when: policy.when,
    matched_at: new Date(nowMs).toISOString(),
    metrics_snapshot: snapshot.metrics,
  });
}

const output = {
  evaluated_at: new Date(nowMs).toISOString(),
  policies_evaluated: policies.length,
  decisions,
  skipped_cooldown: skippedCooldown,
};

fs.mkdirSync('control-plane/state', { recursive: true });
fs.writeFileSync('control-plane/state/decisions.json', `${JSON.stringify(output, null, 2)}\n`);
console.log(
  `✅ Evaluated ${policies.length} policies -> ${decisions.length} active decision(s), ${skippedCooldown.length} in cooldown`,
);
