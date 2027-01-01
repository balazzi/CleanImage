#!/usr/bin/env node
/**
 * Evaluates whether auto-executed mitigations improved target metrics in subsequent snapshots.
 */
import fs from 'node:fs';

const ledgerPath = 'control-plane/state/ledger.jsonl';
const snapshotPath = 'control-plane/state/snapshot.json';

const currentMetrics = fs.existsSync(snapshotPath)
  ? JSON.parse(fs.readFileSync(snapshotPath, 'utf8')).metrics ?? {}
  : {};

const entries = fs.existsSync(ledgerPath)
  ? fs
      .readFileSync(ledgerPath, 'utf8')
      .trim()
      .split('\n')
      .filter(Boolean)
      .map((l) => JSON.parse(l))
      .filter((e) => e.event === 'action_auto_executed' && e.metrics_before)
  : [];

const evaluations = entries.map((e) => {
  const beforeErr = Number(e.metrics_before.edge_error_rate ?? 0);
  const nowErr = Number(currentMetrics.edge_error_rate ?? 0);
  const improved = nowErr <= beforeErr;
  return {
    policy_id: e.policy_id,
    action: e.action,
    executed_at: e.ts,
    edge_error_before: beforeErr,
    edge_error_now: nowErr,
    effective: improved,
  };
});

const summary = {
  generated_at: new Date().toISOString(),
  actions_evaluated: evaluations.length,
  effective_count: evaluations.filter((x) => x.effective).length,
  evaluations,
};

fs.mkdirSync('control-plane/state', { recursive: true });
fs.writeFileSync('control-plane/state/action-effectiveness.json', `${JSON.stringify(summary, null, 2)}\n`);
console.log(JSON.stringify(summary, null, 2));
