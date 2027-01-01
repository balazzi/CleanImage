#!/usr/bin/env node
import fs from 'node:fs';
import { verifyLedger } from '../ledger/verify.mjs';

const ledgerPath = 'control-plane/state/ledger.jsonl';
const verification = verifyLedger(ledgerPath);
const windowMs = 7 * 24 * 60 * 60 * 1000;
const cutoff = Date.now() - windowMs;

const entries = fs.existsSync(ledgerPath)
  ? fs
      .readFileSync(ledgerPath, 'utf8')
      .trim()
      .split('\n')
      .filter(Boolean)
      .map((l) => JSON.parse(l))
      .filter((e) => Date.parse(e.ts) >= cutoff)
  : [];

const byTier = { 1: 0, 2: 0, 3: 0, 4: 0 };
const byEvent = {};
for (const e of entries) {
  if (e.tier && byTier[e.tier] !== undefined) byTier[e.tier]++;
  byEvent[e.event] = (byEvent[e.event] ?? 0) + 1;
}

const report = {
  generated_at: new Date().toISOString(),
  window_days: 7,
  ledger_integrity: verification.valid ? 'VERIFIED' : 'COMPROMISED',
  ledger_entries_in_window: entries.length,
  by_tier: byTier,
  by_event: byEvent,
};

fs.mkdirSync('control-plane/state', { recursive: true });
fs.writeFileSync('control-plane/state/weekly-review.json', `${JSON.stringify(report, null, 2)}\n`);
console.log(JSON.stringify(report, null, 2));
if (!verification.valid) process.exit(1);
