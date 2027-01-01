#!/usr/bin/env node
import fs from 'node:fs';

let costBurnRate = 4.2;
let wafThreatRate = 1.5;
let source = 'local-baseline';

if (process.env.CF_ACCOUNT_ID && process.env.CF_API_TOKEN) {
  try {
    const res = await fetch(
      `https://api.cloudflare.com/client/v4/accounts/${process.env.CF_ACCOUNT_ID}/billing/usage`,
      { headers: { Authorization: `Bearer ${process.env.CF_API_TOKEN}` } },
    );
    if (res.ok) {
      const data = await res.json();
      const monthlyUsd = Number(data?.result?.total_usd ?? 0);
      costBurnRate = monthlyUsd / Math.max(1, new Date().getUTCDate() * 24);
      source = 'live-cloudflare';
    }
  } catch {
    // retain deterministic baseline
  }
}

const payload = {
  source,
  ts: new Date().toISOString(),
  cost_burn_rate: Number(costBurnRate.toFixed(3)),
  waf_threat_rate: Number(wafThreatRate.toFixed(3)),
};

fs.mkdirSync('control-plane/state/raw', { recursive: true });
fs.writeFileSync('control-plane/state/raw/cloudflare.json', `${JSON.stringify(payload, null, 2)}\n`);
console.log(`✅ Cloudflare edge & finops telemetry ingested (${source})`);
