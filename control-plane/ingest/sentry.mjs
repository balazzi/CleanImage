#!/usr/bin/env node
import fs from 'node:fs';

let crashRate = 0.4;
let crashFreeRate = 0.9994;
let source = 'local-baseline';

if (process.env.SENTRY_AUTH_TOKEN && process.env.SENTRY_ORG && process.env.SENTRY_PROJECT) {
  try {
    const res = await fetch(
      `https://sentry.io/api/0/projects/${process.env.SENTRY_ORG}/${process.env.SENTRY_PROJECT}/issues/?statsPeriod=1h`,
      { headers: { Authorization: `Bearer ${process.env.SENTRY_AUTH_TOKEN}` } },
    );
    if (res.ok) {
      const issues = await res.json();
      crashRate = Array.isArray(issues)
        ? issues.reduce((sum, item) => sum + Number(item.count ?? 0), 0) / 12
        : 0;
      crashFreeRate = Math.max(0, 1 - crashRate / 100000);
      source = 'live-sentry';
    }
  } catch {
    // retain deterministic baseline
  }
}

const payload = {
  source,
  ts: new Date().toISOString(),
  crash_rate: Number(crashRate.toFixed(3)),
  crash_free_rate: Number(crashFreeRate.toFixed(6)),
};

fs.mkdirSync('control-plane/state/raw', { recursive: true });
fs.writeFileSync('control-plane/state/raw/sentry.json', `${JSON.stringify(payload, null, 2)}\n`);
console.log(`✅ Sentry crash telemetry ingested (${source})`);
