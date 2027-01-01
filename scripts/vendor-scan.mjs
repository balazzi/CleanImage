#!/usr/bin/env node
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const VENDOR_PATTERNS = [
  { name: 'Analytics SDK', pattern: /analytics|mixpanel|amplitude|segment|posthog/i, risk: 'medium', data: 'usage' },
  { name: 'Crash reporter', pattern: /sentry|bugsnag|crashlytics|rollbar/i, risk: 'low', data: 'stack traces, device' },
  { name: 'Ad SDK', pattern: /admob|facebook\.audience|applovin|unity\.ads/i, risk: 'high', data: 'device id, location' },
  { name: 'Social SDK', pattern: /facebook\.sdk|google\.signin|twitter|linkedin/i, risk: 'medium', data: 'profile' },
  { name: 'Payment SDK', pattern: /stripe|paypal|braintree|square/i, risk: 'low', data: 'payment metadata' },
  { name: 'Push provider', pattern: /onesignal|pusher|firebase.*messaging|urbanairship/i, risk: 'low', data: 'device token' },
];

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
const allDeps = { ...pkg.dependencies, ...pkg.devDependencies };

const findings = [];
for (const [name, version] of Object.entries(allDeps)) {
  for (const vp of VENDOR_PATTERNS) {
    if (vp.pattern.test(name)) {
      findings.push({ name, version, vendor: vp.name, risk: vp.risk, data: vp.data });
    }
  }
}

function collectOutboundUrls(dir, acc = new Set()) {
  if (!existsSync(dir)) return acc;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) collectOutboundUrls(full, acc);
    else if (/\.(ts|js|mjs)$/.test(entry.name)) {
      const matches = readFileSync(full, 'utf8').match(/https:\/\/[a-z0-9.-]+\.[a-z]{2,}/gi) ?? [];
      matches.forEach((u) => acc.add(u.toLowerCase()));
    }
  }
  return acc;
}

const outbound = [...collectOutboundUrls('services'), ...collectOutboundUrls('src')].sort();
const uniqueOutbound = [...new Set(outbound)];
const report = {
  timestamp: new Date().toISOString(),
  sdks: findings,
  outbound_endpoints: uniqueOutbound,
  high_risk: findings.filter((f) => f.risk === 'high'),
};

console.log(JSON.stringify(report, null, 2));
if (report.high_risk.length > 0) {
  console.error(`❌ ${report.high_risk.length} high-risk vendor SDK(s) detected`);
  process.exit(1);
}
console.log('✅ Vendor scan clean');
