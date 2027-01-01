#!/usr/bin/env node
import { writeFileSync, mkdirSync } from 'node:fs';

const ORG = process.env.SENTRY_ORG;
const PROJECT = process.env.SENTRY_PROJECT;
const TOKEN = process.env.SENTRY_AUTH_TOKEN;
const WINDOW_HOURS = 24;

let issues = [];
let mode = 'offline-clean-baseline';

if (ORG && PROJECT && TOKEN) {
  mode = 'live-sentry-api';
  const res = await fetch(
    `https://sentry.io/api/0/projects/${ORG}/${PROJECT}/issues/?query=is:unresolved&statsPeriod=24h&limit=50`,
    { headers: { Authorization: `Bearer ${TOKEN}` } },
  );
  if (!res.ok) throw new Error(`Sentry API HTTP ${res.status}`);
  issues = await res.json();
}

const clusters = issues
  .map((i) => ({
    id: i.id,
    title: i.title,
    culprit: i.culprit,
    count: parseInt(i.count, 10) || 0,
    users: parseInt(i.userCount, 10) || 0,
    firstSeen: i.firstSeen,
    lastSeen: i.lastSeen,
    level: i.level,
    platform: i.platform,
    permalink: i.permalink,
  }))
  .sort((a, b) => b.users - a.users);

const report = {
  timestamp: new Date().toISOString(),
  mode,
  window_hours: WINDOW_HOURS,
  total_issues: clusters.length,
  total_users_affected: clusters.reduce((s, c) => s + c.users, 0),
  by_platform: {},
  top_issues: clusters.slice(0, 20),
};

for (const c of clusters) {
  report.by_platform[c.platform] = (report.by_platform[c.platform] ?? 0) + c.users;
}

mkdirSync('artifacts', { recursive: true });
writeFileSync('artifacts/crash-triage.json', JSON.stringify(report, null, 2));
console.log(JSON.stringify(report, null, 2));

const dau = parseInt(process.env.DAU ?? '10000', 10);
const critical = clusters.filter((c) => c.users / dau > 0.05);
if (critical.length > 0) {
  console.error(`❌ ${critical.length} critical crash cluster(s) affecting >5% DAU`);
  process.exit(1);
}
console.log('✅ No critical crash clusters');
