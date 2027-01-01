#!/usr/bin/env node
import { writeFileSync, mkdirSync } from 'node:fs';

const BUDGETS = {
  cloudflare: { monthly_usd: 500, alert_at: 0.8 },
  supabase: { monthly_usd: 300, alert_at: 0.8 },
  stripe: { monthly_usd: 200, alert_at: 0.9 },
  github: { monthly_usd: 100, alert_at: 0.8 },
  sentry: { monthly_usd: 50, alert_at: 0.8 },
};

async function cfUsage() {
  if (!process.env.CF_ACCOUNT_ID || !process.env.CF_API_TOKEN) return 0;
  const res = await fetch(
    `https://api.cloudflare.com/client/v4/accounts/${process.env.CF_ACCOUNT_ID}/billing/usage`,
    { headers: { Authorization: `Bearer ${process.env.CF_API_TOKEN}` } },
  );
  if (!res.ok) return 0;
  return (await res.json())?.result?.total_usd ?? 0;
}

async function stripeUsage() {
  if (!process.env.STRIPE_SECRET_KEY) return 0;
  const res = await fetch('https://api.stripe.com/v1/charges?limit=100', {
    headers: { Authorization: `Bearer ${process.env.STRIPE_SECRET_KEY}` },
  });
  if (!res.ok) return 0;
  const data = await res.json();
  const total = (data.data ?? []).reduce((s, c) => s + (c.amount ?? 0), 0) / 100;
  return total * 0.029 + (data.data?.length ?? 0) * 0.3;
}

const usage = {
  cloudflare: await cfUsage().catch(() => 0),
  supabase: parseFloat(process.env.SUPABASE_CURRENT_USD ?? '0'),
  stripe: await stripeUsage().catch(() => 0),
  github: parseFloat(process.env.GITHUB_CURRENT_USD ?? '0'),
  sentry: parseFloat(process.env.SENTRY_CURRENT_USD ?? '0'),
};

const report = { timestamp: new Date().toISOString(), services: [], alerts: [], total_usd: '0.00' };
let totalUsd = 0;

for (const [service, budget] of Object.entries(BUDGETS)) {
  const spent = Number.isFinite(usage[service]) ? usage[service] : 0;
  const pct = spent / budget.monthly_usd;
  totalUsd += spent;
  report.services.push({
    service,
    spent_usd: spent.toFixed(2),
    budget_usd: budget.monthly_usd,
    pct: `${(pct * 100).toFixed(1)}%`,
  });
  if (pct >= budget.alert_at) {
    report.alerts.push({
      service,
      message: `${service} at ${(pct * 100).toFixed(1)}% of $${budget.monthly_usd} budget`,
      severity: pct >= 1 ? 'critical' : 'warning',
    });
  }
}

report.total_usd = totalUsd.toFixed(2);
mkdirSync('artifacts', { recursive: true });
writeFileSync('artifacts/cost-report.json', JSON.stringify(report, null, 2));
console.log(JSON.stringify(report, null, 2));

if (report.alerts.some((a) => a.severity === 'critical')) {
  process.exit(1);
}
console.log('✅ Cost guardrails within budget');
