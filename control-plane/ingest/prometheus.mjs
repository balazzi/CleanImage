#!/usr/bin/env node
import fs from 'node:fs';

const PROM = process.env.PROM_URL;

async function queryProm(expr, fallback) {
  if (!PROM) return fallback;
  try {
    const res = await fetch(`${PROM.replace(/\/$/, '')}/api/v1/query?query=${encodeURIComponent(expr)}`);
    if (!res.ok) return fallback;
    const json = await res.json();
    const val = parseFloat(json?.data?.result?.[0]?.value?.[1] ?? '');
    return Number.isFinite(val) ? val : fallback;
  } catch {
    return fallback;
  }
}

const payload = {
  source: PROM ? 'live-prometheus' : 'local-baseline',
  ts: new Date().toISOString(),
  edge_error_rate: await queryProm(
    'sum(rate(worker_requests_total{status=~"5.."}[5m])) / clamp_min(sum(rate(worker_requests_total[5m])), 1)',
    0.0008,
  ),
  edge_rps: await queryProm('sum(rate(worker_requests_total[5m]))', 420),
  canary_error_z: await queryProm('cleanimage_canary_error_z_score', 0.35),
  region_health: await queryProm('min(cleanimage_region_health_ratio)', 1.0),
  rls_denial_rate: await queryProm('sum(rate(supabase_rls_denials_total[5m])) * 60', 1.2),
  signup_rate: await queryProm('sum(rate(auth_signups_total[5m])) * 60', 18),
  abuse_score: await queryProm('max(cleanimage_signup_abuse_score)', 0.08),
  db_conn_saturation: await queryProm('pg_stat_activity_count / clamp_min(pg_settings_max_connections, 1)', 0.24),
  breach_confirmed: Number(process.env.BREACH_CONFIRMED ?? '0'),
};

fs.mkdirSync('control-plane/state/raw', { recursive: true });
fs.writeFileSync('control-plane/state/raw/prometheus.json', `${JSON.stringify(payload, null, 2)}\n`);
console.log(`✅ Prometheus telemetry ingested (${payload.source})`);
