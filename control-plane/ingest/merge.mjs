#!/usr/bin/env node
import fs from 'node:fs';

function readRaw(name) {
  const p = `control-plane/state/raw/${name}.json`;
  return fs.existsSync(p) ? JSON.parse(fs.readFileSync(p, 'utf8')) : {};
}

const prom = readRaw('prometheus');
const sentry = readRaw('sentry');
const stripe = readRaw('stripe');
const cf = readRaw('cloudflare');

const snapshot = {
  schema: 'cleanimage-control-plane-snapshot/v1',
  ts: new Date().toISOString(),
  sources: {
    prometheus: prom.source ?? 'missing',
    sentry: sentry.source ?? 'missing',
    stripe: stripe.source ?? 'missing',
    cloudflare: cf.source ?? 'missing',
  },
  metrics: {
    edge_error_rate: prom.edge_error_rate ?? 0,
    edge_rps: prom.edge_rps ?? 0,
    cost_burn_rate: cf.cost_burn_rate ?? 0,
    canary_error_z: prom.canary_error_z ?? 0,
    region_health: prom.region_health ?? 1,
    rls_denial_rate: prom.rls_denial_rate ?? 0,
    crash_rate: sentry.crash_rate ?? 0,
    crash_free_rate: sentry.crash_free_rate ?? 1,
    signup_rate: prom.signup_rate ?? 0,
    abuse_score: prom.abuse_score ?? 0,
    db_conn_saturation: prom.db_conn_saturation ?? 0,
    stripe_fraud_score: stripe.stripe_fraud_score ?? 0,
    stripe_dispute_rate: stripe.stripe_dispute_rate ?? 0,
    waf_threat_rate: cf.waf_threat_rate ?? 0,
    breach_confirmed: prom.breach_confirmed ?? 0,
  },
};

fs.mkdirSync('control-plane/state', { recursive: true });
fs.writeFileSync('control-plane/state/snapshot.json', `${JSON.stringify(snapshot, null, 2)}\n`);
console.log(`✅ Unified telemetry snapshot written -> control-plane/state/snapshot.json`);
