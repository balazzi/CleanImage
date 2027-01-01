#!/usr/bin/env node
import fs from 'node:fs';

let fraudScore = 0.04;
let disputeRate = 0.0005;
let source = 'local-baseline';

if (process.env.STRIPE_SECRET_KEY) {
  try {
    const res = await fetch('https://api.stripe.com/v1/disputes?limit=20', {
      headers: { Authorization: `Bearer ${process.env.STRIPE_SECRET_KEY}` },
    });
    if (res.ok) {
      const data = await res.json();
      const count = Array.isArray(data.data) ? data.data.length : 0;
      disputeRate = count / 1000;
      fraudScore = Math.min(1, count / 25);
      source = 'live-stripe';
    }
  } catch {
    // retain deterministic baseline
  }
}

const payload = {
  source,
  ts: new Date().toISOString(),
  stripe_fraud_score: Number(fraudScore.toFixed(4)),
  stripe_dispute_rate: Number(disputeRate.toFixed(5)),
};

fs.mkdirSync('control-plane/state/raw', { recursive: true });
fs.writeFileSync('control-plane/state/raw/stripe.json', `${JSON.stringify(payload, null, 2)}\n`);
console.log(`✅ Stripe risk telemetry ingested (${source})`);
