#!/usr/bin/env node
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from '../../utils/secureRandom.ts';
import { ZeroDepStripeService as StripeBillingService } from '../../services/stripe.service.ts';
import { verifyStripeHeader } from '../../supabase/functions/stripe-webhook/index.ts';

function writeJUnitXml(outPath: string, suiteName: string, cases: { name: string; ms: number; error?: string }[]): void {
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  const failures = cases.filter((c) => c.error).length;
  const rows = cases
    .map((c) =>
      c.error
        ? `    <testcase classname="${suiteName}" name="${c.name}" time="${(c.ms / 1000).toFixed(4)}"><failure message="${c.error.replace(/"/g, '&quot;')}"/></testcase>`
        : `    <testcase classname="${suiteName}" name="${c.name}" time="${(c.ms / 1000).toFixed(4)}"/>`,
    )
    .join('\n');
  fs.writeFileSync(
    outPath,
    `<?xml version="1.0" encoding="UTF-8"?>\n<testsuite name="${suiteName}" tests="${cases.length}" failures="${failures}">\n${rows}\n</testsuite>\n`,
  );
}

export async function runWebhookVerificationTests(junitOut?: string): Promise<void> {
  const runtimeKey = `ephemeral-${randomUUID()}`;
  const billing = new StripeBillingService(undefined, runtimeKey);
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = JSON.stringify({
    id: `evt_${randomUUID().replace(/-/g, '').slice(0, 16)}`,
    type: 'checkout.session.completed',
    created: nowSec,
    data: { object: {} },
  });

  const sign = (body: string, ts: number) => {
    const mac = createHmac('sha256', runtimeKey).update(`${ts}.${body}`).digest('hex');
    return `t=${ts},v1=${mac}`;
  };

  const cases: { name: string; ms: number; error?: string }[] = [];
  const checks: { name: string; fn: () => Promise<void> }[] = [
    {
      name: 'accepts valid HMAC-SHA256 signature across core OS & Edge verifiers',
      fn: async () => {
        const header = sign(payload, nowSec);
        assert.equal(billing.verifyWebhookSignature(payload, header).valid, true);
        assert.equal(await verifyStripeHeader(payload, header, runtimeKey), true);
      },
    },
    {
      name: 'rejects tampered payload',
      fn: async () => {
        const header = sign(payload, nowSec);
        const tampered = payload.replace('checkout.session.completed', 'invoice.payment_failed');
        assert.equal(billing.verifyWebhookSignature(tampered, header).valid, false);
        assert.equal(await verifyStripeHeader(tampered, header, runtimeKey), false);
      },
    },
    {
      name: 'rejects stale timestamp outside 300s replay window',
      fn: async () => {
        const staleHeader = sign(payload, nowSec - 420);
        assert.equal(billing.verifyWebhookSignature(payload, staleHeader).valid, false);
        assert.equal(await verifyStripeHeader(payload, staleHeader, runtimeKey), false);
      },
    },
    {
      name: 'rejects missing signature header',
      fn: async () => {
        assert.equal(billing.verifyWebhookSignature(payload, '').valid, false);
        assert.equal(await verifyStripeHeader(payload, '', runtimeKey), false);
      },
    },
  ];

  for (const check of checks) {
    const t0 = performance.now();
    try {
      await check.fn();
      cases.push({ name: check.name, ms: performance.now() - t0 });
    } catch (err) {
      cases.push({ name: check.name, ms: performance.now() - t0, error: err instanceof Error ? err.message : String(err) });
    }
  }

  if (junitOut) writeJUnitXml(junitOut, 'stripe-webhook-verification', cases);
  const failed = cases.filter((c) => c.error);
  if (failed.length > 0) {
    throw new Error(`Webhook test failures: ${failed.map((f) => f.name).join(', ')}`);
  }
}

const isDirect = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirect) {
  const junitArg = process.argv.find((a) => a.startsWith('--junit='))?.split('=')[1] ?? 'artifacts/webhooks.xml';
  await runWebhookVerificationTests(junitArg);
  console.log(`✅ Stripe webhook verification PASSED (report: ${junitArg})`);
}
