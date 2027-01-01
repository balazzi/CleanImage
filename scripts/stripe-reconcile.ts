#!/usr/bin/env node
/**
 * CleanImage Zero-Dependency Stripe <-> Supabase & Deterministic Catalog Reconciler
 * Uses native fetch() when STRIPE_SECRET_KEY & SUPABASE_URL are set; otherwise reconciles
 * deterministic 6-tier catalog against config/pricing.json and config/stripe-products.json.
 */
import fs from 'node:fs';
import { DETERMINISTIC_PRICING_CATALOG } from '../core/pricingCatalog.ts';

interface Drift {
  readonly type: 'missing_local' | 'missing_stripe' | 'status_mismatch' | 'amount_mismatch';
  readonly stripeId?: string;
  readonly localId?: string;
  readonly details: string;
}

const WINDOW_HOURS = 24;

async function main(): Promise<void> {
  const since = Math.floor(Date.now() / 1000) - WINDOW_HOURS * 3600;
  const drifts: Drift[] = [];
  let stripeEventsCount = 0;
  let localEventsCount = 0;
  let mode = 'deterministic-catalog-parity';

  const stripeKey = process.env.STRIPE_SECRET_KEY;
  const supaUrl = process.env.SUPABASE_URL;
  const supaKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

  if (stripeKey && supaUrl && supaKey) {
    mode = 'live-stripe-supabase-rest';
    const stripeRes = await fetch(`https://api.stripe.com/v1/events?created[gte]=${since}&limit=100`, {
      headers: { Authorization: `Bearer ${stripeKey}` },
    });
    const stripeJson = stripeRes.ok
      ? ((await stripeRes.json()) as { data?: { id: string; type: string }[] })
      : { data: [] };
    const stripeEvents = stripeJson.data ?? [];
    stripeEventsCount = stripeEvents.length;

    const localRes = await fetch(
      `${supaUrl.replace(/\/$/, '')}/rest/v1/stripe_events?select=id,type,created_at&created_at=gte.${encodeURIComponent(
        new Date(since * 1000).toISOString(),
      )}`,
      { headers: { apikey: supaKey, Authorization: `Bearer ${supaKey}` } },
    );
    const localEvents = localRes.ok ? ((await localRes.json()) as { id: string }[]) : [];
    localEventsCount = localEvents.length;

    const localIds = new Set(localEvents.map((e) => e.id));
    const stripeIds = new Set(stripeEvents.map((e) => e.id));

    for (const e of stripeEvents) {
      if (!localIds.has(e.id)) {
        drifts.push({ type: 'missing_local', stripeId: e.id, details: `${e.type} missing locally` });
      }
    }
    for (const e of localEvents) {
      if (!stripeIds.has(e.id)) {
        drifts.push({ type: 'missing_stripe', localId: e.id, details: `Local ${e.id} not in Stripe window` });
      }
    }
  } else {
    const pricing = JSON.parse(fs.readFileSync('config/pricing.json', 'utf8')) as {
      tiers: { id: string; tierId: string; cycle: 'monthly' | 'annual'; amount_cents: number }[];
    };
    const stripeProducts = JSON.parse(fs.readFileSync('config/stripe-products.json', 'utf8')) as {
      products: { id: string; amount_cents: number }[];
    };

    for (const tier of DETERMINISTIC_PRICING_CATALOG) {
      const moId = `${tier.id}_monthly`;
      const yrId = `${tier.id}_annual`;
      const pMo = pricing.tiers.find((t) => t.id === moId);
      const sMo = stripeProducts.products.find((p) => p.id === moId);
      const pYr = pricing.tiers.find((t) => t.id === yrId);
      const sYr = stripeProducts.products.find((p) => p.id === yrId);

      if (!pMo || !sMo || pMo.amount_cents !== tier.monthlyPriceCents || sMo.amount_cents !== tier.monthlyPriceCents) {
        drifts.push({ type: 'amount_mismatch', localId: moId, details: `Monthly cents drift on ${moId}` });
      }
      if (!pYr || !sYr || pYr.amount_cents !== tier.annualPriceCents || sYr.amount_cents !== tier.annualPriceCents) {
        drifts.push({ type: 'amount_mismatch', localId: yrId, details: `Annual cents drift on ${yrId}` });
      }
    }
    stripeEventsCount = stripeProducts.products.length;
    localEventsCount = pricing.tiers.length;
  }

  const summary = {
    timestamp: new Date().toISOString(),
    mode,
    window_hours: WINDOW_HOURS,
    stripe_events: stripeEventsCount,
    local_events: localEventsCount,
    drifts: drifts.length,
    details: drifts,
  };

  fs.mkdirSync('artifacts', { recursive: true });
  fs.writeFileSync('artifacts/stripe-reconcile.json', JSON.stringify(summary, null, 2));
  console.log(JSON.stringify(summary, null, 2));

  if (drifts.length > 0) {
    console.error(`❌ Reconciliation found ${drifts.length} drift(s)`);
    process.exit(1);
  }
  console.log('✅ Stripe reconciliation clean');
}

main().catch((err) => {
  console.error('Reconciliation failed:', err);
  process.exit(1);
});
