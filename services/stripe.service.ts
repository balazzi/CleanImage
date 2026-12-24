/**
 * CleanImage Zero-Dependency Stripe Payments & Subscriptions Service
 * Uses native fetch() against Stripe REST API when STRIPE_SECRET_KEY is configured,
 * and implements exact HMAC-SHA256 Stripe-Signature webhook verification with:
 *   - Multi-v1 secret rotation support
 *   - Constant-time digest comparison
 *   - 5-minute timestamp tolerance + bounded replay-prevention cache
 *   - Strict HTTPS timeouts
 */
import { createHmac, timingSafeEqual } from 'node:crypto';
import { CLEANIMAGE_PRICING_TIERS } from '../core/config.ts';
import {
  DETERMINISTIC_PRICING_CATALOG,
  getCatalogChecksum,
  getTierById,
  resolveAutofilledStripeIds,
  type DeterministicPricingTier,
  type ExtendedTierId,
} from '../core/pricingCatalog.ts';
import type { SubscriptionTier } from '../core/types.ts';
import { randomUUID } from '../utils/secureRandom.ts';

export interface CheckoutSessionResult {
  readonly sessionId: string;
  readonly tierId: ExtendedTierId;
  readonly billingCycle: 'monthly' | 'annual';
  readonly amountUsd: number;
  readonly stripeProductId: string;
  readonly stripePriceId: string;
  readonly checkoutUrl: string;
  readonly mode: 'stripe-live-api' | 'stripe-local-sandbox-preview';
  readonly createdAt: number;
}

export interface AutoProvisionedCatalogItem {
  readonly tierId: ExtendedTierId;
  readonly category: string;
  readonly name: string;
  readonly monthlyPriceUsd: number;
  readonly annualPriceUsd: number;
  readonly productId: string;
  readonly monthlyPriceId: string;
  readonly annualPriceId: string;
  readonly stripeProductEnvVar: string;
  readonly stripeMonthlyPriceEnvVar: string;
  readonly stripeAnnualPriceEnvVar: string;
  readonly appleAppStoreMonthly: string;
  readonly googlePlayMonthly: string;
  readonly microsoftStoreAddon: string;
  readonly action: 'live-reused' | 'live-created' | 'deterministic-autofilled';
}

const HEX64_RE = /^[0-9a-f]{64}$/i;

export class ZeroDepStripeService {
  private readonly secretKey: string | undefined;
  private readonly webhookSecret: string | undefined;
  private readonly seenWebhookDigests = new Map<string, number>();

  constructor(
    secretKey = process.env.STRIPE_SECRET_KEY,
    webhookSecret = process.env.STRIPE_WEBHOOK_SECRET,
  ) {
    this.secretKey = secretKey;
    this.webhookSecret = webhookSecret;
  }

  public getTiers(): readonly SubscriptionTier[] {
    return CLEANIMAGE_PRICING_TIERS;
  }

  public getDeterministicCatalog(): {
    readonly catalogChecksumSha3: string;
    readonly tiers: readonly DeterministicPricingTier[];
    readonly autofilledIds: ReturnType<typeof resolveAutofilledStripeIds>;
  } {
    return {
      catalogChecksumSha3: getCatalogChecksum(),
      tiers: DETERMINISTIC_PRICING_CATALOG,
      autofilledIds: resolveAutofilledStripeIds(),
    };
  }

  /**
   * Auto-creates or idempotently reuses Stripe Products & Monthly/Annual Price IDs
   * by lookup_key when STRIPE_SECRET_KEY is configured and applyLive=true;
   * otherwise deterministically autofills SHA3-derived sandbox Product & Price IDs.
   */
  public async autoProvisionCatalog(opts?: { applyLive?: boolean }): Promise<{
    readonly mode: 'stripe-live-autoprovisioned' | 'deterministic-sandbox-autofill';
    readonly catalogChecksumSha3: string;
    readonly generatedAt: string;
    readonly items: readonly AutoProvisionedCatalogItem[];
    readonly envAutofillSnippet: string;
  }> {
    const items: AutoProvisionedCatalogItem[] = [];
    const useLive = Boolean(opts?.applyLive && this.secretKey);

    for (const tier of DETERMINISTIC_PRICING_CATALOG) {
      let productId = process.env[tier.storeIds.stripeProductEnvVar] || tier.storeIds.stripeDeterministicProductId;
      let monthlyPriceId = process.env[tier.storeIds.stripeMonthlyPriceEnvVar] || tier.storeIds.stripeDeterministicMonthlyPriceId;
      let annualPriceId = process.env[tier.storeIds.stripeAnnualPriceEnvVar] || tier.storeIds.stripeDeterministicAnnualPriceId;
      let action: AutoProvisionedCatalogItem['action'] = 'deterministic-autofilled';

      if (useLive && tier.monthlyPriceCents > 0) {
        const headers = {
          Authorization: `Bearer ${this.secretKey}`,
          'Content-Type': 'application/x-www-form-urlencoded',
        };
        const lookupRes = await fetch(
          `https://api.stripe.com/v1/prices?lookup_keys[]=${encodeURIComponent(tier.storeIds.stripeMonthlyLookupKey)}&lookup_keys[]=${encodeURIComponent(tier.storeIds.stripeAnnualLookupKey)}&active=true`,
          { headers: { Authorization: `Bearer ${this.secretKey}` }, signal: AbortSignal.timeout(10_000) },
        );
        if (lookupRes.ok) {
          const existing = (await lookupRes.json()) as {
            data: { id: string; product: string; lookup_key: string }[];
          };
          const mo = existing.data.find((p) => p.lookup_key === tier.storeIds.stripeMonthlyLookupKey);
          const yr = existing.data.find((p) => p.lookup_key === tier.storeIds.stripeAnnualLookupKey);
          if (mo && yr) {
            productId = String(mo.product);
            monthlyPriceId = mo.id;
            annualPriceId = yr.id;
            action = 'live-reused';
          } else {
            const prodForm = new URLSearchParams({
              name: `CleanImage ${tier.name}`,
              description: tier.tagline,
              'metadata[cleanimage_tier]': tier.id,
              'metadata[category]': tier.category,
            });
            const prodRes = await fetch('https://api.stripe.com/v1/products', {
              method: 'POST',
              headers,
              body: prodForm.toString(),
              signal: AbortSignal.timeout(10_000),
            });
            if (prodRes.ok) {
              const prod = (await prodRes.json()) as { id: string };
              productId = prod.id;
              const moForm = new URLSearchParams({
                product: productId,
                currency: 'usd',
                unit_amount: String(tier.monthlyPriceCents),
                'recurring[interval]': 'month',
                lookup_key: tier.storeIds.stripeMonthlyLookupKey,
              });
              const yrForm = new URLSearchParams({
                product: productId,
                currency: 'usd',
                unit_amount: String(tier.annualPriceCents),
                'recurring[interval]': 'year',
                lookup_key: tier.storeIds.stripeAnnualLookupKey,
              });
              const [moRes, yrRes] = await Promise.all([
                fetch('https://api.stripe.com/v1/prices', { method: 'POST', headers, body: moForm.toString(), signal: AbortSignal.timeout(10_000) }),
                fetch('https://api.stripe.com/v1/prices', { method: 'POST', headers, body: yrForm.toString(), signal: AbortSignal.timeout(10_000) }),
              ]);
              if (moRes.ok && yrRes.ok) {
                monthlyPriceId = ((await moRes.json()) as { id: string }).id;
                annualPriceId = ((await yrRes.json()) as { id: string }).id;
                action = 'live-created';
              }
            }
          }
        }
      }

      items.push({
        tierId: tier.id,
        category: tier.categoryLabel,
        name: tier.name,
        monthlyPriceUsd: tier.monthlyPriceUsd,
        annualPriceUsd: tier.annualPriceUsd,
        productId,
        monthlyPriceId,
        annualPriceId,
        stripeProductEnvVar: tier.storeIds.stripeProductEnvVar,
        stripeMonthlyPriceEnvVar: tier.storeIds.stripeMonthlyPriceEnvVar,
        stripeAnnualPriceEnvVar: tier.storeIds.stripeAnnualPriceEnvVar,
        appleAppStoreMonthly: tier.storeIds.appleAppStoreMonthly,
        googlePlayMonthly: tier.storeIds.googlePlayMonthly,
        microsoftStoreAddon: tier.storeIds.microsoftStoreAddon,
        action,
      });
    }

    const envAutofillSnippet = items
      .map(
        (i) =>
          `${i.stripeProductEnvVar}=${i.productId}\n${i.stripeMonthlyPriceEnvVar}=${i.monthlyPriceId}\n${i.stripeAnnualPriceEnvVar}=${i.annualPriceId}`,
      )
      .join('\n');

    return {
      mode: useLive ? 'stripe-live-autoprovisioned' : 'deterministic-sandbox-autofill',
      catalogChecksumSha3: getCatalogChecksum(),
      generatedAt: new Date().toISOString(),
      items,
      envAutofillSnippet,
    };
  }

  public async createCheckoutSession(params: {
    tierId: ExtendedTierId;
    billingCycle: 'monthly' | 'annual';
    customerEmail?: string;
    successUrl: string;
    cancelUrl: string;
  }): Promise<CheckoutSessionResult> {
    const tier = getTierById(params.tierId);
    const amountUsd = params.billingCycle === 'annual' ? tier.annualPriceUsd : tier.monthlyPriceUsd;
    const priceEnvVar = params.billingCycle === 'annual'
      ? tier.storeIds.stripeAnnualPriceEnvVar
      : tier.storeIds.stripeMonthlyPriceEnvVar;
    const livePriceId = process.env[priceEnvVar];
    const resolvedProductId = process.env[tier.storeIds.stripeProductEnvVar] || tier.storeIds.stripeDeterministicProductId;
    const resolvedPriceId =
      livePriceId ||
      (params.billingCycle === 'annual'
        ? tier.storeIds.stripeDeterministicAnnualPriceId
        : tier.storeIds.stripeDeterministicMonthlyPriceId);

    if (this.secretKey && livePriceId && amountUsd > 0) {
      const form = new URLSearchParams({
        mode: 'subscription',
        success_url: params.successUrl,
        cancel_url: params.cancelUrl,
        'line_items[0][price]': livePriceId,
        'line_items[0][quantity]': '1',
      });
      if (params.customerEmail) form.set('customer_email', params.customerEmail);

      const res = await fetch('https://api.stripe.com/v1/checkout/sessions', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${this.secretKey}`,
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: form.toString(),
        signal: AbortSignal.timeout(10_000),
      });
      if (res.ok) {
        const data = (await res.json()) as { id: string; url: string };
        return {
          sessionId: data.id,
          tierId: tier.id,
          billingCycle: params.billingCycle,
          amountUsd,
          stripeProductId: resolvedProductId,
          stripePriceId: livePriceId,
          checkoutUrl: data.url,
          mode: 'stripe-live-api',
          createdAt: Date.now(),
        };
      }
    }

    const sessionId = `cs_cleanimage_${randomUUID().replace(/-/g, '').slice(0, 18)}`;
    const sep = params.successUrl.includes('?') ? '&' : '?';
    return {
      sessionId,
      tierId: tier.id,
      billingCycle: params.billingCycle,
      amountUsd,
      stripeProductId: resolvedProductId,
      stripePriceId: resolvedPriceId,
      checkoutUrl: `${params.successUrl}${sep}session_id=${sessionId}&tier=${tier.id}&cycle=${params.billingCycle}&price=${resolvedPriceId}`,
      mode: 'stripe-local-sandbox-preview',
      createdAt: Date.now(),
    };
  }

  /**
   * Exact Stripe-Signature header verification (t=<ts>,v1=<hmac_sha256(ts + "." + rawBody)>)
   * Supports multiple v1 signatures (secret rotation), strict 64-hex validation,
   * constant-time comparison, 5-minute tolerance window, and bounded replay-attack rejection.
   */
  public verifyWebhookSignature(
    rawPayload: string,
    stripeSignatureHeader: string,
    secretOverride?: string,
    toleranceSeconds = 300,
    enforceReplayGuard = true,
  ): { valid: boolean; reason?: string; timestamp?: number } {
    const secret = secretOverride ?? this.webhookSecret;
    if (!secret) return { valid: false, reason: 'Webhook secret not configured.' };

    let ts = Number.NaN;
    const v1Signatures: string[] = [];
    for (const part of stripeSignatureHeader.split(',')) {
      const idx = part.indexOf('=');
      if (idx <= 0) continue;
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      if (k === 't') ts = Number(v);
      else if (k === 'v1' && HEX64_RE.test(v)) v1Signatures.push(v.toLowerCase());
    }

    if (!Number.isFinite(ts) || v1Signatures.length === 0) {
      return { valid: false, reason: 'Malformed Stripe-Signature header.' };
    }
    const nowSec = Math.floor(Date.now() / 1000);
    if (Math.abs(nowSec - ts) > toleranceSeconds) {
      return { valid: false, reason: 'Stripe webhook timestamp outside replay tolerance window.' };
    }

    const expectedHex = createHmac('sha256', secret).update(`${ts}.${rawPayload}`).digest('hex');
    const expectedBuf = Buffer.from(expectedHex, 'hex');

    let matchedSig: string | null = null;
    for (const candidate of v1Signatures) {
      const candBuf = Buffer.from(candidate, 'hex');
      if (candBuf.length === expectedBuf.length && timingSafeEqual(expectedBuf, candBuf)) {
        matchedSig = candidate;
        break;
      }
    }

    if (!matchedSig) {
      return { valid: false, reason: 'Stripe HMAC-SHA256 signature mismatch.' };
    }

    if (enforceReplayGuard) {
      const replayKey = `${ts}:${matchedSig}`;
      // Prune expired replay entries
      for (const [k, exp] of this.seenWebhookDigests) {
        if (exp <= nowSec) this.seenWebhookDigests.delete(k);
      }
      if (this.seenWebhookDigests.has(replayKey)) {
        return { valid: false, reason: 'Stripe webhook replay detected and blocked.' };
      }
      if (this.seenWebhookDigests.size >= 5_000) {
        const oldest = this.seenWebhookDigests.keys().next().value;
        if (oldest !== undefined) this.seenWebhookDigests.delete(oldest);
      }
      this.seenWebhookDigests.set(replayKey, nowSec + toleranceSeconds);
    }

    return { valid: true, timestamp: ts };
  }
}

export const stripeService = new ZeroDepStripeService();
