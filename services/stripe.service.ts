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
import type { SubscriptionTier } from '../core/types.ts';
import { randomUUID } from '../utils/secureRandom.ts';

export interface CheckoutSessionResult {
  readonly sessionId: string;
  readonly tierId: SubscriptionTier['id'];
  readonly billingCycle: 'monthly' | 'annual';
  readonly amountUsd: number;
  readonly checkoutUrl: string;
  readonly mode: 'stripe-live-api' | 'stripe-local-sandbox-preview';
  readonly createdAt: number;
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

  public async createCheckoutSession(params: {
    tierId: SubscriptionTier['id'];
    billingCycle: 'monthly' | 'annual';
    customerEmail?: string;
    successUrl: string;
    cancelUrl: string;
  }): Promise<CheckoutSessionResult> {
    const tier = CLEANIMAGE_PRICING_TIERS.find((t) => t.id === params.tierId) ?? CLEANIMAGE_PRICING_TIERS[0];
    const amountUsd = params.billingCycle === 'annual' ? tier.annualPriceUsd : tier.monthlyPriceUsd;
    const priceId = process.env[tier.stripePriceEnvVar];

    if (this.secretKey && priceId) {
      const form = new URLSearchParams({
        mode: 'subscription',
        success_url: params.successUrl,
        cancel_url: params.cancelUrl,
        'line_items[0][price]': priceId,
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
      checkoutUrl: `${params.successUrl}${sep}session_id=${sessionId}&tier=${tier.id}&cycle=${params.billingCycle}`,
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
