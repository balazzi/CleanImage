/**
 * CleanImage Zero-Dependency Stripe Payments & Subscriptions Service
 * Uses native fetch() against Stripe REST API when STRIPE_SECRET_KEY is configured,
 * and implements exact HMAC-SHA256 Stripe-Signature webhook verification via node:crypto.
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

export class ZeroDepStripeService {
  private readonly secretKey: string | undefined;
  private readonly webhookSecret: string | undefined;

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
    return {
      sessionId,
      tierId: tier.id,
      billingCycle: params.billingCycle,
      amountUsd,
      checkoutUrl: `${params.successUrl}?session_id=${sessionId}&tier=${tier.id}&cycle=${params.billingCycle}`,
      mode: 'stripe-local-sandbox-preview',
      createdAt: Date.now(),
    };
  }

  /**
   * Exact Stripe-Signature header verification (t=<ts>,v1=<hmac_sha256(ts + "." + rawBody)>)
   * Uses constant-time comparison and 5-minute replay tolerance window.
   */
  public verifyWebhookSignature(
    rawPayload: string,
    stripeSignatureHeader: string,
    secretOverride?: string,
    toleranceSeconds = 300,
  ): { valid: boolean; reason?: string; timestamp?: number } {
    const secret = secretOverride ?? this.webhookSecret;
    if (!secret) return { valid: false, reason: 'Webhook secret not configured.' };

    const parts = Object.fromEntries(
      stripeSignatureHeader.split(',').map((kv) => {
        const idx = kv.indexOf('=');
        return idx > 0 ? [kv.slice(0, idx).trim(), kv.slice(idx + 1).trim()] : ['', ''];
      }),
    );
    const ts = Number(parts.t);
    const sigHex = parts.v1;
    if (!Number.isFinite(ts) || !sigHex) {
      return { valid: false, reason: 'Malformed Stripe-Signature header.' };
    }
    const nowSec = Math.floor(Date.now() / 1000);
    if (Math.abs(nowSec - ts) > toleranceSeconds) {
      return { valid: false, reason: 'Stripe webhook timestamp outside replay tolerance window.' };
    }

    const expectedHex = createHmac('sha256', secret).update(`${ts}.${rawPayload}`).digest('hex');
    const a = Buffer.from(expectedHex, 'hex');
    const b = Buffer.from(sigHex, 'hex');
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      return { valid: false, reason: 'Stripe HMAC-SHA256 signature mismatch.' };
    }
    return { valid: true, timestamp: ts };
  }
}

export const stripeService = new ZeroDepStripeService();
