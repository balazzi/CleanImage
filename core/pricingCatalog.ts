/**
 * CleanImage Deterministic Multi-Store & Stripe Pricing Catalog
 *
 * Defines deterministic dollar values, categories, Apple App Store Product IDs,
 * Google Play SKU IDs, Microsoft Store Add-on IDs, Stripe lookup keys, deterministic
 * sandbox Product/Price IDs (derived via SHA3-256), and live Stripe REST auto-creation metadata.
 */
import { sha3Hex } from '../cryptographic/hashing/sha3.ts';

export type PricingCategory =
  | 'sandbox_evaluation'
  | 'individual_local'
  | 'professional_medical_smb'
  | 'enterprise_b2b'
  | 'vip_public_figures'
  | 'sovereign_government';

export type ExtendedTierId =
  | 'free_review'
  | 'starter'
  | 'executive'
  | 'enterprise'
  | 'vip'
  | 'sovereign_gov';

export interface StoreProductIdentifiers {
  readonly appleAppStoreMonthly: string;
  readonly appleAppStoreAnnual: string;
  readonly googlePlayMonthly: string;
  readonly googlePlayAnnual: string;
  readonly microsoftStoreAddon: string;
  readonly stripeProductLookupKey: string;
  readonly stripeMonthlyLookupKey: string;
  readonly stripeAnnualLookupKey: string;
  readonly stripeDeterministicProductId: string;
  readonly stripeDeterministicMonthlyPriceId: string;
  readonly stripeDeterministicAnnualPriceId: string;
  readonly stripeProductEnvVar: string;
  readonly stripeMonthlyPriceEnvVar: string;
  readonly stripeAnnualPriceEnvVar: string;
}

export interface DeterministicPricingTier {
  readonly id: ExtendedTierId;
  readonly category: PricingCategory;
  readonly categoryLabel: string;
  readonly name: string;
  readonly tagline: string;
  readonly currency: 'USD';
  readonly monthlyPriceUsd: number;
  readonly annualPriceUsd: number;
  readonly monthlyPriceCents: number;
  readonly annualPriceCents: number;
  readonly annualSavingsPercent: number;
  readonly applePriceTier: string;
  readonly targetAudience: string;
  readonly agentsIncluded: number;
  readonly maxMonitoredBrands: number;
  readonly darkWebScansPerMonth: number;
  readonly rbacSeatsIncluded: number;
  readonly mfaMethods: readonly ('passkey_biometric' | 'totp' | 'sms_otp' | 'email_otp' | 'voice_pin' | 'hardware_hsm')[];
  readonly vulkanRenderPreset: '2K-Balanced' | '4K-High' | '8K-Ultra';
  readonly features: readonly string[];
  readonly storeIds: StoreProductIdentifiers;
}

function deriveDeterministicStripeIds(
  tierId: ExtendedTierId,
  monthlyCents: number,
  annualCents: number,
): { productId: string; monthlyPriceId: string; annualPriceId: string } {
  const prodHash = sha3Hex(`cleanimage:stripe:product:v1:${tierId}`).slice(0, 14);
  const moHash = sha3Hex(`cleanimage:stripe:price:v1:${tierId}:monthly:${monthlyCents}`).slice(0, 16);
  const yrHash = sha3Hex(`cleanimage:stripe:price:v1:${tierId}:annual:${annualCents}`).slice(0, 16);
  return {
    productId: `prod_ci_${prodHash}`,
    monthlyPriceId: `price_ci_mo_${moHash}`,
    annualPriceId: `price_ci_yr_${yrHash}`,
  };
}

function buildTier(
  spec: Omit<
    DeterministicPricingTier,
    'currency' | 'monthlyPriceCents' | 'annualPriceCents' | 'annualSavingsPercent' | 'storeIds'
  >,
): DeterministicPricingTier {
  const monthlyPriceCents = Math.round(spec.monthlyPriceUsd * 100);
  const annualPriceCents = Math.round(spec.annualPriceUsd * 100);
  const annualized = spec.monthlyPriceUsd * 12;
  const annualSavingsPercent =
    annualized > 0 ? Math.round(((annualized - spec.annualPriceUsd) / annualized) * 100) : 0;
  const det = deriveDeterministicStripeIds(spec.id, monthlyPriceCents, annualPriceCents);
  const envKey = spec.id.toUpperCase();

  return Object.freeze({
    ...spec,
    currency: 'USD',
    monthlyPriceCents,
    annualPriceCents,
    annualSavingsPercent,
    storeIds: Object.freeze({
      appleAppStoreMonthly: `com.cleanimage.os.sub.${spec.id}.monthly`,
      appleAppStoreAnnual: `com.cleanimage.os.sub.${spec.id}.annual`,
      googlePlayMonthly: `cleanimage_${spec.id}_monthly`,
      googlePlayAnnual: `cleanimage_${spec.id}_annual`,
      microsoftStoreAddon: `9NCI${sha3Hex(spec.id).slice(0, 8).toUpperCase()}`,
      stripeProductLookupKey: `cleanimage_product_${spec.id}`,
      stripeMonthlyLookupKey: `cleanimage_${spec.id}_monthly_usd`,
      stripeAnnualLookupKey: `cleanimage_${spec.id}_annual_usd`,
      stripeDeterministicProductId: det.productId,
      stripeDeterministicMonthlyPriceId: det.monthlyPriceId,
      stripeDeterministicAnnualPriceId: det.annualPriceId,
      stripeProductEnvVar: `STRIPE_PRODUCT_${envKey}`,
      stripeMonthlyPriceEnvVar: `STRIPE_PRICE_${envKey}`,
      stripeAnnualPriceEnvVar: `STRIPE_PRICE_${envKey}_ANNUAL`,
    }),
  });
}

export const DETERMINISTIC_PRICING_CATALOG: readonly DeterministicPricingTier[] = Object.freeze([
  buildTier({
    id: 'free_review',
    category: 'sandbox_evaluation',
    categoryLabel: 'Store Review & Local Evaluation',
    name: 'Reviewer & Sandbox Free',
    tagline: 'Zero-paywall App Store, Play & Microsoft certification sandbox',
    monthlyPriceUsd: 0,
    annualPriceUsd: 0,
    applePriceTier: 'Free (Tier 0)',
    targetAudience: 'App Store Reviewers, Security Auditors & Local Evaluation',
    agentsIncluded: 6,
    maxMonitoredBrands: 1,
    darkWebScansPerMonth: 10,
    rbacSeatsIncluded: 1,
    mfaMethods: ['passkey_biometric', 'email_otp', 'totp'],
    vulkanRenderPreset: '2K-Balanced',
    features: [
      'Full Offline CleanImageOS Interface + NIST FIPS 203/204/205 Diagnostics',
      'Zero-Paywall Store Reviewer Checklist & Apple 5.1.1(v) Account Deletion',
      'Local Guardrails, Native OS WAF Preview & WebGL2/WebGPU 3D Core',
    ],
  }),
  buildTier({
    id: 'starter',
    category: 'individual_local',
    categoryLabel: 'Individuals & Local Businesses',
    name: 'Shield Starter',
    tagline: '24/7 review monitoring, auto-responses & personal cyber defense',
    monthlyPriceUsd: 99,
    annualPriceUsd: 948,
    applePriceTier: 'Apple Tier 60 ($99.99 / $948.99)',
    targetAudience: 'Individuals, Local Restaurants, Solo Professionals & Home Services',
    agentsIncluded: 6,
    maxMonitoredBrands: 3,
    darkWebScansPerMonth: 60,
    rbacSeatsIncluded: 3,
    mfaMethods: ['passkey_biometric', 'totp', 'sms_otp', 'email_otp'],
    vulkanRenderPreset: '4K-High',
    features: [
      '24/7 Google Reviews, Yelp & Social Monitoring + Audit-Signed Auto-Responses',
      'PQC-Secured Vault (AES-256-GCM + X25519/ML-KEM-768) & Core OS WAF',
      'Anti-Scam, Anti-Phishing, Anti-Malware & Personal Dark-Web Breach Alerts',
      'CleanImageOS Mobile PWA, iOS, Android, Windows & macOS Access',
    ],
  }),
  buildTier({
    id: 'executive',
    category: 'professional_medical_smb',
    categoryLabel: 'Medical Practices, Professionals & SMBs',
    name: 'Executive Authority',
    tagline: 'HIPAA-strict reputation restoration, Auto SEO-ASO & Dark-Web removal',
    monthlyPriceUsd: 299,
    annualPriceUsd: 2868,
    applePriceTier: 'Apple Tier 74 ($299.99 / $2,868.99)',
    targetAudience: 'Medical Practices (HIPAA-aware), Multi-Location Businesses & B2B Leaders',
    agentsIncluded: 12,
    maxMonitoredBrands: 15,
    darkWebScansPerMonth: 500,
    rbacSeatsIncluded: 15,
    mfaMethods: ['passkey_biometric', 'totp', 'sms_otp', 'email_otp', 'voice_pin'],
    vulkanRenderPreset: '4K-High',
    features: [
      'Multi-Platform Review, Press & Forum Defense + Defamation Botnet Shield',
      'Automated Reputation Restoration, Auto SEO-ASO & Auto-Marketing Campaigns',
      'Dark-Web Monitoring, Automated Broker Removal & Identity Protection',
      'HIPAA / FTC / GDPR Compliance Audit Trail + ML-DSA Signed Proofs',
    ],
  }),
  buildTier({
    id: 'enterprise',
    category: 'enterprise_b2b',
    categoryLabel: 'Corporations & B2B Enterprises',
    name: 'Enterprise Fortress',
    tagline: 'Full 20-Agent Swarm, Liquid Compute Mesh, EvoCrypt OTA & Multi-Tenant RBAC',
    monthlyPriceUsd: 899,
    annualPriceUsd: 8628,
    applePriceTier: 'Enterprise Direct / Stripe B2B ($899 / $8,628)',
    targetAudience: 'Corporations, B2B Enterprises, Healthcare Networks & Legal Firms',
    agentsIncluded: 20,
    maxMonitoredBrands: 100,
    darkWebScansPerMonth: 5000,
    rbacSeatsIncluded: 100,
    mfaMethods: ['passkey_biometric', 'totp', 'sms_otp', 'email_otp', 'voice_pin', 'hardware_hsm'],
    vulkanRenderPreset: '8K-Ultra',
    features: [
      'Full 20-Agent Autonomous Swarm + Self-Learning Auto-Remediation',
      'Liquid Compute P2P Mesh + EvoCrypt Signed OTA + Zero-Dev Enterprise Deploy',
      'Full NIST FIPS 203/204/205 PQC Suite + Native Rust SSUOE v4.0 Attestation',
      'DynamicResourceOptimizer, Core OS WAF, SIEM Export & Multi-Tenant AI-Quantum RBAC',
    ],
  }),
  buildTier({
    id: 'vip',
    category: 'vip_public_figures',
    categoryLabel: 'Celebrities, Sports & High-Profile Figures',
    name: 'VIP Sovereign Shield',
    tagline: '24/7 anti-slander war-room, deepfake provenance & executive identity shield',
    monthlyPriceUsd: 2499,
    annualPriceUsd: 23988,
    applePriceTier: 'Concierge Direct / Stripe VIP ($2,499 / $23,988)',
    targetAudience: 'Sports Personalities, Celebrities, Executives & Famous Public Figures',
    agentsIncluded: 20,
    maxMonitoredBrands: 250,
    darkWebScansPerMonth: 25000,
    rbacSeatsIncluded: 250,
    mfaMethods: ['passkey_biometric', 'totp', 'sms_otp', 'email_otp', 'voice_pin', 'hardware_hsm'],
    vulkanRenderPreset: '8K-Ultra',
    features: [
      'Dedicated 20-Agent Rapid Crisis De-Escalation & Anti-Slander War-Room',
      'Real-Time Impersonation, Doxxing, Dark-Web Takedown & Deepfake Provenance Seal',
      'Hardware Enclave / HSM Key Lifecycle & Zero-Knowledge Audit Proofs',
      '8K Vulkan/WebGPU Sovereign Command Dashboard + Executive Auto-Marketing',
    ],
  }),
  buildTier({
    id: 'sovereign_gov',
    category: 'sovereign_government',
    categoryLabel: 'Government & National Infrastructure',
    name: 'Sovereign Defense Cluster',
    tagline: 'Air-gapped SSUOE v4.0 HSM cluster, FIPS 204 ML-DSA-87 & custom SLAs',
    monthlyPriceUsd: 7500,
    annualPriceUsd: 72000,
    applePriceTier: 'Gov / Enterprise Master Contract ($7,500 / $72,000)',
    targetAudience: 'Government Officials, Defense Agencies & Sovereign Financial Networks',
    agentsIncluded: 20,
    maxMonitoredBrands: 1000,
    darkWebScansPerMonth: 100000,
    rbacSeatsIncluded: 2000,
    mfaMethods: ['passkey_biometric', 'totp', 'sms_otp', 'email_otp', 'voice_pin', 'hardware_hsm'],
    vulkanRenderPreset: '8K-Ultra',
    features: [
      'Air-Gapped Rust #![no_std] SSUOE v4.0 Cold-Root 3-of-5 Shamir Ceremony',
      'ML-KEM-1024 + ML-DSA-87 + SLH-DSA + Classic McEliece Crypto-Agility',
      'Dedicated Liquid Compute P2P Enclave Mesh + Hardware PKCS#11 HSM & TEE Routing',
      '20-Artifact Assurance Index, CycloneDX 1.5 SBOM & Sovereign WORM Compliance Ledger',
    ],
  }),
]);

export function getCatalogChecksum(): string {
  return sha3Hex(JSON.stringify(DETERMINISTIC_PRICING_CATALOG));
}

export function getTierById(id: string): DeterministicPricingTier {
  return (
    DETERMINISTIC_PRICING_CATALOG.find((t) => t.id === id) ??
    DETERMINISTIC_PRICING_CATALOG.find((t) => t.id === 'starter')!
  );
}

/**
 * Resolves active Stripe Product/Price IDs by prioritizing environment variables
 * (auto-populated by `provision-stripe-catalog.mjs`) and falling back to
 * deterministic SHA3-derived sandbox IDs with zero external dependencies.
 */
export function resolveAutofilledStripeIds(
  env: Record<string, string | undefined> = process.env,
): readonly {
  readonly tierId: ExtendedTierId;
  readonly category: PricingCategory;
  readonly name: string;
  readonly monthlyPriceUsd: number;
  readonly annualPriceUsd: number;
  readonly productId: string;
  readonly monthlyPriceId: string;
  readonly annualPriceId: string;
  readonly source: 'env-live-autofill' | 'deterministic-sandbox-autofill';
  readonly appleAppStoreMonthly: string;
  readonly googlePlayMonthly: string;
  readonly microsoftStoreAddon: string;
}[] {
  return DETERMINISTIC_PRICING_CATALOG.map((tier) => {
    const liveProd = env[tier.storeIds.stripeProductEnvVar];
    const liveMo = env[tier.storeIds.stripeMonthlyPriceEnvVar];
    const liveYr = env[tier.storeIds.stripeAnnualPriceEnvVar];
    const hasLive = Boolean(liveProd || liveMo || liveYr);
    return {
      tierId: tier.id,
      category: tier.category,
      name: tier.name,
      monthlyPriceUsd: tier.monthlyPriceUsd,
      annualPriceUsd: tier.annualPriceUsd,
      productId: liveProd || tier.storeIds.stripeDeterministicProductId,
      monthlyPriceId: liveMo || tier.storeIds.stripeDeterministicMonthlyPriceId,
      annualPriceId: liveYr || tier.storeIds.stripeDeterministicAnnualPriceId,
      source: hasLive ? 'env-live-autofill' : 'deterministic-sandbox-autofill',
      appleAppStoreMonthly: tier.storeIds.appleAppStoreMonthly,
      googlePlayMonthly: tier.storeIds.googlePlayMonthly,
      microsoftStoreAddon: tier.storeIds.microsoftStoreAddon,
    };
  });
}
