/**
 * CleanImage Zero-Trust Configuration
 * Loads strictly from environment with fail-closed security defaults and zero hardcoded secrets.
 */
import type { AuditLevel, ComplianceFramework, QuantumAlgorithmFamily, SubscriptionTier } from './types.ts';

export interface ZeroTrustConfig {
  readonly appName: string;
  readonly osName: string;
  readonly version: string;
  readonly environment: 'development' | 'staging' | 'production' | 'test';
  readonly host: string;
  readonly port: number;
  readonly zeroTrustStrict: boolean;
  readonly enforcePqc: boolean;
  readonly defaultKem: QuantumAlgorithmFamily;
  readonly defaultSignature: QuantumAlgorithmFamily;
  readonly defaultHybridKem: QuantumAlgorithmFamily;
  readonly auditLevel: AuditLevel;
  readonly complianceScopes: readonly ComplianceFramework[];
  readonly maxPromptLength: number;
  readonly rateLimitPerMinute: number;
  readonly keyRotationIntervalHours: number;
  readonly requireAuditSignoff: boolean;
  readonly stripeConfigured: boolean;
  readonly supabaseConfigured: boolean;
}

export const CLEANIMAGE_PRICING_TIERS: readonly SubscriptionTier[] = Object.freeze([
  {
    id: 'starter',
    name: 'Shield Starter',
    monthlyPriceUsd: 99,
    annualPriceUsd: 948,
    targetAudience: 'Individuals, Local Restaurants, Solo Professionals & Home Services',
    agentsIncluded: 6,
    features: [
      '24/7 Google Reviews, Yelp & Social Monitoring',
      'AI Auto-Response Drafting with Guardrail & Audit Agent Checks',
      'PQC-Secured Vault (AES-256-GCM + X25519/ML-KEM-768)',
      'CleanImageOS Mobile PWA + Desktop Access',
    ],
    stripePriceEnvVar: 'STRIPE_PRICE_STARTER',
  },
  {
    id: 'executive',
    name: 'Executive Authority',
    monthlyPriceUsd: 299,
    annualPriceUsd: 2868,
    targetAudience: 'Medical Practices (HIPAA-aware), Multi-Location Businesses & B2B Leaders',
    agentsIncluded: 12,
    features: [
      'Multi-Platform Review, Press & Forum Defense',
      'Automated Reputation Restoration & SEO Suppression Campaigns',
      'Defamation & Botnet Review-Bomb Detection Engine',
      'HIPAA / FTC / GDPR Compliance Audit Trail + Signed Proofs',
    ],
    stripePriceEnvVar: 'STRIPE_PRICE_EXECUTIVE',
  },
  {
    id: 'enterprise',
    name: 'Enterprise Fortress',
    monthlyPriceUsd: 899,
    annualPriceUsd: 8628,
    targetAudience: 'Corporations, B2B Enterprises, Healthcare Networks & Legal Firms',
    agentsIncluded: 20,
    features: [
      'Full 20-Agent Autonomous Swarm + Self-Healing Remediation',
      'Full NIST FIPS 203/204/205 PQC Suite + Hybrid TLS 1.3 Policy',
      'Multi-Provider AI Routing with Zero-Trust Attestation',
      'SIEM Telemetry Export, Custom Playbooks & Multi-Tenant RBAC',
    ],
    stripePriceEnvVar: 'STRIPE_PRICE_ENTERPRISE',
  },
  {
    id: 'vip',
    name: 'VIP Sovereign Shield',
    monthlyPriceUsd: 2499,
    annualPriceUsd: 23988,
    targetAudience: 'Sports Personalities, Celebrities, Government Officials & High-Profile Figures',
    agentsIncluded: 20,
    features: [
      'Dedicated 20-Agent Rapid Crisis De-Escalation & Anti-Slander Swarm',
      'Real-Time Impersonation, Doxxing & Deepfake Media Integrity Shield',
      'Hardware Enclave / HSM Key Lifecycle & Zero-Knowledge Audit Proofs',
      '24/7 Priority War-Room Console in CleanImageOS',
    ],
    stripePriceEnvVar: 'STRIPE_PRICE_VIP',
  },
]);

function parseBool(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined) return fallback;
  return value.toLowerCase() === 'true' || value === '1';
}

function parseAuditLevel(value: string | undefined): AuditLevel {
  if (value === 'standard' || value === 'elevated' || value === 'strict' || value === 'forensic') {
    return value;
  }
  return 'strict';
}

export function loadZeroTrustConfig(env: Record<string, string | undefined> = process.env): ZeroTrustConfig {
  const rawEnv = env.CLEANIMAGE_ENV ?? env.NODE_ENV ?? 'development';
  const environment: ZeroTrustConfig['environment'] =
    rawEnv === 'production' || rawEnv === 'staging' || rawEnv === 'test' ? rawEnv : 'development';

  const explicitBindHosts = new Set(['0.0.0.0', '127.0.0.1', '::', '::1', 'localhost']);
  const resolvedHost =
    env.CLEANIMAGE_HOST ||
    (env.HOST && explicitBindHosts.has(env.HOST.trim()) ? env.HOST.trim() : '') ||
    '127.0.0.1';
  const rawPort = Number(env.CLEANIMAGE_PORT || env.PORT || 8787);
  const resolvedPort = Number.isInteger(rawPort) && rawPort >= 0 && rawPort <= 65_535 ? rawPort : 8787;

  return Object.freeze({
    appName: env.CLEANIMAGE_BRAND || 'CleanImage',
    osName: env.CLEANIMAGE_OS_NAME || 'CleanImageOS',
    version: '3.0.0',
    environment,
    host: resolvedHost,
    port: resolvedPort,
    zeroTrustStrict: parseBool(env.CLEANIMAGE_ZERO_TRUST_STRICT, true),
    enforcePqc: parseBool(env.CLEANIMAGE_ENFORCE_PQC, true),
    defaultKem: 'ML-KEM-768',
    defaultSignature: 'ML-DSA-65',
    defaultHybridKem: 'X25519-ML-KEM-768',
    auditLevel: parseAuditLevel(env.CLEANIMAGE_AUDIT_LEVEL),
    complianceScopes: Object.freeze([
      'NIST-FIPS-203',
      'NIST-FIPS-204',
      'NIST-FIPS-205',
      'NIST-SP-800-53',
      'NIST-SP-800-207',
      'GDPR',
      'CCPA',
      'HIPAA',
      'SOC2',
      'FTC-REVIEWS',
    ]),
    maxPromptLength: 32_768,
    rateLimitPerMinute: 120,
    keyRotationIntervalHours: 24,
    requireAuditSignoff: true,
    stripeConfigured: Boolean(env.STRIPE_SECRET_KEY),
    supabaseConfigured: Boolean(env.SUPABASE_URL && (env.SUPABASE_ANON_KEY || env.SUPABASE_SERVICE_ROLE_KEY)),
  });
}

export const defaultConfig: ZeroTrustConfig = loadZeroTrustConfig();
