#!/usr/bin/env node
/**
 * CleanImage v1.0/v1.1 — Zero-Leak Live Deployment Secrets Readiness Auditor
 * Checks whether Cloudflare, Supabase, Stripe, Apple & Google Play secrets are
 * configured in the environment WITHOUT ever printing or logging any secret values.
 */
const GROUPS = [
  { name: 'Cloudflare Pages & Worker', vars: ['CLOUDFLARE_API_TOKEN', 'CLOUDFLARE_ACCOUNT_ID'] },
  { name: 'Supabase PostgreSQL & RLS', vars: ['SUPABASE_ACCESS_TOKEN', 'SUPABASE_PROJECT_REF'] },
  { name: 'Stripe Catalog & Webhooks', vars: ['STRIPE_SECRET_KEY', 'CLEANIMAGE_PUBLIC_ORIGIN'] },
  { name: 'Apple App Store Connect', vars: ['APPLE_API_KEY_ID', 'APPLE_API_ISSUER_ID'] },
  { name: 'Google Play Console', vars: ['GOOGLE_PLAY_SERVICE_ACCOUNT_JSON'] },
];

const report = GROUPS.map((g) => {
  const present = g.vars.filter((v) => Boolean(process.env[v] && process.env[v].trim().length > 0));
  const missing = g.vars.filter((v) => !present.includes(v));
  return {
    provider: g.name,
    readyForLiveDeploy: missing.length === 0,
    configuredCount: present.length,
    requiredCount: g.vars.length,
    missingVarNames: missing,
  };
});

console.log(JSON.stringify({ schema: 'cleanimage.live-secrets-audit/1.0', checkedAt: new Date().toISOString(), providers: report }, null, 2));
