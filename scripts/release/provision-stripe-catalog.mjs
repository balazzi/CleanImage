#!/usr/bin/env node
/**
 * CleanImage Zero-Dependency Stripe Products & Prices Auto-Create / Autofill CLI
 *
 * Modes:
 *   --dry-run   Verifies all 6 deterministic pricing tiers, computes deterministic
 *               SHA3-256 Stripe Product/Price IDs + Apple/Google/Microsoft Store SKUs,
 *               and writes dist/stripe-catalog-manifest.json (zero secrets required).
 *   --apply     Idempotently creates/reuses Stripe Products & Monthly/Annual Prices via
 *               Stripe REST API (lookup_keys) using STRIPE_SECRET_KEY and writes autofilled
 *               non-secret IDs to dist/stripe-catalog-manifest.json.
 */
import fs from 'node:fs';
import path from 'node:path';
import { stripeService } from '../../services/stripe.service.ts';

const applyMode = process.argv.includes('--apply');

try {
  const result = await stripeService.autoProvisionCatalog({ applyLive: applyMode });
  const distDir = path.resolve(process.cwd(), 'dist');
  fs.mkdirSync(distDir, { recursive: true });
  const outPath = path.join(distDir, 'stripe-catalog-manifest.json');
  fs.writeFileSync(outPath, JSON.stringify(result, null, 2));
  console.log(
    `[STRIPE-CATALOG][PASS] mode=${result.mode} tiers=${result.items.length} checksum=${result.catalogChecksumSha3.slice(0, 16)} -> dist/stripe-catalog-manifest.json`,
  );
  process.exit(0);
} catch (err) {
  console.error('[STRIPE-CATALOG][FAIL]', err instanceof Error ? err.message : String(err));
  process.exit(1);
}
