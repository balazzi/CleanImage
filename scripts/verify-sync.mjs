#!/usr/bin/env node
import { readFileSync, existsSync, readdirSync } from 'node:fs';

const errors = [];

// 1. Supabase types synchronization against migrations
if (!existsSync('src/types/supabase.ts')) {
  errors.push('Missing src/types/supabase.ts');
} else {
  const supaTypes = readFileSync('src/types/supabase.ts', 'utf8');
  for (const expectedInterface of [
    'SupabaseOrderRow',
    'SupabaseDsrRequestRow',
    'SupabaseFeatureFlagRow',
    'SupabaseBugBountyReportRow',
  ]) {
    if (!supaTypes.includes(expectedInterface)) {
      errors.push(`Supabase types stale — missing ${expectedInterface}`);
    }
  }
  const migFiles = readdirSync('supabase/migrations').filter((f) => f.endsWith('.up.sql'));
  if (migFiles.length < 6) {
    errors.push(`Expected >= 6 reversible .up.sql migrations, found ${migFiles.length}`);
  }
}

// 2. Pricing parity between config/pricing.json and config/stripe-products.json
if (!existsSync('config/pricing.json') || !existsSync('config/stripe-products.json')) {
  errors.push('Missing config/pricing.json or config/stripe-products.json');
} else {
  const pricing = JSON.parse(readFileSync('config/pricing.json', 'utf8'));
  const stripe = JSON.parse(readFileSync('config/stripe-products.json', 'utf8'));
  for (const t of pricing.tiers ?? []) {
    const s = (stripe.products ?? []).find((p) => p.id === t.id);
    if (!s) errors.push(`Stripe product missing: ${t.id}`);
    else if (s.amount_cents !== t.amount_cents) {
      errors.push(`Price drift ${t.id}: local=${t.amount_cents} stripe=${s.amount_cents}`);
    }
  }
}

// 3. Environment API base URLs uniqueness (checks .env.{dev,staging,prod} or config/environments.json)
const baseUrls = {};
const envConfig = existsSync('config/environments.json')
  ? JSON.parse(readFileSync('config/environments.json', 'utf8'))
  : {};
for (const envName of ['dev', 'staging', 'prod']) {
  const dotEnvFile = `.env.${envName}`;
  if (existsSync(dotEnvFile)) {
    const m = readFileSync(dotEnvFile, 'utf8').match(/VITE_API_BASE_URL=(.+)/);
    if (m) baseUrls[envName] = m[1].trim();
  } else if (envConfig[envName]?.VITE_API_BASE_URL) {
    baseUrls[envName] = String(envConfig[envName].VITE_API_BASE_URL).trim();
  } else {
    errors.push(`Missing base URL config for ${envName}`);
  }
}
if (new Set(Object.values(baseUrls)).size !== Object.keys(baseUrls).length) {
  errors.push(`API base URLs not unique across environments: ${JSON.stringify(baseUrls)}`);
}

// 4. Version parity between package.json and src-tauri/tauri.conf.json
const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
if (existsSync('src-tauri/tauri.conf.json')) {
  const tauri = JSON.parse(readFileSync('src-tauri/tauri.conf.json', 'utf8'));
  if (pkg.version !== tauri.version) {
    errors.push(`Version mismatch: pkg=${pkg.version} tauri=${tauri.version}`);
  }
}

// 5. Module dependency DAG cycle detection
if (existsSync('config/modules.json')) {
  const modules = JSON.parse(readFileSync('config/modules.json', 'utf8'));
  const visiting = new Set();
  const visited = new Set();
  const visit = (n) => {
    if (visiting.has(n)) {
      errors.push(`Circular dependency detected at module: ${n}`);
      return;
    }
    if (visited.has(n)) return;
    visiting.add(n);
    for (const dep of modules[n]?.dependsOn ?? []) {
      if (!modules[dep]) errors.push(`Unknown dependency "${dep}" for "${n}"`);
      else visit(dep);
    }
    visiting.delete(n);
    visited.add(n);
  };
  Object.keys(modules).forEach(visit);
}

if (errors.length > 0) {
  console.error('❌ Sync verification FAILED:');
  errors.forEach((e) => console.error('   -', e));
  process.exit(1);
}
console.log('✅ Sync verification PASSED');
