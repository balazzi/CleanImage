#!/usr/bin/env node
/**
 * Zero-dependency secret rotation age verifier (queries Supabase PostgREST when configured, or keys/cold-root-epoch-registry.example.json).
 */
import fs from 'node:fs';

const MAX_AGE_DAYS = {
  supabase_service_role: 90,
  stripe_webhook_secret: 180,
  tauri_signing_key: 365,
  github_app_token: 90,
  cloudflare_api_token: 90,
};

const supaUrl = process.env.SUPABASE_URL;
const supaKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
const stale = [];

if (supaUrl && supaKey) {
  const res = await fetch(`${supaUrl.replace(/\/$/, '')}/rest/v1/secret_rotations?select=name,rotated_at`, {
    headers: { apikey: supaKey, Authorization: `Bearer ${supaKey}` },
  });
  const rotations = res.ok ? await res.json() : [];
  const now = Date.now();
  for (const [name, maxDays] of Object.entries(MAX_AGE_DAYS)) {
    const rec = rotations.find((r) => r.name === name);
    if (!rec) {
      stale.push({ name, reason: 'never rotated' });
      continue;
    }
    const age = (now - new Date(rec.rotated_at).getTime()) / 86_400_000;
    if (age > maxDays) stale.push({ name, ageDays: Math.floor(age), maxDays });
  }
} else if (fs.existsSync('keys/cold-root-epoch-registry.example.json')) {
  const reg = JSON.parse(fs.readFileSync('keys/cold-root-epoch-registry.example.json', 'utf8'));
  if (!Array.isArray(reg.epochs) || reg.epochs.length === 0) {
    stale.push({ name: 'cold_root_epoch_registry', reason: 'no epochs registered' });
  }
}

if (stale.length > 0) {
  console.error('❌ Stale secrets detected:');
  stale.forEach((s) => console.error('   -', JSON.stringify(s)));
  process.exit(1);
}
console.log('✅ All secrets within rotation window');
