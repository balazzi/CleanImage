#!/usr/bin/env node
/**
 * Sync feature flags from config/feature-flags.yml to Supabase PostgREST (or validate declarative schema offline).
 */
import { readFileSync } from 'node:fs';
import { parseYamlOrJson } from './lib/zero-dep-governance.mjs';

const parsed = parseYamlOrJson(readFileSync('config/feature-flags.yml', 'utf8'));
const desired = Array.isArray(parsed.flags) ? parsed.flags : [];

for (const flag of desired) {
  if (!flag.key || typeof flag.enabled !== 'boolean') {
    console.error(`❌ Invalid flag definition in config/feature-flags.yml: ${JSON.stringify(flag)}`);
    process.exit(1);
  }
}

const supaUrl = process.env.SUPABASE_URL;
const supaKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
let changed = 0;

if (supaUrl && supaKey) {
  const headers = {
    'content-type': 'application/json',
    apikey: supaKey,
    Authorization: `Bearer ${supaKey}`,
  };
  const curRes = await fetch(`${supaUrl.replace(/\/$/, '')}/rest/v1/feature_flags?select=*`, { headers });
  const current = curRes.ok ? await curRes.json() : [];
  const currentMap = new Map(current.map((f) => [f.key, f]));

  for (const flag of desired) {
    const existing = currentMap.get(flag.key);
    if (!existing) {
      await fetch(`${supaUrl.replace(/\/$/, '')}/rest/v1/feature_flags`, {
        method: 'POST',
        headers,
        body: JSON.stringify(flag),
      });
      console.log(`+ ${flag.key}`);
      changed++;
    } else if (
      existing.enabled !== flag.enabled ||
      existing.rollout !== flag.rollout ||
      JSON.stringify(existing.rules) !== JSON.stringify(flag.rules)
    ) {
      await fetch(`${supaUrl.replace(/\/$/, '')}/rest/v1/feature_flags?key=eq.${encodeURIComponent(flag.key)}`, {
        method: 'PATCH',
        headers,
        body: JSON.stringify(flag),
      });
      console.log(`~ ${flag.key}`);
      changed++;
    }
  }
} else {
  console.log(`[dry-run] Validated ${desired.length} declarative feature flags in config/feature-flags.yml`);
}

console.log(`✅ ${changed} flag(s) synced (${desired.length} total verified)`);
