#!/usr/bin/env node
/**
 * CleanImage Runtime Feature-Flag Override Controller
 * Persists runtime kill-switch/flag state locally in control-plane/state/flag-overrides.json
 * and synchronizes to Supabase PostgREST when SUPABASE_URL & SUPABASE_SERVICE_ROLE_KEY are set.
 */
import fs from 'node:fs';

export async function toggleRuntimeFlag(flagKey, enabled, reason = 'control-plane-policy') {
  const overridePath = 'control-plane/state/flag-overrides.json';
  fs.mkdirSync('control-plane/state', { recursive: true });
  const overrides = fs.existsSync(overridePath) ? JSON.parse(fs.readFileSync(overridePath, 'utf8')) : {};
  const nowIso = new Date().toISOString();

  overrides[flagKey] = {
    key: flagKey,
    enabled: Boolean(enabled),
    rollout: enabled ? 100 : 0,
    reason,
    updated_at: nowIso,
  };
  fs.writeFileSync(overridePath, `${JSON.stringify(overrides, null, 2)}\n`);

  let remoteSynced = false;
  if (process.env.SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY) {
    const res = await fetch(`${process.env.SUPABASE_URL.replace(/\/$/, '')}/rest/v1/feature_flags`, {
      method: 'POST',
      headers: {
        apikey: process.env.SUPABASE_SERVICE_ROLE_KEY,
        Authorization: `Bearer ${process.env.SUPABASE_SERVICE_ROLE_KEY}`,
        'Content-Type': 'application/json',
        Prefer: 'resolution=merge-duplicates',
      },
      body: JSON.stringify({
        key: flagKey,
        enabled: Boolean(enabled),
        rollout: enabled ? 100 : 0,
        description: `Runtime override: ${reason}`,
        updated_at: nowIso,
      }),
    });
    remoteSynced = res.ok;
  }

  return { key: flagKey, enabled: Boolean(enabled), remoteSynced, updated_at: nowIso };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const key = process.argv[2];
  const state = process.argv[3] !== 'false' && process.argv[3] !== '0';
  if (!key) {
    console.error('Usage: node control-plane/actions/toggle-flag.mjs <flagKey> <true|false> [reason]');
    process.exit(2);
  }
  const res = await toggleRuntimeFlag(key, state, process.argv[4] ?? 'manual-cli');
  console.log(JSON.stringify(res));
}
