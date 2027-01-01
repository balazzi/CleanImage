#!/usr/bin/env node
/**
 * CleanImage Tier-4 Emergency Account Lockout & Session Revocation
 * Revokes active sessions via Supabase RPC `revoke_all_sessions`, enables `maintenance_banner`,
 * and records a dual-hash ledger entry. Runs safely in dry-run verification mode when offline.
 */
import fs from 'node:fs';
import { appendHashChainedLedger } from './lib/zero-dep-governance.mjs';

const reason = (process.env.LOCKOUT_REASON ?? process.argv.slice(2).join(' ')) || 'tier4-emergency-account-lockout';
const supaUrl = process.env.SUPABASE_URL;
const supaKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
const nowIso = new Date().toISOString();

let mode = 'dry-run-verified';
let revokedCount = 0;

if (supaUrl && supaKey && process.env.CLEANIMAGE_LIVE_LOCKOUT === '1') {
  mode = 'live-supabase-rpc';
  const base = supaUrl.replace(/\/$/, '');
  const headers = {
    apikey: supaKey,
    Authorization: `Bearer ${supaKey}`,
    'Content-Type': 'application/json',
    Prefer: 'resolution=merge-duplicates',
  };

  const rpcRes = await fetch(`${base}/rest/v1/rpc/revoke_all_sessions`, {
    method: 'POST',
    headers,
    body: JSON.stringify({}),
  });
  if (!rpcRes.ok) {
    console.error(`❌ revoke_all_sessions RPC failed: HTTP ${rpcRes.status}`);
    process.exit(1);
  }
  revokedCount = Number(await rpcRes.json().catch(() => 0)) || 0;

  await fetch(`${base}/rest/v1/feature_flags`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      key: 'maintenance_banner',
      enabled: true,
      rollout: 100,
      description: `Emergency lockout active: ${reason}`,
      updated_at: nowIso,
    }),
  });

  await fetch(`${base}/rest/v1/audit_logs`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      action: 'tier4_account_lockout',
      target_type: 'auth.sessions',
      metadata: { reason, revoked_sessions: revokedCount, ts: nowIso },
    }),
  });
} else {
  // Verify revoke_all_sessions migration exists locally
  const migPath = 'supabase/migrations/20261231000500_revoke_all_sessions.up.sql';
  if (!fs.existsSync(migPath)) {
    console.error(`❌ Missing required migration: ${migPath}`);
    process.exit(1);
  }
}

const receipt = appendHashChainedLedger('control-plane/state/ledger.jsonl', {
  event: 'account_lockout',
  tier: 4,
  mode,
  reason,
  revoked_sessions: revokedCount,
  ts: nowIso,
});

console.log(JSON.stringify({ ok: true, mode, revoked_sessions: revokedCount, ledger_hash: receipt.hash }));
