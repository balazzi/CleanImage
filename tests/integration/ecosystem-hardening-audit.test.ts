import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadZeroTrustConfig } from '../../core/config.ts';
import { VaultAdapter } from '../../cryptographic/keyManagement/vault.adapter.ts';
import { EncryptedMemoryService } from '../../services/memory.service.ts';
import { MetricsRegistry } from '../../utils/metrics.ts';
import { sha3Hex } from '../../cryptographic/hashing/sha3.ts';
import { randomUUID } from '../../utils/secureRandom.ts';
import { startCleanImageServer } from '../../server.ts';
import edgeWorker, { type Env as EdgeEnv } from '../../edge/ssuoe-telemetry-sink/src/index.ts';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

async function computeHmacHex(material: string, payload: string): Promise<string> {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(material),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', cryptoKey, new TextEncoder().encode(payload));
  return Buffer.from(sig).toString('hex');
}

export async function runEcosystemHardeningAuditTest(): Promise<void> {
  // 1. Dockerfile.sovereign, evocrypt/Dockerfile & .gitleaks.toml structural invariants
  const sovereignDocker = fs.readFileSync(path.join(ROOT_DIR, 'Dockerfile.sovereign'), 'utf8');
  assert.ok(sovereignDocker.includes('"index.ts"'), 'Dockerfile.sovereign CMD must invoke index.ts');
  assert.ok(!sovereignDocker.includes('"server.ts"'), 'Dockerfile.sovereign must not invoke library-only server.ts');
  assert.ok(sovereignDocker.includes('CLEANIMAGE_HOST=0.0.0.0'), 'Dockerfile.sovereign must bind 0.0.0.0');
  assert.ok(sovereignDocker.includes('libssuoe_ffi_sdk.so'), 'Dockerfile.sovereign must copy libssuoe_ffi_sdk.so');

  const evocryptDocker = fs.readFileSync(path.join(ROOT_DIR, 'evocrypt', 'Dockerfile'), 'utf8');
  assert.ok(!evocryptDocker.includes('evocrypt_fanotify_sensor.c'), 'evocrypt/Dockerfile must not copy absent C file');
  assert.ok(!evocryptDocker.includes('COPY frontend/'), 'evocrypt/Dockerfile must not copy absent frontend dir');
  assert.ok(fs.existsSync(path.join(ROOT_DIR, 'evocrypt', 'rust_nostd_core', 'Cargo.toml')));
  assert.ok(fs.existsSync(path.join(ROOT_DIR, 'evocrypt', 'evocrypt_hw_attest', 'Cargo.toml')));
  assert.ok(fs.existsSync(path.join(ROOT_DIR, '.gitleaks.toml')), '.gitleaks.toml policy must exist');

  // 2. loadZeroTrustConfig container env vs shell hostname safety
  const cfgContainer = loadZeroTrustConfig({ HOST: '0.0.0.0', PORT: '9091', NODE_ENV: 'production' });
  assert.equal(cfgContainer.host, '0.0.0.0');
  assert.equal(cfgContainer.port, 9091);

  const cfgShellHostname = loadZeroTrustConfig({ HOST: 'developer-laptop.local', PORT: 'not-a-port' });
  assert.equal(cfgShellHostname.host, '127.0.0.1');
  assert.equal(cfgShellHostname.port, 8787);

  // 3. VaultAdapter path-traversal rejection & EncryptedMemoryService / MetricsRegistry hardening
  const localVault = new VaultAdapter(undefined, undefined);
  await assert.rejects(() => localVault.putSecret('../sys/policy/root', { mode: 'bad' }), /Invalid Vault secret path/);
  await assert.rejects(() => localVault.getSecret('secret\r\n/injected'), /Invalid Vault secret path/);
  const stored = await localVault.putSecret('tenants/acme/config', { region: 'us-west' });
  assert.equal(stored.stored, true);
  assert.deepEqual(await localVault.getSecret('tenants/acme/config'), { region: 'us-west' });

  const mem = new EncryptedMemoryService();
  mem.set('tenant-1', 'profile', { score: 98 });
  assert.deepEqual(mem.get('tenant-1', 'profile'), { score: 98 });
  assert.equal(mem.delete('tenant-1', 'profile'), true);
  assert.equal(mem.get('tenant-1', 'profile'), null);

  const metrics = new MetricsRegistry();
  metrics.inc('requests_total\n# INJECTED 1', 2);
  const prom = metrics.toPrometheusText();
  assert.ok(!prom.includes('# INJECTED'), 'MetricsRegistry must strip newline injection from metric names');

  // 4. Live HTTP Gateway Referer-only CSRF enforcement
  const { server, port } = await startCleanImageServer(0, '127.0.0.1');
  try {
    const crossRefererRes = await fetch(`http://127.0.0.1:${port}/api/security/inspect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Referer: 'https://attacker.example/csrf-page.html',
      },
      body: JSON.stringify({ text: 'hello' }),
    });
    assert.equal(crossRefererRes.status, 403, 'Cross-origin Referer POST without Origin header must be blocked');

    const sameRefererRes = await fetch(`http://127.0.0.1:${port}/api/security/inspect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Referer: `http://127.0.0.1:${port}/bedrock.html`,
      },
      body: JSON.stringify({ text: 'Thank you for your feedback!' }),
    });
    assert.equal(sameRefererRes.status, 200, 'Same-origin Referer POST must succeed');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  // 5. Cloudflare Edge Worker CORS isolation, undefined-slug defense, null-JSON safety & commitment pinning
  const runtimeHmac = randomUUID();
  const pinnedCommitment = sha3Hex(`commitment-${runtimeHmac}`);
  const wrongCommitment = sha3Hex(`wrong-${runtimeHmac}`);
  const mockEnv: EdgeEnv = {
    COMPLIANCE_WORM: {
      put: async () => undefined,
      list: async () => ({ objects: [] }),
    } as unknown as EdgeEnv['COMPLIANCE_WORM'],
    SUPABASE_URL: 'https://example.supabase.co',
    SUPABASE_SERVICE_ROLE_KEY: runtimeHmac,
    SSUOE_INGEST_HMAC_SECRET: runtimeHmac,
    SSUOE_OWNER_API_TOKEN: runtimeHmac,
    SSUOE_ALLOWED_ORIGINS: 'https://console.cleanimage.app',
    OWNER_PQC_PUBLIC_COMMITMENT: pinnedCommitment,
  };

  // 5a. Unmatched Origin must receive Access-Control-Allow-Origin: null and Vary: Origin
  const untrustedHealth = await edgeWorker.fetch(
    new Request('https://edge.cleanimage.app/api/v1/health', {
      method: 'GET',
      headers: { Origin: 'https://evil.example' },
    }),
    mockEnv,
  );
  assert.equal(untrustedHealth.status, 200);
  assert.equal(untrustedHealth.headers.get('Access-Control-Allow-Origin'), 'null');
  assert.equal(untrustedHealth.headers.get('Vary'), 'Origin');

  const trustedHealth = await edgeWorker.fetch(
    new Request('https://edge.cleanimage.app/api/v1/health', {
      method: 'GET',
      headers: { Origin: 'https://console.cleanimage.app' },
    }),
    mockEnv,
  );
  assert.equal(trustedHealth.headers.get('Access-Control-Allow-Origin'), 'https://console.cleanimage.app');

  // 5b. Missing SSUOE_INGEST_HMAC_SECRET fails closed with 503 instead of WebCrypto 500
  const ts = String(Math.floor(Date.now() / 1000));
  const emptyHmacRes = await edgeWorker.fetch(
    new Request('https://edge.cleanimage.app/api/v1/telemetry/ingest', {
      method: 'POST',
      headers: { 'X-SSUOE-Timestamp': ts, 'X-SSUOE-Signature': 'aa'.repeat(32) },
      body: '{}',
    }),
    { ...mockEnv, SSUOE_INGEST_HMAC_SECRET: '' },
  );
  assert.equal(emptyHmacRes.status, 503);

  // 5c. Signed payload with JSON "null" or missing host_app_id (undefined) must return 400, never 500 or bypass SLUG_RE
  const nullBody = 'null';
  const nullSig = await computeHmacHex(runtimeHmac, `${ts}.${nullBody}`);
  const nullRes = await edgeWorker.fetch(
    new Request('https://edge.cleanimage.app/api/v1/telemetry/ingest', {
      method: 'POST',
      headers: { 'X-SSUOE-Timestamp': ts, 'X-SSUOE-Signature': nullSig },
      body: nullBody,
    }),
    mockEnv,
  );
  assert.equal(nullRes.status, 400);

  const missingSlugBody = JSON.stringify({
    tenant_id: 'acme-corp',
    // host_app_id intentionally omitted (undefined)
    subsystem_id: 'reputation-core',
    node_id: 'node-01',
    event_hash: 'a'.repeat(64),
    prev_event_hash: 'b'.repeat(64),
    pubkey_sha256: 'c'.repeat(64),
    mldsa87_sig_hex: 'd'.repeat(9254),
    payload_json: { ok: true },
  });
  const missingSlugSig = await computeHmacHex(runtimeHmac, `${ts}.${missingSlugBody}`);
  const missingSlugRes = await edgeWorker.fetch(
    new Request('https://edge.cleanimage.app/api/v1/telemetry/ingest', {
      method: 'POST',
      headers: { 'X-SSUOE-Timestamp': ts, 'X-SSUOE-Signature': missingSlugSig },
      body: missingSlugBody,
    }),
    mockEnv,
  );
  assert.equal(missingSlugRes.status, 400, 'Undefined host_app_id must not match SLUG_RE as "undefined"');

  // 5d. Sheaf-sync enforces pinned OWNER_PQC_PUBLIC_COMMITMENT and rejects null JSON body
  const mismatchSheaf = await edgeWorker.fetch(
    new Request('https://edge.cleanimage.app/api/v1/sovereign/sheaf-sync', {
      method: 'POST',
      headers: { 'X-OSHE-MLWE-Commitment': wrongCommitment },
      body: JSON.stringify({ local_stalk: 95, betti_1_anomaly: 0 }),
    }),
    mockEnv,
  );
  assert.equal(mismatchSheaf.status, 403);

  const validSheaf = await edgeWorker.fetch(
    new Request('https://edge.cleanimage.app/api/v1/sovereign/sheaf-sync', {
      method: 'POST',
      headers: { 'X-OSHE-MLWE-Commitment': pinnedCommitment },
      body: JSON.stringify({ local_stalk: 96, betti_1_anomaly: 0 }),
    }),
    mockEnv,
  );
  assert.equal(validSheaf.status, 200);
}
