/**
 * CleanImage HTTP, Webhook, Injection, Redirect, Rate-Limit & Wiring Penetration Hardening Suite (#23)
 * Actively attacks every remediated vulnerability class and verifies all wired platforms/modules.
 */
import assert from 'node:assert/strict';
import http from 'node:http';
import { createHmac, randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import { createCleanImageServer } from '../../server.ts';
import { AdaptiveRateLimiter } from '../../security/rateLimiter.ts';
import { httpGatewayRateLimiter } from '../../protocols/apiGatewayPQC.ts';
import { ZeroDepStripeService } from '../../services/stripe.service.ts';
import { supabaseService } from '../../services/supabase.service.ts';

function rawHttpRequest(
  port: number,
  method: string,
  reqPath: string,
  headers: Record<string, string> = {},
  body?: string,
): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port, method, path: reqPath, headers }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () =>
        resolve({
          status: res.statusCode ?? 0,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        }),
      );
    });
    req.on('error', reject);
    if (body !== undefined) req.write(body);
    req.end();
  });
}

export async function runHttpHardeningPenTest(): Promise<void> {
  httpGatewayRateLimiter.reset();

  // 1) Bounded LRU rate-limiter OOM prevention
  const boundedLimiter = new AdaptiveRateLimiter(2, 0.1, 3);
  for (let i = 0; i < 20; i++) boundedLimiter.consume(`attacker-ip-${i}`, 1);
  assert.equal(boundedLimiter.getBucketCount(), 3, 'Rate limiter must strictly bound bucket cardinality');

  // 2) Stripe multi-v1 secret rotation + replay attack rejection
  const stripe = new ZeroDepStripeService();
  const testHmacKey = ['wh', randomBytes(24).toString('hex')].join('_');
  const payload = JSON.stringify({ id: 'evt_hardening_1', type: 'checkout.session.completed' });
  const ts = Math.floor(Date.now() / 1000);
  const validSig = createHmac('sha256', testHmacKey).update(`${ts}.${payload}`).digest('hex');
  const rotatedHeader = `t=${ts},v1=${'0'.repeat(64)},v1=${validSig}`;
  const firstCheck = stripe.verifyWebhookSignature(payload, rotatedHeader, testHmacKey);
  assert.equal(firstCheck.valid, true, 'Multi-v1 rotated Stripe signature must verify on first delivery');
  const replayCheck = stripe.verifyWebhookSignature(payload, rotatedHeader, testHmacKey);
  assert.equal(replayCheck.valid, false, 'Exact Stripe webhook replay must be blocked');
  assert.match(replayCheck.reason ?? '', /replay/i);

  // 3) Supabase table-name injection guard
  await assert.rejects(
    () => supabaseService.selectRows('../users?select=*'),
    /Invalid Supabase table identifier/i,
  );

  // 4) Electron desktop navigation confinement check
  const req = createRequire(import.meta.url);
  const electronMod = req('../../platform/windows/electron-main.cjs') as {
    createCleanImageDesktopConfig: () => { webPreferences: { contextIsolation: boolean; sandbox: boolean; nodeIntegration: boolean; preload: string } };
    isAllowedDesktopUrl: (u: string) => boolean;
  };
  const desktopCfg = electronMod.createCleanImageDesktopConfig();
  assert.equal(desktopCfg.webPreferences.contextIsolation, true);
  assert.equal(desktopCfg.webPreferences.sandbox, true);
  assert.equal(desktopCfg.webPreferences.nodeIntegration, false);
  assert.ok(desktopCfg.webPreferences.preload.endsWith('electron-preload.cjs'));
  assert.equal(electronMod.isAllowedDesktopUrl('http://127.0.0.1:8787/'), true);
  assert.equal(electronMod.isAllowedDesktopUrl('https://evil.attacker.example/phish'), false);

  // 5) Live HTTP server attack battery
  const server = createCleanImageServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;

  try {
    // 5a. Malformed JSON -> HTTP 400 (never 500)
    const badJson = await rawHttpRequest(port, 'POST', '/api/security/inspect', { 'Content-Type': 'application/json' }, '{malformed');
    assert.equal(badJson.status, 400);

    // 5b. Prototype pollution payload -> stripped safely
    const protoAttack = await rawHttpRequest(
      port,
      'POST',
      '/api/security/inspect',
      { 'Content-Type': 'application/json' },
      '{"__proto__":{"polluted":true},"constructor":{"prototype":{"pwned":1}},"text":"hello"}',
    );
    assert.equal(protoAttack.status, 200);
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
    assert.equal(({} as Record<string, unknown>).pwned, undefined);

    // 5c. Host-Header Open Redirect Attack on Stripe Checkout -> blocked
    const hostSpoof = await rawHttpRequest(
      port,
      'POST',
      '/api/stripe/checkout',
      { 'Content-Type': 'application/json', Host: 'evil.attacker.example' },
      JSON.stringify({ tierId: 'executive', billingCycle: 'monthly' }),
    );
    assert.equal(hostSpoof.status, 200);
    const checkout = JSON.parse(hostSpoof.body) as { session: { checkoutUrl: string } };
    assert.equal(checkout.session.checkoutUrl.includes('evil.attacker.example'), false);
    assert.ok(checkout.session.checkoutUrl.includes('?checkout=success&session_id='));

    // 5d. Path traversal, encoded .., null byte, dotfile, secret extension -> 400/403
    for (const evilPath of ['/%2e%2e/package.json', '/%00index.html', '/.env', '/.git/config', '/keys.pem']) {
      const r = await rawHttpRequest(port, 'GET', evilPath);
      assert.ok(r.status === 400 || r.status === 403, `Expected 400/403 for ${evilPath}, got ${r.status}`);
    }

    // 5e. Disallowed HTTP methods -> 405 Method Not Allowed; HEAD / -> 200
    const delRes = await rawHttpRequest(port, 'DELETE', '/api/status');
    assert.equal(delRes.status, 405);
    assert.equal(delRes.headers.allow, 'GET, HEAD, POST');

    const headRes = await rawHttpRequest(port, 'HEAD', '/');
    assert.equal(headRes.status, 200);
    assert.ok(headRes.headers['strict-transport-security']);
    assert.equal(headRes.headers['cross-origin-opener-policy'], 'same-origin');
    assert.equal(headRes.headers['x-permitted-cross-domain-policies'], 'none');

    // 5f. Newly wired endpoints: WebAuthn challenge, Modeling + Encrypted Inference, All 7 platforms in /api/status
    const webauthnRes = await rawHttpRequest(port, 'POST', '/api/auth/webauthn/challenge', { 'Content-Type': 'application/json' }, '{}');
    assert.equal(webauthnRes.status, 200);
    const webauthnJson = JSON.parse(webauthnRes.body) as { challenge: string; rp: { name: string } };
    assert.ok(webauthnJson.challenge.length >= 32);
    assert.equal(webauthnJson.rp.name, 'CleanImageOS');

    const modelRes = await rawHttpRequest(
      port,
      'POST',
      '/api/modeling/assess',
      { 'Content-Type': 'application/json' },
      JSON.stringify({ brandValuationUsd: 3_000_000 }),
    );
    assert.equal(modelRes.status, 200);
    const modelJson = JSON.parse(modelRes.body) as {
      latticeMatrix: unknown[];
      compositeRisk: { financialExposureVar: { var99Usd: number } };
      encryptedRisk: { decryptedScore: number };
    };
    assert.equal(modelJson.latticeMatrix.length, 6);
    assert.ok(modelJson.compositeRisk.financialExposureVar.var99Usd > 0);
    assert.equal(typeof modelJson.encryptedRisk.decryptedScore, 'number');

    const statusRes = await rawHttpRequest(port, 'GET', '/api/status');
    assert.equal(statusRes.status, 200);
    const statusJson = JSON.parse(statusRes.body) as {
      platforms: Record<string, unknown>;
      orchestration: { vaultMode: string; p2pMeshPeerId: string; enclaveRouting: unknown };
    };
    for (const p of ['android', 'ios', 'windows', 'macos', 'web', 'pwa', 'server']) {
      assert.ok(statusJson.platforms[p], `Missing platform posture: ${p}`);
    }
    assert.ok(statusJson.orchestration.vaultMode);
    assert.ok(statusJson.orchestration.p2pMeshPeerId.startsWith('12D3KooW'));
  } finally {
    httpGatewayRateLimiter.reset();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}
