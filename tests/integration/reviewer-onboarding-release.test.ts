/**
 * Integration Test Suite #24:
 * App Store Reviewer Onboarding, Self-Service Privacy (Apple 5.1.1(v) / GDPR),
 * 11-Target Release Readiness, Tauri v2 / Capacitor 6 Configs & Cloud Dry-Run Scripts.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import type { AddressInfo } from 'node:net';
import { createCleanImageServer } from '../../server.ts';
import CAPACITOR_CONFIG from '../../platform/capacitor/capacitor.config.ts';

const ROOT_DIR = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../..');

export async function runReviewerOnboardingReleaseTest(): Promise<void> {
  // 1. Validate Capacitor 6 unified TypeScript config
  assert.equal(CAPACITOR_CONFIG.appId, 'com.cleanimage.os');
  assert.equal(CAPACITOR_CONFIG.appName, 'CleanImage');
  assert.equal(CAPACITOR_CONFIG.server.cleartext, false);
  assert.equal(CAPACITOR_CONFIG.android.allowMixedContent, false);
  assert.equal(CAPACITOR_CONFIG.android.webContentsDebuggingEnabled, false);
  assert.equal(CAPACITOR_CONFIG.plugins.SsuoeKeystore.mldsaAlgorithm, 'ML-DSA-87');

  // 2. Validate Tauri v2 hardened desktop configuration
  const tauriConf = JSON.parse(
    fs.readFileSync(path.join(ROOT_DIR, 'platform/tauri/tauri.conf.json'), 'utf8'),
  ) as {
    identifier: string;
    app: { withGlobalTauri: boolean; security: { csp: string } };
    bundle: { macOS: { hardenedRuntime: boolean } };
  };
  assert.equal(tauriConf.identifier, 'com.cleanimage.os');
  assert.equal(tauriConf.app.withGlobalTauri, false);
  assert.ok(tauriConf.app.security.csp.includes("frame-ancestors 'none'"));
  assert.equal(tauriConf.bundle.macOS.hardenedRuntime, true);

  // 3. Validate UI & Legal Store Compliance Hooks
  const indexHtml = fs.readFileSync(path.join(ROOT_DIR, 'public/index.html'), 'utf8');
  for (const marker of [
    'id="onboarding-dialog"',
    'id="btn-open-onboarding"',
    'id="btn-instant-reviewer"',
    'id="btn-lock-reviewer"',
    'id="sr-announcer"',
    'class="skip-link visually-hidden"',
    'closedby="any"',
  ]) {
    assert.ok(indexHtml.includes(marker), `public/index.html missing required UI/UX marker: ${marker}`);
  }

  const legalHtml = fs.readFileSync(path.join(ROOT_DIR, 'public/legal.html'), 'utf8');
  for (const anchor of [
    'id="privacy-policy"',
    'id="terms-of-service"',
    'id="subscriptions-billing"',
    'id="reviewer-access"',
    'id="account-deletion"',
    'id="support-contact"',
  ]) {
    assert.ok(legalHtml.includes(anchor), `public/legal.html missing mandatory store anchor: ${anchor}`);
  }

  // 4. Spin up live ephemeral HTTP server to verify Reviewer, Privacy & Readiness endpoints
  const server = createCleanImageServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 4a. Create 1-Click App Store Reviewer Sandbox session
    const sessRes = await fetch(`${baseUrl}/api/reviewer/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ role: 'app_store_reviewer', niche: 'medical_practices' }),
    });
    assert.equal(sessRes.status, 201);
    const sessBody = (await sessRes.json()) as {
      session: {
        sessionId: string;
        reviewerRole: string;
        sandboxMode: boolean;
        paywallBypassedForReview: boolean;
        verificationSteps: unknown[];
      };
    };
    assert.ok(sessBody.session.sessionId.startsWith('rev_'));
    assert.equal(sessBody.session.reviewerRole, 'app_store_reviewer');
    assert.equal(sessBody.session.sandboxMode, true);
    assert.equal(sessBody.session.paywallBypassedForReview, true);
    assert.equal(sessBody.session.verificationSteps.length, 5);

    // 4b. Verify Reviewer Checklist endpoint
    const checkRes = await fetch(`${baseUrl}/api/reviewer/checklist`);
    assert.equal(checkRes.status, 200);
    const checkBody = (await checkRes.json()) as {
      bundleId: string;
      guidelines: { code: string; status: string }[];
      accountDeletionEndpoint: string;
    };
    assert.equal(checkBody.bundleId, 'com.cleanimage.os');
    assert.equal(checkBody.accountDeletionEndpoint, '/api/account/delete');
    assert.ok(checkBody.guidelines.length >= 6);
    assert.ok(checkBody.guidelines.every((g) => g.status === 'READY'));

    // 4c. Verify GDPR/CCPA Account Data Export endpoint
    const exportRes = await fetch(`${baseUrl}/api/account/export`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sessionId: sessBody.session.sessionId }),
    });
    assert.equal(exportRes.status, 200);
    const exportBody = (await exportRes.json()) as {
      schema: string;
      integritySha3: string;
      session: { sessionId: string } | null;
    };
    assert.equal(exportBody.schema, 'cleanimage.gdpr-ccpa-export/1.0');
    assert.equal(exportBody.integritySha3.length, 64);
    assert.equal(exportBody.session?.sessionId, sessBody.session.sessionId);

    // 4d. Verify Apple 5.1.1(v) Account Deletion rejects invalid confirmation & succeeds with "DELETE"
    const badDel = await fetch(`${baseUrl}/api/account/delete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sessionId: sessBody.session.sessionId, confirmationPhrase: 'NOPE' }),
    });
    assert.equal(badDel.status, 400);

    const goodDel = await fetch(`${baseUrl}/api/account/delete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sessionId: sessBody.session.sessionId, confirmationPhrase: 'DELETE' }),
    });
    assert.equal(goodDel.status, 200);
    const delBody = (await goodDel.json()) as {
      deleted: boolean;
      accountId: string;
      receiptHash: string;
      complianceRefs: string[];
    };
    assert.equal(delBody.deleted, true);
    assert.equal(delBody.accountId, sessBody.session.sessionId);
    assert.equal(delBody.receiptHash.length, 64);
    assert.ok(delBody.complianceRefs.some((r) => r.includes('5.1.1(v)')));

    // 4e. Verify 11-Target Release Readiness endpoint
    const relRes = await fetch(`${baseUrl}/api/release/readiness`);
    assert.equal(relRes.status, 200);
    const relBody = (await relRes.json()) as {
      totalTargets: number;
      configuredCount: number;
      targets: { id: string; configured: boolean }[];
    };
    assert.equal(relBody.totalTargets, 11);
    assert.equal(relBody.configuredCount, 11, `Expected 11/11 configured targets, got ${JSON.stringify(relBody.targets.filter((t) => !t.configured))}`);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  // 5. Execute Offline Cloud/Payments Dry-Run Release Scripts
  const stripeOut = execFileSync(
    process.execPath,
    ['--experimental-strip-types', path.join(ROOT_DIR, 'scripts/release/configure-stripe-webhook.mjs'), '--dry-run'],
    { cwd: ROOT_DIR, encoding: 'utf8' },
  );
  assert.ok(stripeOut.includes('[STRIPE-WEBHOOK][PASS]'));

  const supaOut = execFileSync(
    'bash',
    [path.join(ROOT_DIR, 'scripts/release/deploy-supabase.sh'), '--dry-run'],
    { cwd: ROOT_DIR, encoding: 'utf8' },
  );
  assert.ok(supaOut.includes('[SUPABASE][PASS]'));

  const cfOut = execFileSync(
    'bash',
    [path.join(ROOT_DIR, 'scripts/release/deploy-cloudflare.sh'), '--dry-run'],
    { cwd: ROOT_DIR, encoding: 'utf8' },
  );
  assert.ok(cfOut.includes('[CLOUDFLARE][PASS]'));
}
