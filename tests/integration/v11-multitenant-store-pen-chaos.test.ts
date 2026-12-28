/**
 * CleanImage Integration & Security Regression Suite #30:
 * v1.1 Multi-Tenant Sovereign Client Portal, Custom Domain DNS/TLS 1.3 PQC,
 * SSRF-Protected HMAC Alert Webhooks, App Store / Google Play Submission Packet
 * & End-to-End Penetration + OSHE Chaos Regression Audit.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  multiTenantPortalService,
  validateWebhookUrlSafe,
} from '../../services/multiTenantPortal.service.ts';
import { osheBridgeService } from '../../services/osheBridge.service.ts';
import { startCleanImageServer } from '../../server.ts';

export async function runV11MultiTenantStorePenChaosTest(): Promise<void> {
  // 1. Multi-Tenant Ring-Salt Isolation & Custom Domain DNS Verification
  const t1 = multiTenantPortalService.provisionTenant({
    organizationName: 'Vanguard Surgical Center',
    niche: 'medical_practices',
    tierId: 'enterprise',
    customDomain: 'trust.vanguardsurgical.example',
  });
  const t2 = multiTenantPortalService.provisionTenant({
    organizationName: 'Pacific Legal Group',
    niche: 'professionals',
    tierId: 'vip',
    customDomain: 'shield.pacificlegal.example',
  });
  assert.notEqual(t1.ringSaltHex, t2.ringSaltHex, 'Distinct tenants must receive disjoint ring salts');
  assert.equal(multiTenantPortalService.verifyZeroCrossTenantSaltCollision(), true);

  const dnsOk = multiTenantPortalService.verifyCustomDomain({ tenantId: t1.tenantId });
  assert.equal(dnsOk.verified, true);
  assert.equal(dnsOk.tenant?.dnsVerificationRecord?.tlsPqcProfile, 'TLS1.3-X25519MLKEM768');

  const dnsBad = multiTenantPortalService.verifyCustomDomain({
    tenantId: t1.tenantId,
    customDomain: 'internal.corp.local',
  });
  assert.equal(dnsBad.verified, false, 'Non-public .local domains must be rejected');

  // 2. Strict SSRF Firewall on Alert Webhooks
  const ssrfVectors = [
    'https://169.254.169.254/latest/meta-data/',
    'https://127.0.0.1:8787/api/oshe/status',
    'https://10.0.0.1/internal',
    'https://192.168.1.1/admin',
    'https://localhost/admin',
    'https://metadata.google.internal/computeMetadata/v1/',
    'http://hooks.example.com/insecure',
    'https://user:pass@hooks.example.com/creds',
  ];
  for (const vector of ssrfVectors) {
    assert.equal(validateWebhookUrlSafe(vector).safe, false, `SSRF vector must be blocked: ${vector}`);
  }

  const whReg = multiTenantPortalService.registerAlertWebhook({
    tenantId: t1.tenantId,
    channel: 'slack',
    url: 'https://hooks.example.com/services/cleanimage/v11',
  });
  assert.equal(whReg.registered, true);
  assert.ok(whReg.endpoint);

  const delivery = multiTenantPortalService.dispatchTestAlert({
    webhookId: whReg.endpoint.webhookId,
    severity: 'critical',
    summary: 'Coordinated defamation campaign neutralized.',
  });
  assert.equal(delivery.status, 'delivered');
  assert.equal(delivery.ssrfCheckPassed, true);
  assert.ok(delivery.signedHeader.includes('v1='), 'Alert webhook must carry HMAC-SHA256 v1 signature');

  // 3. Machine-Verifiable Apple App Store & Google Play Submission Packet Audit
  const metaPath = path.join(process.cwd(), 'compliance', 'artifacts', 'store-submission-metadata.json');
  const docPath = path.join(process.cwd(), 'docs', 'STORE_SUBMISSION_PACKET.md');
  assert.ok(fs.existsSync(metaPath), 'store-submission-metadata.json must exist');
  assert.ok(fs.existsSync(docPath), 'docs/STORE_SUBMISSION_PACKET.md must exist');
  const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as {
    bundleId: string;
    appleAppStore: { appName: string; subtitle: string; keywords: string; nsPrivacyTracking: boolean; accountDeletionCompliant511v: boolean };
    googlePlayStore: { shortDescription: string; cleartextTrafficPermitted: boolean };
    pricingSkus: unknown[];
  };
  assert.equal(meta.bundleId, 'com.cleanimage.os');
  assert.ok(meta.appleAppStore.appName.length <= 30, 'Apple appName must be <= 30 chars');
  assert.ok(meta.appleAppStore.subtitle.length <= 30, 'Apple subtitle must be <= 30 chars');
  assert.ok(meta.appleAppStore.keywords.length <= 100, 'Apple keywords must be <= 100 chars');
  assert.equal(meta.appleAppStore.nsPrivacyTracking, false);
  assert.equal(meta.appleAppStore.accountDeletionCompliant511v, true);
  assert.ok(meta.googlePlayStore.shortDescription.length <= 80, 'Google Play shortDescription must be <= 80 chars');
  assert.equal(meta.googlePlayStore.cleartextTrafficPermitted, false);
  assert.equal(meta.pricingSkus.length, 6);

  // 4. End-to-End Penetration & OSHE 6-Fault Chaos Regression Audit
  const chaos = osheBridgeService.runChaosCampaign();
  assert.equal(chaos.allPassed, true);
  assert.equal(chaos.scenariosSurvived, 6);

  const { server, port } = await startCleanImageServer(0, '127.0.0.1');
  try {
    const base = `http://127.0.0.1:${port}`;
    const [rPortal, rTenants, rStore, rWafSqli, rSsrfHttp, rLoopbackOrigin, rForeignOrigin] = await Promise.all([
      fetch(`${base}/portal.html`),
      fetch(`${base}/api/v1.1/tenants`),
      fetch(`${base}/api/store/submission-packet`),
      fetch(`${base}/api/status?q=' OR 1=1 UNION SELECT password FROM users--`),
      fetch(`${base}/api/v1.1/alerts/webhooks/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tenantId: t1.tenantId, url: 'https://169.254.169.254/latest/meta-data/' }),
      }),
      fetch(`${base}/api/oshe/cycle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: `http://localhost:${port}` },
        body: '{}',
      }),
      fetch(`${base}/api/oshe/cycle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'https://malicious-site.example' },
        body: '{}',
      }),
    ]);

    assert.equal(rPortal.status, 200);
    const portalHtml = await rPortal.text();
    assert.ok(portalHtml.includes('Sovereign Client Portal'));
    assert.ok(!portalHtml.includes('{{CSP_NONCE}}'));

    assert.equal(rTenants.status, 200);
    assert.equal(rStore.status, 200);
    assert.equal(rWafSqli.status, 403, 'Edge WAF must block SQLi in query string');
    assert.equal(rSsrfHttp.status, 400, 'Alert webhook registration must reject cloud metadata SSRF');
    assert.equal(rLoopbackOrigin.status, 200, 'Same-port loopback Origin alias must be permitted');
    assert.equal(rForeignOrigin.status, 403, 'Foreign Origin POST must be blocked by CSRF policy');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}
