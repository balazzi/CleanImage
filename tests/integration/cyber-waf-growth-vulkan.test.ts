/**
 * Test Suite #27:
 * Anti-Virus / Malware / Ransomware / Scam / Fraud / Spam Scanner,
 * Dark-Web Monitor & Takedown, Identity Homoglyph Blocking,
 * Live Core Native OS Firewall WAF Edge Enforcement,
 * Auto SEO-ASO, Auto-Marketing, Investors Overview, Runbooks & Vulkan 4K/8K Graphics.
 */
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import { randomBytes } from 'node:crypto';
import { createCleanImageServer } from '../../server.ts';
import {
  scanPayloadForCyberThreats,
  DarkWebMonitorEngine,
  IdentityShieldEngine,
} from '../../security/cyberDefenseSuite.ts';
import { growthMarketingSeoService } from '../../services/growthMarketingSeo.service.ts';
import { getVulkanGraphicsPosture } from '../../platform/vulkan/vulkan_pipeline_config.ts';

export async function runCyberWafGrowthVulkanIntegrationTest(): Promise<void> {
  // 1. Anti-Virus / Malware / Ransomware / Scam / High-Entropy Scanner
  const clean = scanPayloadForCyberThreats({ content: 'Thank you for dining at Vespera Fine Bistro!' });
  assert.equal(clean.verdict, 'clean');
  assert.equal(clean.threatScore, 0);

  const ransom = scanPayloadForCyberThreats({
    content: 'vssadmin delete shadows /all && all your files have been encrypted send 2.5 btc to decrypt',
    filename: 'statement.pdf.exe',
  });
  assert.equal(ransom.verdict, 'quarantined_blocked');
  assert.ok(ransom.threatScore >= 90);
  assert.ok(ransom.findings.some((f) => f.category === 'ransomware'));
  assert.ok(ransom.findings.some((f) => f.ruleId === 'AV-004'));

  const scam = scanPayloadForCyberThreats({
    content: 'Urgent wire transfer do not call — connect wallet to claim airdrop at paypa1.security.test',
  });
  assert.equal(scam.verdict, 'quarantined_blocked');
  assert.ok(scam.findings.some((f) => f.category === 'scam_fraud'));

  const highEntropyBytes = randomBytes(1024);
  const packed = scanPayloadForCyberThreats({ content: '', rawBytes: highEntropyBytes });
  assert.ok(packed.entropyBitsPerByte >= 7.5);
  assert.ok(packed.findings.some((f) => f.ruleId === 'RANSOM-003'));

  // 2. Dark-Web Monitoring & Signed Takedown Removal
  const dw = new DarkWebMonitorEngine();
  const dwScan = dw.scanTarget({ entityName: 'Marcus Vance', identifier: 'mvance-breach-check@cleanimage.app' });
  assert.ok(dwScan.exposuresFound.length >= 1);
  const td = dw.dispatchTakedownRemoval(dwScan.exposuresFound[0].exposureId);
  assert.equal(td.dispatched, true);
  assert.equal(td.exposure?.status, 'removed_verified');
  assert.equal(td.legalPacket?.noticeDigestSha3.length, 64);

  // 3. Identity Homoglyph Impersonation Detection & Active Blocking
  const idShield = new IdentityShieldEngine();
  const spoof = idShield.checkImpersonation({
    protectedName: 'CleanImage',
    suspectHandleOrDomain: 'C1ean1mage-official.xyz',
  });
  assert.equal(spoof.impersonationDetected, true);
  assert.equal(spoof.autoBlocked, true);
  assert.equal(idShield.isActorBlocked('C1ean1mage-official.xyz'), true);

  // 4. Auto SEO-ASO, Auto-Marketing & Vulkan 4K/8K Shaders
  const seo = growthMarketingSeoService.generateSeoAsoPackage('CleanImage', 'medical_practices');
  assert.ok(seo.appleAppStore.title.length <= 30);
  assert.ok(seo.appleAppStore.subtitle.length <= 30);
  assert.ok(seo.appleAppStore.keywordField.length <= 100);
  assert.ok(seo.googlePlay.shortDescription.length <= 80);
  assert.equal(seo.webSeo.schemaOrgJsonLd['@type'], 'SoftwareApplication');

  const mkt = growthMarketingSeoService.generateAutoMarketingCampaign('CleanImage', 'corporations');
  assert.equal(mkt.channels.length, 5);
  assert.ok(mkt.channels.every((c) => c.complianceCheck === 'FTC_HIPAA_VERIFIED'));

  const vk = getVulkanGraphicsPosture('8K-Ultra');
  assert.equal(vk.activePreset.width, 7680);
  assert.equal(vk.activePreset.height, 4320);
  assert.equal(vk.shaders.vertexGlsl450.present, true);
  assert.equal(vk.shaders.fragmentGlsl450.present, true);

  // 5. Live HTTP Server — Core Native OS WAF Edge Enforcement + All New Pages & Endpoints
  const server = createCleanImageServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // Live WAF SQLi block
    const sqliRes = await fetch(`${baseUrl}/api/status?q=' OR 1=1 UNION SELECT password FROM users--`);
    assert.equal(sqliRes.status, 403);
    assert.ok((sqliRes.headers.get('x-cleanimage-waf') || '').startsWith('blocked:'));

    // Live WAF Exploit Scanner User-Agent block
    const botRes = await fetch(`${baseUrl}/api/status`, { headers: { 'User-Agent': 'sqlmap/1.8' } });
    assert.equal(botRes.status, 403);

    // Live GET verification across all new portals & APIs
    for (const p of [
      '/dashboard.html',
      '/investors.html',
      '/runbooks.html',
      '/quantum-gpu-engine.js',
      '/api/pricing/catalog',
      '/api/auth/rbac/matrix',
      '/api/math/quantum-physics',
      '/api/mesh/status',
      '/api/optimizer/status',
      '/api/darkweb/exposures',
      '/api/identity/status',
      '/api/waf/status',
      '/api/investors/overview',
      '/api/graphics/vulkan',
    ]) {
      const r = await fetch(`${baseUrl}${p}`);
      assert.equal(r.status, 200, `Expected HTTP 200 on ${p}, got ${r.status}`);
    }
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}
