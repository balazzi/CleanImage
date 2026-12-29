/**
 * CleanImage Integration & Security Regression Suite #31:
 * Bedrock Core Native OS Microkernel (16-Daemon Supervision, Lamport Clocks, Self-Healing,
 * ML-DSA-65 Checkpoints & Rollback), Reputation Crisis War-Room (Jaccard Brigading Detection,
 * Court-Ready ML-DSA-65 Forensic Vault & HIPAA/FTC Recovery Playbooks), Canonical ML-DSA Bounds,
 * and Zero-Trust Signed Same-Origin RPC Envelope (`/api/__rpc`) + 8-Portal Live Verification.
 */
import assert from 'node:assert/strict';
import { bedrockKernel } from '../../core/bedrockKernel.ts';
import { reputationWarRoomService } from '../../services/reputationWarRoom.service.ts';
import { bedrockEcosystemOrchestrator } from '../../orchestration/bedrockEcosystemOrchestrator.ts';
import { mlDsa65 } from '../../pqc/signatures/mldsa.ts';
import { quantumAuthRbac } from '../../security/quantumAuthRbac.ts';
import { mintGatewayCsrfProof, verifyGatewayCsrfProof } from '../../protocols/apiGatewayPQC.ts';
import { startCleanImageServer } from '../../server.ts';

export async function runBedrockKernelWarRoomEcosystemTest(): Promise<void> {
  // 1. Bedrock Microkernel Process Supervision, Lamport Monotonicity, Self-Heal & Capability Verification
  const snap0 = bedrockKernel.getKernelSnapshot();
  assert.equal(snap0.totalDaemons, 16, 'Bedrock Microkernel must supervise all 16 core daemons');
  assert.equal(snap0.optimalDaemons, 16);
  assert.equal(snap0.memoryHygiene.boundedInvariantVerified, true);

  const healed = bedrockKernel.heartbeatDaemon('native-os-waf', 42);
  assert.ok(healed);
  assert.equal(healed.status, 'RUNNING_OPTIMAL', 'Degraded daemon must auto-restart to RUNNING_OPTIMAL');
  assert.ok(healed.selfHealCount >= 1);

  const capAnon = bedrockKernel.verifyKernelCapability({ requiredPermission: 'firewall:mutate' });
  assert.equal(capAnon.authorized, false);
  const rootToken = quantumAuthRbac.issueCapabilityToken(
    'bedrock_test_admin',
    'sovereign_root',
    ['biometric_passkey', 'totp', 'sms'],
  );
  const capRoot = bedrockKernel.verifyKernelCapability({
    requiredPermission: 'firewall:mutate',
    capabilityToken: rootToken,
  });
  assert.equal(capRoot.authorized, true);

  // 2. ML-DSA-65 Signed Kernel Checkpoint & Atomic Rollback
  const cp = bedrockKernel.createStateCheckpoint('SUITE_31_VERIFICATION');
  assert.equal(cp.verified, true);
  assert.equal(bedrockKernel.verifyCheckpointChain().valid, true);
  const rb = bedrockKernel.rollbackToCheckpoint(cp.checkpointId);
  assert.equal(rb.rolledBack, true);
  assert.equal(rb.restoredCheckpointId, cp.checkpointId);

  // 3. ML-DSA Canonical Ring Coefficient Bound Check (Rejects z[i] >= MLDSA_Q malleability)
  const kp = mlDsa65.generateKeyPair();
  const msg = new TextEncoder().encode('bedrock-canonical-ring-check');
  const validSig = mlDsa65.sign(msg, kp.secretKey);
  assert.equal(mlDsa65.verify(msg, validSig, kp.publicKey), true);

  const forgedNonCanonicalSig = new Uint8Array(validSig);
  const view = new DataView(forgedNonCanonicalSig.buffer, forgedNonCanonicalSig.byteOffset, forgedNonCanonicalSig.byteLength);
  const origZ0 = view.getInt32(32, true);
  // Adding MLDSA_Q (8,380,417) would be congruent mod Q, so canonical [0, Q) check MUST reject it!
  view.setInt32(32, origZ0 + 8_380_417, true);
  assert.equal(
    mlDsa65.verify(msg, forgedNonCanonicalSig, kp.publicKey),
    false,
    'ML-DSA verify() must reject non-canonical z + Q malleable lattice coefficients',
  );

  // 4. Reputation Crisis War-Room: Brigading Detection, ML-DSA-65 Evidence Vault & Recovery Playbook
  const brigading = reputationWarRoomService.analyzeCrisisBurst({
    entityName: 'Harborview Cardiology Group',
    niche: 'medical_practices',
    signals: [
      { authorHandle: '@burner_bot_101', platform: 'google_reviews', content: 'Coordinated fake fraud claim copy pasted across clone accounts.', rating: 1, postedMinutesAgo: 4 },
      { authorHandle: '@burner_bot_102', platform: 'google_reviews', content: 'Coordinated fake fraud claim copy pasted across clone accounts.', rating: 1, postedMinutesAgo: 6 },
      { authorHandle: '@anon_user_9901', platform: 'google_reviews', content: 'Coordinated fake fraud claim copy pasted across clone accounts.', rating: 1, postedMinutesAgo: 8 },
      { authorHandle: '@fake_bot_4402', platform: 'x_social', content: 'Coordinated fake fraud claim copy pasted across clone accounts.', rating: 1, postedMinutesAgo: 9 },
    ],
  });
  assert.equal(brigading.classification, 'COORDINATED_BRIGADING_ATTACK');
  assert.ok(brigading.lexicalSimilarityIndex > 0.7);

  const organic = reputationWarRoomService.analyzeCrisisBurst({
    entityName: 'Vespera Fine Bistro',
    niche: 'restaurants',
    signals: [
      { authorHandle: '@sarah_diner', platform: 'yelp', content: 'Wait time on Saturday night was twenty minutes longer than expected.', rating: 3, postedMinutesAgo: 720 },
    ],
  });
  assert.equal(organic.classification, 'ORGANIC_FEEDBACK');

  const exhibit = reputationWarRoomService.sealForensicEvidence({
    entityName: 'Harborview Cardiology Group',
    niche: 'medical_practices',
    platform: 'google_reviews',
    authorHandle: '@burner_bot_101',
    statementExcerpt: 'Coordinated fake fraud claim copy pasted across clone accounts.',
    severity: 'critical',
  });
  assert.equal(exhibit.signatureVerified, true);
  assert.ok(exhibit.statutoryCitations.some((c) => c.includes('16 CFR Part 465')));
  assert.ok(exhibit.statutoryCitations.some((c) => c.includes('HIPAA')));

  const playbook = reputationWarRoomService.launchCrisisRecoveryPlaybook({
    entityName: 'Harborview Cardiology Group',
    niche: 'medical_practices',
    platform: 'google_reviews',
    crisisSummary: 'Coordinated fake fraud claim copy pasted across clone accounts.',
    currentAuthorityScore: 80.0,
  });
  assert.equal(playbook.auditApproved, true);
  assert.ok(playbook.authorityTrajectory.projected30d > playbook.authorityTrajectory.currentScore);
  assert.equal(playbook.serpDisplacementAssets.length, 3);

  // 5. Full 16-Engine Bedrock Ecosystem Pulse
  const pulse = bedrockEcosystemOrchestrator.executeEcosystemPulse();
  assert.equal(pulse.subsystemChecks.kernelDaemonsHealthy, 16);
  assert.equal(pulse.subsystemChecks.warRoomVaultVerified, true);
  assert.equal(pulse.subsystemChecks.multiTenantZeroLeakage, true);
  assert.ok(pulse.readinessScore >= 95);

  // 6. Live HTTP Verification of All 8 Portals, Bedrock/War-Room APIs & Signed Same-Origin RPC Envelope
  const proof = mintGatewayCsrfProof();
  assert.equal(verifyGatewayCsrfProof(proof), true);
  assert.equal(verifyGatewayCsrfProof(`${proof}tamper`), false);

  const { server, port } = await startCleanImageServer(0, '127.0.0.1');
  try {
    const base = `http://127.0.0.1:${port}`;
    const pages = [
      '/',
      '/bedrock.html',
      '/dashboard.html',
      '/telemetry.html',
      '/portal.html',
      '/investors.html',
      '/runbooks.html',
      '/legal.html',
    ];
    for (const pg of pages) {
      const r = await fetch(`${base}${pg}`);
      assert.equal(r.status, 200, `Portal ${pg} must return HTTP 200`);
      const html = await r.text();
      assert.ok(html.includes('name="ci-csrf"'), `Portal ${pg} must embed signed ci-csrf meta proof`);
      assert.ok(html.includes('/bedrock-shell.js'), `Portal ${pg} must load global bedrock-shell.js`);
    }

    const rShell = await fetch(`${base}/bedrock-shell.js`);
    assert.equal(rShell.status, 200);

    // Extract live CSRF proof from /portal.html and verify signed /api/__rpc execution + CSRF rejection + SSRF 400
    const portalHtml = await (await fetch(`${base}/portal.html`)).text();
    const csrfMatch = portalHtml.match(/name="ci-csrf"\s+content="([^"]+)"/);
    assert.ok(csrfMatch && csrfMatch[1], 'Must extract live ci-csrf proof from /portal.html');
    const liveCsrf = csrfMatch[1];

    const provisionBodyB64 = Buffer.from(
      JSON.stringify({
        organizationName: 'RPC Envelope Verified Clinic',
        niche: 'medical_practices',
        tierId: 'enterprise',
        customDomain: 'rpc.verifiedclinic.example',
      }),
      'utf8',
    ).toString('base64url');

    // Valid signed same-origin RPC succeeds with 201
    const rRpcOk = await fetch(
      `${base}/api/__rpc?route=${encodeURIComponent('/api/v1.1/tenants/provision')}&body=${encodeURIComponent(provisionBodyB64)}`,
      {
        headers: {
          'X-CleanImage-RPC': '1',
          'X-CleanImage-CSRF': liveCsrf,
        },
      },
    );
    assert.equal(rRpcOk.status, 201, 'Signed same-origin /api/__rpc envelope must execute POST route cleanly');
    const provisionedTenant = (await rRpcOk.json()) as { tenantId: string };
    assert.ok(provisionedTenant.tenantId.startsWith('tnt_'));

    // SSRF test through /api/__rpc returns application-level HTTP 400 SSRF_BLOCKED
    const ssrfBodyB64 = Buffer.from(
      JSON.stringify({
        tenantId: provisionedTenant.tenantId,
        channel: 'generic_hmac',
        url: 'https://169.254.169.254/latest/meta-data/',
      }),
      'utf8',
    ).toString('base64url');
    const rRpcSsrf = await fetch(
      `${base}/api/__rpc?route=${encodeURIComponent('/api/v1.1/alerts/webhooks/register')}&body=${encodeURIComponent(ssrfBodyB64)}`,
      {
        headers: {
          'X-CleanImage-RPC': '1',
          'X-CleanImage-CSRF': liveCsrf,
        },
      },
    );
    assert.equal(rRpcSsrf.status, 400, 'SSRF webhook URL via signed RPC must return HTTP 400 SSRF_BLOCKED');

    // Unsigned or cross-site /api/__rpc MUST be blocked with HTTP 403
    const rRpcNoCsrf = await fetch(
      `${base}/api/__rpc?route=${encodeURIComponent('/api/bedrock/pulse')}&body=e30`,
      { headers: { 'X-CleanImage-RPC': '1' } },
    );
    assert.equal(rRpcNoCsrf.status, 403, 'RPC without valid HMAC CSRF proof must be blocked with 403');

    const rRpcCrossSite = await fetch(
      `${base}/api/__rpc?route=${encodeURIComponent('/api/bedrock/pulse')}&body=e30`,
      {
        headers: {
          'X-CleanImage-RPC': '1',
          'X-CleanImage-CSRF': liveCsrf,
          'Sec-Fetch-Site': 'cross-site',
        },
      },
    );
    assert.equal(rRpcCrossSite.status, 403, 'Cross-site RPC attempt must be blocked with 403');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}
