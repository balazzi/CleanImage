/**
 * CleanImage + SSUOE v4.0 Full Native Algorithms, C-ABI, Modeling & Compliance Integration Suite
 * Verifies:
 *  - Native Rust FIPS 203 ML-KEM-1024 + FO Implicit Rejection
 *  - Native Rust #![no_std] SupervisorRingBuffer wraparound & SHA-256 hash chain
 *  - Native Rust bit-exact SHAKE256 + Irwin-Hall(12) Monte Carlo 99% VaR / CVaR + RiskScoringAI integration
 *  - Native Rust ML-DSA-87 hash-chained Universal Telemetry ledger
 *  - Compiled C-ABI shared library (`libssuoe_ffi_sdk.so`) via C11 smoke harness (when compiled)
 *  - 20 SHA-256-verified Compliance Assurance Artifacts + CycloneDX 1.5 SBOM
 *  - Enriched BKZ Core-SVP Lattice & Grover MAXDEPTH models
 *  - Live HTTP endpoints: /api/ssuoe/{kem,var,ring-buffer,compliance,telemetry}
 */
import assert from 'node:assert/strict';
import { ssuoeBridgeService } from '../../services/ssuoeBridge.service.ts';
import { pqcService } from '../../pqc/pqc.service.ts';
import { analyzeAllNistLatticeSchemes } from '../../modeling/latticeAttackModel.ts';
import { analyzeGroverImpact } from '../../modeling/groverImpact.ts';
import { computeCompositeRiskScore } from '../../modeling/riskScoringAI.ts';
import { createCleanImageServer } from '../../server.ts';

export async function runSsuoeFullAlgorithmsTest(): Promise<void> {
  // 1) Native Rust FIPS 203 ML-KEM-1024 + FO Implicit Rejection
  const kem = ssuoeBridgeService.runNativeMlKem1024Exchange();
  assert.equal(kem.algorithm, 'NIST-FIPS-203-ML-KEM-1024');
  assert.equal(kem.nistCategory, 5);
  assert.equal(kem.encapsulationKeyBytes, 1568);
  assert.equal(kem.decapsulationKeyBytes, 3168);
  assert.equal(kem.ciphertextBytes, 1568);
  assert.equal(kem.sharedSecretBytes, 32);
  assert.equal(kem.sharedSecretMatch, true);
  assert.equal(kem.implicitRejectionVerified, true);

  // 2) Native Rust #![no_std] SupervisorRingBuffer wraparound & hash-chain verification
  const rb = ssuoeBridgeService.runNativeRingBufferProof('cleanimage-os', 24);
  assert.equal(rb.capacity, 16);
  assert.equal(rb.pushed, 24);
  assert.equal(rb.resident, 16);
  assert.equal(rb.evicted, 8);
  assert.equal(rb.chainIntegrityVerified, true);
  assert.equal(rb.lastEventHash.length, 64);

  // 3) Native Rust Deterministic Monte Carlo 99% VaR / CVaR (bit-exact repeatability)
  const var1 = ssuoeBridgeService.runNativeMonteCarloVar({
    exposureCents: 250_000_000,
    volatilityBps: 325,
    simulations: 1000,
    seedLabel: 'cleanimage-determinism-check',
  });
  const var2 = ssuoeBridgeService.runNativeMonteCarloVar({
    exposureCents: 250_000_000,
    volatilityBps: 325,
    simulations: 1000,
    seedLabel: 'cleanimage-determinism-check',
  });
  assert.equal(var1.var99Cents, var2.var99Cents, 'VaR must be bit-exact deterministic');
  assert.equal(var1.cvar99Cents, var2.cvar99Cents, 'CVaR must be bit-exact deterministic');
  assert.ok(var1.cvar99Cents >= var1.var99Cents && var1.var99Cents > 0);

  // 4) Wire into RiskScoringAI + Lattice Core-SVP + Grover MAXDEPTH
  const risk = computeCompositeRiskScore({
    dataShelfLifeYears: 10,
    usesPqcHybrid: true,
    auditAgentEnabled: true,
    negativeReviewVelocity: 3,
    defamationSignals: 2,
    promptInjectionAttempts: 1,
    brandValuationUsd: 2_500_000,
  });
  assert.ok(risk.financialExposureVar !== null);
  assert.ok((risk.financialExposureVar?.cvar99Usd ?? 0) >= (risk.financialExposureVar?.var99Usd ?? 0));

  const latticeMatrix = analyzeAllNistLatticeSchemes();
  assert.equal(latticeMatrix.length, 6);
  const mlDsa87Est = latticeMatrix.find((s) => s.scheme === 'ML-DSA-87');
  assert.ok(mlDsa87Est && mlDsa87Est.nistCategory === 5 && mlDsa87Est.classicalCoreSvpBits >= 256);

  const groverAes256 = analyzeGroverImpact('AES-256-GCM', 256);
  assert.equal(groverAes256.nistPostQuantumAdequate, true);
  assert.ok(groverAes256.maxDepth64EffectiveBits >= 128);

  // 5) PQC Service posture reflects native SSUOE engine
  const posture = pqcService.getSystemPosture();
  assert.equal(posture.ssuoeNative.cliBinaryAvailable, true);
  assert.equal(posture.ssuoeNative.complianceArtifactsIndexed, 20);

  // 6) Compiled C-ABI shared library smoke test (if C harness is built on this platform)
  const st = ssuoeBridgeService.getStatus();
  if (st.artifacts.cAbiSmokeHarnessAvailable && st.artifacts.cAbiSharedLibAvailable) {
    const cabi = ssuoeBridgeService.runNativeCAbiSmoke();
    assert.equal(cabi.executed, true);
    assert.equal(cabi.cAbiAlignment, true);
    assert.equal(cabi.mldsa87Sealed, true);
    assert.equal(cabi.pubkeySha256.length, 64);
    assert.ok(cabi.envelopeBytes > 9000);
  }

  // 7) Hash-chained Universal Telemetry Attestation Ledger
  const e1 = ssuoeBridgeService.emitAttestedTelemetry('cleanimage-os', 'reputation-hq', 'event=scan_1');
  const e2 = ssuoeBridgeService.emitAttestedTelemetry('cleanimage-os', 'reputation-hq', 'event=scan_2');
  assert.equal(e1.verified, true);
  assert.equal(e2.verified, true);
  assert.equal(e2.prevEventHash, e1.eventHash);
  assert.equal(e2.signatureBytes, 4627);
  const ledger = ssuoeBridgeService.getTelemetryLedger(10);
  assert.equal(ledger.chainContinuityVerified, true);
  assert.ok(ledger.total >= 2);

  // 8) 20 SHA-256-indexed Compliance Artifacts + CycloneDX 1.5 SBOM
  const comp = ssuoeBridgeService.getComplianceArtifactsSummary();
  assert.equal(comp.totalArtifacts, 20);
  assert.equal(comp.verifiedCount, 20);
  assert.equal(comp.allHashesVerified, true);

  // 9) Live HTTP API verification for all expanded SSUOE endpoints
  const server = createCleanImageServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  try {
    const kemRes = await fetch(`http://127.0.0.1:${port}/api/ssuoe/kem`, { method: 'POST', body: '{}' });
    assert.equal(kemRes.status, 200);
    const kemJson = (await kemRes.json()) as { sharedSecretMatch: boolean; implicitRejectionVerified: boolean };
    assert.equal(kemJson.sharedSecretMatch, true);
    assert.equal(kemJson.implicitRejectionVerified, true);

    const varRes = await fetch(`http://127.0.0.1:${port}/api/ssuoe/var`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ exposureCents: 100_000_000, volatilityBps: 250, simulations: 500 }),
    });
    assert.equal(varRes.status, 200);
    const varJson = (await varRes.json()) as { var99Cents: number; cvar99Cents: number };
    assert.ok(varJson.cvar99Cents >= varJson.var99Cents && varJson.var99Cents > 0);

    const rbRes = await fetch(`http://127.0.0.1:${port}/api/ssuoe/ring-buffer`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hostAppId: 'cleanimage-os', events: 20 }),
    });
    assert.equal(rbRes.status, 200);
    const rbJson = (await rbRes.json()) as { chainIntegrityVerified: boolean; evicted: number };
    assert.equal(rbJson.chainIntegrityVerified, true);
    assert.equal(rbJson.evicted, 4);

    const compRes = await fetch(`http://127.0.0.1:${port}/api/ssuoe/compliance`);
    assert.equal(compRes.status, 200);
    const compJson = (await compRes.json()) as { allHashesVerified: boolean; totalArtifacts: number };
    assert.equal(compJson.totalArtifacts, 20);
    assert.equal(compJson.allHashesVerified, true);

    const telPost = await fetch(`http://127.0.0.1:${port}/api/ssuoe/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hostAppId: 'cleanimage-os', subsystemId: 'api-test', payload: 'ok' }),
    });
    assert.equal(telPost.status, 201);

    const telGet = await fetch(`http://127.0.0.1:${port}/api/ssuoe/telemetry`);
    assert.equal(telGet.status, 200);
    const telJson = (await telGet.json()) as { chainContinuityVerified: boolean; total: number };
    assert.equal(telJson.chainContinuityVerified, true);
    assert.ok(telJson.total >= 3);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}
