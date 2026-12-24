/**
 * Test Suite #26:
 * Quantum PQC Telemetry Chain, Liquid Compute P2P Mesh + Auto-Scaling,
 * EvoCrypt Signed OTA + Tamper Rollback, Self-Evolving Auto-Threat-Modeler,
 * Zero-Developer Deployment Blueprint & DynamicResourceOptimizer PID Controller.
 */
import assert from 'node:assert/strict';
import { LiquidMeshEvoCryptEngine } from '../../orchestration/liquidMeshEvoCrypt.ts';
import { DynamicResourceOptimizer } from '../../orchestration/dynamicResourceOptimizer.ts';
import { cryptoAgility } from '../../orchestration/cryptoAgility.ts';

export async function runMeshEvoCryptOptimizerIntegrationTest(): Promise<void> {
  const savedKem = cryptoAgility.getState().activeKem;
  const savedSig = cryptoAgility.getState().activeSignature;

  try {
    const engine = new LiquidMeshEvoCryptEngine();
    assert.ok(engine.getMeshPeers().length >= 5);

    // 1. Liquid Compute P2P Mesh workload scheduling + consistent-hash affinity + auto-scaling
    let scaled = false;
    for (let i = 0; i < 65; i++) {
      const receipt = engine.scheduleWorkload({
        taskType: `pqc-proof-${i}`,
        payloadBytes: 4096,
        requireEnclave: true,
      });
      assert.ok(receipt.selectedPeerId.length > 0);
      assert.equal(receipt.envelopeSha3.length, 64);
      if (receipt.autoScaledReplicaCreated) scaled = true;
    }
    assert.equal(scaled, true, 'Liquid Compute P2P Mesh should auto-scale replica under sustained load');

    // 2. EvoCrypt Signed OTA upgrade + tamper rejection atomic rollback
    const okOta = engine.applyEvoCryptOta({
      targetKem: 'ML-KEM-1024',
      targetSignature: 'ML-DSA-87',
      policyVersion: 'evocrypt-test-4.2',
    });
    assert.equal(okOta.signatureVerified, true);
    assert.equal(okOta.invariantChecksPassed, true);
    assert.equal(okOta.targetKem, 'ML-KEM-1024');

    const badOta = engine.applyEvoCryptOta({
      targetKem: 'ML-KEM-512',
      targetSignature: 'ML-DSA-44',
      simulateTamper: true,
    });
    assert.equal(badOta.signatureVerified, false);
    assert.equal(badOta.stage, 'rolled-back');
    assert.equal(cryptoAgility.getState().activeKem, 'ML-KEM-1024');

    // 3. Self-Learning / Self-Evolving Auto-Threat-Modeler safety floor verification
    const gen = engine.evolveDefensePolicy({
      wafBlocksLastMin: 18,
      darkWebExposureCount: 3,
      malwareDetections: 1,
      defamationVelocity: 6,
    });
    assert.equal(gen.safetyInvariantsHeld, true);
    assert.ok(gen.guardrailStrictness >= 0.85);
    assert.equal(gen.pqcMinNistLevel, 5);

    // 4. Quantum PQC Telemetry ML-DSA-65 signed chain verification
    const chain = engine.verifyTelemetryChain();
    assert.equal(chain.chainValid, true);
    assert.ok(chain.frames >= 3);

    // 5. Zero-Developer Enterprise Deployment blueprint
    const bp = engine.generateZeroDevDeploymentBlueprint({
      organizationName: 'Apex Medical Systems',
      niche: 'medical_practices',
      tierId: 'enterprise',
    });
    assert.equal(bp.integritySha3.length, 64);
    assert.ok(bp.complianceProfile.some((c) => c.includes('HIPAA')));
    assert.ok(bp.declarativeComposeYaml.includes('CLEANIMAGE_ENFORCE_PQC: "true"'));

    // 6. DynamicResourceOptimizer PID Closed-Loop Controller
    const opt = new DynamicResourceOptimizer();
    const cool = opt.sampleAndOptimize({ simulatedCpuPercent: 20, simulatedMemoryPercent: 30, batteryPercent: 95 });
    assert.equal(cool.allocations.vulkanRenderPreset, '8K-Ultra');
    assert.equal(cool.allocations.thermalGuardActive, false);

    const hot = opt.sampleAndOptimize({ simulatedCpuPercent: 90, simulatedMemoryPercent: 86, batteryPercent: 15 });
    assert.equal(hot.allocations.vulkanRenderPreset, 'Power-Saver');
    assert.equal(hot.allocations.thermalGuardActive, true);
    assert.ok(hot.allocations.pqcBatchSize < cool.allocations.pqcBatchSize);
  } finally {
    // Restore original PQC posture so other test suites remain isolated
    cryptoAgility.switchKem(savedKem, 'test cleanup');
    cryptoAgility.switchSignature(savedSig, 'test cleanup');
  }
}
