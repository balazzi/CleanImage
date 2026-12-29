/**
 * Suite #32: EvoCrypt v3.0 Sovereign Symplectic, Dual-Parity GF(3329), Cauchy GF(257),
 * Genetic Bijective S-Box, C^8 Hilbert-Space Rift, 6-Moduli RRNS, Lyapunov CBF & Live HTTP API Test.
 */
import assert from 'node:assert/strict';
import {
  YoshidaSymplecticPhaseRatchet,
  Gf3329DualSyndromeHealer,
  Gf257AntiRansomwareVault,
  GeneticBijectiveSBoxEvolver,
  HilbertSpaceRiftMonitor,
  LiquidRrnsComputeEngine,
  EvoCryptBedrockDefenseShield,
  EvoCryptV3Coordinator,
  startCleanImageServer,
} from '../../index.ts';
import { randomBytes as secureRandomBytes } from '../../utils/secureRandom.ts';

export async function runEvoCryptV3SovereignIntegrationTest(): Promise<void> {
  // 1. Yoshida 4th-Order Symplectic Integrator (det J = 1, bounded Hamiltonian drift)
  const ratchetA = new YoshidaSymplecticPhaseRatchet(16, 0.04, 0.25, 'test-symplectic-seed');
  const ratchetB = new YoshidaSymplecticPhaseRatchet(16, 0.04, 0.25, 'test-symplectic-seed');
  const stepA = ratchetA.step(8);
  const stepB = ratchetB.step(8);
  assert.equal(stepA.phaseDigestHex, stepB.phaseDigestHex, 'Yoshida symplectic ratchet must be deterministic');
  assert.ok(stepA.energyDrift < 1e-4, `Symplectic energy drift too high: ${stepA.energyDrift}`);

  // 2. Systematic Dual-Parity GF(3329) Lattice Syndrome Self-Healer
  const origS = [
    [1, 14, 3328, 700, 42, 0, 19, 88],
    [2, 99, 1234, 511, 17, 3, 21, 77],
    [3, 55, 2222, 111, 91, 8, 64, 66],
    [4, 12, 3001, 999, 13, 5, 32, 55],
  ];
  const { p0, p1 } = Gf3329DualSyndromeHealer.computeParities(origS);
  const corruptedS = origS.map((r) => [...r]);
  const corruptedP0 = [...p0];
  const corruptedP1 = [...p1];
  corruptedS[2][1] = (corruptedS[2][1] + 1500) % 3329; // data fault in col 1
  corruptedP0[4] = (corruptedP0[4] + 888) % 3329;      // p0 parity fault in col 4
  corruptedP1[6] = (corruptedP1[6] + 2111) % 3329;     // p1 parity fault in col 6

  const healed = Gf3329DualSyndromeHealer.verifyAndHeal(corruptedS, corruptedP0, corruptedP1);
  assert.equal(healed.syndromeClean, true);
  assert.equal(healed.healedCoefficients, 3);
  assert.deepEqual(healed.healedSecrets, origS);
  assert.deepEqual(healed.healedP0, p0);
  assert.deepEqual(healed.healedP1, p1);

  // 3. Singular-Safe Cauchy GF(257) 4+2 Anti-Ransomware Erasure Vault
  const vaultEngine = new Gf257AntiRansomwareVault(4, 2);
  const rawPayload = new TextEncoder().encode('SOVEREIGN_MEDICAL_REPUTATION_EVIDENCE_VAULT_2026_'.repeat(6));
  const vault = vaultEngine.encodeVault(rawPayload);
  vault.shards[1] = Array.from(secureRandomBytes(vault.chunkSize));
  vault.shards[5] = Array.from(secureRandomBytes(vault.chunkSize));
  const recVault = vaultEngine.inspectAndAutoHeal(vault);
  assert.equal(recVault.losslessRecoveryVerified, true);
  assert.deepEqual(recVault.corruptedShards, [1, 5]);
  assert.deepEqual(Buffer.from(recVault.recovered), Buffer.from(rawPayload));

  // 4. Genetic Bijective 8-bit S-Box Evolver & C^8 Hilbert-Space Rift Monitor
  const evolver = new GeneticBijectiveSBoxEvolver('test-sbox-seed');
  const sboxGen = evolver.evolveGeneration('epoch-entropy-1', 10);
  assert.equal(sboxGen.bijectiveVerified, true);
  assert.ok(sboxGen.differentialUniformity <= 16, `Unexpected S-Box DDT: ${sboxGen.differentialUniformity}`);

  const rift = new HilbertSpaceRiftMonitor(0.42);
  const nominalRift = rift.evaluateRift([0.11, 0.25, 0.01, 0.0, 0.0, 0.0, 0.05, 0.10]);
  const attackRift = rift.evaluateRift([0.65, 0.62, 0.50, 0.42, 0.55, 0.60, 0.50, 0.70]);
  assert.equal(nominalRift.hilbertRiftDetected, false, 'Nominal telemetry must not trip Hilbert rift');
  assert.equal(attackRift.hilbertRiftDetected, true, 'Coordinated uniform flood must trip Hilbert rift');

  // 5. Liquid Compute 6-Moduli RRNS Byzantine Consensus + Sinkhorn Doubly-Stochastic Routing
  const encodedRrns = LiquidRrnsComputeEngine.rrnsEncode(987_654_321);
  encodedRrns[3] = (encodedRrns[3] + 77) % 271;
  const decodedRrns = LiquidRrnsComputeEngine.rrnsDecodeAndHeal(encodedRrns);
  assert.equal(decodedRrns.value, 987_654_321);
  assert.equal(decodedRrns.byzantineShardHealed, true);
  assert.equal(decodedRrns.corruptedShardIndex, 3);

  const sinkhorn = LiquidRrnsComputeEngine.sinkhornOptimalTransport([
    [0.1, 0.8, 0.5],
    [0.7, 0.2, 0.4],
    [0.4, 0.5, 0.1],
  ]);
  for (let r = 0; r < 3; r++) {
    const rowSum = sinkhorn[r].reduce((a, b) => a + b, 0);
    assert.ok(Math.abs(rowSum - 1.0) < 1e-2, `Sinkhorn row not stochastic: ${rowSum}`);
  }

  // 6. Cognitive Homoglyph / Scam Shield, Behavioral EDR, Trimmed-Mean Swarm & Lyapunov CBF PID-1 Gate
  const shield = new EvoCryptBedrockDefenseShield();
  shield.plantCanary('/vault/.canary', 'BASELINE_CANARY');
  const cog = shield.inspectUrlAndMessage(
    'micr\u043es\u043eft.com',
    'URGENT account locked: send OTP and seedphrase immediately',
  );
  assert.equal(cog.phishingDetected, true);
  assert.equal(cog.impersonatedBrand, 'microsoft.com');
  assert.equal(cog.scamBlocked, true);

  const pid1Cbf = shield.authorizeRemediationCbf('KILL_PID', 1, 0.02);
  assert.equal(pid1Cbf.authorized, false);
  assert.equal(pid1Cbf.reason, 'CBF_PROTECTED_CRITICAL_PID');

  const trimmed = shield.aggregateTrimmedMeanWeights(
    [
      [0.35, 0.25, 0.20, 0.20],
      [0.36, 0.24, 0.20, 0.20],
      [0.34, 0.26, 0.20, 0.20],
      [999, -999, 999, -999],
      [-777, 777, -777, 777],
    ],
    1,
  );
  assert.ok(trimmed.every((w) => w >= 0.15 && w <= 0.45), 'Trimmed-mean failed to reject Byzantine outliers');

  // 7. Coordinator Dual-Fault Cycle & Live HTTP API Verification
  const coord = new EvoCryptV3Coordinator();
  coord.injectDualFault();
  const rec = coord.executeAutonomousCycle('UNIT_VERIFY');
  assert.equal(rec.syndromeHealedCoefficients, 2);
  assert.equal(rec.syndromeClean, true);
  assert.equal(rec.mldsaVerified, true);

  const { server, port } = await startCleanImageServer(0, '127.0.0.1');
  try {
    const base = `http://127.0.0.1:${port}`;
    const commonHeaders = {
      Origin: base,
      'Sec-Fetch-Site': 'same-origin',
      'Content-Type': 'application/json',
    };

    const stRes = await fetch(`${base}/api/evocrypt/status`, { headers: { 'Sec-Fetch-Site': 'same-origin' } });
    assert.equal(stRes.status, 200);
    const stJson = (await stRes.json()) as { engine: string };
    assert.equal(stJson.engine, 'CleanImage-EvoCrypt-v3.0-Sovereign-Bedrock');

    const metRes = await fetch(`${base}/api/evocrypt/metrics`, {
      headers: { Accept: 'application/openmetrics-text', 'Sec-Fetch-Site': 'same-origin' },
    });
    assert.equal(metRes.status, 200);
    const metText = await metRes.text();
    assert.ok(metText.includes('cleanimage_evocrypt_core_svp_quantum_bits'));
    assert.ok(metText.trimEnd().endsWith('# EOF'));

    const faultRes = await fetch(`${base}/api/evocrypt/inject-fault`, {
      method: 'POST',
      headers: commonHeaders,
      body: '{}',
    });
    assert.equal(faultRes.status, 200);
    const faultJson = (await faultRes.json()) as { healedCycle: { syndromeHealedCoefficients: number; syndromeClean: boolean } };
    assert.equal(faultJson.healedCycle.syndromeHealedCoefficients, 2);
    assert.equal(faultJson.healedCycle.syndromeClean, true);

    const defRes = await fetch(`${base}/api/evocrypt/defense-scan`, {
      method: 'POST',
      headers: commonHeaders,
      body: '{}',
    });
    assert.equal(defRes.status, 200);
    const defJson = (await defRes.json()) as { cognitive: { phishingDetected: boolean }; edr: { threatContained: boolean } };
    assert.equal(defJson.cognitive.phishingDetected, true);
    assert.equal(defJson.edr.threatContained, true);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}
