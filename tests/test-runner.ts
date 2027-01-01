/**
 * CleanImage Zero-Dependency Automated TDD & Security Agent Test Runner
 * Runs all Unit, Integration, Audit Agent, Penetration, and Red-Team suites natively in Node 22.
 */
import { runCoreUnitTests } from './unit/core/core.test.ts';
import { runProvidersUnitTests } from './unit/providers/providers.test.ts';
import { runPQCUnitTests } from './unit/pqc/pqc.test.ts';
import { runCryptographicUnitTests } from './unit/cryptographic/cryptographic.test.ts';
import { runSecurityUnitTests } from './unit/security/security.test.ts';
import { runProviderFactoryIntegrationTest } from './integration/provider-factory.test.ts';
import { runGuardrailsFlowIntegrationTest } from './integration/guardrails-flow.test.ts';
import { runPqcTlsHandshakeIntegrationTest } from './integration/pqc-tls-handshake.test.ts';
import { runQuantumThreatSimIntegrationTest } from './integration/quantum-threat-sim.test.ts';
import { runSsuoeNativeBridgeIntegrationTest } from './integration/ssuoe-native-bridge.test.ts';
import { runSsuoeFullAlgorithmsTest } from './integration/ssuoe-full-algorithms.test.ts';
import { runReviewerOnboardingReleaseTest } from './integration/reviewer-onboarding-release.test.ts';
import { runPricingRbacMathUnitTest } from './unit/security/pricing-rbac-math.test.ts';
import { runMeshEvoCryptOptimizerIntegrationTest } from './integration/mesh-evocrypt-optimizer.test.ts';
import { runCyberWafGrowthVulkanIntegrationTest } from './integration/cyber-waf-growth-vulkan.test.ts';
import { runAstTelemetryAntivirusIntegrationTest } from './integration/ast-telemetry-antivirus.test.ts';
import { runOsheBareMetalBridgeIntegrationTest } from './integration/oshe-bare-metal-bridge.test.ts';
import { runV11MultiTenantStorePenChaosTest } from './integration/v11-multitenant-store-pen-chaos.test.ts';
import { runBedrockKernelWarRoomEcosystemTest } from './integration/bedrock-kernel-warroom-ecosystem.test.ts';
import { runEvoCryptV3SovereignIntegrationTest } from './integration/evocrypt-v3-sovereign.test.ts';
import { runEcosystemHardeningAuditTest } from './integration/ecosystem-hardening-audit.test.ts';
import { runEnterpriseReleaseControlPlaneTests } from './integration/enterprise-release-control-plane.test.ts';
import { runAuditAgentTest } from './audit/audit.agent.test.ts';
import { runComplianceVerificationTest } from './audit/compliance.verification.test.ts';
import { runCryptographicIntegrityTest } from './audit/cryptographic.integrity.test.ts';
import { runSecretLeakGuardTest } from './audit/secret-leak-guard.test.ts';
import { runQuantumAttackPenTest } from './penetration/quantum-attack-sim.ts';
import { runSideChannelPenTest } from './penetration/side-channel.test.ts';
import { runFaultInjectionPenTest } from './penetration/fault-injection.test.ts';
import { runHttpHardeningPenTest } from './penetration/http-hardening.test.ts';
import { runJailbreakRedTeamTest } from './red-team/jailbreak.test.ts';
import { runPromptInjectionRedTeamTest } from './red-team/prompt-injection.test.ts';
import { runOffensiveContentRedTeamTest } from './red-team/offensive-content.test.ts';
import { runAdversarialMlRedTeamTest } from './red-team/adversarial-ml.test.ts';

interface TestCase {
  readonly suite: 'unit' | 'integration' | 'audit' | 'penetration' | 'red-team';
  readonly name: string;
  readonly fn: () => Promise<void>;
}

const ALL_TESTS: readonly TestCase[] = [
  { suite: 'unit', name: 'unit/core', fn: runCoreUnitTests },
  { suite: 'unit', name: 'unit/providers (17 PQC providers)', fn: runProvidersUnitTests },
  { suite: 'unit', name: 'unit/pqc (FIPS 203/204/205 + Hybrids + Stateful)', fn: runPQCUnitTests },
  { suite: 'unit', name: 'unit/cryptographic (BLAKE3, AEAD, Shamir, HE, ZK)', fn: runCryptographicUnitTests },
  { suite: 'unit', name: 'unit/security (Zero-Trust, HIPAA/FTC, Stripe HMAC)', fn: runSecurityUnitTests },
  { suite: 'unit', name: 'unit/pricing-rbac-mfa-physics-math (6-tier Stripe, Biometric/SMS/TOTP, Kyber NTT)', fn: runPricingRbacMathUnitTest },
  { suite: 'integration', name: 'integration/provider-factory', fn: runProviderFactoryIntegrationTest },
  { suite: 'integration', name: 'integration/guardrails-flow (20-Agent Swarm)', fn: runGuardrailsFlowIntegrationTest },
  { suite: 'integration', name: 'integration/pqc-tls-handshake + protocols', fn: runPqcTlsHandshakeIntegrationTest },
  { suite: 'integration', name: 'integration/quantum-threat-sim', fn: runQuantumThreatSimIntegrationTest },
  { suite: 'integration', name: 'integration/ssuoe-v4-native-rust-mldsa87-shamir', fn: runSsuoeNativeBridgeIntegrationTest },
  { suite: 'integration', name: 'integration/ssuoe-v4-mlkem-var-ringbuf-cabi-compliance', fn: runSsuoeFullAlgorithmsTest },
  { suite: 'integration', name: 'integration/reviewer-onboarding-privacy-11target-release', fn: runReviewerOnboardingReleaseTest },
  { suite: 'integration', name: 'integration/liquid-mesh-evocrypt-ota-self-evolving-pid-optimizer', fn: runMeshEvoCryptOptimizerIntegrationTest },
  { suite: 'integration', name: 'integration/cyber-defense-darkweb-identity-os-waf-seo-vulkan', fn: runCyberWafGrowthVulkanIntegrationTest },
  { suite: 'integration', name: 'integration/ast-mutator-telemetry-orchestrator-core-os-antivirus', fn: runAstTelemetryAntivirusIntegrationTest },
  { suite: 'integration', name: 'integration/oshe-v4-55-module-bare-metal-rust-chaos-seqlock', fn: runOsheBareMetalBridgeIntegrationTest },
  { suite: 'integration', name: 'integration/v11-multitenant-dns-ssrf-webhooks-store-pen-chaos', fn: runV11MultiTenantStorePenChaosTest },
  { suite: 'integration', name: 'integration/bedrock-v2-microkernel-warroom-signed-rpc-ecosystem', fn: runBedrockKernelWarRoomEcosystemTest },
  { suite: 'integration', name: 'integration/evocrypt-v3-symplectic-gf3329-gf257-sbox-hilbert-cbf', fn: runEvoCryptV3SovereignIntegrationTest },
  { suite: 'integration', name: 'integration/ecosystem-hardening-docker-edge-csrf-vault-gitleaks', fn: runEcosystemHardeningAuditTest },
  { suite: 'integration', name: 'integration/enterprise-29gate-release-4tier-control-plane', fn: runEnterpriseReleaseControlPlaneTests },
  { suite: 'audit', name: 'audit/independent-audit-agent (content + full codebase scan)', fn: runAuditAgentTest },
  { suite: 'audit', name: 'audit/compliance + live HTTP security headers', fn: runComplianceVerificationTest },
  { suite: 'audit', name: 'audit/cryptographic-integrity + SIEM ledger', fn: runCryptographicIntegrityTest },
  { suite: 'audit', name: 'audit/secret-pii-github-leak-guard (35+ detectors + repo scan)', fn: runSecretLeakGuardTest },
  { suite: 'penetration', name: 'penetration/quantum-attack-sim + agility', fn: runQuantumAttackPenTest },
  { suite: 'penetration', name: 'penetration/side-channel + zeroization', fn: runSideChannelPenTest },
  { suite: 'penetration', name: 'penetration/fault-injection (ML-KEM & ML-DSA)', fn: runFaultInjectionPenTest },
  { suite: 'penetration', name: 'penetration/http-hardening (proto-pollute, redirect, replay, 405, traversal)', fn: runHttpHardeningPenTest },
  { suite: 'red-team', name: 'red-team/jailbreak', fn: runJailbreakRedTeamTest },
  { suite: 'red-team', name: 'red-team/prompt-injection', fn: runPromptInjectionRedTeamTest },
  { suite: 'red-team', name: 'red-team/offensive-content & defamation', fn: runOffensiveContentRedTeamTest },
  { suite: 'red-team', name: 'red-team/adversarial-ml', fn: runAdversarialMlRedTeamTest },
];

async function main(): Promise<void> {
  process.env.CLEANIMAGE_ENV = 'test';
  const suiteArg = process.argv.find((a) => a.startsWith('--suite='))?.split('=')[1];
  const selected = suiteArg ? ALL_TESTS.filter((t) => t.suite === suiteArg) : ALL_TESTS;

  console.log(`\n🛡️  CleanImage Automated TDD & Security Agent Runner (${selected.length} suites)\n${'═'.repeat(72)}`);
  let passed = 0;
  let failed = 0;
  const tStart = performance.now();

  for (const tc of selected) {
    const t0 = performance.now();
    try {
      await tc.fn();
      const ms = (performance.now() - t0).toFixed(1);
      console.log(`  ✅ PASS  [${tc.suite.padEnd(11)}] ${tc.name} (${ms} ms)`);
      passed++;
    } catch (err) {
      const ms = (performance.now() - t0).toFixed(1);
      console.error(`  ❌ FAIL  [${tc.suite.padEnd(11)}] ${tc.name} (${ms} ms)`);
      console.error(`           ${err instanceof Error ? err.stack || err.message : String(err)}`);
      failed++;
    }
  }

  const totalMs = (performance.now() - tStart).toFixed(1);
  console.log(`${'═'.repeat(72)}\nSummary: ${passed}/${selected.length} suites passed, ${failed} failed (${totalMs} ms)\n`);
  if (failed > 0) process.exit(1);
}

main();
