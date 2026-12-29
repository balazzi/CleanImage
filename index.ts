/**
 * CleanImage — Main Entry Point & Complete Public SDK Exports
 * Zero-dependency AI-Quantum Reputation Management, Post-Quantum Cryptographic Fortress,
 * SSUOE v4.0 Native Rust Engine & CleanImageOS.
 */
import { pathToFileURL } from 'node:url';
import { startCleanImageServer, createCleanImageServer } from './server.ts';
import { defaultConfig } from './core/config.ts';
import { securityLogger } from './utils/logger.ts';

export { defaultConfig, loadZeroTrustConfig, CLEANIMAGE_PRICING_TIERS } from './core/config.ts';
export { featureFlags, FEATURE_FLAGS } from './core/featureFlags.ts';
export { defaultGuardrails, HardcoreGuardrailEngine, redactPII } from './core/guardrails.ts';
export { coreRegistry, VerifiedRegistry } from './core/registry.ts';
export { pqcService, PQCService } from './pqc/pqc.service.ts';
export { pqcRegistry } from './pqc/registry.ts';
export { cryptoAIService, CryptoAIService } from './cryptographic/cryptoAI.service.ts';
export { vaultAdapter, VaultAdapter } from './cryptographic/keyManagement/vault.adapter.ts';
export { zkProofRegistry, ZKProofRegistry } from './cryptographic/zk/proofRegistry.ts';
export { quantumService } from './services/quantum.service.ts';
export { quantumAIService, QuantumAIService } from './quantum/quantumAI.service.ts';
export { securityService } from './services/security.service.ts';
export { securityAIService, CleanImageAuditAgent } from './security/securityAI.service.ts';
export { modelingService } from './services/modeling.service.ts';
export { quantumThreatModeler } from './modeling/quantumThreatModel.ts';
export { encryptedInferenceService, EncryptedInferenceService } from './services/encryptedInference.service.ts';
export { orchestrationService, OrchestrationService } from './services/orchestration.service.ts';
export { autonomousSwarm20, AutonomousSwarm20 } from './orchestration/swarm20.ts';
export { adaptiveSecurityEngine } from './orchestration/adaptiveEngine.ts';
export { cryptoAgility } from './orchestration/cryptoAgility.ts';
export { routeToSecureEnclave } from './orchestration/enclaveRouting.ts';
export { optimizeSecurityPerformance } from './orchestration/performanceOptimizer.ts';
export { siemTelemetry } from './orchestration/telemetry.ts';
export { P2PSecureNode } from './protocols/p2pSecure.ts';
export { getTls13PqcPolicy } from './protocols/tls_pqc.ts';
export { SECURITY_PROMPTS } from './prompts/securityPrompts.ts';
export { createWebAuthnChallenge } from './platform/pwa/webAuthn.ts';
export { getServerSecurityPosture } from './platform/server/hsmTee.ts';
export { providerFactory } from './providers/factory.ts';
export { aiService } from './services/ai.service.ts';
export { reputationService } from './services/reputation.service.ts';
export { moderationService } from './services/moderation.service.ts';
export { encryptedMemoryService } from './services/memory.service.ts';
export { stripeService } from './services/stripe.service.ts';
export { supabaseService } from './services/supabase.service.ts';
export { ssuoeBridgeService } from './services/ssuoeBridge.service.ts';
export { reviewerOnboardingService } from './services/reviewerOnboarding.service.ts';
export { DETERMINISTIC_PRICING_CATALOG, getCatalogChecksum, resolveAutofilledStripeIds } from './core/pricingCatalog.ts';
export { quantumAuthRbac, QuantumAuthRbacEngine, computeTotpCode } from './security/quantumAuthRbac.ts';
export {
  kyberForwardNtt,
  kyberInverseNtt,
  kyberNegacyclicMultiply,
  simulateQuantumHamiltonianEvolution,
  computeRenyiEntropySuite,
  solveReputationRecoveryDynamics,
  runQuantumPhysicsMathDiagnostics,
} from './cryptographic/quantumPhysicsMath.ts';
export { liquidMeshEvoCrypt, LiquidMeshEvoCryptEngine } from './orchestration/liquidMeshEvoCrypt.ts';
export { dynamicResourceOptimizer, DynamicResourceOptimizer } from './orchestration/dynamicResourceOptimizer.ts';
export {
  scanPayloadForCyberThreats,
  darkWebMonitor,
  identityShield,
  nativeOsFirewallWaf,
} from './security/cyberDefenseSuite.ts';
export { growthMarketingSeoService, GrowthMarketingSeoService } from './services/growthMarketingSeo.service.ts';
export { getVulkanGraphicsPosture, VULKAN_QUALITY_PRESETS } from './platform/vulkan/vulkan_pipeline_config.ts';
export { astMutator, AstMutatorEngine, tokenizeSource, parseStructuralAst } from './security/astMutator.ts';
export { autonomousOsAntivirus, AutonomousOsAntivirusEngine } from './security/autonomousOsAntivirus.ts';
export { quantumTelemetryOrchestrator, QuantumTelemetryOrchestrator } from './orchestration/quantumTelemetryOrchestrator.ts';
export { osheBridgeService, OsheBridgeService } from './services/osheBridge.service.ts';
export { OsheZeroCopySeqlockBus, OSHE_WGSL_NTT_KERNEL, detectOsheRuntimeTarget } from './platform/web/osheBridge.ts';
export {
  multiTenantPortalService,
  MultiTenantPortalService,
  validateWebhookUrlSafe,
} from './services/multiTenantPortal.service.ts';
export { bedrockKernel, BedrockCoreKernel } from './core/bedrockKernel.ts';
export { reputationWarRoomService, ReputationWarRoomService } from './services/reputationWarRoom.service.ts';
export { bedrockEcosystemOrchestrator, BedrockEcosystemOrchestrator } from './orchestration/bedrockEcosystemOrchestrator.ts';
export {
  evocryptV3Coordinator,
  EvoCryptV3Coordinator,
  YoshidaSymplecticPhaseRatchet,
  Gf3329DualSyndromeHealer,
  Gf257AntiRansomwareVault,
  GeneticBijectiveSBoxEvolver,
  HilbertSpaceRiftMonitor,
  LiquidRrnsComputeEngine,
  EvoCryptBedrockDefenseShield,
} from './cryptographic/evocryptV3Engine.ts';
export { mintGatewayCsrfProof, verifyGatewayCsrfProof } from './protocols/apiGatewayPQC.ts';
export { createCleanImageServer, startCleanImageServer };

// Auto-launch server when executed directly via `node --experimental-strip-types index.ts`
const isDirectRun =
  process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;

if (isDirectRun) {
  startCleanImageServer(defaultConfig.port, defaultConfig.host)
    .then(({ host, port }) => {
      securityLogger.info(`CleanImageOS (${defaultConfig.appName} v${defaultConfig.version}) running at http://${host}:${port}`, {
        pqc: defaultConfig.defaultHybridKem,
        signature: defaultConfig.defaultSignature,
        auditLevel: defaultConfig.auditLevel,
      });
    })
    .catch((err) => {
      securityLogger.error('Failed to boot CleanImageOS server', { error: String(err) });
      process.exit(1);
    });
}
