/**
 * CleanImage — Main Entry Point & Public SDK Exports
 * Zero-dependency AI-Quantum Reputation Management, Post-Quantum Cryptographic Fortress & CleanImageOS.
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
export { quantumAIService, QuantumAIService } from './quantum/quantumAI.service.ts';
export { securityAIService, CleanImageAuditAgent } from './security/securityAI.service.ts';
export { quantumThreatModeler } from './modeling/quantumThreatModel.ts';
export { autonomousSwarm20, AutonomousSwarm20 } from './orchestration/swarm20.ts';
export { adaptiveSecurityEngine } from './orchestration/adaptiveEngine.ts';
export { cryptoAgility } from './orchestration/cryptoAgility.ts';
export { siemTelemetry } from './orchestration/telemetry.ts';
export { providerFactory } from './providers/factory.ts';
export { aiService } from './services/ai.service.ts';
export { reputationService } from './services/reputation.service.ts';
export { moderationService } from './services/moderation.service.ts';
export { encryptedMemoryService } from './services/memory.service.ts';
export { stripeService } from './services/stripe.service.ts';
export { supabaseService } from './services/supabase.service.ts';
export { ssuoeBridgeService } from './services/ssuoeBridge.service.ts';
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
