/**
 * CleanImage Autonomous Orchestration Facade Service
 * Wires Vault, Secure Enclave Routing, Security/Performance Optimization, P2P PQC Mesh,
 * ZK Proof Registry, Adaptive Defense, Crypto-Agility, Compliance, SIEM & 20-Agent Swarm.
 */
import { adaptiveSecurityEngine } from '../orchestration/adaptiveEngine.ts';
import { cryptoAgility } from '../orchestration/cryptoAgility.ts';
import { runRealTimeComplianceCheck } from '../orchestration/complianceEngine.ts';
import { detectSecurityHardware } from '../orchestration/hardwareDetection.ts';
import { detectGpuAcceleration } from '../orchestration/gpuAcceleration.ts';
import { getArmOptimizationProfile } from '../orchestration/armOptimization.ts';
import { routeToSecureEnclave } from '../orchestration/enclaveRouting.ts';
import { optimizeSecurityPerformance } from '../orchestration/performanceOptimizer.ts';
import { siemTelemetry } from '../orchestration/telemetry.ts';
import { autonomousSwarm20 } from '../orchestration/swarm20.ts';
import { vaultAdapter } from '../cryptographic/keyManagement/vault.adapter.ts';
import { zkProofRegistry } from '../cryptographic/zk/proofRegistry.ts';
import { getTls13PqcPolicy } from '../protocols/tls_pqc.ts';
import { P2PSecureNode } from '../protocols/p2pSecure.ts';

const sovereignMeshNode = new P2PSecureNode();

export class OrchestrationService {
  public getControlPlaneStatus() {
    const posture = adaptiveSecurityEngine.getPosture();
    return {
      posture,
      cryptoAgility: cryptoAgility.getState(),
      tlsPqcPolicy: getTls13PqcPolicy(),
      compliance: runRealTimeComplianceCheck(),
      hardware: detectSecurityHardware(),
      gpu: detectGpuAcceleration(),
      arm: getArmOptimizationProfile(),
      enclaveRouting: routeToSecureEnclave('cleanimage-control-plane', 'corporations'),
      recommendedProfile: optimizeSecurityPerformance(posture.threatLevel, false),
      vaultMode: vaultAdapter.mode,
      p2pMeshPeerId: sovereignMeshNode.identity.peerId,
      verifiedZkProofsStored: zkProofRegistry.list().length,
      siemLedgerValid: siemTelemetry.verifyLedgerChain(),
      siemEventsCount: siemTelemetry.getEvents(100).length,
      swarmAgentsCount: autonomousSwarm20.getRoster().length,
    };
  }
}

export const orchestrationService = new OrchestrationService();
