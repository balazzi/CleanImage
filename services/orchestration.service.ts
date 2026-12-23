/**
 * CleanImage Autonomous Orchestration Facade Service
 */
import { adaptiveSecurityEngine } from '../orchestration/adaptiveEngine.ts';
import { cryptoAgility } from '../orchestration/cryptoAgility.ts';
import { runRealTimeComplianceCheck } from '../orchestration/complianceEngine.ts';
import { detectSecurityHardware } from '../orchestration/hardwareDetection.ts';
import { detectGpuAcceleration } from '../orchestration/gpuAcceleration.ts';
import { getArmOptimizationProfile } from '../orchestration/armOptimization.ts';
import { siemTelemetry } from '../orchestration/telemetry.ts';
import { autonomousSwarm20 } from '../orchestration/swarm20.ts';

export class OrchestrationService {
  public getControlPlaneStatus() {
    return {
      posture: adaptiveSecurityEngine.getPosture(),
      cryptoAgility: cryptoAgility.getState(),
      compliance: runRealTimeComplianceCheck(),
      hardware: detectSecurityHardware(),
      gpu: detectGpuAcceleration(),
      arm: getArmOptimizationProfile(),
      siemLedgerValid: siemTelemetry.verifyLedgerChain(),
      siemEventsCount: siemTelemetry.getEvents(100).length,
      swarmAgentsCount: autonomousSwarm20.getRoster().length,
    };
  }
}

export const orchestrationService = new OrchestrationService();
