/**
 * CleanImage Quantum Telemetry Orchestrator
 *
 * Unified Sovereign Telemetry Control-Plane aggregating live metrics across:
 *   - NIST FIPS 203/204/205 PQC & SSUOE v4.0 Native Rust Engine
 *   - Liquid Compute P2P Mesh, EvoCrypt OTA & Self-Evolving Auto-Threat-Modeler
 *   - DynamicResourceOptimizer (PID Controller & 4K/8K Vulkan/WebGPU LOD)
 *   - Autonomous Dynamic Core Native OS Antivirus, Core OS WAF, Dark-Web & Identity Shield
 *   - AST-Mutator Self-Hardening & Polymorphic MTD Epoch
 *   - Reputation HQ 20-Agent Swarm & SIEM Immutable Ledger
 *
 * Signs every correlated telemetry snapshot with ML-DSA-65 + SHA3-256 + BLAKE3 hash chaining
 * and exports both native JSON and OpenTelemetry OTLP-compatible metric payloads.
 */
import { sha3Hex } from '../cryptographic/hashing/sha3.ts';
import { blake3Hex } from '../cryptographic/hashing/blake3.ts';
import { MLDSA } from '../pqc/signatures/mldsa.ts';
import { cryptoAgility } from './cryptoAgility.ts';
import { liquidMeshEvoCrypt } from './liquidMeshEvoCrypt.ts';
import { dynamicResourceOptimizer } from './dynamicResourceOptimizer.ts';
import { siemTelemetry } from './telemetry.ts';
import { nativeOsFirewallWaf, darkWebMonitor, identityShield } from '../security/cyberDefenseSuite.ts';
import { autonomousOsAntivirus } from '../security/autonomousOsAntivirus.ts';
import { astMutator } from '../security/astMutator.ts';
import { ssuoeBridgeService } from '../services/ssuoeBridge.service.ts';
import { reputationService } from '../services/reputation.service.ts';
import { getVulkanGraphicsPosture } from '../platform/vulkan/vulkan_pipeline_config.ts';
import { randomUUID } from '../utils/secureRandom.ts';

export interface CorrelatedTelemetrySnapshot {
  readonly snapshotId: string;
  readonly sequence: number;
  readonly timestamp: string;
  readonly posture: 'nominal' | 'elevated' | 'critical_remediating';
  readonly globalSecurityScore: number; // 0..100
  readonly correlatedThreatIndex: number; // 0..100
  readonly subsystems: {
    readonly pqc: {
      readonly activeKem: string;
      readonly activeSignature: string;
      readonly activeHybrid: string;
      readonly ssuoeCliReady: boolean;
      readonly complianceArtifacts: number;
    };
    readonly meshAndEvoCrypt: {
      readonly peersOnline: number;
      readonly otaEpoch: number;
      readonly evolutionGeneration: number;
      readonly guardrailStrictness: number;
      readonly pqcTelemetryChainValid: boolean;
    };
    readonly resourceOptimizer: {
      readonly cpuPercent: number;
      readonly memoryPercent: number;
      readonly heapUsedMb: number;
      readonly workerConcurrency: number;
      readonly vulkanPreset: string;
      readonly energyEfficiencyScore: number;
    };
    readonly cyberAndAntivirus: {
      readonly wafBlockedTotal: number;
      readonly wafInspectedTotal: number;
      readonly avScansCompleted: number;
      readonly avQuarantinedCount: number;
      readonly avRulesEpoch: number;
      readonly darkWebActiveExposures: number;
      readonly identityBlockedActors: number;
    };
    readonly astMutator: {
      readonly polymorphicEpoch: number;
      readonly totalMutations: number;
      readonly totalRemediations: number;
    };
    readonly reputationSwarm: {
      readonly authorityScore: number;
      readonly highRiskAlerts: number;
      readonly activeCampaigns: number;
      readonly siemLedgerValid: boolean;
    };
    readonly graphicsVulkan: {
      readonly activePresetWidth: number;
      readonly activePresetHeight: number;
      readonly hdrColorSpace: string;
    };
  };
  readonly autoRemediationTriggered: boolean;
  readonly previousHash: string;
  readonly snapshotSha3: string;
  readonly snapshotBlake3: string;
  readonly mldsaSignatureHexPrefix: string;
  readonly signatureVerified: boolean;
}

export class QuantumTelemetryOrchestrator {
  private readonly mldsa = new MLDSA('ML-DSA-65');
  private readonly signerKeyPair = this.mldsa.generateKeyPair();
  private readonly snapshots: CorrelatedTelemetrySnapshot[] = [];

  public captureCorrelatedSnapshot(opts?: { triggerAutoRemediationIfElevated?: boolean }): CorrelatedTelemetrySnapshot {
    const agility = cryptoAgility.getState();
    const ssuoe = ssuoeBridgeService.getStatus();
    const mesh = liquidMeshEvoCrypt.getStatusSnapshot();
    const opt = dynamicResourceOptimizer.sampleAndOptimize();
    const waf = nativeOsFirewallWaf.getStatus();
    const av = autonomousOsAntivirus.getEngineStatus();
    const dwExposures = darkWebMonitor.listExposures();
    const idStatus = identityShield.getStatus();
    const astStatus = astMutator.getStatus();
    const rep = reputationService.getOverview();
    const vk = getVulkanGraphicsPosture(opt.allocations.vulkanRenderPreset);
    const siemValid = siemTelemetry.verifyLedgerChain();

    const darkWebActive = dwExposures.filter((e) => e.status !== 'removed_verified').length;
    const correlatedThreatIndex = Math.min(
      100,
      Math.round(
        waf.blockedTotal * 3 +
          av.quarantineVaultItems.length * 14 +
          darkWebActive * 11 +
          rep.highRiskDefamationAlerts * 7,
      ),
    );

    let autoRemediationTriggered = false;
    if (opts?.triggerAutoRemediationIfElevated && correlatedThreatIndex >= 35) {
      liquidMeshEvoCrypt.evolveDefensePolicy({
        wafBlocksLastMin: waf.blockedTotal,
        darkWebExposureCount: darkWebActive,
        malwareDetections: av.quarantineVaultItems.length,
        defamationVelocity: rep.highRiskDefamationAlerts,
      });
      autonomousOsAntivirus.runAutonomousSweep();
      autoRemediationTriggered = true;
    }

    const posture: CorrelatedTelemetrySnapshot['posture'] =
      correlatedThreatIndex >= 65
        ? 'critical_remediating'
        : correlatedThreatIndex >= 30
          ? 'elevated'
          : 'nominal';

    const globalSecurityScore = Math.max(
      40,
      Math.min(
        100,
        Math.round(
          98 -
            correlatedThreatIndex * 0.25 +
            (siemValid ? 2 : -15) +
            (mesh.telemetry.chainValid ? 0 : -15),
        ),
      ),
    );

    const sequence = this.snapshots.length + 1;
    const snapshotId = `qto_${randomUUID().replace(/-/g, '').slice(0, 12)}`;
    const timestamp = new Date().toISOString();
    const previousHash =
      this.snapshots.length > 0 ? this.snapshots[this.snapshots.length - 1].snapshotSha3 : '0'.repeat(64);

    const subsystems: CorrelatedTelemetrySnapshot['subsystems'] = {
      pqc: {
        activeKem: agility.activeKem,
        activeSignature: agility.activeSignature,
        activeHybrid: agility.activeHybrid,
        ssuoeCliReady: ssuoe.cliBinaryAvailable,
        complianceArtifacts: ssuoe.artifacts.complianceArtifactsIndexed,
      },
      meshAndEvoCrypt: {
        peersOnline: mesh.meshPeers.filter((p) => p.status === 'online').length,
        otaEpoch: mesh.otaEpoch,
        evolutionGeneration: mesh.selfEvolution.generation,
        guardrailStrictness: mesh.selfEvolution.guardrailStrictness,
        pqcTelemetryChainValid: mesh.telemetry.chainValid,
      },
      resourceOptimizer: {
        cpuPercent: opt.hostMetrics.cpuUtilizationPercent,
        memoryPercent: opt.hostMetrics.memoryUsedPercent,
        heapUsedMb: opt.hostMetrics.heapUsedMb,
        workerConcurrency: opt.allocations.workerConcurrency,
        vulkanPreset: opt.allocations.vulkanRenderPreset,
        energyEfficiencyScore: opt.allocations.energyEfficiencyScore,
      },
      cyberAndAntivirus: {
        wafBlockedTotal: waf.blockedTotal,
        wafInspectedTotal: waf.inspectedTotal,
        avScansCompleted: av.scansCompleted,
        avQuarantinedCount: av.quarantineVaultItems.length,
        avRulesEpoch: av.rulesEpoch,
        darkWebActiveExposures: darkWebActive,
        identityBlockedActors: idStatus.blockedActorsCount,
      },
      astMutator: {
        polymorphicEpoch: astStatus.polymorphicEpoch,
        totalMutations: astStatus.totalMutations,
        totalRemediations: astStatus.totalRemediations,
      },
      reputationSwarm: {
        authorityScore: rep.authorityScore,
        highRiskAlerts: rep.highRiskDefamationAlerts,
        activeCampaigns: rep.activeRestorationCampaigns,
        siemLedgerValid: siemValid,
      },
      graphicsVulkan: {
        activePresetWidth: vk.activePreset.width,
        activePresetHeight: vk.activePreset.height,
        hdrColorSpace: vk.activePreset.hdrColorSpace,
      },
    };

    const canonical = JSON.stringify({
      snapshotId,
      sequence,
      timestamp,
      posture,
      globalSecurityScore,
      correlatedThreatIndex,
      subsystems,
      previousHash,
    });
    const snapshotSha3 = sha3Hex(canonical);
    const snapshotBlake3 = blake3Hex(canonical);
    const sigBytes = this.mldsa.sign(new TextEncoder().encode(snapshotSha3), this.signerKeyPair.secretKey);
    const signatureVerified = this.mldsa.verify(
      new TextEncoder().encode(snapshotSha3),
      sigBytes,
      this.signerKeyPair.publicKey,
    );

    const snap: CorrelatedTelemetrySnapshot = {
      snapshotId,
      sequence,
      timestamp,
      posture,
      globalSecurityScore,
      correlatedThreatIndex,
      subsystems,
      autoRemediationTriggered,
      previousHash,
      snapshotSha3,
      snapshotBlake3,
      mldsaSignatureHexPrefix: Buffer.from(sigBytes).toString('hex').slice(0, 32),
      signatureVerified,
    };

    this.snapshots.push(snap);
    if (this.snapshots.length > 60) this.snapshots.shift();
    return snap;
  }

  public getOrchestratorDashboardState() {
    const latest =
      this.snapshots.length > 0
        ? this.snapshots[this.snapshots.length - 1]
        : this.captureCorrelatedSnapshot();
    let chainValid = true;
    for (let i = 1; i < this.snapshots.length; i++) {
      if (this.snapshots[i].previousHash !== this.snapshots[i - 1].snapshotSha3 || !this.snapshots[i].signatureVerified) {
        chainValid = false;
        break;
      }
    }
    return {
      orchestrator: 'CleanImage Quantum Telemetry Orchestrator v1.0',
      chainValid,
      historyLength: this.snapshots.length,
      latest,
      history: this.snapshots.slice(-12),
    };
  }

  /**
   * OpenTelemetry OTLP/JSON 1.0 compatible metric payload for zero-dep enterprise SIEM ingestion.
   */
  public exportOtlpMetrics() {
    const latest = this.captureCorrelatedSnapshot();
    const nowUnixNano = String(BigInt(Date.now()) * 1_000_000n);
    return {
      resourceMetrics: [
        {
          resource: {
            attributes: [
              { key: 'service.name', value: { stringValue: 'cleanimage-os' } },
              { key: 'pqc.active_kem', value: { stringValue: latest.subsystems.pqc.activeKem } },
              { key: 'pqc.active_signature', value: { stringValue: latest.subsystems.pqc.activeSignature } },
              { key: 'telemetry.snapshot_sha3', value: { stringValue: latest.snapshotSha3 } },
            ],
          },
          scopeMetrics: [
            {
              scope: { name: 'cleanimage.quantum.telemetry.orchestrator', version: '1.0.0' },
              metrics: [
                { name: 'cleanimage.security.global_score', gauge: { dataPoints: [{ timeUnixNano: nowUnixNano, asDouble: latest.globalSecurityScore }] } },
                { name: 'cleanimage.threat.correlated_index', gauge: { dataPoints: [{ timeUnixNano: nowUnixNano, asDouble: latest.correlatedThreatIndex }] } },
                { name: 'cleanimage.reputation.authority_score', gauge: { dataPoints: [{ timeUnixNano: nowUnixNano, asDouble: latest.subsystems.reputationSwarm.authorityScore }] } },
                { name: 'cleanimage.waf.blocked_total', sum: { dataPoints: [{ timeUnixNano: nowUnixNano, asInt: latest.subsystems.cyberAndAntivirus.wafBlockedTotal }] } },
                { name: 'cleanimage.antivirus.quarantined_count', gauge: { dataPoints: [{ timeUnixNano: nowUnixNano, asInt: latest.subsystems.cyberAndAntivirus.avQuarantinedCount }] } },
                { name: 'cleanimage.ast_mutator.remediations_total', sum: { dataPoints: [{ timeUnixNano: nowUnixNano, asInt: latest.subsystems.astMutator.totalRemediations }] } },
                { name: 'cleanimage.optimizer.energy_efficiency', gauge: { dataPoints: [{ timeUnixNano: nowUnixNano, asDouble: latest.subsystems.resourceOptimizer.energyEfficiencyScore }] } },
              ],
            },
          ],
        },
      ],
    };
  }
}

export const quantumTelemetryOrchestrator = new QuantumTelemetryOrchestrator();
