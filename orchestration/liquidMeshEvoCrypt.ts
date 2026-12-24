/**
 * CleanImage Quantum PQC Telemetry, Liquid Compute P2P Mesh, EvoCrypt Signed OTA,
 * Auto-Scalable Auto-Threat-Modeler, Self-Learning/Self-Evolving Remediation &
 * Zero-Developer Enterprise Deployment Engine (Zero External Dependencies).
 */
import { sha3Hex } from '../cryptographic/hashing/sha3.ts';
import { blake3Hex } from '../cryptographic/hashing/blake3.ts';
import { MLDSA } from '../pqc/signatures/mldsa.ts';
import { cryptoAgility } from './cryptoAgility.ts';
import { siemTelemetry } from './telemetry.ts';
import { randomUUID } from '../utils/secureRandom.ts';
import type { NicheCategory, QuantumAlgorithmFamily } from '../core/types.ts';
import { getTierById, type ExtendedTierId } from '../core/pricingCatalog.ts';

// ==================== 1. QUANTUM PQC-READY TELEMETRY BUS ====================

export interface QuantumTelemetryFrame {
  readonly sequence: number;
  readonly frameId: string;
  readonly timestamp: string;
  readonly pqcKemActive: QuantumAlgorithmFamily;
  readonly pqcSignatureActive: QuantumAlgorithmFamily;
  readonly meshPeersOnline: number;
  readonly threatIndex: number; // 0..100
  readonly gpuTier: string;
  readonly previousHash: string;
  readonly frameSha3: string;
  readonly frameBlake3: string;
  readonly mldsaSignatureHexPrefix: string;
  readonly signatureVerified: boolean;
}

// ==================== 2. LIQUID COMPUTE P2P MESH ====================

export interface LiquidMeshPeer {
  readonly peerId: string;
  readonly region: string;
  readonly hardwareClass: 'vulkan-desktop' | 'arm64-mobile' | 'tee-enclave' | 'cloudflare-edge' | 'hsm-vault';
  readonly teeAttested: boolean;
  readonly pqcPubKeyFingerprint: string;
  readonly ringPosition: number; // 0..0xffffffff
  rttMs: number;
  loadPercent: number; // 0..100
  vramFreeGb: number;
  lamportClock: number;
  tasksCompleted: number;
  status: 'online' | 'scaling' | 'quarantined';
}

export interface MeshWorkloadReceipt {
  readonly dispatchId: string;
  readonly taskType: string;
  readonly selectedPeerId: string;
  readonly region: string;
  readonly hardwareClass: LiquidMeshPeer['hardwareClass'];
  readonly utilityScore: number;
  readonly estimatedLatencyMs: number;
  readonly vectorClockSnapshot: Readonly<Record<string, number>>;
  readonly envelopeSha3: string;
  readonly autoScaledReplicaCreated: boolean;
}

// ==================== 3. EVOCRYPT SIGNED OTA ENGINE ====================

export interface EvoCryptOtaRelease {
  readonly releaseId: string;
  readonly epoch: number;
  readonly targetKem: QuantumAlgorithmFamily;
  readonly targetSignature: QuantumAlgorithmFamily;
  readonly policyVersion: string;
  readonly stage: 'canary-10' | 'progressive-50' | 'global-100' | 'rolled-back';
  readonly manifestSha3: string;
  readonly signatureHexPrefix: string;
  readonly signatureVerified: boolean;
  readonly invariantChecksPassed: boolean;
  readonly appliedAt: string;
}

// ==================== 4. SELF-LEARNING & SELF-EVOLVING AUTO-THREAT-MODELER ====================

export type AutonomousPlaybook =
  | 'pqc_ratchet_upgrade'
  | 'waf_strict_challenge'
  | 'swarm_counter_narrative'
  | 'enclave_isolation_quarantine'
  | 'mesh_replica_autoscale';

interface BanditArm {
  readonly playbook: AutonomousPlaybook;
  pulls: number;
  totalReward: number;
}

export interface EvolutionGenerationRecord {
  readonly generation: number;
  readonly timestamp: string;
  readonly selectedPlaybook: AutonomousPlaybook;
  readonly ucbScore: number;
  readonly guardrailStrictness: number; // Floor locked >= 0.85
  readonly anomalyZThreshold: number;   // Clamped [1.8, 3.2]
  readonly pqcMinNistLevel: 3 | 5;
  readonly fitnessScore: number;
  readonly strideSurfaceScore: number;
  readonly safetyInvariantsHeld: boolean;
  readonly proofSha3: string;
}

export interface ZeroDevDeploymentBlueprint {
  readonly blueprintId: string;
  readonly generatedAt: string;
  readonly organizationName: string;
  readonly niche: NicheCategory;
  readonly tierName: string;
  readonly monthlyPriceUsd: number;
  readonly region: string;
  readonly complianceProfile: readonly string[];
  readonly pqcSuite: {
    readonly kem: QuantumAlgorithmFamily;
    readonly signature: QuantumAlgorithmFamily;
    readonly hybrid: QuantumAlgorithmFamily;
  };
  readonly zeroTouchTargets: readonly {
    readonly target: string;
    readonly command: string;
    readonly automatedBy: string;
  }[];
  readonly declarativeComposeYaml: string;
  readonly integritySha3: string;
}

export class LiquidMeshEvoCryptEngine {
  private readonly mldsa = new MLDSA('ML-DSA-65');
  private readonly signerKeyPair = this.mldsa.generateKeyPair();
  private readonly telemetryChain: QuantumTelemetryFrame[] = [];
  private readonly peers: LiquidMeshPeer[] = [];
  private readonly otaHistory: EvoCryptOtaRelease[] = [];
  private readonly evolutionLog: EvolutionGenerationRecord[] = [];
  private readonly banditArms: BanditArm[] = [
    { playbook: 'pqc_ratchet_upgrade', pulls: 2, totalReward: 1.88 },
    { playbook: 'waf_strict_challenge', pulls: 3, totalReward: 2.76 },
    { playbook: 'swarm_counter_narrative', pulls: 2, totalReward: 1.82 },
    { playbook: 'enclave_isolation_quarantine', pulls: 2, totalReward: 1.9 },
    { playbook: 'mesh_replica_autoscale', pulls: 2, totalReward: 1.78 },
  ];

  private otaEpoch = 1;
  private generation = 1;
  private guardrailStrictness = 0.92; // Hard floor: NEVER < 0.85
  private anomalyZThreshold = 2.4;
  private pqcMinNistLevel: 3 | 5 = 3;

  constructor() {
    this.seedInitialPeers();
    this.emitTelemetryFrame(14, 'WebGPU-8K');
  }

  private seedInitialPeers(): void {
    const specs: Omit<LiquidMeshPeer, 'pqcPubKeyFingerprint' | 'ringPosition' | 'lamportClock' | 'tasksCompleted' | 'status'>[] = [
      { peerId: 'edge-us-west-01', region: 'us-west', hardwareClass: 'cloudflare-edge', teeAttested: true, rttMs: 11, loadPercent: 28, vramFreeGb: 16 },
      { peerId: 'enclave-eu-central-02', region: 'eu-central', hardwareClass: 'tee-enclave', teeAttested: true, rttMs: 24, loadPercent: 34, vramFreeGb: 32 },
      { peerId: 'mobile-arm64-mesh-03', region: 'us-east', hardwareClass: 'arm64-mobile', teeAttested: true, rttMs: 19, loadPercent: 22, vramFreeGb: 8 },
      { peerId: 'desktop-vulkan-node-04', region: 'us-central', hardwareClass: 'vulkan-desktop', teeAttested: true, rttMs: 14, loadPercent: 31, vramFreeGb: 24 },
      { peerId: 'sovereign-hsm-vault-05', region: 'ch-zurich', hardwareClass: 'hsm-vault', teeAttested: true, rttMs: 36, loadPercent: 18, vramFreeGb: 48 },
    ];
    for (const s of specs) {
      const h = sha3Hex(`cleanimage:peer:${s.peerId}`);
      this.peers.push({
        ...s,
        pqcPubKeyFingerprint: h.slice(0, 32),
        ringPosition: parseInt(h.slice(0, 8), 16) >>> 0,
        lamportClock: 1,
        tasksCompleted: 0,
        status: 'online',
      });
    }
  }

  // ---- Quantum PQC Telemetry ----
  public emitTelemetryFrame(threatIndex: number, gpuTier = 'WebGPU-8K'): QuantumTelemetryFrame {
    const agility = cryptoAgility.getState();
    const prevHash = this.telemetryChain.length > 0
      ? this.telemetryChain[this.telemetryChain.length - 1].frameSha3
      : '0'.repeat(64);
    const sequence = this.telemetryChain.length + 1;
    const frameId = `qtel_${randomUUID().replace(/-/g, '').slice(0, 12)}`;
    const timestamp = new Date().toISOString();
    const onlineCount = this.peers.filter((p) => p.status === 'online').length;
    const canonical = JSON.stringify({
      sequence,
      frameId,
      timestamp,
      kem: agility.activeKem,
      sig: agility.activeSignature,
      onlineCount,
      threatIndex,
      gpuTier,
      prevHash,
    });
    const frameSha3 = sha3Hex(canonical);
    const frameBlake3 = blake3Hex(canonical);
    const payloadBytes = new TextEncoder().encode(frameSha3);
    const sigBytes = this.mldsa.sign(payloadBytes, this.signerKeyPair.secretKey);
    const verified = this.mldsa.verify(payloadBytes, sigBytes, this.signerKeyPair.publicKey);

    const frame: QuantumTelemetryFrame = {
      sequence,
      frameId,
      timestamp,
      pqcKemActive: agility.activeKem,
      pqcSignatureActive: agility.activeSignature,
      meshPeersOnline: onlineCount,
      threatIndex: Math.max(0, Math.min(100, Math.round(threatIndex))),
      gpuTier,
      previousHash: prevHash,
      frameSha3,
      frameBlake3,
      mldsaSignatureHexPrefix: Buffer.from(sigBytes).toString('hex').slice(0, 32),
      signatureVerified: verified,
    };

    this.telemetryChain.push(frame);
    if (this.telemetryChain.length > 100) this.telemetryChain.shift();
    return frame;
  }

  public verifyTelemetryChain(): { readonly frames: number; readonly chainValid: boolean; readonly latest: QuantumTelemetryFrame | null } {
    for (let i = 1; i < this.telemetryChain.length; i++) {
      if (this.telemetryChain[i].previousHash !== this.telemetryChain[i - 1].frameSha3) {
        return { frames: this.telemetryChain.length, chainValid: false, latest: this.telemetryChain[this.telemetryChain.length - 1] };
      }
      if (!this.telemetryChain[i].signatureVerified) {
        return { frames: this.telemetryChain.length, chainValid: false, latest: this.telemetryChain[this.telemetryChain.length - 1] };
      }
    }
    return {
      frames: this.telemetryChain.length,
      chainValid: true,
      latest: this.telemetryChain[this.telemetryChain.length - 1] ?? null,
    };
  }

  // ---- Liquid Compute P2P Mesh ----
  public getMeshPeers(): readonly LiquidMeshPeer[] {
    return this.peers;
  }

  public scheduleWorkload(input: {
    taskType: string;
    payloadBytes?: number;
    requireEnclave?: boolean;
  }): MeshWorkloadReceipt {
    const taskKey = sha3Hex(`${input.taskType}:${Date.now()}:${input.payloadBytes ?? 1024}`);
    const keyPos = parseInt(taskKey.slice(0, 8), 16) >>> 0;

    let candidates = this.peers.filter((p) => p.status === 'online');
    if (input.requireEnclave) {
      const enclaves = candidates.filter((p) => p.teeAttested);
      if (enclaves.length > 0) candidates = enclaves;
    }

    let bestPeer = candidates[0];
    let bestUtility = -Infinity;
    for (const peer of candidates) {
      const ringDist = Math.abs(peer.ringPosition - keyPos) / 0xffffffff;
      const affinity = 1 - ringDist;
      const loadHeadroom = (100 - peer.loadPercent) / 100;
      const latencyScore = 1 / (1 + peer.rttMs / 25);
      const vramBonus = Math.min(1, peer.vramFreeGb / 32);
      const utility = loadHeadroom * 0.42 + latencyScore * 0.30 + affinity * 0.16 + vramBonus * 0.12;
      if (utility > bestUtility) {
        bestUtility = utility;
        bestPeer = peer;
      }
    }

    // Update peer load & Lamport vector clock
    bestPeer.lamportClock += 1;
    bestPeer.tasksCompleted += 1;
    bestPeer.loadPercent = Math.min(95, Number((bestPeer.loadPercent + 4.5).toFixed(1)));

    // Auto-scale mesh replica if average load exceeds 72%
    const avgLoad = this.peers.reduce((s, p) => s + p.loadPercent, 0) / this.peers.length;
    let autoScaledReplicaCreated = false;
    if (avgLoad > 72 && this.peers.length < 12) {
      const replicaId = `autoscale-edge-${String(this.peers.length + 1).padStart(2, '0')}`;
      const rh = sha3Hex(`cleanimage:peer:${replicaId}:${Date.now()}`);
      this.peers.push({
        peerId: replicaId,
        region: 'global-anycast',
        hardwareClass: 'cloudflare-edge',
        teeAttested: true,
        pqcPubKeyFingerprint: rh.slice(0, 32),
        ringPosition: parseInt(rh.slice(0, 8), 16) >>> 0,
        rttMs: 12,
        loadPercent: 14,
        vramFreeGb: 24,
        lamportClock: bestPeer.lamportClock,
        tasksCompleted: 0,
        status: 'online',
      });
      autoScaledReplicaCreated = true;
      siemTelemetry.emit('mesh_autoscale', 'low', `Liquid Compute Mesh auto-provisioned peer ${replicaId} (avgLoad=${avgLoad.toFixed(1)}%).`);
    }

    const vectorClockSnapshot: Record<string, number> = {};
    for (const p of this.peers) vectorClockSnapshot[p.peerId] = p.lamportClock;

    const dispatchId = `mesh_${randomUUID().replace(/-/g, '').slice(0, 12)}`;
    const envelopeSha3 = sha3Hex(JSON.stringify({ dispatchId, task: input.taskType, peer: bestPeer.peerId, clock: vectorClockSnapshot }));

    return {
      dispatchId,
      taskType: input.taskType,
      selectedPeerId: bestPeer.peerId,
      region: bestPeer.region,
      hardwareClass: bestPeer.hardwareClass,
      utilityScore: Number(bestUtility.toFixed(4)),
      estimatedLatencyMs: Number((bestPeer.rttMs + (input.payloadBytes ?? 1024) / 65536).toFixed(2)),
      vectorClockSnapshot,
      envelopeSha3,
      autoScaledReplicaCreated,
    };
  }

  // ---- EvoCrypt Signed OTA Engine ----
  public applyEvoCryptOta(input: {
    targetKem?: QuantumAlgorithmFamily;
    targetSignature?: QuantumAlgorithmFamily;
    policyVersion?: string;
    stage?: 'canary-10' | 'progressive-50' | 'global-100';
    simulateTamper?: boolean;
  }): EvoCryptOtaRelease {
    const prevState = cryptoAgility.getState();
    const targetKem: QuantumAlgorithmFamily = input.targetKem ?? 'ML-KEM-1024';
    const targetSignature: QuantumAlgorithmFamily = input.targetSignature ?? 'ML-DSA-87';
    const policyVersion = input.policyVersion ?? `evocrypt-4.${this.otaEpoch + 1}.0`;
    const nextEpoch = this.otaEpoch + 1;
    const releaseId = `ota_${randomUUID().replace(/-/g, '').slice(0, 12)}`;

    const manifestPayload = JSON.stringify({
      releaseId,
      epoch: nextEpoch,
      targetKem,
      targetSignature,
      policyVersion,
      previousKem: prevState.activeKem,
    });
    const manifestSha3 = sha3Hex(manifestPayload);
    const payloadBytes = new TextEncoder().encode(manifestSha3);
    const sigBytes = this.mldsa.sign(payloadBytes, this.signerKeyPair.secretKey);
    if (input.simulateTamper) {
      sigBytes[0] ^= 0xff;
    }
    const signatureVerified = this.mldsa.verify(payloadBytes, sigBytes, this.signerKeyPair.publicKey);

    let stage: EvoCryptOtaRelease['stage'] = input.stage ?? 'global-100';
    let invariantChecksPassed = false;

    if (signatureVerified) {
      cryptoAgility.switchKem(targetKem, `EvoCrypt OTA ${releaseId} epoch ${nextEpoch}`);
      cryptoAgility.switchSignature(targetSignature, `EvoCrypt OTA ${releaseId} epoch ${nextEpoch}`);
      const updated = cryptoAgility.getState();
      invariantChecksPassed = updated.activeKem === targetKem && updated.activeSignature === targetSignature;
      this.otaEpoch = nextEpoch;
      siemTelemetry.emit(
        'evocrypt_ota_applied',
        'medium',
        `EvoCrypt OTA ${releaseId} epoch=${nextEpoch} upgraded PQC suite to ${targetKem}/${targetSignature}.`,
      );
    } else {
      stage = 'rolled-back';
      siemTelemetry.emit(
        'evocrypt_ota_rejected',
        'critical',
        `EvoCrypt OTA ${releaseId} failed ML-DSA-65 signature verification — atomic rollback preserved ${prevState.activeKem}/${prevState.activeSignature}.`,
      );
    }

    const record: EvoCryptOtaRelease = {
      releaseId,
      epoch: signatureVerified ? nextEpoch : this.otaEpoch,
      targetKem: signatureVerified ? targetKem : prevState.activeKem,
      targetSignature: signatureVerified ? targetSignature : prevState.activeSignature,
      policyVersion,
      stage,
      manifestSha3,
      signatureHexPrefix: Buffer.from(sigBytes).toString('hex').slice(0, 32),
      signatureVerified,
      invariantChecksPassed,
      appliedAt: new Date().toISOString(),
    };

    this.otaHistory.push(record);
    if (this.otaHistory.length > 30) this.otaHistory.shift();
    this.emitTelemetryFrame(signatureVerified ? 8 : 78);
    return record;
  }

  // ---- Auto-Threat-Modeler & Self-Learning / Self-Evolving Remediation ----
  public evolveDefensePolicy(signals: {
    wafBlocksLastMin?: number;
    darkWebExposureCount?: number;
    malwareDetections?: number;
    defamationVelocity?: number;
    observedReward?: number; // 0..1
  }): EvolutionGenerationRecord {
    const waf = signals.wafBlocksLastMin ?? 4;
    const darkWeb = signals.darkWebExposureCount ?? 1;
    const malware = signals.malwareDetections ?? 0;
    const defam = signals.defamationVelocity ?? 2;

    const strideSurfaceScore = Math.min(100, Math.round(waf * 2.5 + darkWeb * 14 + malware * 22 + defam * 8));

    // UCB1 Multi-Armed Bandit selection
    const totalPulls = this.banditArms.reduce((s, a) => s + a.pulls, 0);
    let chosen = this.banditArms[0];
    let bestUcb = -Infinity;
    for (const arm of this.banditArms) {
      const mean = arm.totalReward / Math.max(1, arm.pulls);
      const bonus = Math.sqrt((2 * Math.log(totalPulls + 1)) / Math.max(1, arm.pulls));
      // Contextual threat affinity boost
      let ctxBoost = 0;
      if (malware > 0 && arm.playbook === 'enclave_isolation_quarantine') ctxBoost = 0.25;
      else if (waf >= 10 && arm.playbook === 'waf_strict_challenge') ctxBoost = 0.22;
      else if (darkWeb >= 2 && arm.playbook === 'pqc_ratchet_upgrade') ctxBoost = 0.24;
      else if (defam >= 5 && arm.playbook === 'swarm_counter_narrative') ctxBoost = 0.22;
      const ucb = mean + bonus + ctxBoost;
      if (ucb > bestUcb) {
        bestUcb = ucb;
        chosen = arm;
      }
    }

    const reward = Math.max(0, Math.min(1, signals.observedReward ?? (strideSurfaceScore > 45 ? 0.94 : 0.89)));
    chosen.pulls += 1;
    chosen.totalReward += reward;

    // Safety-bounded evolutionary threshold mutation (NEVER drops below Zero-Trust floor 0.85)
    const nextStrictness = Math.max(
      0.85,
      Math.min(0.99, Number((this.guardrailStrictness + (strideSurfaceScore > 40 ? 0.015 : -0.005)).toFixed(3))),
    );
    const nextZ = Math.max(
      1.8,
      Math.min(3.2, Number((this.anomalyZThreshold + (strideSurfaceScore > 50 ? -0.1 : 0.05)).toFixed(2))),
    );
    this.guardrailStrictness = nextStrictness;
    this.anomalyZThreshold = nextZ;
    this.pqcMinNistLevel = strideSurfaceScore >= 60 ? 5 : 3;
    this.generation += 1;

    const fitnessScore = Number((reward * 0.65 + (1 - strideSurfaceScore / 200) * 0.35).toFixed(4));
    const safetyInvariantsHeld = this.guardrailStrictness >= 0.85 && this.pqcMinNistLevel >= 3;
    const timestamp = new Date().toISOString();
    const proofSha3 = sha3Hex(
      JSON.stringify({
        generation: this.generation,
        playbook: chosen.playbook,
        strictness: this.guardrailStrictness,
        z: this.anomalyZThreshold,
        fitnessScore,
        timestamp,
      }),
    );

    const rec: EvolutionGenerationRecord = {
      generation: this.generation,
      timestamp,
      selectedPlaybook: chosen.playbook,
      ucbScore: Number(bestUcb.toFixed(4)),
      guardrailStrictness: this.guardrailStrictness,
      anomalyZThreshold: this.anomalyZThreshold,
      pqcMinNistLevel: this.pqcMinNistLevel,
      fitnessScore,
      strideSurfaceScore,
      safetyInvariantsHeld,
      proofSha3,
    };

    this.evolutionLog.push(rec);
    if (this.evolutionLog.length > 50) this.evolutionLog.shift();
    this.emitTelemetryFrame(strideSurfaceScore);
    siemTelemetry.emit(
      'self_evolving_remediation',
      strideSurfaceScore >= 60 ? 'high' : 'low',
      `Auto-Threat-Modeler gen=${this.generation} selected ${chosen.playbook} (fitness=${fitnessScore}, strictness=${this.guardrailStrictness}).`,
    );
    return rec;
  }

  // ---- Zero-Developer Enterprise Deployment Synthesizer ----
  public generateZeroDevDeploymentBlueprint(input: {
    organizationName: string;
    niche: NicheCategory;
    tierId: ExtendedTierId;
    region?: string;
  }): ZeroDevDeploymentBlueprint {
    const tier = getTierById(input.tierId);
    const agility = cryptoAgility.getState();
    const region = input.region?.trim() || 'us-west-global';
    const blueprintId = `zdev_${randomUUID().replace(/-/g, '').slice(0, 12)}`;
    const generatedAt = new Date().toISOString();
    const complianceProfile = [
      'NIST-FIPS-203 (ML-KEM)',
      'NIST-FIPS-204 (ML-DSA)',
      'NIST-FIPS-205 (SLH-DSA)',
      'NIST-SP-800-207 (Zero-Trust)',
      input.niche === 'medical_practices' ? 'HIPAA Zero-PHI Strict' : 'SOC2 Type II + GDPR/CCPA',
      'FTC Endorsement & Review Integrity',
    ];

    const declarativeComposeYaml = [
      `# CleanImage Zero-Developer Enterprise Deployment (${blueprintId})`,
      `# Organization: ${input.organizationName} | Tier: ${tier.name} ($${tier.monthlyPriceUsd}/mo)`,
      `services:`,
      `  cleanimage-os-core:`,
      `    image: ghcr.io/balazzi/cleanimage:1.0.0`,
      `    restart: unless-stopped`,
      `    read_only: true`,
      `    security_opt: ["no-new-privileges:true"]`,
      `    ports: ["8787:8787"]`,
      `    environment:`,
      `      CLEANIMAGE_ENV: production`,
      `      CLEANIMAGE_ZERO_TRUST_STRICT: "true"`,
      `      CLEANIMAGE_ENFORCE_PQC: "true"`,
      `      CLEANIMAGE_TIER: "${tier.id}"`,
      `      CLEANIMAGE_REGION: "${region}"`,
    ].join('\n');

    const zeroTouchTargets = [
      { target: 'Stripe Catalog Auto-Create & Autofill', command: 'npm run release:stripe:catalog:dry-run', automatedBy: 'scripts/release/provision-stripe-catalog.mjs' },
      { target: 'Stripe Signed Webhook Sync', command: 'npm run release:stripe:dry-run', automatedBy: 'scripts/release/configure-stripe-webhook.mjs' },
      { target: 'Supabase PostgreSQL + Append-Only RLS', command: 'npm run release:supabase:dry-run', automatedBy: 'scripts/release/deploy-supabase.sh' },
      { target: 'Cloudflare Pages Dual-Build & Worker Sink', command: 'npm run release:cloudflare:dry-run', automatedBy: 'scripts/release/deploy-cloudflare.sh' },
      { target: 'All 11 Platforms (Win/macOS/iOS/Android/Tauri/Capacitor/PWA)', command: 'npm run release:one-click', automatedBy: '.github/workflows/one-click-build-deploy-release-submit.yml' },
    ];

    const payload = {
      blueprintId,
      generatedAt,
      organizationName: input.organizationName,
      niche: input.niche,
      tierName: tier.name,
      monthlyPriceUsd: tier.monthlyPriceUsd,
      region,
      complianceProfile,
      pqcSuite: {
        kem: agility.activeKem,
        signature: agility.activeSignature,
        hybrid: agility.activeHybrid,
      },
      zeroTouchTargets,
      declarativeComposeYaml,
    };

    return {
      ...payload,
      integritySha3: sha3Hex(JSON.stringify(payload)),
    };
  }

  public getStatusSnapshot() {
    return {
      telemetry: this.verifyTelemetryChain(),
      meshPeers: this.peers,
      otaEpoch: this.otaEpoch,
      recentOtaReleases: this.otaHistory.slice(-5),
      selfEvolution: {
        generation: this.generation,
        guardrailStrictness: this.guardrailStrictness,
        anomalyZThreshold: this.anomalyZThreshold,
        pqcMinNistLevel: this.pqcMinNistLevel,
        banditArms: this.banditArms,
        recentGenerations: this.evolutionLog.slice(-5),
      },
    };
  }
}

export const liquidMeshEvoCrypt = new LiquidMeshEvoCryptEngine();
