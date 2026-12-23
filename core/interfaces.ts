/**
 * CleanImage Core Security Architecture Interfaces
 */
import type {
  AuditVerdict,
  GuardrailEvaluation,
  KEMEncapsulationResult,
  ProviderRequest,
  ProviderResponse,
  QuantumAlgorithmFamily,
  QuantumResistantKeyPair,
  SecurityContext,
  SwarmAgentReport,
  ThreatIntel,
} from './types.ts';

export interface AISecurityProvider {
  readonly name: string;
  readonly transportProfile: string;
  readonly supportsHardwareAttestation: boolean;
  readonly defaultModel: string;
  isConfigured(): boolean;
  attest(): Promise<{ verified: boolean; provider: string; digest: string; timestamp: number }>;
  complete(request: ProviderRequest): Promise<ProviderResponse>;
}

export interface GuardrailEngine {
  evaluateInput(text: string, context: SecurityContext): GuardrailEvaluation;
  evaluateOutput(text: string, context: SecurityContext): GuardrailEvaluation;
  detectThreats(text: string): readonly ThreatIntel[];
}

export interface AuditAgent {
  readonly agentId: string;
  auditContent(
    content: string,
    context: SecurityContext,
    metadata?: Record<string, unknown>,
  ): AuditVerdict;
  auditCodeArtifact(filePath: string, sourceCode: string): AuditVerdict;
  verifyVerdictSignature(verdict: AuditVerdict, content: string): boolean;
}

export interface PQCProvider {
  readonly defaultKem: QuantumAlgorithmFamily;
  readonly defaultSignature: QuantumAlgorithmFamily;
  generateKeyPair(algorithm: QuantumAlgorithmFamily): QuantumResistantKeyPair;
  encapsulate(algorithm: QuantumAlgorithmFamily, publicKey: Uint8Array): KEMEncapsulationResult;
  decapsulate(algorithm: QuantumAlgorithmFamily, ciphertext: Uint8Array, secretKey: Uint8Array): Uint8Array;
  sign(algorithm: QuantumAlgorithmFamily, message: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(
    algorithm: QuantumAlgorithmFamily,
    message: Uint8Array,
    signature: Uint8Array,
    publicKey: Uint8Array,
  ): boolean;
}

export interface CryptoPrimitiveProvider {
  encryptAesGcm(plaintext: Uint8Array, key: Uint8Array, aad?: Uint8Array): {
    ciphertext: Uint8Array;
    iv: Uint8Array;
    tag: Uint8Array;
  };
  decryptAesGcm(
    ciphertext: Uint8Array,
    key: Uint8Array,
    iv: Uint8Array,
    tag: Uint8Array,
    aad?: Uint8Array,
  ): Uint8Array;
  hashSha3(data: Uint8Array): Uint8Array;
  hashBlake3(data: Uint8Array): Uint8Array;
}

export interface QuantumBackend {
  readonly name: string;
  readonly mode: 'local-statevector' | 'remote-qpu-adapter';
  readonly maxQubits: number;
  executeCircuit(spec: {
    numQubits: number;
    gates: readonly { name: string; targets: readonly number[]; angle?: number }[];
    shots: number;
  }): Promise<{ counts: Record<string, number>; probabilities: Record<string, number>; fidelity: number }>;
}

export interface ReputationAgent {
  readonly id: string;
  readonly name: string;
  readonly squad: SwarmAgentReport['squad'];
  readonly specialty: string;
  execute(payload: {
    entityName: string;
    niche: string;
    inputText: string;
    context: SecurityContext;
  }): Promise<SwarmAgentReport>;
}
