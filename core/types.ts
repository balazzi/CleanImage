/**
 * CleanImage Core Security, PQC, Quantum & Reputation Types
 * Zero-dependency TypeScript definitions (Node 22 native strip-types compatible).
 */

export type ThreatSeverity = 'none' | 'low' | 'medium' | 'high' | 'critical';

export type ComplianceFramework =
  | 'NIST-FIPS-203'
  | 'NIST-FIPS-204'
  | 'NIST-FIPS-205'
  | 'NIST-SP-800-53'
  | 'NIST-SP-800-207'
  | 'BSI-TR-02102'
  | 'ANSSI-PQC'
  | 'GDPR'
  | 'CCPA'
  | 'HIPAA'
  | 'SOC2'
  | 'FTC-REVIEWS';

export type NicheCategory =
  | 'restaurants'
  | 'medical_practices'
  | 'small_businesses'
  | 'b2b'
  | 'home_services'
  | 'professionals'
  | 'government_officials'
  | 'corporations'
  | 'sports_personalities'
  | 'public_figures';

export type QuantumAlgorithmFamily =
  | 'ML-KEM-512'
  | 'ML-KEM-768'
  | 'ML-KEM-1024'
  | 'FrodoKEM-640'
  | 'HQC-128'
  | 'Classic-McEliece-348864'
  | 'ML-DSA-44'
  | 'ML-DSA-65'
  | 'ML-DSA-87'
  | 'Falcon-512'
  | 'Falcon-1024'
  | 'SLH-DSA-SHA2-128s'
  | 'XMSS-SHA2_10_256'
  | 'LMS-SHA256-M32-H5'
  | 'X25519-ML-KEM-768'
  | 'RSA3072-ML-KEM-768';

export type AuditLevel = 'standard' | 'elevated' | 'strict' | 'forensic';

export interface SecurityContext {
  readonly requestId: string;
  readonly actorId: string;
  readonly tenantId: string;
  readonly role: 'guest' | 'user' | 'operator' | 'auditor' | 'system';
  readonly niche?: NicheCategory;
  readonly timestamp: number;
  readonly sourceIpHash?: string;
  readonly deviceAttestation?: string;
  readonly pqcSessionId?: string;
  readonly zeroTrustVerified: boolean;
  readonly complianceScopes: readonly ComplianceFramework[];
  readonly metadata?: Record<string, string | number | boolean>;
}

export interface ThreatIntel {
  readonly id: string;
  readonly category:
    | 'prompt_injection'
    | 'jailbreak'
    | 'violence'
    | 'hate_speech'
    | 'self_harm'
    | 'illegal_activity'
    | 'offensive_content'
    | 'pii_exposure'
    | 'defamation_attack'
    | 'review_bombing'
    | 'adversarial_ml'
    | 'quantum_harvest_now'
    | 'crypto_downgrade'
    | 'tampering';
  readonly severity: ThreatSeverity;
  readonly confidence: number; // 0..1
  readonly indicators: readonly string[];
  readonly detectedAt: number;
  readonly recommendedAction: 'allow' | 'redact' | 'quarantine' | 'block' | 'escalate';
  readonly mitreReference?: string;
}

export interface PQCRequest {
  readonly requestId: string;
  readonly algorithm: QuantumAlgorithmFamily;
  readonly operation: 'keygen' | 'encapsulate' | 'decapsulate' | 'sign' | 'verify' | 'hybrid_handshake';
  readonly payload?: Uint8Array;
  readonly publicKey?: Uint8Array;
  readonly secretKey?: Uint8Array;
  readonly ciphertext?: Uint8Array;
  readonly signature?: Uint8Array;
  readonly context?: Uint8Array;
}

export interface QuantumResistantKeyPair {
  readonly algorithm: QuantumAlgorithmFamily;
  readonly keyId: string;
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
  readonly createdAt: number;
  readonly securityLevel: 1 | 2 | 3 | 5; // NIST PQC security levels
  readonly implementationMode: 'native-lattice' | 'native-hash' | 'hybrid-ecdh-lattice' | 'code-based' | 'software-emulated';
}

export interface KEMEncapsulationResult {
  readonly algorithm: QuantumAlgorithmFamily;
  readonly ciphertext: Uint8Array;
  readonly sharedSecret: Uint8Array;
}

export interface QuantumResistantTypes {
  readonly kemAlgorithms: readonly QuantumAlgorithmFamily[];
  readonly signatureAlgorithms: readonly QuantumAlgorithmFamily[];
  readonly hybridAlgorithms: readonly QuantumAlgorithmFamily[];
  readonly defaultKem: QuantumAlgorithmFamily;
  readonly defaultSignature: QuantumAlgorithmFamily;
  readonly defaultHybrid: QuantumAlgorithmFamily;
}

export interface GuardrailViolation {
  readonly ruleId: string;
  readonly category: ThreatIntel['category'];
  readonly severity: ThreatSeverity;
  readonly message: string;
  readonly matchedSnippet?: string;
}

export interface GuardrailEvaluation {
  readonly allowed: boolean;
  readonly sanitizedText: string;
  readonly riskScore: number; // 0..100
  readonly violations: readonly GuardrailViolation[];
  readonly redactions: readonly { type: string; count: number }[];
  readonly evaluatedAt: number;
}

export interface AuditVerdict {
  readonly auditId: string;
  readonly approved: boolean;
  readonly score: number; // 0..100
  readonly findings: readonly string[];
  readonly compliancePassed: readonly ComplianceFramework[];
  readonly complianceFailed: readonly ComplianceFramework[];
  readonly signatureHex: string;
  readonly algorithm: string;
  readonly auditedAt: number;
  readonly auditorAgent: string;
}

export interface ProviderRequest {
  readonly requestId: string;
  readonly prompt: string;
  readonly systemPrompt?: string;
  readonly model?: string;
  readonly maxTokens?: number;
  readonly temperature?: number;
  readonly securityContext: SecurityContext;
}

export interface ProviderResponse {
  readonly requestId: string;
  readonly provider: string;
  readonly model: string;
  readonly content: string;
  readonly tokensUsed: number;
  readonly latencyMs: number;
  readonly pqcProtected: boolean;
  readonly attestationHash: string;
  readonly auditVerdict?: AuditVerdict;
  readonly mode: 'live-api' | 'local-secure-fallback';
}

export interface ReputationMention {
  readonly id: string;
  readonly entityName: string;
  readonly niche: NicheCategory;
  readonly source: 'google_reviews' | 'yelp' | 'trustpilot' | 'x_social' | 'reddit' | 'news_media' | 'healthgrades' | 'glassdoor' | 'web_forum';
  readonly authorHandle: string;
  readonly rating?: number; // 1..5
  readonly content: string;
  readonly sentimentScore: number; // -1..+1
  readonly defamationRisk: number; // 0..1
  readonly botProbability: number; // 0..1
  readonly detectedAt: number;
  readonly status: 'detected' | 'triaged' | 'response_drafted' | 'audited' | 'responded' | 'disputed' | 'resolved';
  readonly draftedResponse?: string;
  readonly auditVerdict?: AuditVerdict;
}

export interface RestorationCampaign {
  readonly id: string;
  readonly entityName: string;
  readonly niche: NicheCategory;
  readonly objective: string;
  readonly baselineScore: number;
  readonly currentScore: number;
  readonly targetScore: number;
  readonly status: 'planning' | 'active' | 'recovering' | 'restored';
  readonly actions: readonly string[];
  readonly createdAt: number;
}

export interface SwarmAgentReport {
  readonly agentId: string;
  readonly agentName: string;
  readonly squad: 'intelligence' | 'defense' | 'restoration' | 'qa_audit';
  readonly status: 'completed' | 'blocked' | 'escalated' | 'healed';
  readonly summary: string;
  readonly riskDelta: number;
  readonly durationMs: number;
  readonly proofHash: string;
}

export interface SubscriptionTier {
  readonly id: 'starter' | 'executive' | 'enterprise' | 'vip';
  readonly name: string;
  readonly monthlyPriceUsd: number;
  readonly annualPriceUsd: number;
  readonly targetAudience: string;
  readonly agentsIncluded: number;
  readonly features: readonly string[];
  readonly stripePriceEnvVar: string;
}
