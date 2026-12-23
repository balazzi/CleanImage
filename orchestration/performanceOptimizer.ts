/**
 * CleanImage Security/Performance Trade-Off Optimizer
 */
import type { QuantumAlgorithmFamily, ThreatSeverity } from '../core/types.ts';

export interface SecurityProfileRecommendation {
  readonly kem: QuantumAlgorithmFamily;
  readonly signature: QuantumAlgorithmFamily;
  readonly symmetric: 'AES-256-GCM' | 'CHACHA20-POLY1305';
  readonly rationale: string;
}

export function optimizeSecurityPerformance(
  threatLevel: ThreatSeverity,
  lowPowerDevice = false,
): SecurityProfileRecommendation {
  if (threatLevel === 'critical' || threatLevel === 'high') {
    return {
      kem: 'ML-KEM-1024',
      signature: 'ML-DSA-87',
      symmetric: 'AES-256-GCM',
      rationale: 'Elevated threat posture: NIST Level 5 PQC enforced across all sessions.',
    };
  }
  if (lowPowerDevice) {
    return {
      kem: 'ML-KEM-512',
      signature: 'Falcon-512',
      symmetric: 'CHACHA20-POLY1305',
      rationale: 'Mobile/battery-constrained profile: compact signatures and ChaCha20-Poly1305.',
    };
  }
  return {
    kem: 'X25519-ML-KEM-768',
    signature: 'ML-DSA-65',
    symmetric: 'AES-256-GCM',
    rationale: 'Balanced enterprise posture: IETF hybrid X25519+ML-KEM-768 + FIPS 204 ML-DSA-65.',
  };
}
