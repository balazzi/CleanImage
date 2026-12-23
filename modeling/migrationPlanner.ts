/**
 * CleanImage Automated PQC Migration Roadmap Planner
 */
import type { CryptoFinding } from './cryptoInventoryScanner.ts';

export interface MigrationPhase {
  readonly phase: number;
  readonly title: string;
  readonly timeline: string;
  readonly actions: readonly string[];
}

export function buildPQCMigrationPlan(findings: readonly CryptoFinding[]): readonly MigrationPhase[] {
  const hasCritical = findings.some((f) => f.severity === 'critical');
  return [
    {
      phase: 1,
      title: 'Discovery, Crypto-Agility & Immediate Legacy Elimination',
      timeline: hasCritical ? 'Days 1–30 (URGENT)' : 'Days 1–45',
      actions: [
        'Eliminate MD5, SHA-1, and 3DES across all services and tokens.',
        'Enable CleanImage CryptoAgilityRegistry for hot-swappable KEM and signature algorithms.',
        'Upgrade all symmetric AEAD workloads to 256-bit keys (AES-256-GCM / ChaCha20-Poly1305).',
      ],
    },
    {
      phase: 2,
      title: 'Hybrid Post-Quantum Transport Rollout (Anti-HNDL)',
      timeline: 'Days 31–90',
      actions: [
        'Deploy TLS 1.3 with X25519MLKEM768 preferred group across API gateways and WebSockets.',
        'Enable hybrid X25519+ML-KEM-768 session negotiation for AI provider wrappers.',
        'Verify no classical curve pinning overrides hybrid key exchange.',
      ],
    },
    {
      phase: 3,
      title: 'Post-Quantum Signatures, PKI & Hardware HSM Integration',
      timeline: 'Days 91–180',
      actions: [
        'Adopt NIST FIPS 204 ML-DSA-65 for software/audit signing and FIPS 205 SLH-DSA for long-lived roots.',
        'Bind non-extractable keys to PKCS#11 HSMs and platform Secure Enclaves/TPMs.',
        'Run continuous TDD & quantum threat simulation checks in CI/CD.',
      ],
    },
  ];
}
