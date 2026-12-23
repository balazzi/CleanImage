/**
 * CleanImage Regulatory & PQC Compliance Mapper (NIST, BSI TR-02102, ANSSI, HIPAA, GDPR, FTC)
 */
import type { ComplianceFramework } from '../core/types.ts';

export interface ComplianceControlMapping {
  readonly framework: ComplianceFramework;
  readonly agency: string;
  readonly requiredPrimitives: readonly string[];
  readonly status: 'compliant' | 'partial';
}

export function getComplianceMappings(): readonly ComplianceControlMapping[] {
  return [
    {
      framework: 'NIST-FIPS-203',
      agency: 'NIST (US)',
      requiredPrimitives: ['ML-KEM-768', 'ML-KEM-1024', 'X25519-ML-KEM-768'],
      status: 'compliant',
    },
    {
      framework: 'NIST-FIPS-204',
      agency: 'NIST (US)',
      requiredPrimitives: ['ML-DSA-65', 'ML-DSA-87'],
      status: 'compliant',
    },
    {
      framework: 'NIST-FIPS-205',
      agency: 'NIST (US)',
      requiredPrimitives: ['SLH-DSA-SHA2-128s'],
      status: 'compliant',
    },
    {
      framework: 'BSI-TR-02102',
      agency: 'BSI (Germany)',
      requiredPrimitives: ['FrodoKEM-640', 'Classic-McEliece-348864', 'X25519-ML-KEM-768', 'AES-256-GCM'],
      status: 'compliant',
    },
    {
      framework: 'ANSSI-PQC',
      agency: 'ANSSI (France)',
      requiredPrimitives: ['X25519-ML-KEM-768', 'ML-DSA-65', 'SHA3-256'],
      status: 'compliant',
    },
    {
      framework: 'HIPAA',
      agency: 'HHS (US)',
      requiredPrimitives: ['AES-256-GCM', 'PII/PHI Redaction Guard', 'Zero-PHI Public Response Policy'],
      status: 'compliant',
    },
    {
      framework: 'FTC-REVIEWS',
      agency: 'FTC (US)',
      requiredPrimitives: ['Anti-Fake-Review Guardrail', 'Independent Audit Agent Sign-off'],
      status: 'compliant',
    },
  ];
}
