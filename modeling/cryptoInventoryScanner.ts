/**
 * CleanImage Cryptographic Inventory Scanner
 * Scans source code or configuration text for quantum-vulnerable or deprecated cryptographic primitives.
 */

export interface CryptoFinding {
  readonly algorithm: string;
  readonly severity: 'low' | 'medium' | 'high' | 'critical';
  readonly quantumVulnerable: boolean;
  readonly replacement: string;
}

const INVENTORY_PATTERNS: readonly { name: string; regex: RegExp; severity: CryptoFinding['severity']; qVuln: boolean; replacement: string }[] = [
  { name: 'MD5', regex: /\bmd5\b/i, severity: 'critical', qVuln: true, replacement: 'SHA3-256 or BLAKE3' },
  { name: 'SHA-1', regex: /\bsha-?1\b/i, severity: 'critical', qVuln: true, replacement: 'SHA3-256 or SHA-256' },
  { name: 'DES / 3DES', regex: /\b(3des|des-ede3|des-cbc)\b/i, severity: 'critical', qVuln: true, replacement: 'AES-256-GCM or ChaCha20-Poly1305' },
  { name: 'RSA-1024/2048', regex: /\brsa[-_]?(1024|2048)\b/i, severity: 'high', qVuln: true, replacement: 'X25519-ML-KEM-768 + ML-DSA-65' },
  { name: 'ECDSA / P-256', regex: /\b(ecdsa|secp256r1|prime256v1)\b/i, severity: 'high', qVuln: true, replacement: 'ML-DSA-65 or SLH-DSA' },
  { name: 'AES-128', regex: /\baes[-_]?128\b/i, severity: 'medium', qVuln: true, replacement: 'AES-256-GCM' },
];

export function scanCryptoInventory(sourceText: string): readonly CryptoFinding[] {
  const findings: CryptoFinding[] = [];
  for (const pat of INVENTORY_PATTERNS) {
    if (pat.regex.test(sourceText)) {
      findings.push({
        algorithm: pat.name,
        severity: pat.severity,
        quantumVulnerable: pat.qVuln,
        replacement: pat.replacement,
      });
    }
  }
  return findings;
}
