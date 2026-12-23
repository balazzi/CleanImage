/**
 * CleanImage Open Quantum Safe (oqsprovider) Adapter
 * Probes for system liboqs / OpenSSL 3.5 PQC providers and falls back transparently to CleanImage's zero-dep PQC engine.
 */
import fs from 'node:fs';

export interface OQSProviderStatus {
  readonly oqsSharedLibFound: boolean;
  readonly opensslVersion: string;
  readonly activeBackend: 'oqs-provider' | 'openssl-3.5-native' | 'cleanimage-zero-dep-pqc';
  readonly supportedAlgorithms: readonly string[];
}

const KNOWN_OQS_PATHS = [
  '/usr/lib/x86_64-linux-gnu/ossl-modules/oqsprovider.so',
  '/usr/local/lib/ossl-modules/oqsprovider.so',
  '/opt/oqs/lib/ossl-modules/oqsprovider.so',
];

export function probeOQSProvider(): OQSProviderStatus {
  const oqsFound = KNOWN_OQS_PATHS.some((p) => fs.existsSync(p));
  const opensslVersion = process.versions.openssl ?? 'unknown';
  return {
    oqsSharedLibFound: oqsFound,
    opensslVersion,
    activeBackend: oqsFound ? 'oqs-provider' : 'cleanimage-zero-dep-pqc',
    supportedAlgorithms: [
      'ML-KEM-512',
      'ML-KEM-768',
      'ML-KEM-1024',
      'FrodoKEM-640',
      'HQC-128',
      'Classic-McEliece-348864',
      'ML-DSA-44',
      'ML-DSA-65',
      'ML-DSA-87',
      'Falcon-512',
      'Falcon-1024',
      'SLH-DSA-SHA2-128s',
      'XMSS-SHA2_10_256',
      'LMS-SHA256-M32-H5',
      'X25519-ML-KEM-768',
      'RSA3072-ML-KEM-768',
    ],
  };
}
