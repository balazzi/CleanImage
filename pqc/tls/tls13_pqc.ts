/**
 * CleanImage Post-Quantum TLS 1.3 Policy & Group Negotiator
 * Prioritizes X25519MLKEM768 on OpenSSL 3.5+ / BoringSSL stacks with clean P-384 / X25519 classical fallback.
 */
import type { SecureContextOptions } from 'node:tls';
import { performAuthenticatedHybridHandshake } from '../hybrid/hybridHandshake.ts';

export interface TlsPqcPolicy {
  readonly minVersion: 'TLSv1.3';
  readonly preferredGroups: readonly string[];
  readonly cipherSuites: readonly string[];
  readonly opensslVersion: string;
  readonly nativeOpenSsl35Detected: boolean;
}

export function getTls13PqcPolicy(): TlsPqcPolicy {
  const ver = process.versions.openssl ?? '0.0.0';
  const [major, minor] = ver.split('.').map((n) => Number.parseInt(n, 10) || 0);
  const nativeOpenSsl35Detected = major > 3 || (major === 3 && minor >= 5);

  return {
    minVersion: 'TLSv1.3',
    preferredGroups: nativeOpenSsl35Detected
      ? ['X25519MLKEM768', 'SecP384r1MLKEM1024', 'X25519', 'P-384']
      : ['X25519', 'P-384'],
    cipherSuites: ['TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256'],
    opensslVersion: ver,
    nativeOpenSsl35Detected,
  };
}

export function buildPqcTlsOptions(): SecureContextOptions {
  const policy = getTls13PqcPolicy();
  return {
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
    ciphers: policy.cipherSuites.join(':'),
    ecdhCurve: policy.preferredGroups.join(':'),
  };
}

export function runPqcTlsHandshakeSelfTest() {
  const policy = getTls13PqcPolicy();
  const hs = performAuthenticatedHybridHandshake('tls13-x25519-mlkem768');
  return {
    policy,
    handshakeVerified: hs.verified,
    secretsMatch: hs.secretsMatch,
    transcriptHashHex: hs.clientTranscript.transcriptHashHex,
  };
}
