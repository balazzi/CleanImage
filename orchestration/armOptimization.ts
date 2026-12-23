/**
 * CleanImage ARMv8/v9 Cryptographic Extension Optimizer
 * Selects optimal AEAD/hash path for ARM mobile & Apple Silicon targets vs x86_64 servers.
 */
import os from 'node:os';

export interface ArmOptimizationProfile {
  readonly arch: string;
  readonly isArm: boolean;
  readonly preferredAead: 'AES-256-GCM' | 'CHACHA20-POLY1305';
  readonly preferredHash: 'SHA3-256' | 'BLAKE3';
  readonly notes: string;
}

export function getArmOptimizationProfile(): ArmOptimizationProfile {
  const arch = os.arch();
  const isArm = arch === 'arm64' || arch === 'arm';
  return {
    arch,
    isArm,
    preferredAead: isArm && arch === 'arm' ? 'CHACHA20-POLY1305' : 'AES-256-GCM',
    preferredHash: isArm ? 'BLAKE3' : 'SHA3-256',
    notes: isArm
      ? 'ARM NEON/Crypto profile active: favors constant-time ChaCha20/AES-CE & BLAKE3.'
      : 'x86_64 AES-NI/AVX profile active: favors OpenSSL EVP AES-256-GCM & SHA3-256.',
  };
}
