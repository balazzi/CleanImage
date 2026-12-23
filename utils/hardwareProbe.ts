/**
 * CleanImage Hardware & Cryptographic Capability Probe
 * Inspects real runtime OS, CPU architecture, OpenSSL version, AES/ChaCha/SHA3, TPM & enclave device nodes.
 */
import os from 'node:os';
import fs from 'node:fs';
import crypto from 'node:crypto';

export interface HardwareCapabilities {
  readonly platform: NodeJS.Platform;
  readonly arch: string;
  readonly cpuModel: string;
  readonly cpuCores: number;
  readonly totalMemoryMb: number;
  readonly nodeVersion: string;
  readonly opensslVersion: string;
  readonly aesGcmSupported: boolean;
  readonly chacha20Poly1305Supported: boolean;
  readonly sha3Supported: boolean;
  readonly x25519Supported: boolean;
  readonly tpmDevicePresent: boolean;
  readonly sgxDevicePresent: boolean;
  readonly sevDevicePresent: boolean;
  readonly armCryptoHint: boolean;
}

export function probeHardwareCapabilities(): HardwareCapabilities {
  const cpus = os.cpus();
  const ciphers = new Set(crypto.getCiphers());
  const hashes = new Set(crypto.getHashes());
  const arch = os.arch();

  return {
    platform: os.platform(),
    arch,
    cpuModel: cpus[0]?.model ?? 'unknown',
    cpuCores: cpus.length,
    totalMemoryMb: Math.round(os.totalmem() / (1024 * 1024)),
    nodeVersion: process.version,
    opensslVersion: process.versions.openssl ?? 'unknown',
    aesGcmSupported: ciphers.has('aes-256-gcm'),
    chacha20Poly1305Supported: ciphers.has('chacha20-poly1305'),
    sha3Supported: hashes.has('sha3-256') && hashes.has('shake256'),
    x25519Supported: typeof crypto.generateKeyPairSync === 'function',
    tpmDevicePresent: fs.existsSync('/dev/tpm0') || fs.existsSync('/dev/tpmrm0'),
    sgxDevicePresent: fs.existsSync('/dev/sgx_enclave') || fs.existsSync('/dev/isgx'),
    sevDevicePresent: fs.existsSync('/dev/sev') || fs.existsSync('/dev/sev-guest'),
    armCryptoHint: arch === 'arm64' || arch === 'arm',
  };
}
