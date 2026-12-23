/**
 * CleanImage Hardware Security Feature Detection (TPM, SGX, TrustZone, SEV, AES-NI)
 */
import { probeHardwareCapabilities, type HardwareCapabilities } from '../utils/hardwareProbe.ts';

export interface SecurityHardwareProfile extends HardwareCapabilities {
  readonly recommendedAead: 'AES-256-GCM' | 'CHACHA20-POLY1305';
  readonly hardwareTrustLevel: 'hardware-tee' | 'tpm-assisted' | 'software-hardened';
}

export function detectSecurityHardware(): SecurityHardwareProfile {
  const base = probeHardwareCapabilities();
  const hardwareTrustLevel: SecurityHardwareProfile['hardwareTrustLevel'] =
    base.sgxDevicePresent || base.sevDevicePresent
      ? 'hardware-tee'
      : base.tpmDevicePresent
        ? 'tpm-assisted'
        : 'software-hardened';
  const recommendedAead: SecurityHardwareProfile['recommendedAead'] = base.aesGcmSupported
    ? 'AES-256-GCM'
    : 'CHACHA20-POLY1305';
  return { ...base, recommendedAead, hardwareTrustLevel };
}
