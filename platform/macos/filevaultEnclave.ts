/**
 * CleanImage macOS Platform Security Module (Apple Secure Enclave + FileVault + Hardened Runtime)
 */
import os from 'node:os';

export interface MacOSSecurityPolicy {
  readonly hostPlatform: NodeJS.Platform;
  readonly secureEnclaveRequired: boolean;
  readonly fileVaultRecommended: boolean;
  readonly hardenedRuntimeEnabled: boolean;
  readonly notarizationReady: boolean;
}

export function getMacOSSecurityPolicy(): MacOSSecurityPolicy {
  return {
    hostPlatform: os.platform(),
    secureEnclaveRequired: true,
    fileVaultRecommended: true,
    hardenedRuntimeEnabled: true,
    notarizationReady: true,
  };
}
