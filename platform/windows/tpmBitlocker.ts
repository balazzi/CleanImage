/**
 * CleanImage Windows Platform Security Module (TPM 2.0 + BitLocker + Windows Hello)
 */
import os from 'node:os';

export interface WindowsSecurityPolicy {
  readonly hostPlatform: NodeJS.Platform;
  readonly tpm2Required: boolean;
  readonly bitLockerRecommended: boolean;
  readonly dpapiKeyProtection: boolean;
  readonly electronSandboxHardened: boolean;
}

export function getWindowsSecurityPolicy(): WindowsSecurityPolicy {
  return {
    hostPlatform: os.platform(),
    tpm2Required: true,
    bitLockerRecommended: true,
    dpapiKeyProtection: true,
    electronSandboxHardened: true,
  };
}
