/**
 * CleanImage Android Platform Security Module (Android Keystore + StrongBox + BiometricPrompt)
 */
import { sha3Hex } from '../../cryptographic/hashing/sha3.ts';

export interface AndroidKeystorePolicy {
  readonly packageId: string;
  readonly minSdk: number;
  readonly targetSdk: number;
  readonly strongBoxPreferred: boolean;
  readonly biometricAuthRequired: boolean;
  readonly keyAlgorithm: 'AES-256-GCM + ML-KEM-768 Hybrid Wrap';
  readonly attestationDigest: string;
}

export function getAndroidSecurityPolicy(): AndroidKeystorePolicy {
  return {
    packageId: 'com.cleanimage.os',
    minSdk: 28,
    targetSdk: 35,
    strongBoxPreferred: true,
    biometricAuthRequired: true,
    keyAlgorithm: 'AES-256-GCM + ML-KEM-768 Hybrid Wrap',
    attestationDigest: sha3Hex('com.cleanimage.os|android-keystore-strongbox-v1'),
  };
}
