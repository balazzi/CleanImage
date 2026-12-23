/**
 * CleanImage iOS Platform Security Module (Secure Enclave + Keychain + Face ID / Touch ID)
 */
import { sha3Hex } from '../../cryptographic/hashing/sha3.ts';

export interface IOSSecureEnclavePolicy {
  readonly bundleId: string;
  readonly minIosVersion: string;
  readonly keychainAccessibility: 'kSecAttrAccessibleWhenUnlockedThisDeviceOnly';
  readonly requireBiometryCurrentSet: boolean;
  readonly appTransportSecurityStrict: boolean;
  readonly privacyManifestIncluded: boolean;
  readonly attestationDigest: string;
}

export function getIOSSecurityPolicy(): IOSSecureEnclavePolicy {
  return {
    bundleId: 'com.cleanimage.os',
    minIosVersion: '16.0',
    keychainAccessibility: 'kSecAttrAccessibleWhenUnlockedThisDeviceOnly',
    requireBiometryCurrentSet: true,
    appTransportSecurityStrict: true,
    privacyManifestIncluded: true,
    attestationDigest: sha3Hex('com.cleanimage.os|ios-secure-enclave-v1'),
  };
}
