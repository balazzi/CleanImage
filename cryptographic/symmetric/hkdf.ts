/**
 * CleanImage HKDF Key Derivation Function (RFC 5869)
 */
import { hkdfSync } from 'node:crypto';

export function deriveKeyHkdf(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array | string,
  keyLength = 32,
  digest: 'sha256' | 'sha384' | 'sha512' | 'sha3-256' = 'sha3-256',
): Uint8Array {
  const infoBytes = typeof info === 'string' ? new TextEncoder().encode(info) : info;
  const derived = hkdfSync(digest, ikm, salt, infoBytes, keyLength);
  return new Uint8Array(derived);
}
