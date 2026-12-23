/**
 * CleanImage AES-256-GCM Hardware-Accelerated AEAD (via OpenSSL EVP)
 */
import { createCipheriv, createDecipheriv } from 'node:crypto';
import type { AEADSealedPayload, SymmetricCipher } from '../interfaces.ts';
import { randomBytes } from '../../utils/secureRandom.ts';
import { CleanImageError } from '../../core/errors.ts';

export class Aes256GcmCipher implements SymmetricCipher {
  public readonly algorithm = 'AES-256-GCM' as const;

  public encrypt(plaintext: Uint8Array, key: Uint8Array, aad?: Uint8Array): AEADSealedPayload {
    if (key.length !== 32) {
      throw new CleanImageError('INVALID_KEY_LENGTH', 'AES-256-GCM requires a 32-byte key.', 'critical');
    }
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
    if (aad) cipher.setAAD(aad);
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = new Uint8Array(cipher.getAuthTag());
    return {
      algorithm: this.algorithm,
      iv,
      ciphertext: new Uint8Array(encrypted),
      tag,
      aad,
    };
  }

  public decrypt(payload: AEADSealedPayload, key: Uint8Array): Uint8Array {
    if (key.length !== 32) {
      throw new CleanImageError('INVALID_KEY_LENGTH', 'AES-256-GCM requires a 32-byte key.', 'critical');
    }
    const decipher = createDecipheriv('aes-256-gcm', key, payload.iv, { authTagLength: 16 });
    if (payload.aad) decipher.setAAD(payload.aad);
    decipher.setAuthTag(payload.tag);
    try {
      const decrypted = Buffer.concat([decipher.update(payload.ciphertext), decipher.final()]);
      return new Uint8Array(decrypted);
    } catch {
      throw new CleanImageError('AEAD_AUTH_FAILED', 'AES-256-GCM authentication tag verification failed.', 'critical');
    }
  }
}

export const aes256Gcm = new Aes256GcmCipher();
