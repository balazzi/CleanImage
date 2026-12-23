/**
 * CleanImage ChaCha20-Poly1305 AEAD (RFC 8439)
 */
import { createCipheriv, createDecipheriv } from 'node:crypto';
import type { AEADSealedPayload, SymmetricCipher } from '../interfaces.ts';
import { randomBytes } from '../../utils/secureRandom.ts';
import { CleanImageError } from '../../core/errors.ts';

export class ChaCha20Poly1305Cipher implements SymmetricCipher {
  public readonly algorithm = 'CHACHA20-POLY1305' as const;

  public encrypt(plaintext: Uint8Array, key: Uint8Array, aad?: Uint8Array): AEADSealedPayload {
    if (key.length !== 32) {
      throw new CleanImageError('INVALID_KEY_LENGTH', 'ChaCha20-Poly1305 requires a 32-byte key.', 'critical');
    }
    const iv = randomBytes(12);
    const cipher = createCipheriv('chacha20-poly1305', key, iv, { authTagLength: 16 });
    if (aad) cipher.setAAD(aad, { plaintextLength: plaintext.length });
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
      throw new CleanImageError('INVALID_KEY_LENGTH', 'ChaCha20-Poly1305 requires a 32-byte key.', 'critical');
    }
    const decipher = createDecipheriv('chacha20-poly1305', key, payload.iv, { authTagLength: 16 });
    if (payload.aad) decipher.setAAD(payload.aad, { plaintextLength: payload.ciphertext.length });
    decipher.setAuthTag(payload.tag);
    try {
      const decrypted = Buffer.concat([decipher.update(payload.ciphertext), decipher.final()]);
      return new Uint8Array(decrypted);
    } catch {
      throw new CleanImageError('AEAD_AUTH_FAILED', 'ChaCha20-Poly1305 authentication tag verification failed.', 'critical');
    }
  }
}

export const chacha20Poly1305 = new ChaCha20Poly1305Cipher();
