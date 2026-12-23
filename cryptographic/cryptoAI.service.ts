/**
 * CleanImage Cryptographic AI Operations Facade
 * Exposes unified AEAD, hashing, homomorphic inference, ZK proofs, MPC secret sharing, and key lifecycle.
 */
import type { CryptoPrimitiveProvider } from '../core/interfaces.ts';
import { aes256Gcm } from './symmetric/aes_gcm.ts';
import { chacha20Poly1305 } from './symmetric/chacha20_poly1305.ts';
import { deriveKeyHkdf } from './symmetric/hkdf.ts';
import { sha3_256 } from './hashing/sha3.ts';
import { blake3 } from './hashing/blake3.ts';
import { computeDualIntegrity, verifyDualIntegrity } from './hashing/integrity.ts';
import { runEncryptedReputationInference } from './homomorphic/heInference.ts';
import { generateZKProof } from './zk/snark.ts';
import { verifyZKProof } from './zk/verifier.ts';
import { splitSecretShamir, combineSharesShamir } from './mpc/shamir.ts';
import { secureAggregateVectors } from './mpc/secureAggregation.ts';

export class CryptoAIService implements CryptoPrimitiveProvider {
  public encryptAesGcm(plaintext: Uint8Array, key: Uint8Array, aad?: Uint8Array) {
    const sealed = aes256Gcm.encrypt(plaintext, key, aad);
    return { ciphertext: sealed.ciphertext, iv: sealed.iv, tag: sealed.tag };
  }

  public decryptAesGcm(
    ciphertext: Uint8Array,
    key: Uint8Array,
    iv: Uint8Array,
    tag: Uint8Array,
    aad?: Uint8Array,
  ): Uint8Array {
    return aes256Gcm.decrypt({ algorithm: 'AES-256-GCM', ciphertext, iv, tag, aad }, key);
  }

  public encryptChaCha20(plaintext: Uint8Array, key: Uint8Array, aad?: Uint8Array) {
    return chacha20Poly1305.encrypt(plaintext, key, aad);
  }

  public decryptChaCha20(payload: ReturnType<typeof chacha20Poly1305.encrypt>, key: Uint8Array): Uint8Array {
    return chacha20Poly1305.decrypt(payload, key);
  }

  public deriveKey(ikm: Uint8Array, salt: Uint8Array, info: string, length = 32): Uint8Array {
    return deriveKeyHkdf(ikm, salt, info, length);
  }

  public hashSha3(data: Uint8Array): Uint8Array {
    return sha3_256(data);
  }

  public hashBlake3(data: Uint8Array): Uint8Array {
    return blake3(data);
  }

  public integrityDigest = computeDualIntegrity;
  public verifyIntegrity = verifyDualIntegrity;
  public encryptedInference = runEncryptedReputationInference;
  public proveZK = generateZKProof;
  public verifyZK = verifyZKProof;
  public splitSecret = splitSecretShamir;
  public combineShares = combineSharesShamir;
  public secureAggregate = secureAggregateVectors;
}

export const cryptoAIService = new CryptoAIService();
