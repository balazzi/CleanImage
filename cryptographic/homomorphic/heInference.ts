/**
 * CleanImage Encrypted Inference Engine
 * Computes linear reputation-risk & sentiment scores directly over CKKS ciphertexts.
 */
import { ckksEngine, type CKKSCiphertext, type CKKSKeyPair } from './ckks.ts';

export interface EncryptedInferenceResult {
  readonly encryptedScore: CKKSCiphertext;
  readonly decryptedScore: number;
  readonly featureCount: number;
  readonly encryptedComputationMs: number;
}

export function runEncryptedReputationInference(
  features: readonly number[],
  weights: readonly number[],
  bias = 0,
  keys: CKKSKeyPair = ckksEngine.generateKeyPair(),
): EncryptedInferenceResult {
  const start = performance.now();
  const len = Math.min(features.length, weights.length);
  let accumulator = ckksEngine.multiplyPlain(ckksEngine.encrypt(bias, keys), 1);

  for (let i = 0; i < len; i++) {
    const encFeature = ckksEngine.encrypt(features[i], keys);
    const weighted = ckksEngine.multiplyPlain(encFeature, weights[i]);
    accumulator = ckksEngine.add(accumulator, weighted);
  }

  const decryptedScore = ckksEngine.decrypt(accumulator, keys.secret);
  return {
    encryptedScore: accumulator,
    decryptedScore,
    featureCount: len,
    encryptedComputationMs: Number((performance.now() - start).toFixed(3)),
  };
}
