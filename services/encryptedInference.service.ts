/**
 * CleanImage Homomorphic Encrypted Inference Service
 */
import { runEncryptedReputationInference } from '../cryptographic/homomorphic/heInference.ts';

export class EncryptedInferenceService {
  public scoreEncryptedSentiment(features: readonly number[], weights?: readonly number[]) {
    const w = weights ?? features.map(() => Number((1 / Math.max(1, features.length)).toFixed(2)));
    return runEncryptedReputationInference(features, w, 0.1);
  }
}

export const encryptedInferenceService = new EncryptedInferenceService();
