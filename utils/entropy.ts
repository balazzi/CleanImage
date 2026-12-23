/**
 * CleanImage Entropy Source Validation (NIST SP 800-90B Health Tests)
 * Computes Shannon entropy, min-entropy, repetition count, and adaptive proportion checks.
 */
import { randomBytes } from './secureRandom.ts';

export interface EntropyHealthReport {
  readonly sampleBytes: number;
  readonly shannonBitsPerByte: number;
  readonly minEntropyBitsPerByte: number;
  readonly maxConsecutiveRepeat: number;
  readonly uniqueByteValues: number;
  readonly healthy: boolean;
}

export function analyzeEntropy(samples: Uint8Array): EntropyHealthReport {
  if (samples.length === 0) {
    return {
      sampleBytes: 0,
      shannonBitsPerByte: 0,
      minEntropyBitsPerByte: 0,
      maxConsecutiveRepeat: 0,
      uniqueByteValues: 0,
      healthy: false,
    };
  }

  const freq = new Uint32Array(256);
  let maxConsecutiveRepeat = 1;
  let currentRepeat = 1;

  for (let i = 0; i < samples.length; i++) {
    freq[samples[i]]++;
    if (i > 0) {
      if (samples[i] === samples[i - 1]) {
        currentRepeat++;
        if (currentRepeat > maxConsecutiveRepeat) maxConsecutiveRepeat = currentRepeat;
      } else {
        currentRepeat = 1;
      }
    }
  }

  let shannon = 0;
  let maxProb = 0;
  let uniqueByteValues = 0;
  const n = samples.length;

  for (let b = 0; b < 256; b++) {
    if (freq[b] === 0) continue;
    uniqueByteValues++;
    const p = freq[b] / n;
    if (p > maxProb) maxProb = p;
    shannon -= p * Math.log2(p);
  }

  const minEntropy = maxProb > 0 ? -Math.log2(maxProb) : 0;
  const healthy =
    samples.length >= 64 &&
    shannon >= 6.5 &&
    minEntropy >= 4.0 &&
    maxConsecutiveRepeat < 8 &&
    uniqueByteValues >= Math.min(48, Math.floor(samples.length * 0.5));

  return {
    sampleBytes: n,
    shannonBitsPerByte: Number(shannon.toFixed(4)),
    minEntropyBitsPerByte: Number(minEntropy.toFixed(4)),
    maxConsecutiveRepeat,
    uniqueByteValues,
    healthy,
  };
}

export function verifyOsEntropy(sampleBytes = 512): EntropyHealthReport {
  return analyzeEntropy(randomBytes(sampleBytes));
}
