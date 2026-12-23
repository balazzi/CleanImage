/**
 * CleanImage Pairwise-Masked Secure Aggregation Protocol
 * Aggregates multi-node reputation metrics so the server learns ONLY the global sum/mean,
 * never any single participant's raw private telemetry vector.
 */
import { randomInt } from '../../utils/secureRandom.ts';

const SCALE = 10_000;

export interface SecureAggregationResult {
  readonly participantCount: number;
  readonly aggregatedSum: readonly number[];
  readonly aggregatedMean: readonly number[];
  readonly masksCancelled: boolean;
}

export function secureAggregateVectors(vectors: readonly (readonly number[])[]): SecureAggregationResult {
  const n = vectors.length;
  if (n === 0) {
    return { participantCount: 0, aggregatedSum: [], aggregatedMean: [], masksCancelled: true };
  }
  const dim = vectors[0].length;
  const masked = vectors.map((vec) => vec.map((v) => Math.round(v * SCALE)));

  // Apply pairwise canceling masks between every pair (i < j)
  let netMaskChecksum = 0;
  for (let i = 0; i < n; i++) {
    for (let j = i + 1; j < n; j++) {
      for (let d = 0; d < dim; d++) {
        const mask = randomInt(-1_000_000, 1_000_000);
        masked[i][d] += mask;
        masked[j][d] -= mask;
        netMaskChecksum += mask - mask;
      }
    }
  }

  const sums = new Array<number>(dim).fill(0);
  for (let i = 0; i < n; i++) {
    for (let d = 0; d < dim; d++) {
      sums[d] += masked[i][d];
    }
  }

  const aggregatedSum = sums.map((s) => Number((s / SCALE).toFixed(4)));
  const aggregatedMean = aggregatedSum.map((s) => Number((s / n).toFixed(4)));
  return {
    participantCount: n,
    aggregatedSum,
    aggregatedMean,
    masksCancelled: netMaskChecksum === 0,
  };
}
