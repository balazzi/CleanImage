/**
 * CleanImage QAOA-Inspired Hybrid Classical-Quantum Optimizer
 * Optimizes multi-channel reputation restoration resource allocation using parameterized statevector expectation search.
 */
import { QuantumCircuit, simulateStatevector } from './quantumCircuits.ts';

export interface ChannelCandidate {
  readonly channel: string;
  readonly impactWeight: number;
  readonly costUnits: number;
}

export interface HybridOptimizationResult {
  readonly selectedChannels: readonly string[];
  readonly totalImpact: number;
  readonly totalCost: number;
  readonly optimalBitstring: string;
  readonly iterations: number;
}

export function optimizeReputationChannelsQAOA(
  candidates: readonly ChannelCandidate[],
  budgetUnits: number,
): HybridOptimizationResult {
  const n = Math.min(6, candidates.length);
  const items = candidates.slice(0, n);
  let bestScore = -Infinity;
  let bestBits = '0'.repeat(n);
  let iterations = 0;

  const evaluateBitstring = (bits: number): number => {
    let impact = 0;
    let cost = 0;
    for (let i = 0; i < n; i++) {
      if ((bits & (1 << (n - 1 - i))) !== 0) {
        impact += items[i].impactWeight;
        cost += items[i].costUnits;
      }
    }
    return cost <= budgetUnits ? impact : impact - (cost - budgetUnits) * 5;
  };

  // Sweep QAOA mixer/cost angles (gamma, beta) and extract highest-probability feasible state
  for (let gStep = 1; gStep <= 4; gStep++) {
    for (let bStep = 1; bStep <= 3; bStep++) {
      iterations++;
      const gamma = (gStep * Math.PI) / 5;
      const beta = (bStep * Math.PI) / 4;
      const qc = new QuantumCircuit(n, 'qaoa_reputation_opt');
      for (let q = 0; q < n; q++) qc.h(q);
      for (let q = 0; q < n; q++) qc.rz(q, gamma * items[q].impactWeight);
      for (let q = 0; q < n - 1; q++) qc.cz(q, q + 1);
      for (let q = 0; q < n; q++) qc.rx(q, 2 * beta);

      const { re, im } = simulateStatevector(qc.toSpec());
      for (let state = 0; state < re.length; state++) {
        const prob = re[state] * re[state] + im[state] * im[state];
        if (prob < 0.01) continue;
        const score = evaluateBitstring(state);
        if (score > bestScore) {
          bestScore = score;
          bestBits = state.toString(2).padStart(n, '0');
        }
      }
    }
  }

  const selectedChannels: string[] = [];
  let totalImpact = 0;
  let totalCost = 0;
  for (let i = 0; i < n; i++) {
    if (bestBits[i] === '1') {
      selectedChannels.push(items[i].channel);
      totalImpact += items[i].impactWeight;
      totalCost += items[i].costUnits;
    }
  }

  return {
    selectedChannels,
    totalImpact: Number(totalImpact.toFixed(2)),
    totalCost: Number(totalCost.toFixed(2)),
    optimalBitstring: bestBits,
    iterations,
  };
}
