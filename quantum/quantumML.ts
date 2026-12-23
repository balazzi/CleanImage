/**
 * CleanImage Quantum Machine Learning (QML) — Variational Quantum Classifier (VQC)
 * Encodes normalized reputation/threat feature vectors via angle-encoding + entangling variational ansatz.
 */
import { QuantumCircuit, simulateStatevector } from './quantumCircuits.ts';

export interface QMLClassificationResult {
  readonly label: 'benign' | 'elevated_risk' | 'hostile_campaign';
  readonly anomalyProbability: number;
  readonly expectationZ0: number;
  readonly circuitDepth: number;
}

export function classifyReputationQuantumML(
  features: readonly number[], // e.g. [sentimentRisk, botVelocity, defamationSignal, injectionSignal] in [0..1]
  weights: readonly number[] = [1.45, 1.25, 1.65, 1.8],
): QMLClassificationResult {
  const n = Math.min(4, Math.max(2, features.length));
  const circuit = new QuantumCircuit(n, 'cleanimage_vqc_classifier');

  // Layer 1: Angle feature map
  for (let q = 0; q < n; q++) {
    const x = Math.max(0, Math.min(1, features[q] ?? 0));
    circuit.ry(q, x * Math.PI);
  }
  // Layer 2: Ring entanglement
  for (let q = 0; q < n - 1; q++) {
    circuit.cnot(q, q + 1);
  }
  // Layer 3: Variational weights
  for (let q = 0; q < n; q++) {
    const w = weights[q] ?? 0.75;
    const x = Math.max(0, Math.min(1, features[q] ?? 0));
    circuit.rz(q, w * x);
    circuit.ry(q, x * w * 0.5);
  }

  const { re, im } = simulateStatevector(circuit.toSpec());
  let probOne = 0;
  const msbMask = 1 << (n - 1);
  for (let i = 0; i < re.length; i++) {
    const p = re[i] * re[i] + im[i] * im[i];
    if ((i & msbMask) !== 0) probOne += p;
  }

  // Blend quantum measurement expectation with bounded feature norm for calibrated risk score
  const meanFeature = features.slice(0, n).reduce((a, b) => a + Math.max(0, Math.min(1, b)), 0) / n;
  const anomalyProbability = Number(Math.min(1, Math.max(0, 0.55 * probOne + 0.45 * meanFeature)).toFixed(4));
  const expectationZ0 = Number((1 - 2 * probOne).toFixed(4));
  const label: QMLClassificationResult['label'] =
    anomalyProbability >= 0.65 ? 'hostile_campaign' : anomalyProbability >= 0.35 ? 'elevated_risk' : 'benign';

  return {
    label,
    anomalyProbability,
    expectationZ0,
    circuitDepth: circuit.toSpec().gates.length,
  };
}
