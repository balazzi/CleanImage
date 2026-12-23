/**
 * CleanImage Quantum Noise & Decoherence Channel Simulator
 * Models depolarizing, amplitude-damping (T1), and phase-damping (T2) noise fidelity decay.
 */

export interface NoiseModelParams {
  readonly singleQubitErrorRate: number; // e.g. 0.001
  readonly twoQubitErrorRate: number;    // e.g. 0.01
  readonly t1Micros: number;             // Relaxation time
  readonly t2Micros: number;             // Dephasing time
  readonly gateDurationNs: number;
}

export interface NoiseSimulationReport {
  readonly idealFidelity: number;
  readonly noisyFidelity: number;
  readonly depolarizingDecay: number;
  readonly decoherenceFactor: number;
  readonly errorMitigationRecommended: boolean;
}

export function simulateQuantumNoise(
  singleQubitGates: number,
  twoQubitGates: number,
  params: NoiseModelParams = {
    singleQubitErrorRate: 0.001,
    twoQubitErrorRate: 0.008,
    t1Micros: 120,
    t2Micros: 90,
    gateDurationNs: 45,
  },
): NoiseSimulationReport {
  const depolarizingDecay =
    Math.pow(1 - params.singleQubitErrorRate, singleQubitGates) *
    Math.pow(1 - params.twoQubitErrorRate, twoQubitGates);
  const totalTimeMicros = ((singleQubitGates + twoQubitGates * 3) * params.gateDurationNs) / 1000;
  const decoherenceFactor = Math.exp(-totalTimeMicros / params.t2Micros) * Math.exp(-totalTimeMicros / (2 * params.t1Micros));
  const noisyFidelity = Number((depolarizingDecay * decoherenceFactor).toFixed(6));

  return {
    idealFidelity: 1.0,
    noisyFidelity,
    depolarizingDecay: Number(depolarizingDecay.toFixed(6)),
    decoherenceFactor: Number(decoherenceFactor.toFixed(6)),
    errorMitigationRecommended: noisyFidelity < 0.85,
  };
}
