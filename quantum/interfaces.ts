/**
 * CleanImage Quantum Computing & Hybrid Quantum-Classical Interfaces
 */

export type QuantumGateName = 'H' | 'X' | 'Y' | 'Z' | 'S' | 'T' | 'RX' | 'RY' | 'RZ' | 'CNOT' | 'CZ' | 'SWAP';

export interface QuantumGateOp {
  readonly name: QuantumGateName;
  readonly targets: readonly number[];
  readonly angle?: number;
}

export interface QuantumCircuitSpec {
  readonly name: string;
  readonly numQubits: number;
  readonly gates: readonly QuantumGateOp[];
}

export interface QuantumExecutionResult {
  readonly backend: string;
  readonly numQubits: number;
  readonly shots: number;
  readonly probabilities: Record<string, number>;
  readonly counts: Record<string, number>;
  readonly fidelity: number;
  readonly openQasm3: string;
}
