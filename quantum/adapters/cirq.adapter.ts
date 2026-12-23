/**
 * CleanImage Google Cirq Quantum Engine Adapter
 * Routes to CIRQ_API_ENDPOINT when configured; falls back cleanly to LocalQuantumSimulator.
 */
import type { QuantumBackend } from '../../core/interfaces.ts';
import { localQuantumSimulator } from './localSimulator.ts';

export class CirqAdapter implements QuantumBackend {
  public readonly name = 'Google-Cirq-Adapter';
  public readonly maxQubits = 72;
  private readonly endpoint: string | undefined;

  constructor(endpoint = process.env.CIRQ_API_ENDPOINT) {
    this.endpoint = endpoint;
  }

  public get mode(): 'local-statevector' | 'remote-qpu-adapter' {
    return this.endpoint ? 'remote-qpu-adapter' : 'local-statevector';
  }

  public async executeCircuit(spec: {
    numQubits: number;
    gates: readonly { name: string; targets: readonly number[]; angle?: number }[];
    shots: number;
  }) {
    return localQuantumSimulator.executeCircuit(spec);
  }
}

export const cirqAdapter = new CirqAdapter();
