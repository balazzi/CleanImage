/**
 * CleanImage Local Statevector Quantum Backend Adapter
 */
import type { QuantumBackend } from '../../core/interfaces.ts';
import { QuantumCircuit, runCircuitSimulation } from '../quantumCircuits.ts';
import type { QuantumGateName } from '../interfaces.ts';

export class LocalQuantumSimulatorAdapter implements QuantumBackend {
  public readonly name = 'CleanImage-Local-Statevector-v1';
  public readonly mode = 'local-statevector' as const;
  public readonly maxQubits = 12;

  public async executeCircuit(spec: {
    numQubits: number;
    gates: readonly { name: string; targets: readonly number[]; angle?: number }[];
    shots: number;
  }) {
    const qc = new QuantumCircuit(spec.numQubits, 'adapter_circuit');
    for (const g of spec.gates) {
      const name = g.name.toUpperCase() as QuantumGateName;
      if (name === 'H') qc.h(g.targets[0]);
      else if (name === 'X') qc.x(g.targets[0]);
      else if (name === 'Y') qc.y(g.targets[0]);
      else if (name === 'Z') qc.z(g.targets[0]);
      else if (name === 'S') qc.s(g.targets[0]);
      else if (name === 'T') qc.t(g.targets[0]);
      else if (name === 'RX') qc.rx(g.targets[0], g.angle ?? 0);
      else if (name === 'RY') qc.ry(g.targets[0], g.angle ?? 0);
      else if (name === 'RZ') qc.rz(g.targets[0], g.angle ?? 0);
      else if (name === 'CNOT') qc.cnot(g.targets[0], g.targets[1]);
      else if (name === 'CZ') qc.cz(g.targets[0], g.targets[1]);
      else if (name === 'SWAP') qc.swap(g.targets[0], g.targets[1]);
    }
    const res = runCircuitSimulation(qc, spec.shots);
    return { counts: res.counts, probabilities: res.probabilities, fidelity: res.fidelity };
  }
}

export const localQuantumSimulator = new LocalQuantumSimulatorAdapter();
