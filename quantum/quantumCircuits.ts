/**
 * CleanImage Complex-Amplitude Statevector Quantum Circuit Simulator
 * Performs exact 2^n complex Hilbert-space unitary evolution for H, X, Y, Z, S, T, RX, RY, RZ, CNOT, CZ, SWAP
 * plus OpenQASM 3.0 export and Born-rule measurement sampling.
 */
import type { QuantumCircuitSpec, QuantumExecutionResult, QuantumGateName, QuantumGateOp } from './interfaces.ts';
import { randomBytes } from '../utils/secureRandom.ts';
import { CleanImageError } from '../core/errors.ts';

const SQRT1_2 = Math.SQRT1_2;

export class QuantumCircuit {
  public readonly name: string;
  public readonly numQubits: number;
  private readonly ops: QuantumGateOp[] = [];

  constructor(numQubits: number, name = 'cleanimage_circuit') {
    if (!Number.isInteger(numQubits) || numQubits < 1 || numQubits > 12) {
      throw new CleanImageError('INVALID_QUBITS', `Qubit count must be between 1 and 12 (got ${numQubits}).`, 'medium');
    }
    this.numQubits = numQubits;
    this.name = name;
  }

  private addGate(name: QuantumGateName, targets: readonly number[], angle?: number): this {
    for (const q of targets) {
      if (q < 0 || q >= this.numQubits) {
        throw new CleanImageError('QUBIT_OUT_OF_RANGE', `Qubit index ${q} out of range [0..${this.numQubits - 1}].`, 'medium');
      }
    }
    this.ops.push({ name, targets: [...targets], angle });
    return this;
  }

  public h(q: number): this { return this.addGate('H', [q]); }
  public x(q: number): this { return this.addGate('X', [q]); }
  public y(q: number): this { return this.addGate('Y', [q]); }
  public z(q: number): this { return this.addGate('Z', [q]); }
  public s(q: number): this { return this.addGate('S', [q]); }
  public t(q: number): this { return this.addGate('T', [q]); }
  public rx(q: number, theta: number): this { return this.addGate('RX', [q], theta); }
  public ry(q: number, theta: number): this { return this.addGate('RY', [q], theta); }
  public rz(q: number, theta: number): this { return this.addGate('RZ', [q], theta); }
  public cnot(control: number, target: number): this { return this.addGate('CNOT', [control, target]); }
  public cz(control: number, target: number): this { return this.addGate('CZ', [control, target]); }
  public swap(a: number, b: number): this { return this.addGate('SWAP', [a, b]); }

  public toSpec(): QuantumCircuitSpec {
    return { name: this.name, numQubits: this.numQubits, gates: [...this.ops] };
  }

  public toOpenQASM3(): string {
    const lines = ['OPENQASM 3.0;', 'include "stdgates.inc";', `qubit[${this.numQubits}] q;`, `bit[${this.numQubits}] c;`];
    for (const g of this.ops) {
      if (g.name === 'CNOT') lines.push(`cx q[${g.targets[0]}], q[${g.targets[1]}];`);
      else if (g.name === 'CZ') lines.push(`cz q[${g.targets[0]}], q[${g.targets[1]}];`);
      else if (g.name === 'SWAP') lines.push(`swap q[${g.targets[0]}], q[${g.targets[1]}];`);
      else if (g.angle !== undefined) lines.push(`${g.name.toLowerCase()}(${g.angle.toFixed(6)}) q[${g.targets[0]}];`);
      else lines.push(`${g.name.toLowerCase()} q[${g.targets[0]}];`);
    }
    lines.push('c = measure q;');
    return lines.join('\n');
  }
}

export function simulateStatevector(spec: QuantumCircuitSpec): { re: Float64Array; im: Float64Array } {
  const dim = 1 << spec.numQubits;
  const re = new Float64Array(dim);
  const im = new Float64Array(dim);
  re[0] = 1; // |00...0>

  const applySingle = (
    target: number,
    u00r: number, u00i: number, u01r: number, u01i: number,
    u10r: number, u10i: number, u11r: number, u11i: number,
  ): void => {
    const bit = 1 << (spec.numQubits - 1 - target);
    for (let i = 0; i < dim; i++) {
      if ((i & bit) !== 0) continue;
      const j = i | bit;
      const aR = re[i], aI = im[i];
      const bR = re[j], bI = im[j];
      re[i] = u00r * aR - u00i * aI + u01r * bR - u01i * bI;
      im[i] = u00r * aI + u00i * aR + u01r * bI + u01i * bR;
      re[j] = u10r * aR - u10i * aI + u11r * bR - u11i * bI;
      im[j] = u10r * aI + u10i * aR + u11r * bI + u11i * bR;
    }
  };

  for (const op of spec.gates) {
    const t = op.targets[0];
    const theta = op.angle ?? 0;
    switch (op.name) {
      case 'H':
        applySingle(t, SQRT1_2, 0, SQRT1_2, 0, SQRT1_2, 0, -SQRT1_2, 0);
        break;
      case 'X':
        applySingle(t, 0, 0, 1, 0, 1, 0, 0, 0);
        break;
      case 'Y':
        applySingle(t, 0, 0, 0, -1, 0, 1, 0, 0);
        break;
      case 'Z':
        applySingle(t, 1, 0, 0, 0, 0, 0, -1, 0);
        break;
      case 'S':
        applySingle(t, 1, 0, 0, 0, 0, 0, 0, 1);
        break;
      case 'T':
        applySingle(t, 1, 0, 0, 0, 0, 0, SQRT1_2, SQRT1_2);
        break;
      case 'RX': {
        const c = Math.cos(theta / 2), s = Math.sin(theta / 2);
        applySingle(t, c, 0, 0, -s, 0, -s, c, 0);
        break;
      }
      case 'RY': {
        const c = Math.cos(theta / 2), s = Math.sin(theta / 2);
        applySingle(t, c, 0, -s, 0, s, 0, c, 0);
        break;
      }
      case 'RZ': {
        const c = Math.cos(theta / 2), s = Math.sin(theta / 2);
        applySingle(t, c, -s, 0, 0, 0, 0, c, s);
        break;
      }
      case 'CNOT': {
        const ctrlBit = 1 << (spec.numQubits - 1 - op.targets[0]);
        const tgtBit = 1 << (spec.numQubits - 1 - op.targets[1]);
        for (let i = 0; i < dim; i++) {
          if ((i & ctrlBit) !== 0 && (i & tgtBit) === 0) {
            const j = i | tgtBit;
            const tr = re[i], ti = im[i];
            re[i] = re[j]; im[i] = im[j];
            re[j] = tr; im[j] = ti;
          }
        }
        break;
      }
      case 'CZ': {
        const ctrlBit = 1 << (spec.numQubits - 1 - op.targets[0]);
        const tgtBit = 1 << (spec.numQubits - 1 - op.targets[1]);
        for (let i = 0; i < dim; i++) {
          if ((i & ctrlBit) !== 0 && (i & tgtBit) !== 0) {
            re[i] = -re[i]; im[i] = -im[i];
          }
        }
        break;
      }
      case 'SWAP': {
        const bA = 1 << (spec.numQubits - 1 - op.targets[0]);
        const bB = 1 << (spec.numQubits - 1 - op.targets[1]);
        for (let i = 0; i < dim; i++) {
          const hasA = (i & bA) !== 0;
          const hasB = (i & bB) !== 0;
          if (hasA && !hasB) {
            const j = (i & ~bA) | bB;
            const tr = re[i], ti = im[i];
            re[i] = re[j]; im[i] = im[j];
            re[j] = tr; im[j] = ti;
          }
        }
        break;
      }
    }
  }
  return { re, im };
}

export function runCircuitSimulation(circuit: QuantumCircuit, shots = 1024): QuantumExecutionResult {
  const spec = circuit.toSpec();
  const { re, im } = simulateStatevector(spec);
  const dim = 1 << spec.numQubits;

  const probabilities: Record<string, number> = {};
  const cdf: { label: string; cumulative: number }[] = [];
  let running = 0;
  for (let i = 0; i < dim; i++) {
    const p = re[i] * re[i] + im[i] * im[i];
    if (p > 1e-12) {
      const label = i.toString(2).padStart(spec.numQubits, '0');
      probabilities[label] = Number(p.toFixed(6));
      running += p;
      cdf.push({ label, cumulative: running });
    }
  }

  const counts: Record<string, number> = {};
  const randBuf = randomBytes(shots * 4);
  const view = new DataView(randBuf.buffer);
  for (let s = 0; s < shots; s++) {
    const u = (view.getUint32(s * 4, true) / 0x100000000) * running;
    let chosen = cdf[cdf.length - 1].label;
    for (const entry of cdf) {
      if (u <= entry.cumulative) {
        chosen = entry.label;
        break;
      }
    }
    counts[chosen] = (counts[chosen] ?? 0) + 1;
  }

  return {
    backend: 'cleanimage-local-statevector',
    numQubits: spec.numQubits,
    shots,
    probabilities,
    counts,
    fidelity: Number(Math.min(1, running).toFixed(6)),
    openQasm3: circuit.toOpenQASM3(),
  };
}
