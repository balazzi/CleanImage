/**
 * CleanImage Hybrid Quantum-Classical AI Service Facade
 */
import { QuantumCircuit, runCircuitSimulation } from './quantumCircuits.ts';
import { classifyReputationQuantumML } from './quantumML.ts';
import { simulateQuantumNoise } from './noiseSimulation.ts';
import { optimizeReputationChannelsQAOA, type ChannelCandidate } from './hybridOptimization.ts';
import { simulateQuantumAttackOnAlgorithm } from './quantumThreatSimulator.ts';
import { generateQuantumConditionedBytes } from './qrng.ts';
import { localQuantumSimulator } from './adapters/localSimulator.ts';
import { qiskitAdapter } from './adapters/qiskit.adapter.ts';
import { cirqAdapter } from './adapters/cirq.adapter.ts';

export class QuantumAIService {
  public runBellStateSelfTest(shots = 512) {
    const bell = new QuantumCircuit(2, 'bell_entanglement_check').h(0).cnot(0, 1);
    return runCircuitSimulation(bell, shots);
  }

  public classifyThreatQML(features: readonly number[]) {
    return classifyReputationQuantumML(features);
  }

  public optimizeCampaign(candidates: readonly ChannelCandidate[], budget: number) {
    return optimizeReputationChannelsQAOA(candidates, budget);
  }

  public assessQuantumThreat(algorithm: string) {
    return simulateQuantumAttackOnAlgorithm(algorithm);
  }

  public simulateNoise(singleQubitGates: number, twoQubitGates: number) {
    return simulateQuantumNoise(singleQubitGates, twoQubitGates);
  }

  public generateEntropy(bytes = 32) {
    return generateQuantumConditionedBytes(bytes);
  }

  public getBackends() {
    return [
      { name: localQuantumSimulator.name, mode: localQuantumSimulator.mode, maxQubits: localQuantumSimulator.maxQubits },
      { name: qiskitAdapter.name, mode: qiskitAdapter.mode, maxQubits: qiskitAdapter.maxQubits },
      { name: cirqAdapter.name, mode: cirqAdapter.mode, maxQubits: cirqAdapter.maxQubits },
    ];
  }
}

export const quantumAIService = new QuantumAIService();
