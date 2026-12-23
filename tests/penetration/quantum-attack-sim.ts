import assert from 'node:assert/strict';
import { simulateQuantumAttackOnAlgorithm } from '../../quantum/quantumThreatSimulator.ts';
import { cryptoAgility } from '../../orchestration/cryptoAgility.ts';

export async function runQuantumAttackPenTest(): Promise<void> {
  const rsa = simulateQuantumAttackOnAlgorithm('RSA-2048');
  assert.equal(rsa.vulnerableToCRQC, true);
  assert.equal(rsa.verdict, 'CRITICAL_MIGRATE_NOW');

  const pqc = simulateQuantumAttackOnAlgorithm('ML-KEM-1024');
  assert.equal(pqc.vulnerableToCRQC, false);
  assert.equal(pqc.verdict, 'QUANTUM_RESISTANT');

  const escalated = cryptoAgility.escalateToMaximumSecurity();
  assert.equal(escalated.activeKem, 'ML-KEM-1024');
  assert.equal(escalated.activeSignature, 'ML-DSA-87');
}
