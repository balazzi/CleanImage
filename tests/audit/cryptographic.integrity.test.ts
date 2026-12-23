import assert from 'node:assert/strict';
import { integrityMonitor } from '../../security/cryptographicIntegrity.ts';
import { computeMerkleRoot } from '../../cryptographic/hashing/integrity.ts';
import { siemTelemetry } from '../../orchestration/telemetry.ts';
import { constantTimeEqual } from '../../utils/secureRandom.ts';

export async function runCryptographicIntegrityTest(): Promise<void> {
  integrityMonitor.registerBaseline('policy-doc', 'CleanImage Zero-Trust Policy v1.0');
  assert.equal(integrityMonitor.verify('policy-doc', 'CleanImage Zero-Trust Policy v1.0'), true);
  assert.equal(integrityMonitor.verify('policy-doc', 'CleanImage Zero-Trust Policy v1.1'), false);

  const leaves = ['a', 'b', 'c', 'd'].map((s) => new TextEncoder().encode(s));
  const r1 = computeMerkleRoot(leaves);
  const r2 = computeMerkleRoot(leaves);
  assert.equal(constantTimeEqual(r1, r2), true);

  siemTelemetry.emit('integrity_audit', 'low', 'Verified Merkle root and dual SHA3+BLAKE3 baselines');
  assert.equal(siemTelemetry.verifyLedgerChain(), true);
}
