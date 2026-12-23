/**
 * CleanImage <-> SSUOE v4.0 Native Rust Integration Test
 * Proves live execution of compiled Rust FIPS 204 ML-DSA-87 (2,592B PK / 4,627B Sig)
 * + 3-of-5 Shamir GF(256) quorum reconstruction + offline verification via both service and HTTP API.
 */
import assert from 'node:assert/strict';
import { ssuoeBridgeService } from '../../services/ssuoeBridge.service.ts';
import { createCleanImageServer } from '../../server.ts';

export async function runSsuoeNativeBridgeIntegrationTest(): Promise<void> {
  const status = ssuoeBridgeService.getStatus();
  assert.equal(status.zeroDependencyRust, true);
  assert.equal(status.algorithms.publicKeyBytes, 2592);
  assert.equal(status.algorithms.signatureBytes, 4627);
  assert.equal(status.algorithms.encapsulationKeyBytes, 1568);
  assert.equal(status.cliBinaryAvailable, true, 'pqc_compliance_cli binary must be built');

  const proof = ssuoeBridgeService.runNativeMlDsa87Proof('cleanimage-os', 'reputation-fortress');
  assert.equal(proof.verified, true);
  assert.equal(proof.publicKeyBytes, 2592);
  assert.equal(proof.signatureBytes, 4627);
  assert.equal(proof.shamirQuorumVerified, true);
  assert.equal(proof.publicKeySha256.length, 64);

  // Also test live HTTP endpoints /api/ssuoe/status & /api/ssuoe/attest
  const server = createCleanImageServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  try {
    const stRes = await fetch(`http://127.0.0.1:${port}/api/ssuoe/status`);
    assert.equal(stRes.status, 200);
    const stJson = (await stRes.json()) as { cliBinaryAvailable: boolean };
    assert.equal(stJson.cliBinaryAvailable, true);

    const attRes = await fetch(`http://127.0.0.1:${port}/api/ssuoe/attest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hostAppId: 'cleanimage-os', subsystemId: 'swarm-20' }),
    });
    assert.equal(attRes.status, 200);
    const attJson = (await attRes.json()) as { verified: boolean; publicKeyBytes: number; signatureBytes: number; shamirQuorumVerified: boolean };
    assert.equal(attJson.verified, true);
    assert.equal(attJson.publicKeyBytes, 2592);
    assert.equal(attJson.signatureBytes, 4627);
    assert.equal(attJson.shamirQuorumVerified, true);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}
