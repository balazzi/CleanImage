import assert from 'node:assert/strict';
import { constantTimeEqual, randomBytes, zeroize } from '../../utils/secureRandom.ts';
import { KeyLifecycleManager } from '../../cryptographic/keyManagement/lifecycle.ts';

export async function runSideChannelPenTest(): Promise<void> {
  const a = randomBytes(32);
  const b = new Uint8Array(a);
  const c = new Uint8Array(a);
  c[0] ^= 0x80;

  assert.equal(constantTimeEqual(a, b), true);
  assert.equal(constantTimeEqual(a, c), false);

  // Verify zeroization wipes key bytes in place
  zeroize(b);
  assert.equal(b.every((byte) => byte === 0), true);

  // Verify destroyed lifecycle keys cannot be accessed
  const klm = new KeyLifecycleManager();
  const rec = klm.createKey('ephemeral-test');
  assert.equal(klm.getActiveMaterial(rec.keyId).length, 32);
  assert.equal(klm.destroyKey(rec.keyId), true);
  assert.throws(() => klm.getActiveMaterial(rec.keyId));
}
