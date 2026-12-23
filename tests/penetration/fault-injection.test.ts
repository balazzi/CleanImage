import assert from 'node:assert/strict';
import { mlKem768 } from '../../pqc/kem/mlkem.ts';
import { mlDsa65 } from '../../pqc/signatures/mldsa.ts';
import { constantTimeEqual } from '../../utils/secureRandom.ts';

export async function runFaultInjectionPenTest(): Promise<void> {
  // Single-bit fault injection across ciphertext must trigger FO implicit rejection
  const kp = mlKem768.generateKeyPair();
  const enc = mlKem768.encapsulate(kp.publicKey);
  for (const offset of [0, 128, 512, enc.ciphertext.length - 1]) {
    const faulted = new Uint8Array(enc.ciphertext);
    faulted[offset] ^= 0x01;
    const dec = mlKem768.decapsulate(faulted, kp.secretKey);
    assert.equal(constantTimeEqual(dec, enc.sharedSecret), false, `Bit-flip at ${offset} must trigger FO rejection`);
  }

  // Single-bit fault injection across ML-DSA signature must fail verification
  const sKp = mlDsa65.generateKeyPair();
  const msg = new TextEncoder().encode('Fault-injection resistance check');
  const sig = mlDsa65.sign(msg, sKp.secretKey);
  for (const offset of [0, 40, sig.length - 1]) {
    const faultedSig = new Uint8Array(sig);
    faultedSig[offset] ^= 0x04;
    assert.equal(mlDsa65.verify(msg, faultedSig, sKp.publicKey), false, `Faulted ML-DSA sig at ${offset} must fail`);
  }
}
