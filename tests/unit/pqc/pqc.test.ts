import assert from 'node:assert/strict';
import { pqcService } from '../../../pqc/pqc.service.ts';
import { xmssSignature } from '../../../pqc/signatures/xmss.ts';
import { PQCFailureError } from '../../../core/errors.ts';
import { constantTimeEqual } from '../../../utils/secureRandom.ts';
import type { QuantumAlgorithmFamily } from '../../../core/types.ts';

export async function runPQCUnitTests(): Promise<void> {
  const kems: QuantumAlgorithmFamily[] = [
    'ML-KEM-512',
    'ML-KEM-768',
    'ML-KEM-1024',
    'FrodoKEM-640',
    'HQC-128',
    'Classic-McEliece-348864',
    'X25519-ML-KEM-768',
    'RSA3072-ML-KEM-768',
  ];

  for (const alg of kems) {
    const kp = pqcService.generateKeyPair(alg);
    const enc = pqcService.encapsulate(alg, kp.publicKey);
    const dec = pqcService.decapsulate(alg, enc.ciphertext, kp.secretKey);
    assert.equal(constantTimeEqual(enc.sharedSecret, dec), true, `${alg} shared secret must match`);

    const tampered = new Uint8Array(enc.ciphertext);
    tampered[tampered.length - 1] ^= 0xff;
    const decBad = pqcService.decapsulate(alg, tampered, kp.secretKey);
    assert.equal(constantTimeEqual(enc.sharedSecret, decBad), false, `${alg} must reject tampered ciphertext`);
  }

  const sigs: QuantumAlgorithmFamily[] = [
    'ML-DSA-44',
    'ML-DSA-65',
    'ML-DSA-87',
    'Falcon-512',
    'Falcon-1024',
    'SLH-DSA-SHA2-128s',
    'XMSS-SHA2_10_256',
    'LMS-SHA256-M32-H5',
  ];
  const msg = new TextEncoder().encode('CleanImage NIST FIPS 203/204/205 Verification');
  const forged = new TextEncoder().encode('CleanImage NIST FIPS 203/204/205 VerificatioX');

  for (const alg of sigs) {
    const kp = pqcService.generateKeyPair(alg);
    const sig = pqcService.sign(alg, msg, kp.secretKey);
    assert.equal(pqcService.verify(alg, msg, sig, kp.publicKey), true, `${alg} valid signature must verify`);
    assert.equal(pqcService.verify(alg, forged, sig, kp.publicKey), false, `${alg} forged message must fail`);
  }

  // Verify XMSS refuses signing once stateful leaf index budget is exhausted
  const xKp = xmssSignature.generateKeyPair();
  for (let i = 0; i < 16; i++) {
    const s = xmssSignature.sign(msg, xKp.secretKey);
    assert.equal(xmssSignature.verify(msg, s, xKp.publicKey), true);
  }
  assert.throws(() => xmssSignature.sign(msg, xKp.secretKey), PQCFailureError);
}
