import assert from 'node:assert/strict';
import { aes256Gcm } from '../../../cryptographic/symmetric/aes_gcm.ts';
import { chacha20Poly1305 } from '../../../cryptographic/symmetric/chacha20_poly1305.ts';
import { deriveKeyHkdf } from '../../../cryptographic/symmetric/hkdf.ts';
import { blake3Hex } from '../../../cryptographic/hashing/blake3.ts';
import { sha3Hex } from '../../../cryptographic/hashing/sha3.ts';
import { splitSecretShamir, combineSharesShamir } from '../../../cryptographic/mpc/shamir.ts';
import { thresholdSigner } from '../../../cryptographic/mpc/threshold.ts';
import { secureAggregateVectors } from '../../../cryptographic/mpc/secureAggregation.ts';
import { ckksEngine } from '../../../cryptographic/homomorphic/ckks.ts';
import { tfheEngine } from '../../../cryptographic/homomorphic/tfhe.ts';
import { runEncryptedReputationInference } from '../../../cryptographic/homomorphic/heInference.ts';
import { generateZKProof } from '../../../cryptographic/zk/snark.ts';
import { verifyZKProof } from '../../../cryptographic/zk/verifier.ts';
import { constantTimeEqual, randomBytes } from '../../../utils/secureRandom.ts';

export async function runCryptographicUnitTests(): Promise<void> {
  // Official BLAKE3 empty-input test vector
  assert.equal(blake3Hex(''), 'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262');
  assert.equal(sha3Hex('cleanimage').length, 64);

  // AES-256-GCM & ChaCha20-Poly1305 roundtrip + tamper detection
  const key = randomBytes(32);
  const pt = new TextEncoder().encode('CleanImage Sovereign Vault Secret');
  const aad = new TextEncoder().encode('tenant:vip');
  const sealedAes = aes256Gcm.encrypt(pt, key, aad);
  assert.equal(constantTimeEqual(aes256Gcm.decrypt(sealedAes, key), pt), true);
  const badTag = new Uint8Array(sealedAes.tag); badTag[0] ^= 1;
  assert.throws(() => aes256Gcm.decrypt({ ...sealedAes, tag: badTag }, key));

  const sealedCha = chacha20Poly1305.encrypt(pt, key, aad);
  assert.equal(constantTimeEqual(chacha20Poly1305.decrypt(sealedCha, key), pt), true);

  // HKDF
  const k1 = deriveKeyHkdf(key, randomBytes(16), 'ctx-a', 32);
  assert.equal(k1.length, 32);

  // Shamir GF(256) (3-of-5)
  const shares = splitSecretShamir(pt, 5, 3);
  const recovered = combineSharesShamir([shares[1], shares[3], shares[4]]);
  assert.equal(constantTimeEqual(recovered, pt), true);

  // Threshold quorum signing
  const cluster = thresholdSigner.setupCluster('cl-1', 5, 3);
  const qSig = thresholdSigner.signWithQuorum('cl-1', 'authorize-takedown', [cluster.shares[0], cluster.shares[2], cluster.shares[4]]);
  assert.equal(thresholdSigner.verify('authorize-takedown', qSig), true);
  assert.equal(thresholdSigner.verify('tampered', qSig), false);

  // Secure Aggregation
  const agg = secureAggregateVectors([[0.8, 0.2], [0.6, 0.4], [1.0, 0.6]]);
  assert.equal(agg.masksCancelled, true);
  assert.ok(Math.abs(agg.aggregatedMean[0] - 0.8) < 0.001);

  // Homomorphic CKKS + TFHE + Encrypted Inference
  const ckksKeys = ckksEngine.generateKeyPair();
  const cSum = ckksEngine.add(ckksEngine.encrypt(1.5, ckksKeys), ckksEngine.encrypt(2.25, ckksKeys));
  assert.ok(Math.abs(ckksEngine.decrypt(cSum, ckksKeys.secret) - 3.75) < 0.02);

  const tfheCtx = tfheEngine.createContext();
  const enc1 = tfheEngine.encryptBit(1, tfheCtx);
  const enc0 = tfheEngine.encryptBit(0, tfheCtx);
  assert.equal(tfheEngine.decryptBit(tfheEngine.and(enc1, enc1, tfheCtx), tfheCtx), 1);
  assert.equal(tfheEngine.decryptBit(tfheEngine.and(enc1, enc0, tfheCtx), tfheCtx), 0);
  assert.equal(tfheEngine.decryptBit(tfheEngine.xor(enc1, enc0, tfheCtx), tfheCtx), 1);

  const he = runEncryptedReputationInference([0.8, 0.5], [0.6, 0.4], 0.1);
  assert.ok(Math.abs(he.decryptedScore - 0.78) < 0.05);

  // Zero-Knowledge Proof
  const proof = generateZKProof(9876543210987654321n, 'cleanimage-compliance-zk');
  assert.equal(verifyZKProof(proof), true);
  assert.equal(verifyZKProof({ ...proof, response: 'deadbeef' }), false);
}
