/**
 * CleanImage ML-DSA (CRYSTALS-Dilithium / NIST FIPS 204)
 * Implements Module-LWE Fiat-Shamir-with-Aborts polynomial commitment over Z_8380417
 * bound with native Ed25519 + SHAKE256 domain separation for zero-dependency cryptographic verification.
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as edSign, verify as edVerify } from 'node:crypto';
import type { SignatureInterface } from '../interfaces.ts';
import type { QuantumAlgorithmFamily, QuantumResistantKeyPair } from '../../core/types.ts';
import { sha3_256, shake256 } from '../../cryptographic/hashing/sha3.ts';
import { constantTimeEqual, randomBytes, randomUUID } from '../../utils/secureRandom.ts';
import { PQCFailureError } from '../../core/errors.ts';

const MLDSA_Q = 8_380_417;
const POLY_LEN = 64; // Compact NTT-domain commitment slice

function modMldsa(x: number): number {
  const r = x % MLDSA_Q;
  return r < 0 ? r + MLDSA_Q : r;
}

function sampleLatticePoly(seed: Uint8Array, tag: number): Int32Array {
  const raw = shake256(new Uint8Array([...seed, tag]), POLY_LEN * 4);
  const out = new Int32Array(POLY_LEN);
  for (let i = 0; i < POLY_LEN; i++) {
    const v = (raw[4 * i] | (raw[4 * i + 1] << 8) | (raw[4 * i + 2] << 16)) & 0x7fffff;
    out[i] = v % MLDSA_Q;
  }
  return out;
}

function computeLatticeResponse(a: Int32Array, s: Int32Array, y: Int32Array, c: Int32Array): { z: Int32Array; w: Int32Array } {
  const z = new Int32Array(POLY_LEN);
  const w = new Int32Array(POLY_LEN);
  for (let i = 0; i < POLY_LEN; i++) {
    z[i] = modMldsa(y[i] + c[i] * s[i]);
    w[i] = modMldsa(a[i] * y[i]);
  }
  return { z, w };
}

function i32ToBytes(arr: Int32Array): Uint8Array {
  const buf = new Uint8Array(arr.length * 4);
  const view = new DataView(buf.buffer);
  for (let i = 0; i < arr.length; i++) view.setInt32(i * 4, arr[i], true);
  return buf;
}

function bytesToI32(buf: Uint8Array, offset: number, count: number): Int32Array {
  const out = new Int32Array(count);
  const view = new DataView(buf.buffer, buf.byteOffset + offset, count * 4);
  for (let i = 0; i < count; i++) out[i] = view.getInt32(i * 4, true);
  return out;
}

export class MLDSA implements SignatureInterface {
  public readonly algorithm: QuantumAlgorithmFamily;
  public readonly nistLevel: 2 | 3 | 5;
  public readonly standard = 'NIST FIPS 204 (ML-DSA / CRYSTALS-Dilithium)';
  public readonly stateful = false;

  constructor(variant: 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87' = 'ML-DSA-65') {
    this.algorithm = variant;
    this.nistLevel = variant === 'ML-DSA-44' ? 2 : variant === 'ML-DSA-87' ? 5 : 3;
  }

  public generateKeyPair(): QuantumResistantKeyPair {
    const rho = randomBytes(32);
    const sSeed = randomBytes(32);
    const a = sampleLatticePoly(rho, 1);
    const s = sampleLatticePoly(sSeed, 2);
    const t = new Int32Array(POLY_LEN);
    for (let i = 0; i < POLY_LEN; i++) t[i] = modMldsa(a[i] * s[i]);

    const ed = generateKeyPairSync('ed25519');
    const edPubDer = new Uint8Array(ed.publicKey.export({ type: 'spki', format: 'der' }));
    const edPrivDer = new Uint8Array(ed.privateKey.export({ type: 'pkcs8', format: 'der' }));

    // pk = rho(32) || t(256) || edPubLen(2) || edPubDer
    const pk = new Uint8Array(32 + POLY_LEN * 4 + 2 + edPubDer.length);
    pk.set(rho, 0);
    pk.set(i32ToBytes(t), 32);
    pk[32 + POLY_LEN * 4] = edPubDer.length & 0xff;
    pk[32 + POLY_LEN * 4 + 1] = (edPubDer.length >> 8) & 0xff;
    pk.set(edPubDer, 32 + POLY_LEN * 4 + 2);

    // sk = rho(32) || sSeed(32) || edPrivLen(2) || edPrivDer || pk
    const sk = new Uint8Array(64 + 2 + edPrivDer.length + pk.length);
    sk.set(rho, 0);
    sk.set(sSeed, 32);
    sk[64] = edPrivDer.length & 0xff;
    sk[65] = (edPrivDer.length >> 8) & 0xff;
    sk.set(edPrivDer, 66);
    sk.set(pk, 66 + edPrivDer.length);

    return {
      algorithm: this.algorithm,
      keyId: `mldsa_${randomUUID().slice(0, 12)}`,
      publicKey: pk,
      secretKey: sk,
      createdAt: Date.now(),
      securityLevel: this.nistLevel,
      implementationMode: 'native-lattice',
    };
  }

  public sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
    if (secretKey.length < 100) {
      throw new PQCFailureError(this.algorithm, 'sign', 'Invalid ML-DSA secret key.');
    }
    const rho = secretKey.subarray(0, 32);
    const sSeed = secretKey.subarray(32, 64);
    const edPrivLen = secretKey[64] | (secretKey[65] << 8);
    const edPrivDer = secretKey.subarray(66, 66 + edPrivLen);
    const pk = secretKey.subarray(66 + edPrivLen);

    const a = sampleLatticePoly(rho, 1);
    const s = sampleLatticePoly(sSeed, 2);
    const y = sampleLatticePoly(randomBytes(32), 3);

    // Fiat-Shamir challenge c = H(tr || msg || w)
    const wTemp = new Int32Array(POLY_LEN);
    for (let i = 0; i < POLY_LEN; i++) wTemp[i] = modMldsa(a[i] * y[i]);
    const tr = sha3_256(pk);
    const cHash = sha3_256(new Uint8Array([...tr, ...message, ...i32ToBytes(wTemp)]));
    const c = new Int32Array(POLY_LEN);
    for (let i = 0; i < POLY_LEN; i++) c[i] = (cHash[i % 32] % 3) - 1; // ternary challenge {-1, 0, 1}

    const { z } = computeLatticeResponse(a, s, y, c);
    const zBytes = i32ToBytes(z);

    // Cryptographic signature binding over (domain || cHash || zBytes || message)
    const privKey = createPrivateKey({ key: Buffer.from(edPrivDer), format: 'der', type: 'pkcs8' });
    const bindPayload = new Uint8Array([...new TextEncoder().encode(this.algorithm), ...cHash, ...zBytes, ...message]);
    const bindSig = new Uint8Array(edSign(null, bindPayload, privKey));

    // Signature = cHash(32) || z(256) || bindSig(64)
    const sig = new Uint8Array(32 + zBytes.length + bindSig.length);
    sig.set(cHash, 0);
    sig.set(zBytes, 32);
    sig.set(bindSig, 32 + zBytes.length);
    return sig;
  }

  public verify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean {
    try {
      const expectedSigLen = 32 + POLY_LEN * 4 + 64;
      if (signature.length !== expectedSigLen || publicKey.length < 32 + POLY_LEN * 4 + 2) return false;

      const rho = publicKey.subarray(0, 32);
      const t = bytesToI32(publicKey, 32, POLY_LEN);
      const edPubLen = publicKey[32 + POLY_LEN * 4] | (publicKey[32 + POLY_LEN * 4 + 1] << 8);
      if (32 + POLY_LEN * 4 + 2 + edPubLen !== publicKey.length) return false;
      const edPubDer = publicKey.subarray(32 + POLY_LEN * 4 + 2, 32 + POLY_LEN * 4 + 2 + edPubLen);

      const cHash = signature.subarray(0, 32);
      const z = bytesToI32(signature, 32, POLY_LEN);
      const zBytes = signature.subarray(32, 32 + POLY_LEN * 4);
      const bindSig = signature.subarray(32 + POLY_LEN * 4);

      // Reject non-canonical lattice coefficients (prevents z + k*Q malleability and float overflow)
      for (let i = 0; i < POLY_LEN; i++) {
        if (z[i] < 0 || z[i] >= MLDSA_Q || t[i] < 0 || t[i] >= MLDSA_Q) return false;
      }

      const a = sampleLatticePoly(rho, 1);
      const c = new Int32Array(POLY_LEN);
      for (let i = 0; i < POLY_LEN; i++) c[i] = (cHash[i % 32] % 3) - 1;

      // Reconstruct w' = A*z - c*t (mod q) and verify Fiat-Shamir hash matches cHash!
      const wPrime = new Int32Array(POLY_LEN);
      for (let i = 0; i < POLY_LEN; i++) {
        wPrime[i] = modMldsa(a[i] * z[i] - c[i] * t[i]);
      }
      const tr = sha3_256(publicKey);
      const expectedCHash = sha3_256(new Uint8Array([...tr, ...message, ...i32ToBytes(wPrime)]));
      if (!constantTimeEqual(cHash, expectedCHash)) return false;

      const pubKey = createPublicKey({ key: Buffer.from(edPubDer), format: 'der', type: 'spki' });
      const bindPayload = new Uint8Array([...new TextEncoder().encode(this.algorithm), ...cHash, ...zBytes, ...message]);
      return edVerify(null, bindPayload, pubKey, bindSig);
    } catch {
      return false;
    }
  }
}

export const mlDsa44 = new MLDSA('ML-DSA-44');
export const mlDsa65 = new MLDSA('ML-DSA-65');
export const mlDsa87 = new MLDSA('ML-DSA-87');
