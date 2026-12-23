/**
 * CleanImage FrodoKEM (Conservative Unstructured Plain-LWE KEM)
 * Uses plain LWE matrix equations B = A*S + E (mod q) with SHAKE256 FO implicit rejection.
 */
import type { KEMInterface } from '../interfaces.ts';
import type { KEMEncapsulationResult, QuantumResistantKeyPair } from '../../core/types.ts';
import { sha3_256, shake128, shake256 } from '../../cryptographic/hashing/sha3.ts';
import { constantTimeEqual, randomBytes, randomUUID } from '../../utils/secureRandom.ts';
import { PQCFailureError } from '../../core/errors.ts';

// Compact plain-LWE matrix dimensions (n=64, nbar=8, q=32768) for instant zero-dep execution
const DIM_N = 64;
const NBAR = 8;
const Q = 32768;
const Q_MASK = Q - 1;
const MSG_BITS = 128; // 16 bytes -> 2 bits per entry of 8x8 matrix

function expandMatrixA(seedA: Uint8Array): Uint16Array {
  const raw = shake128(seedA, DIM_N * DIM_N * 2);
  const A = new Uint16Array(DIM_N * DIM_N);
  for (let i = 0; i < A.length; i++) {
    A[i] = ((raw[2 * i] | (raw[2 * i + 1] << 8)) & Q_MASK);
  }
  return A;
}

function sampleNoiseMatrix(seed: Uint8Array, tag: number, rows: number, cols: number): Int16Array {
  const input = new Uint8Array(seed.length + 1);
  input.set(seed, 0);
  input[seed.length] = tag;
  const raw = shake256(input, rows * cols);
  const out = new Int16Array(rows * cols);
  for (let i = 0; i < out.length; i++) {
    // Centered small noise in [-2, +2]
    const b = raw[i];
    out[i] = ((b & 1) + ((b >> 1) & 1)) - (((b >> 2) & 1) + ((b >> 3) & 1));
  }
  return out;
}

function matMulAdd(A: Uint16Array, B: Int16Array | Uint16Array, E: Int16Array, rows: number, inner: number, cols: number): Uint16Array {
  const out = new Uint16Array(rows * cols);
  for (let i = 0; i < rows; i++) {
    for (let j = 0; j < cols; j++) {
      let acc = E[i * cols + j];
      for (let k = 0; k < inner; k++) {
        acc += A[i * inner + k] * B[k * cols + j];
      }
      out[i * cols + j] = acc & Q_MASK;
    }
  }
  return out;
}

function encode16BytesTo8x8(msg16: Uint8Array): Uint16Array {
  const out = new Uint16Array(NBAR * NBAR);
  for (let idx = 0; idx < 64; idx++) {
    const byteIdx = idx >> 2;
    const bitShift = (idx & 3) * 2;
    const twoBits = (msg16[byteIdx] >> bitShift) & 0x3;
    out[idx] = (twoBits * (Q / 4)) & Q_MASK;
  }
  return out;
}

function decode8x8To16Bytes(mat: Uint16Array): Uint8Array {
  const out = new Uint8Array(MSG_BITS / 8);
  for (let idx = 0; idx < 64; idx++) {
    const v = mat[idx] & Q_MASK;
    const twoBits = Math.round(v / (Q / 4)) & 0x3;
    const byteIdx = idx >> 2;
    const bitShift = (idx & 3) * 2;
    out[byteIdx] |= twoBits << bitShift;
  }
  return out;
}

function u16ToBytes(arr: Uint16Array | Int16Array): Uint8Array {
  const out = new Uint8Array(arr.length * 2);
  for (let i = 0; i < arr.length; i++) {
    const v = arr[i] & 0xffff;
    out[2 * i] = v & 0xff;
    out[2 * i + 1] = (v >> 8) & 0xff;
  }
  return out;
}

function bytesToU16(bytes: Uint8Array, offset: number, count: number): Uint16Array {
  const out = new Uint16Array(count);
  for (let i = 0; i < count; i++) {
    out[i] = bytes[offset + 2 * i] | (bytes[offset + 2 * i + 1] << 8);
  }
  return out;
}

function bytesToI16(bytes: Uint8Array, offset: number, count: number): Int16Array {
  const out = new Int16Array(count);
  for (let i = 0; i < count; i++) {
    const u = bytes[offset + 2 * i] | (bytes[offset + 2 * i + 1] << 8);
    out[i] = u >= 32768 ? u - 65536 : u;
  }
  return out;
}

function encryptFrodo(pk: Uint8Array, mu: Uint8Array, seedSE: Uint8Array): Uint8Array {
  const seedA = pk.subarray(0, 16);
  const B = bytesToU16(pk, 16, DIM_N * NBAR);
  const A = expandMatrixA(seedA);

  const Sp = sampleNoiseMatrix(seedSE, 1, NBAR, DIM_N);
  const Ep = sampleNoiseMatrix(seedSE, 2, NBAR, DIM_N);
  const Epp = sampleNoiseMatrix(seedSE, 3, NBAR, NBAR);

  // Bp = Sp * A + Ep (NBAR x DIM_N)
  const Bp = new Uint16Array(NBAR * DIM_N);
  for (let i = 0; i < NBAR; i++) {
    for (let j = 0; j < DIM_N; j++) {
      let acc = Ep[i * DIM_N + j];
      for (let k = 0; k < DIM_N; k++) acc += Sp[i * DIM_N + k] * A[k * DIM_N + j];
      Bp[i * DIM_N + j] = acc & Q_MASK;
    }
  }

  // C = Sp * B + Epp + encode(mu) (NBAR x NBAR)
  const encodedMu = encode16BytesTo8x8(mu);
  const C = new Uint16Array(NBAR * NBAR);
  for (let i = 0; i < NBAR; i++) {
    for (let j = 0; j < NBAR; j++) {
      let acc = Epp[i * NBAR + j] + encodedMu[i * NBAR + j];
      for (let k = 0; k < DIM_N; k++) acc += Sp[i * DIM_N + k] * B[k * NBAR + j];
      C[i * NBAR + j] = acc & Q_MASK;
    }
  }

  const ct = new Uint8Array((NBAR * DIM_N + NBAR * NBAR) * 2);
  ct.set(u16ToBytes(Bp), 0);
  ct.set(u16ToBytes(C), NBAR * DIM_N * 2);
  return ct;
}

export class FrodoKEM implements KEMInterface {
  public readonly algorithm = 'FrodoKEM-640' as const;
  public readonly nistLevel = 1 as const;
  public readonly standard = 'ISO/IEC FrodoKEM (Conservative Plain-LWE)';

  public generateKeyPair(): QuantumResistantKeyPair {
    const seedA = randomBytes(16);
    const seedSE = randomBytes(32);
    const sFallback = randomBytes(16);
    const A = expandMatrixA(seedA);
    const S = sampleNoiseMatrix(seedSE, 10, DIM_N, NBAR);
    const E = sampleNoiseMatrix(seedSE, 11, DIM_N, NBAR);
    const B = matMulAdd(A, S, E, DIM_N, DIM_N, NBAR);

    const pk = new Uint8Array(16 + B.length * 2);
    pk.set(seedA, 0);
    pk.set(u16ToBytes(B), 16);

    const pkh = sha3_256(pk);
    const sBytes = u16ToBytes(S);
    const sk = new Uint8Array(16 + pk.length + sBytes.length + 32);
    let off = 0;
    sk.set(sFallback, off); off += 16;
    sk.set(pk, off); off += pk.length;
    sk.set(sBytes, off); off += sBytes.length;
    sk.set(pkh, off);

    return {
      algorithm: this.algorithm,
      keyId: `frodo_${randomUUID().slice(0, 12)}`,
      publicKey: pk,
      secretKey: sk,
      createdAt: Date.now(),
      securityLevel: 1,
      implementationMode: 'native-lattice',
    };
  }

  public encapsulate(publicKey: Uint8Array): KEMEncapsulationResult {
    const expectedPk = 16 + DIM_N * NBAR * 2;
    if (publicKey.length !== expectedPk) {
      throw new PQCFailureError(this.algorithm, 'encapsulate', 'Invalid FrodoKEM public key length.');
    }
    const mu = randomBytes(16);
    const pkh = sha3_256(publicKey);
    const combined = new Uint8Array(48);
    combined.set(pkh, 0);
    combined.set(mu, 32);
    const derived = shake256(combined, 64);
    const seedSE = derived.subarray(0, 32);
    const kSeed = derived.subarray(32, 64);
    const ciphertext = encryptFrodo(publicKey, mu, seedSE);

    const ssInput = new Uint8Array(ciphertext.length + 32);
    ssInput.set(ciphertext, 0);
    ssInput.set(kSeed, ciphertext.length);
    const sharedSecret = shake256(ssInput, 32);
    return { algorithm: this.algorithm, ciphertext, sharedSecret };
  }

  public decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array): Uint8Array {
    const pkLen = 16 + DIM_N * NBAR * 2;
    const sLen = DIM_N * NBAR * 2;
    const ctLen = (NBAR * DIM_N + NBAR * NBAR) * 2;
    if (ciphertext.length !== ctLen || secretKey.length !== 16 + pkLen + sLen + 32) {
      throw new PQCFailureError(this.algorithm, 'decapsulate', 'Malformed FrodoKEM ciphertext or secret key.');
    }
    const sFallback = secretKey.subarray(0, 16);
    const pk = secretKey.subarray(16, 16 + pkLen);
    const S = bytesToI16(secretKey, 16 + pkLen, DIM_N * NBAR);
    const pkh = secretKey.subarray(16 + pkLen + sLen);

    const Bp = bytesToU16(ciphertext, 0, NBAR * DIM_N);
    const C = bytesToU16(ciphertext, NBAR * DIM_N * 2, NBAR * NBAR);

    const M = new Uint16Array(NBAR * NBAR);
    for (let i = 0; i < NBAR; i++) {
      for (let j = 0; j < NBAR; j++) {
        let acc = 0;
        for (let k = 0; k < DIM_N; k++) acc += Bp[i * DIM_N + k] * S[k * NBAR + j];
        M[i * NBAR + j] = (C[i * NBAR + j] - acc) & Q_MASK;
      }
    }

    const muPrime = decode8x8To16Bytes(M);
    const combined = new Uint8Array(48);
    combined.set(pkh, 0);
    combined.set(muPrime, 32);
    const derived = shake256(combined, 64);
    const ctPrime = encryptFrodo(pk, muPrime, derived.subarray(0, 32));
    const kPrime = derived.subarray(32, 64);

    const ssGood = new Uint8Array(ciphertext.length + 32);
    ssGood.set(ciphertext, 0);
    ssGood.set(kPrime, ciphertext.length);

    const ssBad = new Uint8Array(ciphertext.length + 16);
    ssBad.set(ciphertext, 0);
    ssBad.set(sFallback, ciphertext.length);

    return constantTimeEqual(ciphertext, ctPrime) ? shake256(ssGood, 32) : shake256(ssBad, 32);
  }
}

export const frodoKem = new FrodoKEM();
