/**
 * CleanImage LMS (RFC 8554 Leighton-Micali Hash-Based Signatures)
 * Implements stateful LM-OTS + Merkle tree authentication with monotonic leaf-index enforcement.
 */
import type { SignatureInterface } from '../interfaces.ts';
import type { QuantumResistantKeyPair } from '../../core/types.ts';
import { sha3_256, shake256 } from '../../cryptographic/hashing/sha3.ts';
import { constantTimeEqual, randomBytes, randomUUID } from '../../utils/secureRandom.ts';
import { PQCFailureError } from '../../core/errors.ts';

const N = 16;
const W = 16;
const CHAINS = 35; // 32 data nibbles + 3 checksum nibbles
const TREE_H = 5; // 32 one-time leaves
const LEAVES = 1 << TREE_H;

function lmsHash(I: Uint8Array, q: number, domain: number, data: Uint8Array): Uint8Array {
  return shake256(new Uint8Array([...I, (q >> 8) & 0xff, q & 0xff, domain, ...data]), N);
}

function lmotsChain(I: Uint8Array, q: number, chainIdx: number, start: number, steps: number, val: Uint8Array): Uint8Array {
  let tmp = new Uint8Array(val);
  for (let j = start; j < start + steps; j++) {
    tmp = lmsHash(I, q, 0x21, new Uint8Array([chainIdx, j, ...tmp]));
  }
  return tmp;
}

function coefs(digest16: Uint8Array): Uint8Array {
  const out = new Uint8Array(CHAINS);
  let sum = 0;
  for (let i = 0; i < N; i++) {
    out[2 * i] = (digest16[i] >> 4) & 0x0f;
    out[2 * i + 1] = digest16[i] & 0x0f;
    sum += (15 - out[2 * i]) + (15 - out[2 * i + 1]);
  }
  out[32] = (sum >> 8) & 0x0f;
  out[33] = (sum >> 4) & 0x0f;
  out[34] = sum & 0x0f;
  return out;
}

function lmotsLeaf(seed: Uint8Array, I: Uint8Array, q: number): Uint8Array {
  const buf = new Uint8Array(CHAINS * N);
  for (let i = 0; i < CHAINS; i++) {
    const x = lmsHash(I, q, 0x22, new Uint8Array([i, ...seed]));
    buf.set(lmotsChain(I, q, i, 0, W - 1, x), i * N);
  }
  return lmsHash(I, q, 0x23, buf);
}

function buildLmsTree(seed: Uint8Array, I: Uint8Array): Uint8Array[][] {
  const levels: Uint8Array[][] = [Array.from({ length: LEAVES }, (_, q) => lmotsLeaf(seed, I, q))];
  for (let h = 0; h < TREE_H; h++) {
    const prev = levels[h];
    const next: Uint8Array[] = [];
    for (let i = 0; i < prev.length; i += 2) {
      next.push(lmsHash(I, (h << 8) | (i >> 1), 0x24, new Uint8Array([...prev[i], ...prev[i + 1]])));
    }
    levels.push(next);
  }
  return levels;
}

export class LMSSignature implements SignatureInterface {
  public readonly algorithm = 'LMS-SHA256-M32-H5' as const;
  public readonly nistLevel = 1 as const;
  public readonly standard = 'RFC 8554 (LMS / LM-OTS Stateful Hash-Based)';
  public readonly stateful = true;
  private readonly stateCounter = new Map<string, number>();

  private idOf(sk: Uint8Array): string {
    return Buffer.from(sha3_256(sk.subarray(0, N * 2))).toString('hex');
  }

  public generateKeyPair(): QuantumResistantKeyPair {
    const seed = randomBytes(N);
    const I = randomBytes(N);
    const tree = buildLmsTree(seed, I);
    const root = tree[TREE_H][0];

    const pk = new Uint8Array(N * 2);
    pk.set(I, 0);
    pk.set(root, N);

    const sk = new Uint8Array(N * 3);
    sk.set(seed, 0);
    sk.set(pk, N);

    if (this.stateCounter.size >= 4096) {
      let pruned = false;
      for (const [existingId, usedLeaves] of this.stateCounter.entries()) {
        if (usedLeaves === 0) {
          this.stateCounter.delete(existingId);
          pruned = true;
          break;
        }
      }
      if (!pruned) {
        throw new PQCFailureError(this.algorithm, 'keygen', 'LMS active stateful key registry capacity (4096) reached.');
      }
    }
    this.stateCounter.set(this.idOf(sk), 0);

    return {
      algorithm: this.algorithm,
      keyId: `lms_${randomUUID().slice(0, 12)}`,
      publicKey: pk,
      secretKey: sk,
      createdAt: Date.now(),
      securityLevel: 1,
      implementationMode: 'native-hash',
    };
  }

  public sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
    if (secretKey.length !== N * 3) {
      throw new PQCFailureError(this.algorithm, 'sign', 'Invalid LMS secret key length.');
    }
    const id = this.idOf(secretKey);
    const q = this.stateCounter.get(id) ?? 0;
    if (q >= LEAVES) {
      throw new PQCFailureError(this.algorithm, 'sign', 'LMS key exhausted: refusing stateful leaf reuse.');
    }
    this.stateCounter.set(id, q + 1);

    const seed = secretKey.subarray(0, N);
    const I = secretKey.subarray(N, N * 2);
    const C = randomBytes(N);
    const Q = lmsHash(I, q, 0x25, new Uint8Array([...C, ...message]));
    const c = coefs(Q);

    const y = new Uint8Array(CHAINS * N);
    for (let i = 0; i < CHAINS; i++) {
      const x = lmsHash(I, q, 0x22, new Uint8Array([i, ...seed]));
      y.set(lmotsChain(I, q, i, 0, c[i], x), i * N);
    }

    const tree = buildLmsTree(seed, I);
    const path = new Uint8Array(TREE_H * N);
    let idx = q;
    for (let h = 0; h < TREE_H; h++) {
      path.set(tree[h][idx ^ 1], h * N);
      idx >>= 1;
    }

    const sig = new Uint8Array(1 + N + y.length + path.length);
    sig[0] = q;
    sig.set(C, 1);
    sig.set(y, 1 + N);
    sig.set(path, 1 + N + y.length);
    return sig;
  }

  public verify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean {
    const expectedLen = 1 + N + CHAINS * N + TREE_H * N;
    if (signature.length !== expectedLen || publicKey.length !== N * 2) return false;
    const I = publicKey.subarray(0, N);
    const expectedRoot = publicKey.subarray(N, N * 2);

    const q = signature[0];
    if (q >= LEAVES) return false;
    const C = signature.subarray(1, 1 + N);
    const y = signature.subarray(1 + N, 1 + N + CHAINS * N);
    const path = signature.subarray(1 + N + CHAINS * N);

    const Q = lmsHash(I, q, 0x25, new Uint8Array([...C, ...message]));
    const c = coefs(Q);

    const reconstructed = new Uint8Array(CHAINS * N);
    for (let i = 0; i < CHAINS; i++) {
      const yi = y.subarray(i * N, (i + 1) * N);
      reconstructed.set(lmotsChain(I, q, i, c[i], W - 1 - c[i], yi), i * N);
    }

    let node = lmsHash(I, q, 0x23, reconstructed);
    let idx = q;
    for (let h = 0; h < TREE_H; h++) {
      const sib = path.subarray(h * N, (h + 1) * N);
      const pair = (idx & 1) === 0 ? new Uint8Array([...node, ...sib]) : new Uint8Array([...sib, ...node]);
      node = lmsHash(I, (h << 8) | (idx >> 1), 0x24, pair);
      idx >>= 1;
    }

    return constantTimeEqual(node, expectedRoot);
  }
}

export const lmsSignature = new LMSSignature();
