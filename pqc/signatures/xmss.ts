/**
 * CleanImage XMSS (RFC 8391) — Stateful Hash-Based Merkle Signature Scheme
 * Enforces strict monotonic leaf-index state: prevents catastrophic one-time-key reuse.
 */
import type { SignatureInterface } from '../interfaces.ts';
import type { QuantumResistantKeyPair } from '../../core/types.ts';
import { sha3_256, shake256 } from '../../cryptographic/hashing/sha3.ts';
import { constantTimeEqual, randomBytes, randomUUID } from '../../utils/secureRandom.ts';
import { PQCFailureError } from '../../core/errors.ts';

const N = 16;
const W = 16;
const LEN1 = 32;
const LEN2 = 3;
const WOTS_LEN = LEN1 + LEN2;
const HEIGHT = 4; // 16 stateful signatures per key instance
const MAX_LEAVES = 1 << HEIGHT;

function prf(seed: Uint8Array, tag: number, input: Uint8Array): Uint8Array {
  return shake256(new Uint8Array([tag, ...seed, ...input]), N);
}

function chain(x: Uint8Array, start: number, steps: number, pubSeed: Uint8Array, id: number): Uint8Array {
  let cur = new Uint8Array(x);
  for (let s = start; s < start + steps; s++) {
    cur = prf(pubSeed, 0x11, new Uint8Array([(id >> 8) & 0xff, id & 0xff, s, ...cur]));
  }
  return cur;
}

function baseW(msg16: Uint8Array): Uint8Array {
  const d = new Uint8Array(WOTS_LEN);
  let csum = 0;
  for (let i = 0; i < N; i++) {
    d[2 * i] = (msg16[i] >> 4) & 0x0f;
    d[2 * i + 1] = msg16[i] & 0x0f;
    csum += (15 - d[2 * i]) + (15 - d[2 * i + 1]);
  }
  d[LEN1] = (csum >> 8) & 0x0f;
  d[LEN1 + 1] = (csum >> 4) & 0x0f;
  d[LEN1 + 2] = csum & 0x0f;
  return d;
}

function leafHash(skSeed: Uint8Array, pubSeed: Uint8Array, idx: number): Uint8Array {
  const all = new Uint8Array(WOTS_LEN * N);
  for (let i = 0; i < WOTS_LEN; i++) {
    const skPart = prf(skSeed, 0x12, new Uint8Array([idx, i, ...pubSeed]));
    all.set(chain(skPart, 0, W - 1, pubSeed, (idx << 8) | i), i * N);
  }
  return prf(pubSeed, 0x13, new Uint8Array([idx, ...all]));
}

function buildTree(skSeed: Uint8Array, pubSeed: Uint8Array): Uint8Array[][] {
  const levels: Uint8Array[][] = [Array.from({ length: MAX_LEAVES }, (_, i) => leafHash(skSeed, pubSeed, i))];
  for (let h = 0; h < HEIGHT; h++) {
    const prev = levels[h];
    const next: Uint8Array[] = [];
    for (let i = 0; i < prev.length; i += 2) {
      next.push(prf(pubSeed, 0x14, new Uint8Array([h, i >> 1, ...prev[i], ...prev[i + 1]])));
    }
    levels.push(next);
  }
  return levels;
}

export class XMSSSignature implements SignatureInterface {
  public readonly algorithm = 'XMSS-SHA2_10_256' as const;
  public readonly nistLevel = 1 as const;
  public readonly standard = 'RFC 8391 (XMSS Stateful Hash-Based Signatures)';
  public readonly stateful = true;
  private readonly leafCounters = new Map<string, number>();

  private keyHandle(secretKey: Uint8Array): string {
    return Buffer.from(sha3_256(secretKey.subarray(0, N * 2))).toString('hex');
  }

  public generateKeyPair(): QuantumResistantKeyPair {
    const skSeed = randomBytes(N);
    const skPrf = randomBytes(N);
    const pubSeed = randomBytes(N);
    const tree = buildTree(skSeed, pubSeed);
    const root = tree[HEIGHT][0];

    const pk = new Uint8Array(N * 2);
    pk.set(pubSeed, 0);
    pk.set(root, N);

    const sk = new Uint8Array(N * 4);
    sk.set(skSeed, 0);
    sk.set(skPrf, N);
    sk.set(pk, N * 2);

    if (this.leafCounters.size >= 4096) {
      let pruned = false;
      for (const [existingHandle, usedLeaves] of this.leafCounters.entries()) {
        if (usedLeaves === 0) {
          this.leafCounters.delete(existingHandle);
          pruned = true;
          break;
        }
      }
      if (!pruned) {
        throw new PQCFailureError(this.algorithm, 'keygen', 'XMSS active stateful key registry capacity (4096) reached.');
      }
    }
    this.leafCounters.set(this.keyHandle(sk), 0);

    return {
      algorithm: this.algorithm,
      keyId: `xmss_${randomUUID().slice(0, 12)}`,
      publicKey: pk,
      secretKey: sk,
      createdAt: Date.now(),
      securityLevel: 1,
      implementationMode: 'native-hash',
    };
  }

  public getRemainingSignatures(secretKey: Uint8Array): number {
    const used = this.leafCounters.get(this.keyHandle(secretKey)) ?? 0;
    return Math.max(0, MAX_LEAVES - used);
  }

  public sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
    if (secretKey.length !== N * 4) {
      throw new PQCFailureError(this.algorithm, 'sign', 'Invalid XMSS secret key length.');
    }
    const handle = this.keyHandle(secretKey);
    const leafIdx = this.leafCounters.get(handle) ?? 0;
    if (leafIdx >= MAX_LEAVES) {
      throw new PQCFailureError(
        this.algorithm,
        'sign',
        'XMSS stateful key exhausted: refusing to reuse one-time WOTS+ leaf.',
      );
    }
    // Atomically advance state BEFORE issuing signature
    this.leafCounters.set(handle, leafIdx + 1);

    const skSeed = secretKey.subarray(0, N);
    const skPrf = secretKey.subarray(N, N * 2);
    const pubSeed = secretKey.subarray(N * 2, N * 3);
    const root = secretKey.subarray(N * 3, N * 4);

    const r = prf(skPrf, 0x15, new Uint8Array([leafIdx, ...message]));
    const digest = sha3_256(new Uint8Array([...r, ...root, leafIdx, ...message])).subarray(0, N);
    const digits = baseW(digest);

    const wotsSig = new Uint8Array(WOTS_LEN * N);
    for (let i = 0; i < WOTS_LEN; i++) {
      const skPart = prf(skSeed, 0x12, new Uint8Array([leafIdx, i, ...pubSeed]));
      wotsSig.set(chain(skPart, 0, digits[i], pubSeed, (leafIdx << 8) | i), i * N);
    }

    const tree = buildTree(skSeed, pubSeed);
    const authPath = new Uint8Array(HEIGHT * N);
    let idx = leafIdx;
    for (let h = 0; h < HEIGHT; h++) {
      authPath.set(tree[h][idx ^ 1], h * N);
      idx >>= 1;
    }

    const sig = new Uint8Array(1 + N + wotsSig.length + authPath.length);
    sig[0] = leafIdx;
    sig.set(r, 1);
    sig.set(wotsSig, 1 + N);
    sig.set(authPath, 1 + N + wotsSig.length);
    return sig;
  }

  public verify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean {
    const expectedLen = 1 + N + WOTS_LEN * N + HEIGHT * N;
    if (signature.length !== expectedLen || publicKey.length !== N * 2) return false;
    const pubSeed = publicKey.subarray(0, N);
    const expectedRoot = publicKey.subarray(N, N * 2);

    const leafIdx = signature[0];
    if (leafIdx >= MAX_LEAVES) return false;
    const r = signature.subarray(1, 1 + N);
    const wotsSig = signature.subarray(1 + N, 1 + N + WOTS_LEN * N);
    const authPath = signature.subarray(1 + N + WOTS_LEN * N);

    const digest = sha3_256(new Uint8Array([...r, ...expectedRoot, leafIdx, ...message])).subarray(0, N);
    const digits = baseW(digest);

    const all = new Uint8Array(WOTS_LEN * N);
    for (let i = 0; i < WOTS_LEN; i++) {
      const part = wotsSig.subarray(i * N, (i + 1) * N);
      all.set(chain(part, digits[i], W - 1 - digits[i], pubSeed, (leafIdx << 8) | i), i * N);
    }

    let node = prf(pubSeed, 0x13, new Uint8Array([leafIdx, ...all]));
    let idx = leafIdx;
    for (let h = 0; h < HEIGHT; h++) {
      const sib = authPath.subarray(h * N, (h + 1) * N);
      const pair = (idx & 1) === 0 ? new Uint8Array([...node, ...sib]) : new Uint8Array([...sib, ...node]);
      node = prf(pubSeed, 0x14, new Uint8Array([h, idx >> 1, ...pair]));
      idx >>= 1;
    }

    return constantTimeEqual(node, expectedRoot);
  }
}

export const xmssSignature = new XMSSSignature();
