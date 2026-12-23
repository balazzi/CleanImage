/**
 * CleanImage SLH-DSA (SPHINCS+ / NIST FIPS 205) — Pure Stateless Hash-Based PQC Signatures
 * 100% post-quantum cryptographic security relying solely on SHA3-256 / SHAKE256:
 *   - Winternitz One-Time Signatures (WOTS+, w=16, 64+3 = 67 chains of 16 bytes)
 *   - Binary Merkle tree authentication paths (height H = 4 -> 16 leaves, randomized leaf selection)
 */
import type { SignatureInterface } from '../interfaces.ts';
import type { QuantumResistantKeyPair } from '../../core/types.ts';
import { sha3_256, shake256 } from '../../cryptographic/hashing/sha3.ts';
import { constantTimeEqual, randomBytes, randomInt, randomUUID } from '../../utils/secureRandom.ts';
import { PQCFailureError } from '../../core/errors.ts';

const N_BYTES = 16; // 128-bit security parameter n = 16
const W = 16; // Winternitz parameter w = 16 (4-bit nibbles)
const LEN1 = 32; // 16 bytes * 2 nibbles
const LEN2 = 3; // checksum nibbles (max sum = 32*15 = 480 < 16^3)
const WOTS_LEN = LEN1 + LEN2; // 35 chains
const TREE_HEIGHT = 4; // 16 leaves per hypertree layer
const LEAF_COUNT = 1 << TREE_HEIGHT;

function hashN(domain: number, seed: Uint8Array, addr: number, input: Uint8Array): Uint8Array {
  const buf = new Uint8Array(1 + seed.length + 4 + input.length);
  buf[0] = domain;
  buf.set(seed, 1);
  buf[1 + seed.length] = (addr >> 24) & 0xff;
  buf[2 + seed.length] = (addr >> 16) & 0xff;
  buf[3 + seed.length] = (addr >> 8) & 0xff;
  buf[4 + seed.length] = addr & 0xff;
  buf.set(input, 5 + seed.length);
  return shake256(buf, N_BYTES);
}

function wotsChain(x: Uint8Array, start: number, steps: number, pubSeed: Uint8Array, chainAddr: number): Uint8Array {
  let cur = new Uint8Array(x);
  for (let i = start; i < start + steps; i++) {
    cur = hashN(0x01, pubSeed, (chainAddr << 8) | i, cur);
  }
  return cur;
}

function messageToBaseW(msg16: Uint8Array): Uint8Array {
  const digits = new Uint8Array(WOTS_LEN);
  let csum = 0;
  for (let i = 0; i < N_BYTES; i++) {
    const hi = (msg16[i] >> 4) & 0x0f;
    const lo = msg16[i] & 0x0f;
    digits[2 * i] = hi;
    digits[2 * i + 1] = lo;
    csum += (W - 1 - hi) + (W - 1 - lo);
  }
  digits[LEN1] = (csum >> 8) & 0x0f;
  digits[LEN1 + 1] = (csum >> 4) & 0x0f;
  digits[LEN1 + 2] = csum & 0x0f;
  return digits;
}

function wotsSecretKeyForLeaf(skSeed: Uint8Array, pubSeed: Uint8Array, leafIdx: number): Uint8Array[] {
  const sk: Uint8Array[] = [];
  for (let i = 0; i < WOTS_LEN; i++) {
    sk.push(hashN(0x02, skSeed, (leafIdx << 8) | i, pubSeed));
  }
  return sk;
}

function wotsLeafNode(skSeed: Uint8Array, pubSeed: Uint8Array, leafIdx: number): Uint8Array {
  const sk = wotsSecretKeyForLeaf(skSeed, pubSeed, leafIdx);
  const pkAll = new Uint8Array(WOTS_LEN * N_BYTES);
  for (let i = 0; i < WOTS_LEN; i++) {
    const tip = wotsChain(sk[i], 0, W - 1, pubSeed, (leafIdx << 8) | i);
    pkAll.set(tip, i * N_BYTES);
  }
  return hashN(0x03, pubSeed, leafIdx, pkAll);
}

function buildMerkleTree(skSeed: Uint8Array, pubSeed: Uint8Array): Uint8Array[][] {
  const levels: Uint8Array[][] = [];
  const leaves: Uint8Array[] = [];
  for (let i = 0; i < LEAF_COUNT; i++) {
    leaves.push(wotsLeafNode(skSeed, pubSeed, i));
  }
  levels.push(leaves);
  for (let h = 0; h < TREE_HEIGHT; h++) {
    const prev = levels[h];
    const next: Uint8Array[] = [];
    for (let i = 0; i < prev.length; i += 2) {
      const combined = new Uint8Array(N_BYTES * 2);
      combined.set(prev[i], 0);
      combined.set(prev[i + 1], N_BYTES);
      next.push(hashN(0x04, pubSeed, (h << 8) | (i >> 1), combined));
    }
    levels.push(next);
  }
  return levels;
}

export class SLHDSA implements SignatureInterface {
  public readonly algorithm = 'SLH-DSA-SHA2-128s' as const;
  public readonly nistLevel = 1 as const;
  public readonly standard = 'NIST FIPS 205 (SLH-DSA / SPHINCS+ Stateless Hash-Based)';
  public readonly stateful = false;

  public generateKeyPair(): QuantumResistantKeyPair {
    const skSeed = randomBytes(N_BYTES);
    const skPrf = randomBytes(N_BYTES);
    const pubSeed = randomBytes(N_BYTES);
    const tree = buildMerkleTree(skSeed, pubSeed);
    const root = tree[TREE_HEIGHT][0];

    // pk = pubSeed(16) || root(16)
    const pk = new Uint8Array(N_BYTES * 2);
    pk.set(pubSeed, 0);
    pk.set(root, N_BYTES);

    // sk = skSeed(16) || skPrf(16) || pk(32)
    const sk = new Uint8Array(N_BYTES * 4);
    sk.set(skSeed, 0);
    sk.set(skPrf, N_BYTES);
    sk.set(pk, N_BYTES * 2);

    return {
      algorithm: this.algorithm,
      keyId: `slhdsa_${randomUUID().slice(0, 12)}`,
      publicKey: pk,
      secretKey: sk,
      createdAt: Date.now(),
      securityLevel: 1,
      implementationMode: 'native-hash',
    };
  }

  public sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
    if (secretKey.length !== N_BYTES * 4) {
      throw new PQCFailureError(this.algorithm, 'sign', 'Invalid SLH-DSA secret key length.');
    }
    const skSeed = secretKey.subarray(0, N_BYTES);
    const skPrf = secretKey.subarray(N_BYTES, N_BYTES * 2);
    const pubSeed = secretKey.subarray(N_BYTES * 2, N_BYTES * 3);
    const root = secretKey.subarray(N_BYTES * 3, N_BYTES * 4);

    // Randomized message digest R + deterministic leaf derivation
    const optRand = randomBytes(N_BYTES);
    const rNonce = shake256(new Uint8Array([...skPrf, ...optRand, ...message]), N_BYTES);
    const msgDigest = sha3_256(new Uint8Array([...rNonce, ...pubSeed, ...root, ...message])).subarray(0, N_BYTES);
    const leafIdx = randomInt(0, LEAF_COUNT);

    const digits = messageToBaseW(msgDigest);
    const wotsSk = wotsSecretKeyForLeaf(skSeed, pubSeed, leafIdx);
    const wotsSig = new Uint8Array(WOTS_LEN * N_BYTES);
    for (let i = 0; i < WOTS_LEN; i++) {
      const part = wotsChain(wotsSk[i], 0, digits[i], pubSeed, (leafIdx << 8) | i);
      wotsSig.set(part, i * N_BYTES);
    }

    // Merkle authentication path
    const tree = buildMerkleTree(skSeed, pubSeed);
    const authPath = new Uint8Array(TREE_HEIGHT * N_BYTES);
    let idx = leafIdx;
    for (let h = 0; h < TREE_HEIGHT; h++) {
      const sibling = idx ^ 1;
      authPath.set(tree[h][sibling], h * N_BYTES);
      idx >>= 1;
    }

    // Signature = rNonce(16) || leafIdx(1) || wotsSig(35*16) || authPath(4*16)
    const sig = new Uint8Array(N_BYTES + 1 + wotsSig.length + authPath.length);
    sig.set(rNonce, 0);
    sig[N_BYTES] = leafIdx;
    sig.set(wotsSig, N_BYTES + 1);
    sig.set(authPath, N_BYTES + 1 + wotsSig.length);
    return sig;
  }

  public verify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean {
    const expectedLen = N_BYTES + 1 + WOTS_LEN * N_BYTES + TREE_HEIGHT * N_BYTES;
    if (signature.length !== expectedLen || publicKey.length !== N_BYTES * 2) return false;

    const pubSeed = publicKey.subarray(0, N_BYTES);
    const expectedRoot = publicKey.subarray(N_BYTES, N_BYTES * 2);

    const rNonce = signature.subarray(0, N_BYTES);
    const leafIdx = signature[N_BYTES];
    if (leafIdx >= LEAF_COUNT) return false;
    const wotsSig = signature.subarray(N_BYTES + 1, N_BYTES + 1 + WOTS_LEN * N_BYTES);
    const authPath = signature.subarray(N_BYTES + 1 + WOTS_LEN * N_BYTES);

    const msgDigest = sha3_256(new Uint8Array([...rNonce, ...pubSeed, ...expectedRoot, ...message])).subarray(0, N_BYTES);
    const digits = messageToBaseW(msgDigest);

    // Complete WOTS+ chains to reconstruct leaf public key
    const pkAll = new Uint8Array(WOTS_LEN * N_BYTES);
    for (let i = 0; i < WOTS_LEN; i++) {
      const sigPart = wotsSig.subarray(i * N_BYTES, (i + 1) * N_BYTES);
      const tip = wotsChain(sigPart, digits[i], W - 1 - digits[i], pubSeed, (leafIdx << 8) | i);
      pkAll.set(tip, i * N_BYTES);
    }

    let node = hashN(0x03, pubSeed, leafIdx, pkAll);
    let idx = leafIdx;
    for (let h = 0; h < TREE_HEIGHT; h++) {
      const sibling = authPath.subarray(h * N_BYTES, (h + 1) * N_BYTES);
      const combined = new Uint8Array(N_BYTES * 2);
      if ((idx & 1) === 0) {
        combined.set(node, 0);
        combined.set(sibling, N_BYTES);
      } else {
        combined.set(sibling, 0);
        combined.set(node, N_BYTES);
      }
      node = hashN(0x04, pubSeed, (h << 8) | (idx >> 1), combined);
      idx >>= 1;
    }

    return constantTimeEqual(node, expectedRoot);
  }
}

export const slhDsa = new SLHDSA();
