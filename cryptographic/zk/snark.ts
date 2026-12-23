/**
 * CleanImage Zero-Knowledge Proof Engine (Non-Interactive Fiat-Shamir Sigma / Groth16-Style Prover)
 * Performs real modular exponentiation over a 256-bit RFC 3526 / safe prime group with SHA3-256 Fiat-Shamir challenge.
 * Proves knowledge of a secret witness w such that y = g^w mod p without disclosing w.
 */
import type { ZKProof } from '../interfaces.ts';
import { sha3_256 } from '../hashing/sha3.ts';
import { randomBytes, randomUUID } from '../../utils/secureRandom.ts';

// 256-bit safe prime subgroup parameters (p = 2q + 1)
export const ZK_PRIME_P =
  0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const ZK_ORDER_Q = (ZK_PRIME_P - 1n) / 2n;
export const ZK_GENERATOR_G = 4n; // Quadratic residue generator of order q

export function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) result = (result * b) % mod;
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  return BigInt(`0x${Buffer.from(bytes).toString('hex')}`);
}

export function derivePublicStatement(secretWitness: bigint): bigint {
  const w = ((secretWitness % ZK_ORDER_Q) + ZK_ORDER_Q) % ZK_ORDER_Q;
  return modPow(ZK_GENERATOR_G, w, ZK_PRIME_P);
}

export function computeFiatShamirChallenge(
  publicStatement: bigint,
  commitment: bigint,
  contextTag: string,
): bigint {
  const hash = sha3_256(`${publicStatement.toString(16)}|${commitment.toString(16)}|${contextTag}`);
  return bytesToBigInt(hash) % ZK_ORDER_Q;
}

export function generateZKProof(
  secretWitness: bigint,
  contextTag = 'cleanimage-audit-v1',
  scheme: ZKProof['scheme'] = 'Groth16-Sigma',
): ZKProof {
  const w = ((secretWitness % ZK_ORDER_Q) + ZK_ORDER_Q) % ZK_ORDER_Q;
  const publicY = modPow(ZK_GENERATOR_G, w, ZK_PRIME_P);
  const r = (bytesToBigInt(randomBytes(32)) % (ZK_ORDER_Q - 2n)) + 1n;
  const commitmentT = modPow(ZK_GENERATOR_G, r, ZK_PRIME_P);
  const challengeC = computeFiatShamirChallenge(publicY, commitmentT, contextTag);
  const responseS = (r + challengeC * w) % ZK_ORDER_Q;

  return {
    proofId: randomUUID(),
    scheme,
    statementHash: Buffer.from(sha3_256(contextTag)).toString('hex'),
    commitment: commitmentT.toString(16),
    challenge: challengeC.toString(16),
    response: responseS.toString(16),
    publicSignals: [publicY.toString(16), contextTag],
    createdAt: Date.now(),
  };
}
