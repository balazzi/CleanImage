/**
 * CleanImage Zero-Knowledge Proof Verifier (Off-Chain & On-Chain-Compatible Verification)
 */
import type { ZKProof } from '../interfaces.ts';
import {
  ZK_GENERATOR_G,
  ZK_PRIME_P,
  computeFiatShamirChallenge,
  modPow,
} from './snark.ts';

export function verifyZKProof(proof: ZKProof): boolean {
  try {
    if (!proof.publicSignals || proof.publicSignals.length < 2) return false;
    const publicY = BigInt(`0x${proof.publicSignals[0]}`);
    const contextTag = proof.publicSignals[1];
    const commitmentT = BigInt(`0x${proof.commitment}`);
    const challengeC = BigInt(`0x${proof.challenge}`);
    const responseS = BigInt(`0x${proof.response}`);

    const recomputedChallenge = computeFiatShamirChallenge(publicY, commitmentT, contextTag);
    if (recomputedChallenge !== challengeC) return false;

    // Verify g^s == T * y^c (mod p)
    const lhs = modPow(ZK_GENERATOR_G, responseS, ZK_PRIME_P);
    const rhs = (commitmentT * modPow(publicY, challengeC, ZK_PRIME_P)) % ZK_PRIME_P;
    return lhs === rhs;
  } catch {
    return false;
  }
}

export function verifyZKProofBatch(proofs: readonly ZKProof[]): {
  readonly allValid: boolean;
  readonly validCount: number;
  readonly invalidIds: readonly string[];
} {
  const invalidIds: string[] = [];
  for (const p of proofs) {
    if (!verifyZKProof(p)) invalidIds.push(p.proofId);
  }
  return {
    allValid: invalidIds.length === 0,
    validCount: proofs.length - invalidIds.length,
    invalidIds,
  };
}
