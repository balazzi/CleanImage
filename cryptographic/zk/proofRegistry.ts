/**
 * CleanImage Zero-Knowledge Proof Registry
 * Stores and verifies immutable audit & compliance proofs indexed by proofId.
 */
import type { ZKProof } from '../interfaces.ts';
import { verifyZKProof } from './verifier.ts';

export class ZKProofRegistry {
  private readonly store = new Map<string, ZKProof>();

  public register(proof: ZKProof): boolean {
    if (!verifyZKProof(proof)) return false;
    if (!this.store.has(proof.proofId) && this.store.size >= 1000) {
      const oldest = this.store.keys().next().value;
      if (oldest) this.store.delete(oldest);
    }
    this.store.set(proof.proofId, Object.freeze(proof));
    return true;
  }

  public get(proofId: string): ZKProof | undefined {
    return this.store.get(proofId);
  }

  public verifyStored(proofId: string): boolean {
    const proof = this.store.get(proofId);
    return proof ? verifyZKProof(proof) : false;
  }

  public list(): readonly ZKProof[] {
    return Array.from(this.store.values());
  }
}

export const zkProofRegistry = new ZKProofRegistry();
