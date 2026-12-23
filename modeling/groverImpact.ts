/**
 * CleanImage Grover's Algorithm & BHT Collision Impact Analyzer
 * Evaluates quadratic speedup, NIST MAXDEPTH circuit depth limits (2^40, 2^64, 2^96),
 * logical T-gate cost estimates, and post-quantum security margin.
 */

export interface GroverImpactReport {
  readonly primitive: string;
  readonly classicalBits: number;
  readonly quantumEffectiveBits: number;
  readonly collisionQuantumBits: number;
  readonly estimatedTGateLog2: number;
  readonly maxDepth64EffectiveBits: number;
  readonly nistPostQuantumAdequate: boolean;
  readonly guidance: string;
}

export function analyzeGroverImpact(primitive: string, classicalBits: number): GroverImpactReport {
  const quantumEffectiveBits = Math.floor(classicalBits / 2);
  // Under NIST MAXDEPTH = 2^64 parallelization cap, Grover requires ~2^(n - 64) parallel instances -> effective work > n/2
  const maxDepth64EffectiveBits = Math.min(classicalBits, Math.max(quantumEffectiveBits, classicalBits - 32));
  // Brassard-Hoyer-Tapp quantum collision bound O(2^(n/3)) vs memory-constrained O(2^(n/2))
  const collisionQuantumBits = Math.floor(classicalBits / 3);
  // T-gate oracle overhead (~2^17 T-gates per AES/SHA round evaluation * 2^(n/2) iterations)
  const estimatedTGateLog2 = quantumEffectiveBits + 17;
  const nistPostQuantumAdequate = quantumEffectiveBits >= 128;
  return {
    primitive,
    classicalBits,
    quantumEffectiveBits,
    collisionQuantumBits,
    estimatedTGateLog2,
    maxDepth64EffectiveBits,
    nistPostQuantumAdequate,
    guidance: nistPostQuantumAdequate
      ? `${primitive} provides ${quantumEffectiveBits}-bit unconstrained (${maxDepth64EffectiveBits}-bit under MAXDEPTH=2^64) post-quantum security.`
      : `Upgrade ${primitive} to >= 256-bit key/digest (AES-256-GCM, ChaCha20-Poly1305, SHA3-256, BLAKE3) for >= 128-bit post-quantum margin.`,
  };
}
