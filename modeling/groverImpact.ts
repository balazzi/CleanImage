/**
 * CleanImage Grover's Algorithm Impact Analyzer
 * Evaluates quadratic speedup on symmetric ciphers and hash preimage resistance.
 */

export interface GroverImpactReport {
  readonly primitive: string;
  readonly classicalBits: number;
  readonly quantumEffectiveBits: number;
  readonly nistPostQuantumAdequate: boolean;
  readonly guidance: string;
}

export function analyzeGroverImpact(primitive: string, classicalBits: number): GroverImpactReport {
  const quantumEffectiveBits = Math.floor(classicalBits / 2);
  const nistPostQuantumAdequate = quantumEffectiveBits >= 128;
  return {
    primitive,
    classicalBits,
    quantumEffectiveBits,
    nistPostQuantumAdequate,
    guidance: nistPostQuantumAdequate
      ? `${primitive} provides ${quantumEffectiveBits}-bit post-quantum security under Grover's algorithm.`
      : `Upgrade ${primitive} to at least a 256-bit key/digest to maintain >= 128-bit post-quantum margin.`,
  };
}
