/**
 * CleanImage Lattice Attack Model (Core-SVP / BKZ Block-Size Estimation)
 * Estimates classical & quantum Core-SVP hardness for Module-LWE parameter sets.
 */

export interface LatticeHardnessEstimate {
  readonly scheme: string;
  readonly bkzBlockSize: number;
  readonly classicalCoreSvpBits: number;
  readonly quantumCoreSvpBits: number;
  readonly nistCategory: 1 | 2 | 3 | 5;
}

export function estimateLatticeAttackCost(
  scheme: 'ML-KEM-512' | 'ML-KEM-768' | 'ML-KEM-1024' | 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87',
): LatticeHardnessEstimate {
  const table: Record<typeof scheme, LatticeHardnessEstimate> = {
    'ML-KEM-512': { scheme, bkzBlockSize: 406, classicalCoreSvpBits: 118, quantumCoreSvpBits: 107, nistCategory: 1 },
    'ML-KEM-768': { scheme, bkzBlockSize: 623, classicalCoreSvpBits: 182, quantumCoreSvpBits: 165, nistCategory: 3 },
    'ML-KEM-1024': { scheme, bkzBlockSize: 874, classicalCoreSvpBits: 256, quantumCoreSvpBits: 232, nistCategory: 5 },
    'ML-DSA-44': { scheme, bkzBlockSize: 423, classicalCoreSvpBits: 123, quantumCoreSvpBits: 112, nistCategory: 2 },
    'ML-DSA-65': { scheme, bkzBlockSize: 649, classicalCoreSvpBits: 190, quantumCoreSvpBits: 172, nistCategory: 3 },
    'ML-DSA-87': { scheme, bkzBlockSize: 944, classicalCoreSvpBits: 276, quantumCoreSvpBits: 250, nistCategory: 5 },
  };
  return table[scheme];
}
