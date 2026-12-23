/**
 * CleanImage Lattice Attack Model (Core-SVP / BKZ Block-Size & Memory Sieving Analysis)
 * Computes classical (2^(0.292*beta)) & quantum (2^(0.265*beta)) Core-SVP hardness,
 * sieving memory complexity (2^(0.2075*beta)), and root Hermite factor delta_0
 * across all NIST FIPS 203 (ML-KEM) and NIST FIPS 204 (ML-DSA) parameter sets.
 */

export type NistLatticeScheme =
  | 'ML-KEM-512'
  | 'ML-KEM-768'
  | 'ML-KEM-1024'
  | 'ML-DSA-44'
  | 'ML-DSA-65'
  | 'ML-DSA-87';

export interface LatticeHardnessEstimate {
  readonly scheme: NistLatticeScheme;
  readonly standard: 'NIST FIPS 203' | 'NIST FIPS 204';
  readonly moduleRankK: number;
  readonly modulusQ: number;
  readonly bkzBlockSize: number;
  readonly rootHermiteFactor: number;
  readonly classicalCoreSvpBits: number;
  readonly quantumCoreSvpBits: number;
  readonly sieveMemoryBits: number;
  readonly nistCategory: 1 | 2 | 3 | 5;
}

interface LatticeSpec {
  readonly standard: 'NIST FIPS 203' | 'NIST FIPS 204';
  readonly moduleRankK: number;
  readonly modulusQ: number;
  readonly bkzBlockSize: number;
  readonly nistCategory: 1 | 2 | 3 | 5;
}

const LATTICE_SPECS: Record<NistLatticeScheme, LatticeSpec> = {
  'ML-KEM-512': { standard: 'NIST FIPS 203', moduleRankK: 2, modulusQ: 3329, bkzBlockSize: 406, nistCategory: 1 },
  'ML-KEM-768': { standard: 'NIST FIPS 203', moduleRankK: 3, modulusQ: 3329, bkzBlockSize: 623, nistCategory: 3 },
  'ML-KEM-1024': { standard: 'NIST FIPS 203', moduleRankK: 4, modulusQ: 3329, bkzBlockSize: 874, nistCategory: 5 },
  'ML-DSA-44': { standard: 'NIST FIPS 204', moduleRankK: 4, modulusQ: 8380417, bkzBlockSize: 423, nistCategory: 2 },
  'ML-DSA-65': { standard: 'NIST FIPS 204', moduleRankK: 6, modulusQ: 8380417, bkzBlockSize: 649, nistCategory: 3 },
  'ML-DSA-87': { standard: 'NIST FIPS 204', moduleRankK: 8, modulusQ: 8380417, bkzBlockSize: 944, nistCategory: 5 },
};

/**
 * Chen-Nguyen asymptotic root Hermite factor approximation for BKZ block-size beta:
 *   delta_0(beta) = ((pi * beta)^(1/beta) * beta / (2 * pi * e))^(1 / (2 * (beta - 1)))
 */
function computeRootHermiteFactor(beta: number): number {
  const term1 = Math.pow(Math.PI * beta, 1 / beta);
  const term2 = beta / (2 * Math.PI * Math.E);
  return Number(Math.pow(term1 * term2, 1 / (2 * (beta - 1))).toFixed(6));
}

export function estimateLatticeAttackCost(scheme: NistLatticeScheme): LatticeHardnessEstimate {
  const spec = LATTICE_SPECS[scheme];
  const beta = spec.bkzBlockSize;
  return {
    scheme,
    standard: spec.standard,
    moduleRankK: spec.moduleRankK,
    modulusQ: spec.modulusQ,
    bkzBlockSize: beta,
    rootHermiteFactor: computeRootHermiteFactor(beta),
    classicalCoreSvpBits: Math.round(0.292 * beta),
    quantumCoreSvpBits: Math.round(0.265 * beta),
    sieveMemoryBits: Math.round(0.2075 * beta),
    nistCategory: spec.nistCategory,
  };
}

export function analyzeAllNistLatticeSchemes(): readonly LatticeHardnessEstimate[] {
  return (Object.keys(LATTICE_SPECS) as NistLatticeScheme[]).map(estimateLatticeAttackCost);
}
