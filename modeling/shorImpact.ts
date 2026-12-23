/**
 * CleanImage Shor's Algorithm Impact Analyzer
 * Estimates CRQC resource requirements (Gidney-Ekerå 2021 scaling) for RSA & ECC breaking.
 */

export interface ShorImpactReport {
  readonly algorithm: string;
  readonly keySizeBits: number;
  readonly logicalQubits: number;
  readonly toffoliGates: string;
  readonly brokenByShor: boolean;
  readonly migrationPriority: 'P0-IMMEDIATE' | 'P1-HIGH' | 'SAFE';
}

export function analyzeShorImpact(algorithm: 'RSA' | 'ECDSA' | 'DH' | 'ML-KEM' | 'ML-DSA', keySizeBits: number): ShorImpactReport {
  if (algorithm === 'ML-KEM' || algorithm === 'ML-DSA') {
    return {
      algorithm,
      keySizeBits,
      logicalQubits: 0,
      toffoliGates: 'N/A (immune to Shor)',
      brokenByShor: false,
      migrationPriority: 'SAFE',
    };
  }
  if (algorithm === 'ECDSA') {
    const logicalQubits = Math.round(9 * keySizeBits + 2 * Math.ceil(Math.log2(keySizeBits)) + 10);
    return {
      algorithm: `ECDSA-${keySizeBits}`,
      keySizeBits,
      logicalQubits,
      toffoliGates: `~${(keySizeBits ** 3 * 0.4).toExponential(2)}`,
      brokenByShor: true,
      migrationPriority: 'P0-IMMEDIATE',
    };
  }
  const logicalQubits = 2 * keySizeBits + 3;
  return {
    algorithm: `${algorithm}-${keySizeBits}`,
    keySizeBits,
    logicalQubits,
    toffoliGates: `~${(keySizeBits ** 3 * 0.3).toExponential(2)}`,
    brokenByShor: true,
    migrationPriority: 'P0-IMMEDIATE',
  };
}
