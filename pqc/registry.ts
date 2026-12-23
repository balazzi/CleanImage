/**
 * CleanImage Versioned PQC Algorithm Registry
 */
import type { KEMInterface, SignatureInterface } from './interfaces.ts';
import type { QuantumAlgorithmFamily } from '../core/types.ts';
import { mlKem512, mlKem768, mlKem1024 } from './kem/mlkem.ts';
import { frodoKem } from './kem/frodokem.ts';
import { hqcKem } from './kem/hqc.ts';
import { classicMcEliece } from './kem/mceliece.ts';
import { x25519MlKem } from './hybrid/x25519_mlkem.ts';
import { rsaMlKem } from './hybrid/rsa_mlkem.ts';
import { mlDsa44, mlDsa65, mlDsa87 } from './signatures/mldsa.ts';
import { falcon512, falcon1024 } from './signatures/falcon.ts';
import { slhDsa } from './signatures/slhdsa.ts';
import { xmssSignature } from './signatures/xmss.ts';
import { lmsSignature } from './signatures/lms.ts';
import { PQCFailureError } from '../core/errors.ts';

export interface PQCAlgorithmDescriptor {
  readonly algorithm: QuantumAlgorithmFamily;
  readonly kind: 'kem' | 'signature' | 'hybrid_kem';
  readonly nistLevel: 1 | 2 | 3 | 5;
  readonly standard: string;
  readonly version: string;
  readonly stateful: boolean;
}

export class PQCAlgorithmRegistry {
  private readonly kems = new Map<QuantumAlgorithmFamily, KEMInterface>();
  private readonly sigs = new Map<QuantumAlgorithmFamily, SignatureInterface>();

  constructor() {
    for (const kem of [mlKem512, mlKem768, mlKem1024, frodoKem, hqcKem, classicMcEliece, x25519MlKem, rsaMlKem]) {
      this.kems.set(kem.algorithm, kem);
    }
    for (const sig of [mlDsa44, mlDsa65, mlDsa87, falcon512, falcon1024, slhDsa, xmssSignature, lmsSignature]) {
      this.sigs.set(sig.algorithm, sig);
    }
  }

  public getKem(algorithm: QuantumAlgorithmFamily): KEMInterface {
    const impl = this.kems.get(algorithm);
    if (!impl) throw new PQCFailureError(algorithm, 'lookup', `Unknown PQC KEM algorithm: ${algorithm}`);
    return impl;
  }

  public getSignature(algorithm: QuantumAlgorithmFamily): SignatureInterface {
    const impl = this.sigs.get(algorithm);
    if (!impl) throw new PQCFailureError(algorithm, 'lookup', `Unknown PQC signature algorithm: ${algorithm}`);
    return impl;
  }

  public isKem(algorithm: QuantumAlgorithmFamily): boolean {
    return this.kems.has(algorithm);
  }

  public isSignature(algorithm: QuantumAlgorithmFamily): boolean {
    return this.sigs.has(algorithm);
  }

  public listAll(): readonly PQCAlgorithmDescriptor[] {
    const out: PQCAlgorithmDescriptor[] = [];
    for (const kem of this.kems.values()) {
      out.push({
        algorithm: kem.algorithm,
        kind: kem.algorithm.startsWith('X25519') || kem.algorithm.startsWith('RSA') ? 'hybrid_kem' : 'kem',
        nistLevel: kem.nistLevel,
        standard: kem.standard,
        version: '1.0.0',
        stateful: false,
      });
    }
    for (const sig of this.sigs.values()) {
      out.push({
        algorithm: sig.algorithm,
        kind: 'signature',
        nistLevel: sig.nistLevel,
        standard: sig.standard,
        version: '1.0.0',
        stateful: sig.stateful,
      });
    }
    return out;
  }
}

export const pqcRegistry = new PQCAlgorithmRegistry();
