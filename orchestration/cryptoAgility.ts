/**
 * CleanImage Runtime Cryptographic Agility Engine
 * Enables zero-downtime switching between NIST PQC KEM and Signature suites under threat escalation.
 */
import type { QuantumAlgorithmFamily } from '../core/types.ts';
import { pqcRegistry } from '../pqc/registry.ts';
import { PQCFailureError } from '../core/errors.ts';

export interface CryptoAgilityState {
  activeKem: QuantumAlgorithmFamily;
  activeSignature: QuantumAlgorithmFamily;
  activeHybrid: QuantumAlgorithmFamily;
  switchesPerformed: number;
  lastSwitchedAt: number;
}

export class CryptoAgilityController {
  private state: CryptoAgilityState = {
    activeKem: 'ML-KEM-768',
    activeSignature: 'ML-DSA-65',
    activeHybrid: 'X25519-ML-KEM-768',
    switchesPerformed: 0,
    lastSwitchedAt: Date.now(),
  };

  public getState(): Readonly<CryptoAgilityState> {
    return { ...this.state };
  }

  public switchKem(nextKem: QuantumAlgorithmFamily): CryptoAgilityState {
    if (!pqcRegistry.isKem(nextKem)) {
      throw new PQCFailureError(nextKem, 'crypto_agility', `Algorithm ${nextKem} is not a registered KEM.`);
    }
    this.state = {
      ...this.state,
      activeKem: nextKem,
      switchesPerformed: this.state.switchesPerformed + 1,
      lastSwitchedAt: Date.now(),
    };
    return this.getState();
  }

  public switchSignature(nextSig: QuantumAlgorithmFamily): CryptoAgilityState {
    if (!pqcRegistry.isSignature(nextSig)) {
      throw new PQCFailureError(nextSig, 'crypto_agility', `Algorithm ${nextSig} is not a registered signature scheme.`);
    }
    this.state = {
      ...this.state,
      activeSignature: nextSig,
      switchesPerformed: this.state.switchesPerformed + 1,
      lastSwitchedAt: Date.now(),
    };
    return this.getState();
  }

  public escalateToMaximumSecurity(): CryptoAgilityState {
    this.state = {
      activeKem: 'ML-KEM-1024',
      activeSignature: 'ML-DSA-87',
      activeHybrid: 'X25519-ML-KEM-768',
      switchesPerformed: this.state.switchesPerformed + 1,
      lastSwitchedAt: Date.now(),
    };
    return this.getState();
  }
}

export const cryptoAgility = new CryptoAgilityController();
