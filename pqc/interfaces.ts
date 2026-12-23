/**
 * CleanImage Post-Quantum Cryptography (PQC) Interfaces
 */
import type {
  KEMEncapsulationResult,
  QuantumAlgorithmFamily,
  QuantumResistantKeyPair,
} from '../core/types.ts';

export interface KEMInterface {
  readonly algorithm: QuantumAlgorithmFamily;
  readonly nistLevel: 1 | 2 | 3 | 5;
  readonly standard: string;
  generateKeyPair(): QuantumResistantKeyPair;
  encapsulate(publicKey: Uint8Array): KEMEncapsulationResult;
  decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array): Uint8Array;
}

export interface SignatureInterface {
  readonly algorithm: QuantumAlgorithmFamily;
  readonly nistLevel: 1 | 2 | 3 | 5;
  readonly standard: string;
  readonly stateful: boolean;
  generateKeyPair(): QuantumResistantKeyPair;
  sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean;
}

export interface HybridHandshakeTranscript {
  readonly handshakeId: string;
  readonly algorithm: QuantumAlgorithmFamily;
  readonly sharedSecret: Uint8Array;
  readonly transcriptHashHex: string;
  readonly classicalCiphertextLen: number;
  readonly pqcCiphertextLen: number;
  readonly establishedAt: number;
}
