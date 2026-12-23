/**
 * CleanImage Cryptographic Primitives Interfaces
 */

export interface AEADSealedPayload {
  readonly algorithm: 'AES-256-GCM' | 'CHACHA20-POLY1305';
  readonly iv: Uint8Array;
  readonly ciphertext: Uint8Array;
  readonly tag: Uint8Array;
  readonly aad?: Uint8Array;
}

export interface SymmetricCipher {
  readonly algorithm: 'AES-256-GCM' | 'CHACHA20-POLY1305';
  encrypt(plaintext: Uint8Array, key: Uint8Array, aad?: Uint8Array): AEADSealedPayload;
  decrypt(payload: AEADSealedPayload, key: Uint8Array): Uint8Array;
}

export interface HashFunction {
  readonly algorithm: string;
  hash(data: Uint8Array, outputLength?: number): Uint8Array;
  hashHex(data: Uint8Array | string, outputLength?: number): string;
}

export interface SecretShare {
  readonly index: number;
  readonly threshold: number;
  readonly totalShares: number;
  readonly value: Uint8Array;
}

export interface ZKProof {
  readonly proofId: string;
  readonly scheme: 'Groth16-Sigma' | 'PLONK-Commitment';
  readonly statementHash: string;
  readonly commitment: string;
  readonly challenge: string;
  readonly response: string;
  readonly publicSignals: readonly string[];
  readonly createdAt: number;
}
