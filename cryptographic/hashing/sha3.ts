/**
 * CleanImage FIPS 202 SHA-3 & SHAKE XOF Implementation
 * Directly backed by Node.js OpenSSL 3.5 native FIPS 202 primitives.
 */
import { createHash } from 'node:crypto';
import type { HashFunction } from '../interfaces.ts';

function toBytes(input: Uint8Array | string): Uint8Array {
  return typeof input === 'string' ? new TextEncoder().encode(input) : input;
}

export function sha3_256(data: Uint8Array | string): Uint8Array {
  return new Uint8Array(createHash('sha3-256').update(toBytes(data)).digest());
}

export function sha3_512(data: Uint8Array | string): Uint8Array {
  return new Uint8Array(createHash('sha3-512').update(toBytes(data)).digest());
}

export function shake128(data: Uint8Array | string, outputLength = 32): Uint8Array {
  return new Uint8Array(createHash('shake128', { outputLength }).update(toBytes(data)).digest());
}

export function shake256(data: Uint8Array | string, outputLength = 32): Uint8Array {
  return new Uint8Array(createHash('shake256', { outputLength }).update(toBytes(data)).digest());
}

export function sha3Hex(data: Uint8Array | string, bits: 256 | 512 = 256): string {
  return Buffer.from(bits === 512 ? sha3_512(data) : sha3_256(data)).toString('hex');
}

export const sha3Provider: HashFunction = {
  algorithm: 'SHA3-256',
  hash(data: Uint8Array, outputLength = 32): Uint8Array {
    if (outputLength === 32) return sha3_256(data);
    if (outputLength === 64) return sha3_512(data);
    return shake256(data, outputLength);
  },
  hashHex(data: Uint8Array | string, outputLength = 32): string {
    return Buffer.from(this.hash(toBytes(data), outputLength)).toString('hex');
  },
};
