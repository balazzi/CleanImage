/**
 * CleanImage CSPRNG & Constant-Time Cryptographic Utilities
 * Strictly backed by OS entropy via node:crypto. Never uses Math.random() for security.
 */
import { randomBytes as nodeRandomBytes, randomInt as nodeRandomInt, randomUUID as nodeRandomUUID, timingSafeEqual } from 'node:crypto';

export function randomBytes(length: number): Uint8Array {
  if (!Number.isInteger(length) || length < 0 || length > 16_777_216) {
    throw new RangeError(`Invalid random byte length: ${length}`);
  }
  return new Uint8Array(nodeRandomBytes(length));
}

export function randomHex(byteLength: number): string {
  return Buffer.from(randomBytes(byteLength)).toString('hex');
}

export function randomBase64Url(byteLength: number): string {
  return Buffer.from(randomBytes(byteLength)).toString('base64url');
}

export function randomInt(min: number, maxExclusive: number): number {
  return nodeRandomInt(min, maxExclusive);
}

export function randomUUID(): string {
  return nodeRandomUUID();
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export function zeroize(buffer: Uint8Array): void {
  buffer.fill(0);
}
