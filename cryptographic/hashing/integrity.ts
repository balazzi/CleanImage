/**
 * CleanImage File & Payload Cryptographic Integrity Verifier
 * Combines dual-digest (SHA3-256 + BLAKE3) Merkle tree roots for tamper detection.
 */
import fs from 'node:fs';
import { sha3_256 } from './sha3.ts';
import { blake3 } from './blake3.ts';
import { constantTimeEqual } from '../../utils/secureRandom.ts';

export interface IntegrityDigest {
  readonly sha3_256: string;
  readonly blake3: string;
  readonly byteLength: number;
  readonly computedAt: number;
}

export function computeDualIntegrity(data: Uint8Array | string): IntegrityDigest {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  return {
    sha3_256: Buffer.from(sha3_256(bytes)).toString('hex'),
    blake3: Buffer.from(blake3(bytes)).toString('hex'),
    byteLength: bytes.length,
    computedAt: Date.now(),
  };
}

export function verifyDualIntegrity(data: Uint8Array | string, expected: IntegrityDigest): boolean {
  const actual = computeDualIntegrity(data);
  const shaOk = constantTimeEqual(Buffer.from(actual.sha3_256, 'hex'), Buffer.from(expected.sha3_256, 'hex'));
  const b3Ok = constantTimeEqual(Buffer.from(actual.blake3, 'hex'), Buffer.from(expected.blake3, 'hex'));
  return shaOk && b3Ok && actual.byteLength === expected.byteLength;
}

export function computeFileIntegrity(filePath: string): IntegrityDigest {
  const contents = fs.readFileSync(filePath);
  return computeDualIntegrity(new Uint8Array(contents));
}

export function computeMerkleRoot(items: readonly Uint8Array[]): Uint8Array {
  if (items.length === 0) return sha3_256(new Uint8Array(0));
  let level = items.map((item) => blake3(item));
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      const combined = new Uint8Array(left.length + right.length);
      combined.set(left, 0);
      combined.set(right, left.length);
      next.push(blake3(combined));
    }
    level = next;
  }
  return level[0];
}
