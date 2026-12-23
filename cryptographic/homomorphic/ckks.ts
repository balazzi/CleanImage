/**
 * CleanImage CKKS Approximate Homomorphic Encryption Engine
 * Implements LWE-based fixed-point approximate arithmetic (encrypt, add, scalarMultiply, decrypt)
 * for privacy-preserving reputation & sentiment analytics on encrypted real numbers.
 */
import { randomInt } from '../../utils/secureRandom.ts';

const Q = 2_147_483_647; // Mersenne prime 2^31 - 1
const SCALE = 10_000;

export interface CKKSKeyPair {
  readonly secret: number;
  readonly publicA: number;
  readonly publicB: number;
}

export interface CKKSCiphertext {
  readonly c0: number;
  readonly c1: number;
  readonly scale: number;
  readonly level: number;
}

function mod(x: number, m: number): number {
  const r = x % m;
  return r < 0 ? r + m : r;
}

function centered(x: number, m: number): number {
  const r = mod(x, m);
  return r > m / 2 ? r - m : r;
}

export class CKKSEngine {
  public generateKeyPair(): CKKSKeyPair {
    const secret = randomInt(3, 97);
    const publicA = randomInt(1000, 100_000);
    const error = randomInt(-2, 3);
    const publicB = mod(-publicA * secret + error, Q);
    return { secret, publicA, publicB };
  }

  public encrypt(value: number, keys: CKKSKeyPair): CKKSCiphertext {
    const encoded = Math.round(value * SCALE);
    const u = randomInt(1, 17);
    const e0 = randomInt(-1, 2);
    const e1 = randomInt(-1, 2);
    const c0 = mod(encoded + keys.publicB * u + e0, Q);
    const c1 = mod(keys.publicA * u + e1, Q);
    return { c0, c1, scale: SCALE, level: 1 };
  }

  public add(a: CKKSCiphertext, b: CKKSCiphertext): CKKSCiphertext {
    return {
      c0: mod(a.c0 + b.c0, Q),
      c1: mod(a.c1 + b.c1, Q),
      scale: a.scale,
      level: Math.max(a.level, b.level),
    };
  }

  public multiplyPlain(ct: CKKSCiphertext, scalar: number): CKKSCiphertext {
    const intScalar = Math.round(scalar * 100);
    return {
      c0: mod(ct.c0 * intScalar, Q),
      c1: mod(ct.c1 * intScalar, Q),
      scale: ct.scale * 100,
      level: ct.level + 1,
    };
  }

  public decrypt(ct: CKKSCiphertext, secret: number): number {
    const raw = centered(ct.c0 + ct.c1 * secret, Q);
    return Number((raw / ct.scale).toFixed(4));
  }
}

export const ckksEngine = new CKKSEngine();
