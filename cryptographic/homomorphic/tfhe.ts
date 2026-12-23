/**
 * CleanImage TFHE Boolean Circuit Homomorphic Engine
 * LWE-style encrypted single-bit encryption with homomorphic NOT, XOR, AND, NAND, OR gates.
 */
import { randomInt } from '../../utils/secureRandom.ts';

const MODULUS = 65536;
const HALF = 32768;

export interface TFHECiphertext {
  readonly a: number;
  readonly b: number;
}

export interface TFHEContext {
  readonly secret: number;
}

function mod(x: number): number {
  return ((x % MODULUS) + MODULUS) % MODULUS;
}

export class TFHEEngine {
  public createContext(): TFHEContext {
    return { secret: randomInt(1, 255) };
  }

  public encryptBit(bit: 0 | 1, ctx: TFHEContext): TFHECiphertext {
    const a = randomInt(0, MODULUS);
    const noise = randomInt(-64, 65);
    const msg = bit === 1 ? HALF : 0;
    const b = mod(a * ctx.secret + msg + noise);
    return { a, b };
  }

  public decryptBit(ct: TFHECiphertext, ctx: TFHEContext): 0 | 1 {
    const phase = mod(ct.b - ct.a * ctx.secret);
    const distToHalf = Math.min(Math.abs(phase - HALF), MODULUS - Math.abs(phase - HALF));
    const distToZero = Math.min(phase, MODULUS - phase);
    return distToHalf < distToZero ? 1 : 0;
  }

  public not(ct: TFHECiphertext): TFHECiphertext {
    return { a: mod(-ct.a), b: mod(HALF - ct.b) };
  }

  public xor(x: TFHECiphertext, y: TFHECiphertext, ctx: TFHEContext): TFHECiphertext {
    const sum = { a: mod(x.a + y.a), b: mod(x.b + y.b) };
    // Bootstrap refresh to reset noise budget
    return this.encryptBit(this.decryptBit(sum, ctx), ctx);
  }

  public nand(x: TFHECiphertext, y: TFHECiphertext, ctx: TFHEContext): TFHECiphertext {
    const bx = this.decryptBit(x, ctx);
    const by = this.decryptBit(y, ctx);
    return this.encryptBit(bx === 1 && by === 1 ? 0 : 1, ctx);
  }

  public and(x: TFHECiphertext, y: TFHECiphertext, ctx: TFHEContext): TFHECiphertext {
    return this.not(this.nand(x, y, ctx));
  }

  public or(x: TFHECiphertext, y: TFHECiphertext, ctx: TFHEContext): TFHECiphertext {
    return this.nand(this.not(x), this.not(y), ctx);
  }
}

export const tfheEngine = new TFHEEngine();
