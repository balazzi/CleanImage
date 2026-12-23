/**
 * CleanImage Shamir's Secret Sharing over GF(2^8) (AES irreducible polynomial x^8 + x^4 + x^3 + x + 1)
 * Exact finite-field polynomial evaluation and Lagrange interpolation at x = 0.
 */
import type { SecretShare } from '../interfaces.ts';
import { randomBytes } from '../../utils/secureRandom.ts';
import { CleanImageError } from '../../core/errors.ts';

function gfAdd(a: number, b: number): number {
  return a ^ b;
}

function gfMul(a: number, b: number): number {
  let p = 0;
  let aa = a;
  let bb = b;
  for (let i = 0; i < 8; i++) {
    if (bb & 1) p ^= aa;
    const hi = aa & 0x80;
    aa = (aa << 1) & 0xff;
    if (hi) aa ^= 0x1b; // x^8 + x^4 + x^3 + x + 1
    bb >>>= 1;
  }
  return p;
}

function gfPow(base: number, exp: number): number {
  let result = 1;
  let b = base;
  let e = exp;
  while (e > 0) {
    if (e & 1) result = gfMul(result, b);
    b = gfMul(b, b);
    e >>>= 1;
  }
  return result;
}

function gfInv(a: number): number {
  if (a === 0) throw new CleanImageError('GF256_ZERO_INV', 'Division by zero in GF(256).', 'high');
  return gfPow(a, 254);
}

function evalPoly(coeffs: Uint8Array, x: number): number {
  let result = 0;
  for (let i = coeffs.length - 1; i >= 0; i--) {
    result = gfAdd(gfMul(result, x), coeffs[i]);
  }
  return result;
}

export function splitSecretShamir(secret: Uint8Array, totalShares: number, threshold: number): SecretShare[] {
  if (threshold < 2 || threshold > totalShares || totalShares > 255) {
    throw new CleanImageError(
      'INVALID_SHAMIR_PARAMS',
      `Invalid Shamir parameters: threshold=${threshold}, totalShares=${totalShares}`,
      'high',
    );
  }

  const shareBuffers = Array.from({ length: totalShares }, () => new Uint8Array(secret.length));
  const coeffs = new Uint8Array(threshold);

  for (let byteIdx = 0; byteIdx < secret.length; byteIdx++) {
    coeffs[0] = secret[byteIdx];
    const randCoeffs = randomBytes(threshold - 1);
    for (let c = 1; c < threshold; c++) coeffs[c] = randCoeffs[c - 1];
    for (let s = 0; s < totalShares; s++) {
      shareBuffers[s][byteIdx] = evalPoly(coeffs, s + 1);
    }
  }

  return shareBuffers.map((value, idx) => ({
    index: idx + 1,
    threshold,
    totalShares,
    value,
  }));
}

export function combineSharesShamir(shares: readonly SecretShare[]): Uint8Array {
  if (shares.length === 0) {
    throw new CleanImageError('EMPTY_SHARES', 'At least threshold shares are required.', 'high');
  }
  const threshold = shares[0].threshold;
  if (shares.length < threshold) {
    throw new CleanImageError(
      'INSUFFICIENT_SHARES',
      `Need at least ${threshold} shares, received ${shares.length}.`,
      'high',
    );
  }
  const used = shares.slice(0, threshold);
  const length = used[0].value.length;
  const recovered = new Uint8Array(length);

  for (let byteIdx = 0; byteIdx < length; byteIdx++) {
    let acc = 0;
    for (let i = 0; i < used.length; i++) {
      const xi = used[i].index;
      const yi = used[i].value[byteIdx];
      let li = 1;
      for (let j = 0; j < used.length; j++) {
        if (i === j) continue;
        const xj = used[j].index;
        li = gfMul(li, gfMul(xj, gfInv(gfAdd(xj, xi))));
      }
      acc = gfAdd(acc, gfMul(yi, li));
    }
    recovered[byteIdx] = acc;
  }

  return recovered;
}
