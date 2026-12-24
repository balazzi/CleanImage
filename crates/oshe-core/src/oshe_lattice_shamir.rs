//! Lattice-Hardened Shamir (t, n) Secret Sharing over Prime Field Z_3329

use crate::oshe_core::KYBER_Q;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShamirShare {
    pub x: i32,
    pub y: i32,
}

pub struct LatticeShamirQuorum;

impl LatticeShamirQuorum {
    fn mod_q(a: i32) -> i32 {
        a.rem_euclid(KYBER_Q)
    }

    /// Fermat modular inverse a^(q-2) mod 3329
    fn mod_inv(a: i32) -> i32 {
        let mut base = Self::mod_q(a) as i64;
        let mut exp = (KYBER_Q - 2) as u32;
        let mut res = 1i64;
        while exp > 0 {
            if exp & 1 == 1 {
                res = (res * base) % (KYBER_Q as i64);
            }
            base = (base * base) % (KYBER_Q as i64);
            exp >>= 1;
        }
        res as i32
    }

    /// Splits a secret scalar in Z_3329 into `total` shares requiring `threshold` shares to recover
    pub fn split(secret: i32, threshold: usize, total: usize, seed: u64) -> Vec<ShamirShare> {
        let t = threshold.max(1).min(total.max(1));
        let mut coeffs = Vec::with_capacity(t);
        coeffs.push(Self::mod_q(secret));
        let mut state = seed ^ 0x517C_C1B7_2722_0A95;
        for _ in 1..t {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            coeffs.push(((state >> 33) as i32) % KYBER_Q);
        }

        let mut shares = Vec::with_capacity(total);
        for x_idx in 1..=(total as i32) {
            let mut y = 0i64;
            let mut x_pow = 1i64;
            for &c in &coeffs {
                y = (y + (c as i64) * x_pow) % (KYBER_Q as i64);
                x_pow = (x_pow * (x_idx as i64)) % (KYBER_Q as i64);
            }
            shares.push(ShamirShare {
                x: x_idx,
                y: y as i32,
            });
        }
        shares
    }

    /// Exact Lagrange interpolation at x = 0 over Z_3329
    pub fn reconstruct(shares: &[ShamirShare]) -> i32 {
        let mut secret = 0i64;
        for (i, si) in shares.iter().enumerate() {
            let mut num = 1i64;
            let mut den = 1i64;
            for (j, sj) in shares.iter().enumerate() {
                if i != j {
                    num = (num * Self::mod_q(-sj.x) as i64) % (KYBER_Q as i64);
                    den = (den * Self::mod_q(si.x - sj.x) as i64) % (KYBER_Q as i64);
                }
            }
            let inv_den = Self::mod_inv(den as i32) as i64;
            let basis = (num * inv_den) % (KYBER_Q as i64);
            secret = (secret + (si.y as i64) * basis) % (KYBER_Q as i64);
        }
        Self::mod_q(secret as i32)
    }
}
