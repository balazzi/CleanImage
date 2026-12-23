//! Constant-time Shamir Secret Sharing over GF(2^8) (x^8 + x^4 + x^3 + x + 1 = 0x11B).
//! Used for SSUOE v4.0 air-gapped cold-root key quorum ceremonies (`#![no_std]`, zero dependencies).

use alloc::vec;
use alloc::vec::Vec;

use crate::keccak::shake256_fill;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumShare {
    pub index: u8, // 1..=255 (0 is reserved for the secret)
    pub data: Vec<u8>,
}

/// Constant-time multiplication in GF(2^8) mod 0x11B.
#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    for _ in 0..8 {
        let lsb_mask = 0u8.wrapping_sub(b & 1);
        p ^= a & lsb_mask;
        let hi_mask = 0u8.wrapping_sub((a >> 7) & 1);
        a = (a << 1) ^ (0x1bu8 & hi_mask);
        b >>= 1;
    }
    p
}

/// Constant-time multiplicative inverse in GF(2^8) via a^254 (maps 0 -> 0).
#[inline]
fn gf_inv(a: u8) -> u8 {
    let mut res = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(exp & 1);
        let mul = gf_mul(res, base);
        res = (mul & mask) | (res & !mask);
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

/// Splits `secret` into `total_shares` shares requiring any `threshold` shares to reconstruct.
/// Polynomial coefficients are derived deterministically via SHAKE256 from `entropy_seed`.
pub fn split_secret(
    secret: &[u8],
    threshold: u8,
    total_shares: u8,
    entropy_seed: &[u8; 32],
) -> Result<Vec<QuorumShare>, &'static str> {
    if secret.is_empty() {
        return Err("SHAMIR_EMPTY_SECRET");
    }
    if threshold < 2 || total_shares < threshold {
        return Err("SHAMIR_INVALID_THRESHOLD");
    }

    let degree = (threshold - 1) as usize;
    let mut coeff_stream = vec![0u8; secret.len() * degree];
    shake256_fill(
        &[b"SSUOE-V4-SHAMIR-GF256", entropy_seed, &[threshold, total_shares]],
        &mut coeff_stream,
    );

    let mut shares = Vec::with_capacity(total_shares as usize);
    for share_idx in 1..=total_shares {
        let mut out = Vec::with_capacity(secret.len());
        for (byte_pos, &secret_byte) in secret.iter().enumerate() {
            // Horner evaluation: f(x) = a_0 + a_1*x + ... + a_{t-1}*x^{t-1}
            let base = byte_pos * degree;
            let mut y = 0u8;
            for c_idx in (0..degree).rev() {
                y = gf_mul(y, share_idx) ^ coeff_stream[base + c_idx];
            }
            y = gf_mul(y, share_idx) ^ secret_byte;
            out.push(y);
        }
        shares.push(QuorumShare {
            index: share_idx,
            data: out,
        });
    }
    Ok(shares)
}

/// Reconstructs the secret from `>= threshold` distinct `QuorumShare` records using Lagrange interpolation at x=0.
pub fn reconstruct_secret(shares: &[QuorumShare]) -> Result<Vec<u8>, &'static str> {
    if shares.len() < 2 {
        return Err("SHAMIR_INSUFFICIENT_SHARES");
    }
    let secret_len = shares[0].data.len();
    if secret_len == 0 {
        return Err("SHAMIR_EMPTY_SHARE_DATA");
    }

    // Validate distinct non-zero indices and uniform lengths
    for i in 0..shares.len() {
        if shares[i].index == 0 || shares[i].data.len() != secret_len {
            return Err("SHAMIR_MALFORMED_SHARE");
        }
        for j in (i + 1)..shares.len() {
            if shares[i].index == shares[j].index {
                return Err("SHAMIR_DUPLICATE_SHARE_INDEX");
            }
        }
    }

    // Precompute Lagrange basis weights L_i(0) = prod_{j != i} (x_j / (x_j ^ x_i))
    let mut weights = Vec::with_capacity(shares.len());
    for i in 0..shares.len() {
        let xi = shares[i].index;
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, other) in shares.iter().enumerate() {
            if i != j {
                let xj = other.index;
                num = gf_mul(num, xj);
                den = gf_mul(den, xj ^ xi);
            }
        }
        weights.push(gf_mul(num, gf_inv(den)));
    }

    let mut secret = vec![0u8; secret_len];
    for byte_pos in 0..secret_len {
        let mut acc = 0u8;
        for (i, share) in shares.iter().enumerate() {
            acc ^= gf_mul(share.data[byte_pos], weights[i]);
        }
        secret[byte_pos] = acc;
    }
    Ok(secret)
}
