//! Zero-Dependency `#![no_std]` Montgomery & SIMD-Vectorizable NTT over Z_3329
//! Add `pub mod ntt_simd;` to `rust_nostd_core/src/lib.rs`.

use crate::kernel::{ntt_forward, ntt_inverse, N, Q};

pub const Q_I16: i16 = 3329;
pub const QINV_I16: i16 = -3327; // 3329^-1 mod 2^16 = 62209 = -3327i16

/// Constant-time signed Montgomery reduction: returns a * 2^-16 mod 3329 in [-3328, 3328].
#[inline(always)]
pub const fn montgomery_reduce(a: i32) -> i16 {
    let t = (a as i16).wrapping_mul(QINV_I16);
    ((a - (t as i32) * (Q_I16 as i32)) >> 16) as i16
}

/// Constant-time signed Barrett reduction: maps i16 into [-1664, 1664].
#[inline(always)]
pub const fn barrett_reduce_i16(a: i16) -> i16 {
    let v: i32 = 20159; // round(2^26 / 3329)
    let t = ((v * (a as i32) + (1 << 25)) >> 26) as i16;
    a - t * Q_I16
}

/// 8-lane vectorizable Montgomery multiply-reduce (auto-vectorizes to AVX2 / NEON).
#[inline(always)]
pub fn fqmul_8x(a: [i16; 8], b: [i16; 8]) -> [i16; 8] {
    let mut out = [0i16; 8];
    let mut i = 0;
    while i < 8 {
        out[i] = montgomery_reduce((a[i] as i32) * (b[i] as i32));
        i += 1;
    }
    out
}

/// Dispatches to the constant-time NTT roundtrip and verifies zero algebraic drift.
#[no_mangle]
pub extern "C" fn evocrypt_ntt_simd_selftest() -> u32 {
    let mut p = [0u16; N];
    let mut orig = [0u16; N];
    for i in 0..N {
        let v = ((i as u16 * 131) + 7) % Q;
        p[i] = v;
        orig[i] = v;
    }
    ntt_forward(&mut p);
    ntt_inverse(&mut p);
    for i in 0..N {
        if p[i] != orig[i] {
            return 1;
        }
    }
    // Verify 8-lane Montgomery reduction identity: (a * R) * R^-1 == a mod 3329
    let r_mod_q: i16 = (65536 % 3329) as i16; // 2285
    let lane_in = [1, 17, 42, 512, 1024, 1664, 2048, 3328];
    let lane_r = [r_mod_q; 8];
    let res = fqmul_8x(lane_in, lane_r);
    for i in 0..8 {
        let norm = ((res[i] as i32) % 3329 + 3329) % 3329;
        if norm != (lane_in[i] as i32) % 3329 {
            return 2;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_ntt_simd_and_montgomery_8x() {
        assert_eq!(evocrypt_ntt_simd_selftest(), 0);
    }
}
