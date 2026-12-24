//! Portable SWAR / Auto-Vectorizable SIMD Butterfly Accelerator for Z_3329 NTT

use crate::oshe_core::{PolyRing, KYBER_N};

pub struct SimdNttAccelerator;

impl SimdNttAccelerator {
    /// 4-wide unrolled Cooley-Tukey butterfly pass engineered for LLVM AVX2/NEON auto-vectorization
    #[inline]
    pub fn vectorized_butterfly_layer(coeffs: &mut [i32; KYBER_N], zeta: i32) {
        let half = KYBER_N / 2;
        let mut j = 0usize;
        while j + 4 <= half {
            for lane in 0..4 {
                let idx = j + lane;
                let t = PolyRing::fqmul(zeta, coeffs[idx + half]);
                coeffs[idx + half] = PolyRing::barrett_reduce(coeffs[idx] - t);
                coeffs[idx] = PolyRing::barrett_reduce(coeffs[idx] + t);
            }
            j += 4;
        }
    }

    /// 4-wide fused multiply-accumulate across two polynomials in NTT domain
    pub fn vectorized_fma(acc: &mut PolyRing, a: &PolyRing, b: &PolyRing) {
        let mut i = 0usize;
        while i + 4 <= KYBER_N {
            for lane in 0..4 {
                let idx = i + lane;
                let prod = PolyRing::fqmul(a.coeffs[idx], b.coeffs[idx]);
                acc.coeffs[idx] = PolyRing::barrett_reduce(acc.coeffs[idx] + prod);
            }
            i += 4;
        }
    }
}
