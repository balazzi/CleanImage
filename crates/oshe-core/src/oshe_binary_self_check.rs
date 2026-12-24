//! Runtime Binary & Cyclotomic Polynomial Invariant Self-Attestation Check

use crate::oshe_core::{PolyRing, KYBER_N, KYBER_Q};

#[derive(Clone, Debug)]
pub struct SelfCheckReport {
    pub barrett_exact: bool,
    pub ring_identity_ok: bool,
    pub attestation_digest: u64,
    pub passed: bool,
}

pub struct BinarySelfCheck;

impl BinarySelfCheck {
    /// Verifies arithmetic invariants of Z_3329 Barrett reduction and deterministic ring hashing
    pub fn execute() -> SelfCheckReport {
        let mut barrett_exact = true;
        for sample in [-6658i32, -3329, -1, 0, 1, 3328, 3329, 9987, 32767] {
            let r = PolyRing::barrett_reduce(sample);
            if (r - sample).rem_euclid(KYBER_Q) != 0 || r.abs() > KYBER_Q {
                barrett_exact = false;
                break;
            }
        }

        let mut a = PolyRing::new();
        let mut ones = PolyRing::new();
        for i in 0..KYBER_N {
            a.coeffs[i] = (i as i32 * 13 + 7) % KYBER_Q;
            ones.coeffs[i] = 1;
        }
        let prod = a.basemul(&ones);
        let mut ring_identity_ok = true;
        let mut digest: u64 = 0xcbf2_9ce4_8422_2325;
        for i in 0..KYBER_N {
            if (prod.coeffs[i] - a.coeffs[i]).rem_euclid(KYBER_Q) != 0 {
                ring_identity_ok = false;
            }
            digest ^= (prod.coeffs[i] as u32) as u64;
            digest = digest.wrapping_mul(0x0100_0000_01b3);
        }

        SelfCheckReport {
            barrett_exact,
            ring_identity_ok,
            attestation_digest: digest,
            passed: barrett_exact && ring_identity_ok,
        }
    }
}
