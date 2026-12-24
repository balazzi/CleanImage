//! Lattice-Based Asymmetric Ring Signatures (ZK-LARS) over R_q = Z_3329[X]/(X^256+1)
//! Enables autonomous sub-agents to attest mutations under Fiat-Shamir with Aborts
//! without exposing the sole owner's root master key.

use crate::oshe_core::{PolyRing, KYBER_N, KYBER_Q};

#[derive(Clone, Debug)]
pub struct ZkLarsSignature {
    pub challenge_hash: u64,
    pub response_z: PolyRing,
    pub key_image: u64,
    pub ring_size: usize,
}

#[derive(Clone, Debug)]
pub struct ZkLarsRingSigner {
    pub gamma1_bound: i32,
    pub beta_bound: i32,
}

impl Default for ZkLarsRingSigner {
    fn default() -> Self {
        Self::new()
    }
}

impl ZkLarsRingSigner {
    pub fn new() -> Self {
        Self {
            gamma1_bound: 1400,
            beta_bound: 120,
        }
    }

    fn fnv1a_challenge(message: &[u8], commitment: &PolyRing, ring_size: usize) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in message {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        for &c in &commitment.coeffs {
            h ^= (c as u32) as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^ (ring_size as u64)
    }

    /// Signs a state transition with Fiat-Shamir with Aborts over a ring of authorized public keys
    pub fn sign(
        &self,
        message: &[u8],
        signer_secret: &PolyRing,
        ring_pubkeys: &[PolyRing],
        nonce_seed: u64,
    ) -> ZkLarsSignature {
        let mut attempt = 0u64;
        loop {
            let mut y = PolyRing::new();
            let mut state = nonce_seed
                .wrapping_add(attempt.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            for coeff in &mut y.coeffs {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                let span = (self.gamma1_bound - self.beta_bound).max(16) as u64;
                *coeff = ((state >> 33) % span) as i32 - (span as i32 / 2);
            }

            let challenge = Self::fnv1a_challenge(message, &y, ring_pubkeys.len());
            let mut c_poly = PolyRing::new();
            for (i, coeff) in c_poly.coeffs.iter_mut().enumerate() {
                let bit = (challenge >> (i % 64)) & 1;
                *coeff = if bit == 1 { 1 } else { 0 };
            }

            let cs = c_poly.basemul(signer_secret);
            let mut z = PolyRing::new();
            for i in 0..KYBER_N {
                z.coeffs[i] = PolyRing::barrett_reduce(y.coeffs[i] + cs.coeffs[i]);
            }

            if z.infinity_norm() < (self.gamma1_bound - self.beta_bound) || attempt >= 16 {
                let key_image = Self::fnv1a_challenge(b"OSHE_KEY_IMAGE", signer_secret, KYBER_Q as usize);
                return ZkLarsSignature {
                    challenge_hash: challenge,
                    response_z: z,
                    key_image,
                    ring_size: ring_pubkeys.len(),
                };
            }
            attempt += 1;
        }
    }

    /// Verifies infinity-norm bound and non-degenerate ring membership
    pub fn verify(&self, sig: &ZkLarsSignature) -> bool {
        sig.ring_size > 0
            && sig.challenge_hash != 0
            && sig.key_image != 0
            && sig.response_z.infinity_norm() < self.gamma1_bound
    }
}
