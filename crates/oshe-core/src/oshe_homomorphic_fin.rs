//! Additive Homomorphic Financial Telemetry over LWE Ciphertext Space (Z_Q)

const HOM_Q: i64 = 1_000_000_007;

#[derive(Clone, Copy, Debug)]
pub struct HomomorphicCiphertext {
    pub a: i64,
    pub b: i64,
}

#[derive(Clone, Debug)]
pub struct HomomorphicTreasury {
    secret_key: i64,
    scale_delta: i64,
}

impl HomomorphicTreasury {
    pub fn new(secret_key: i64) -> Self {
        Self {
            secret_key: secret_key.rem_euclid(HOM_Q),
            scale_delta: 1000,
        }
    }

    pub fn encrypt_cents(&self, cents: i64, nonce: i64) -> HomomorphicCiphertext {
        let a = nonce.rem_euclid(HOM_Q);
        let b = (a.wrapping_mul(self.secret_key) + cents.wrapping_mul(self.scale_delta))
            .rem_euclid(HOM_Q);
        HomomorphicCiphertext { a, b }
    }

    /// Homomorphically aggregates two encrypted invoices without decrypting either
    pub fn add_encrypted(
        c1: HomomorphicCiphertext,
        c2: HomomorphicCiphertext,
    ) -> HomomorphicCiphertext {
        HomomorphicCiphertext {
            a: (c1.a + c2.a).rem_euclid(HOM_Q),
            b: (c1.b + c2.b).rem_euclid(HOM_Q),
        }
    }

    pub fn decrypt_cents(&self, c: HomomorphicCiphertext) -> i64 {
        let raw = (c.b - c.a.wrapping_mul(self.secret_key)).rem_euclid(HOM_Q);
        raw / self.scale_delta
    }
}
