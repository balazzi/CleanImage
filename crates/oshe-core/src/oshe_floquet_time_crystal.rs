//! Floquet Periodically-Driven Subharmonic 2T Cryptographic Key-Rotation Time Crystal

#[derive(Clone, Debug)]
pub struct FloquetKeyCrystal {
    pub epoch: u64,
    pub subharmonic_phase: i8,
    pub key_digest: u64,
}

impl Default for FloquetKeyCrystal {
    fn default() -> Self {
        Self::new(0xCAFE_F00D_1337_9001)
    }
}

impl FloquetKeyCrystal {
    pub fn new(initial_seed: u64) -> Self {
        Self {
            epoch: 0,
            subharmonic_phase: 1,
            key_digest: initial_seed,
        }
    }

    /// Drives one Floquet period T: order parameter flips strictly with 2T periodicity
    /// while deterministically ratcheting the cryptographic session digest.
    pub fn drive_period_step(&mut self, disorder_coupling: f64) -> (u64, i8, u64) {
        self.epoch += 1;
        // Subharmonic 2T discrete time-crystal phase lock (robust against small disorder < 0.35)
        if disorder_coupling.abs() < 0.35 {
            self.subharmonic_phase = -self.subharmonic_phase;
        }
        let mix = (self.epoch.wrapping_mul(0x9E37_79B9_7F4A_7C15))
            ^ (self.subharmonic_phase as i64 as u64);
        self.key_digest = self.key_digest.rotate_left(17) ^ mix;
        (self.epoch, self.subharmonic_phase, self.key_digest)
    }
}
