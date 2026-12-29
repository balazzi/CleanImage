//! Zero-Dependency `#![no_std]` Streaming Keccak-f[1600] XOF (SHAKE-128 & SHAKE-256)
//! Eliminates fixed-buffer truncation and out-of-bounds panic risks in FIPS 203/204 samplers.

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in (0..25).step_by(5) {
                st[x + y] ^= d;
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                let idx = x + 5 * y;
                let dst = y + 5 * ((2 * x + 3 * y) % 5);
                b[dst] = st[idx].rotate_left(KECCAK_RHO[idx]);
            }
        }
        for x in 0..5 {
            for y in (0..25).step_by(5) {
                st[x + y] = b[x + y] ^ ((!b[((x + 1) % 5) + y]) & b[((x + 2) % 5) + y]);
            }
        }
        st[0] ^= rc;
    }
}

pub struct KeccakXof {
    st: [u64; 25],
    buf: [u8; 168],
    rate: usize,
    pos: usize,
    squeezing: bool,
}

impl KeccakXof {
    pub fn new_shake128() -> Self {
        Self { st: [0u64; 25], buf: [0u8; 168], rate: 168, pos: 0, squeezing: false }
    }

    pub fn new_shake256() -> Self {
        Self { st: [0u64; 25], buf: [0u8; 168], rate: 136, pos: 0, squeezing: false }
    }

    fn xor_block_and_permute(&mut self) {
        for i in 0..(self.rate / 8) {
            let mut le = [0u8; 8];
            le.copy_from_slice(&self.buf[i * 8..i * 8 + 8]);
            self.st[i] ^= u64::from_le_bytes(le);
        }
        keccak_f1600(&mut self.st);
    }

    fn refill_squeeze_buf(&mut self) {
        for i in 0..(self.rate / 8) {
            let le = self.st[i].to_le_bytes();
            self.buf[i * 8..i * 8 + 8].copy_from_slice(&le);
        }
        self.pos = 0;
    }

    pub fn absorb(&mut self, data: &[u8]) {
        for &b in data {
            self.buf[self.pos] = b;
            self.pos += 1;
            if self.pos == self.rate {
                self.xor_block_and_permute();
                self.pos = 0;
            }
        }
    }

    pub fn finalize(&mut self) {
        if self.squeezing {
            return;
        }
        for i in self.pos..self.rate {
            self.buf[i] = 0;
        }
        self.buf[self.pos] ^= 0x1F; // SHAKE domain separation
        self.buf[self.rate - 1] ^= 0x80;
        self.xor_block_and_permute();
        self.refill_squeeze_buf();
        self.squeezing = true;
    }

    #[inline(always)]
    pub fn squeeze_byte(&mut self) -> u8 {
        if !self.squeezing {
            self.finalize();
        }
        if self.pos == self.rate {
            keccak_f1600(&mut self.st);
            self.refill_squeeze_buf();
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        b
    }

    pub fn squeeze_bytes(&mut self, out: &mut [u8]) {
        for b in out.iter_mut() {
            *b = self.squeeze_byte();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_streaming_shake256_matches_fips202() {
        let mut xof = KeccakXof::new_shake256();
        xof.absorb(b"");
        let mut out = [0u8; 32];
        xof.squeeze_bytes(&mut out);
        assert_eq!(out[0], 0x46);
        assert_eq!(out[1], 0xb9);
        assert_eq!(out[31], 0x2f);
    }
}
