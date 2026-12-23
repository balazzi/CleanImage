//! NIST FIPS 202 Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, and SHAKE256 (`#![no_std]`).
#![allow(clippy::needless_range_loop)]

const RC: [u64; 24] = [
    0x0000_0000_0000_0001, 0x0000_0000_0000_8082,
    0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
    0x0000_0000_0000_808b, 0x0000_0000_8000_0001,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
    0x0000_0000_0000_008a, 0x0000_0000_0000_0088,
    0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
    0x0000_0000_8000_808b, 0x8000_0000_0000_008b,
    0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
    0x8000_0000_0000_8002, 0x8000_0000_0000_0080,
    0x0000_0000_0000_800a, 0x8000_0000_8000_000a,
    0x8000_0000_8000_8081, 0x8000_0000_0000_8080,
    0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
];

fn keccak_f1600(a: &mut [u64; 25]) {
    for &rc in &RC {
        // Theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }

        // Rho + Pi (computed directly from FIPS 202 Algorithms 2 & 3)
        let mut x = 1usize;
        let mut y = 0usize;
        let mut current = a[1];
        for t in 0..24usize {
            let r = (((t + 1) * (t + 2)) / 2) % 64;
            let next_x = y;
            let next_y = (2 * x + 3 * y) % 5;
            let idx = next_x + 5 * next_y;
            let temp = a[idx];
            a[idx] = current.rotate_left(r as u32);
            current = temp;
            x = next_x;
            y = next_y;
        }

        // Chi
        for y in 0..5 {
            let base = 5 * y;
            let t = [a[base], a[base + 1], a[base + 2], a[base + 3], a[base + 4]];
            for x in 0..5 {
                a[base + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }

        // Iota
        a[0] ^= rc;
    }
}

#[derive(Clone)]
pub struct Sponge {
    state: [u64; 25],
    buf: [u8; 200],
    pos: usize,
    rate: usize,
    squeezing: bool,
}

impl Sponge {
    fn new(rate: usize) -> Self {
        Self {
            state: [0u64; 25],
            buf: [0u8; 200],
            pos: 0,
            rate,
            squeezing: false,
        }
    }

    pub fn shake128() -> Self {
        Self::new(168)
    }

    pub fn shake256() -> Self {
        Self::new(136)
    }

    pub fn sha3_256_sponge() -> Self {
        Self::new(136)
    }

    pub fn sha3_512_sponge() -> Self {
        Self::new(72)
    }

    fn absorb_block(&mut self) {
        let lanes = self.rate / 8;
        for i in 0..lanes {
            let lane = u64::from_le_bytes([
                self.buf[8 * i],
                self.buf[8 * i + 1],
                self.buf[8 * i + 2],
                self.buf[8 * i + 3],
                self.buf[8 * i + 4],
                self.buf[8 * i + 5],
                self.buf[8 * i + 6],
                self.buf[8 * i + 7],
            ]);
            self.state[i] ^= lane;
        }
        keccak_f1600(&mut self.state);
        self.buf[..self.rate].fill(0);
        self.pos = 0;
    }

    fn extract_block(&mut self) {
        let lanes = self.rate / 8;
        for i in 0..lanes {
            self.buf[8 * i..8 * i + 8].copy_from_slice(&self.state[i].to_le_bytes());
        }
    }

    pub fn absorb(&mut self, mut input: &[u8]) {
        debug_assert!(!self.squeezing);
        while !input.is_empty() {
            let take = (self.rate - self.pos).min(input.len());
            self.buf[self.pos..self.pos + take].copy_from_slice(&input[..take]);
            self.pos += take;
            input = &input[take..];
            if self.pos == self.rate {
                self.absorb_block();
            }
        }
    }

    pub fn finalize_xof(&mut self, domain_sep: u8) {
        if self.squeezing {
            return;
        }
        self.buf[self.pos..self.rate].fill(0);
        self.buf[self.pos] ^= domain_sep;
        self.buf[self.rate - 1] ^= 0x80;
        self.absorb_block();
        self.extract_block();
        self.pos = 0;
        self.squeezing = true;
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.squeezing {
            self.finalize_xof(0x1f);
        }
        let mut written = 0;
        while written < out.len() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.state);
                self.extract_block();
                self.pos = 0;
            }
            let take = (self.rate - self.pos).min(out.len() - written);
            out[written..written + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            written += take;
        }
    }
}

pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut s = Sponge::sha3_256_sponge();
    s.absorb(data);
    s.finalize_xof(0x06);
    let mut out = [0u8; 32];
    s.squeeze(&mut out);
    out
}

pub fn sha3_512(data: &[u8]) -> [u8; 64] {
    let mut s = Sponge::sha3_512_sponge();
    s.absorb(data);
    s.finalize_xof(0x06);
    let mut out = [0u8; 64];
    s.squeeze(&mut out);
    out
}

pub fn shake256_fill(inputs: &[&[u8]], out: &mut [u8]) {
    let mut s = Sponge::shake256();
    for inp in inputs {
        s.absorb(inp);
    }
    s.finalize_xof(0x1f);
    s.squeeze(out);
}
