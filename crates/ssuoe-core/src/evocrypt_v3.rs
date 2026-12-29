//! EvoCrypt v3.0 `#![no_std]` `#![forbid(unsafe_code)]` Native Cryptographic & Self-Healing Primitives
//! Integrated into `ssuoe-core`:
//!   1. Streaming `KeccakXof` (SHAKE-128 & SHAKE-256, unbounded block squeezing, zero heap allocation)
//!   2. Constant-time `Z_3329` Barrett (`20158`) & 8-lane SIMD-vectorizable Montgomery (`-3327`) NTT
//!   3. Systematic Dual-Parity `GF(3329)` Lattice Syndrome Self-Healer (`p0`, `p1`)
//!   4. eBPF/XDP `SipHash-2-4` 24-byte Wire Header Authenticator
//!   5. Bijective 8-bit S-Box Differential Uniformity (`DDT`) Verifier

pub const Q: u16 = 3329;
pub const N: usize = 256;
pub const K_RANK: usize = 4;
pub const INV_128: u16 = 3303;
pub const Q_I16: i16 = 3329;
pub const QINV_I16: i16 = -3327; // 3329^-1 mod 2^16 = 62209 = -3327i16

pub const ZETAS: [u16; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746,
    296, 2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
    289, 331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915,
    2319, 1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
    17, 2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641,
    1584, 2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594,
    2804, 1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
];

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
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

/// Streaming FIPS 202 Keccak-f[1600] XOF (SHAKE-128 & SHAKE-256) with unbounded block squeezing.
pub struct KeccakXof {
    st: [u64; 25],
    buf: [u8; 168],
    rate: usize,
    pos: usize,
    squeezing: bool,
}

impl KeccakXof {
    pub const fn new_shake128() -> Self {
        Self {
            st: [0u64; 25],
            buf: [0u8; 168],
            rate: 168,
            pos: 0,
            squeezing: false,
        }
    }

    pub const fn new_shake256() -> Self {
        Self {
            st: [0u64; 25],
            buf: [0u8; 168],
            rate: 136,
            pos: 0,
            squeezing: false,
        }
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
        self.buf[self.pos] ^= 0x1F;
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

#[inline(always)]
pub const fn ct_select_u16(cond: u16, a: u16, b: u16) -> u16 {
    let mask = (cond & 1).wrapping_neg();
    (a & mask) | (b & !mask)
}

#[inline(always)]
pub const fn ct_ge_u16(a: u16, b: u16) -> u16 {
    let diff = (a as u32).wrapping_sub(b as u32);
    ((diff >> 31) ^ 1) as u16
}

/// Exact constant-time Barrett reduction over Z_3329 using floor(2^26 / 3329) = 20158.
#[inline(always)]
pub const fn barrett_reduce(x: u32) -> u16 {
    let q_est = ((x as u64 * 20158) >> 26) as u32;
    let r = x.wrapping_sub(q_est.wrapping_mul(Q as u32)) as u16;
    ct_select_u16(ct_ge_u16(r, Q), r.wrapping_sub(Q), r)
}

#[inline(always)]
pub const fn mod_add(a: u16, b: u16) -> u16 {
    let s = a.wrapping_add(b);
    ct_select_u16(ct_ge_u16(s, Q), s.wrapping_sub(Q), s)
}

#[inline(always)]
pub const fn mod_sub(a: u16, b: u16) -> u16 {
    let d = a.wrapping_add(Q).wrapping_sub(b);
    ct_select_u16(ct_ge_u16(d, Q), d.wrapping_sub(Q), d)
}

#[inline(always)]
pub const fn mod_mul(a: u16, b: u16) -> u16 {
    barrett_reduce((a as u32) * (b as u32))
}

pub const fn mod_pow(mut base: u16, mut exp: u16) -> u16 {
    let mut result: u16 = 1;
    let mut i = 0;
    while i < 12 {
        let bit = exp & 1;
        result = ct_select_u16(bit, mod_mul(result, base), result);
        base = mod_mul(base, base);
        exp >>= 1;
        i += 1;
    }
    result
}

#[inline(always)]
pub const fn mod_inv(a: u16) -> u16 {
    mod_pow(a, Q - 2)
}

/// Signed Montgomery reduction: returns `a * 2^-16 mod 3329` in `[-3328, 3328]`.
#[inline(always)]
pub const fn montgomery_reduce(a: i32) -> i16 {
    let t = (a as i16).wrapping_mul(QINV_I16);
    ((a - (t as i32) * (Q_I16 as i32)) >> 16) as i16
}

/// 8-lane SIMD-vectorizable Montgomery multiply-reduce (AVX2 / NEON friendly).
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

pub fn ntt_forward(poly: &mut [u16; N]) {
    let mut k: usize = 1;
    let mut len: usize = 128;
    while len >= 2 {
        let mut start: usize = 0;
        while start < N {
            let zeta = ZETAS[k];
            k += 1;
            let mut j = start;
            while j < start + len {
                let t = mod_mul(zeta, poly[j + len]);
                poly[j + len] = mod_sub(poly[j], t);
                poly[j] = mod_add(poly[j], t);
                j += 1;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

pub fn ntt_inverse(poly: &mut [u16; N]) {
    let mut k: usize = 127;
    let mut len: usize = 2;
    while len <= 128 {
        let mut start: usize = 0;
        while start < N {
            let zeta = ZETAS[k];
            k = k.wrapping_sub(1);
            let mut j = start;
            while j < start + len {
                let t = poly[j];
                poly[j] = mod_add(t, poly[j + len]);
                poly[j + len] = mod_mul(zeta, mod_sub(poly[j + len], t));
                j += 1;
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for coeff in poly.iter_mut() {
        *coeff = mod_mul(*coeff, INV_128);
    }
}

/// Computes systematic dual parities `(p0, p1)` over `GF(3329)`:
/// `p0[c] = sum_i s[i][c] mod 3329`, `p1[c] = sum_i (i + 2) * s[i][c] mod 3329`.
pub fn compute_dual_parities(s_vec: &[[u16; N]; K_RANK]) -> ([u16; N], [u16; N]) {
    let mut p0 = [0u16; N];
    let mut p1 = [0u16; N];
    for (r, poly) in s_vec.iter().enumerate() {
        let weight = (r + 2) as u16;
        for c in 0..N {
            p0[c] = mod_add(p0[c], poly[c]);
            p1[c] = mod_add(p1[c], mod_mul(weight, poly[c]));
        }
    }
    (p0, p1)
}

/// Verifies and heals single-shard data or single-parity-shard faults per column `0..N` in `GF(3329)`.
/// Returns `(healed_coefficients, unrecoverable_columns)`.
pub fn verify_and_heal_dual_syndrome(
    s_vec: &mut [[u16; N]; K_RANK],
    parity_p0: &mut [u16; N],
    parity_p1: &mut [u16; N],
) -> (u32, u32) {
    let mut healed: u32 = 0;
    let mut unrecoverable: u32 = 0;

    for c in 0..N {
        let mut calc_p0: u16 = 0;
        let mut calc_p1: u16 = 0;
        for (r, poly) in s_vec.iter().enumerate() {
            calc_p0 = mod_add(calc_p0, poly[c]);
            calc_p1 = mod_add(calc_p1, mod_mul((r + 2) as u16, poly[c]));
        }
        let s0 = mod_sub(calc_p0, parity_p0[c]);
        let s1 = mod_sub(calc_p1, parity_p1[c]);

        if s0 == 0 && s1 == 0 {
            continue;
        }
        if s0 != 0 && s1 == 0 {
            parity_p0[c] = calc_p0;
            healed += 1;
        } else if s0 == 0 && s1 != 0 {
            parity_p1[c] = calc_p1;
            healed += 1;
        } else {
            let ratio = mod_mul(s1, mod_inv(s0));
            if ratio >= 2 && (ratio as usize - 2) < K_RANK {
                let row = ratio as usize - 2;
                s_vec[row][c] = mod_sub(s_vec[row][c], s0);
                healed += 1;
            } else {
                unrecoverable += 1;
            }
        }
    }
    (healed, unrecoverable)
}

#[inline(always)]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13) ^ *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16) ^ *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21) ^ *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17) ^ *v2;
    *v2 = v2.rotate_left(32);
}

pub fn siphash24_16bytes(k0: u64, k1: u64, m0: u64, m1: u64) -> u64 {
    let mut v0 = 0x736f_6d65_7073_6575 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6d ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573 ^ k1;

    v3 ^= m0;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= m0;

    v3 ^= m1;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= m1;

    let b: u64 = 16u64 << 56;
    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xff;
    for _ in 0..4 {
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

pub fn build_xdp_header(epoch_id: u64, nonce_salt: u32, flags: u32, k0: u64, k1: u64) -> [u8; 24] {
    let m1 = ((nonce_salt as u64) << 32) | (flags as u64);
    let mac = siphash24_16bytes(k0, k1, epoch_id, m1);
    let mut out = [0u8; 24];
    out[0..8].copy_from_slice(&epoch_id.to_be_bytes());
    out[8..16].copy_from_slice(&mac.to_be_bytes());
    out[16..20].copy_from_slice(&nonce_salt.to_be_bytes());
    out[20..24].copy_from_slice(&flags.to_be_bytes());
    out
}

pub fn verify_xdp_header(hdr: &[u8; 24], min_epoch: u64, k0: u64, k1: u64) -> bool {
    let mut ep_b = [0u8; 8];
    let mut mac_b = [0u8; 8];
    let mut ns_b = [0u8; 4];
    let mut fl_b = [0u8; 4];
    ep_b.copy_from_slice(&hdr[0..8]);
    mac_b.copy_from_slice(&hdr[8..16]);
    ns_b.copy_from_slice(&hdr[16..20]);
    fl_b.copy_from_slice(&hdr[20..24]);

    let epoch_id = u64::from_be_bytes(ep_b);
    if epoch_id == 0 || epoch_id < min_epoch {
        return false;
    }
    let got_mac = u64::from_be_bytes(mac_b);
    let m1 = ((u32::from_be_bytes(ns_b) as u64) << 32) | (u32::from_be_bytes(fl_b) as u64);
    let exp_mac = siphash24_16bytes(k0, k1, epoch_id, m1);
    (got_mac ^ exp_mac) == 0
}

/// Verifies that an 8-bit S-Box is a true bijection over `0..=255` and returns its
/// Difference Distribution Table (DDT) differential uniformity `max_{dx != 0, dy} DDT[dx][dy]`.
pub fn evaluate_bijective_sbox_ddt(sbox: &[u8; 256]) -> Option<u16> {
    let mut seen = [false; 256];
    for &v in sbox.iter() {
        if seen[v as usize] {
            return None;
        }
        seen[v as usize] = true;
    }
    let mut max_ddt: u16 = 0;
    for dx in 1usize..256 {
        let mut counts = [0u16; 256];
        for x in 0usize..256 {
            let dy = (sbox[x] ^ sbox[x ^ dx]) as usize;
            counts[dy] += 1;
            if counts[dy] > max_ddt {
                max_ddt = counts[dy];
            }
        }
    }
    Some(max_ddt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evocrypt_v3_streaming_shake_ntt_simd_syndrome_and_xdp() {
        // 1. Streaming SHAKE-256 FIPS 202 empty vector KAT
        let mut xof = KeccakXof::new_shake256();
        xof.absorb(b"");
        let mut digest = [0u8; 32];
        xof.squeeze_bytes(&mut digest);
        assert_eq!(digest[0], 0x46);
        assert_eq!(digest[1], 0xb9);
        assert_eq!(digest[31], 0x2f);

        // 2. Z_3329 NTT roundtrip + 8-lane Montgomery reduction identity
        let mut poly = [0u16; N];
        let mut orig = [0u16; N];
        for i in 0..N {
            let v = ((i as u16 * 131) + 19) % Q;
            poly[i] = v;
            orig[i] = v;
        }
        ntt_forward(&mut poly);
        ntt_inverse(&mut poly);
        assert_eq!(poly, orig);

        let r_mod_q = (65536 % 3329) as i16;
        let lanes = [1i16, 17, 42, 512, 1024, 1664, 2048, 3328];
        let reduced = fqmul_8x(lanes, [r_mod_q; 8]);
        for i in 0..8 {
            let norm = ((reduced[i] as i32) % 3329 + 3329) % 3329;
            assert_eq!(norm, lanes[i] as i32);
        }

        // 3. Dual-parity GF(3329) data + parity syndrome healing across distinct columns
        let mut s_vec = [[0u16; N]; K_RANK];
        for (r, row) in s_vec.iter_mut().enumerate() {
            for (c, slot) in row.iter_mut().enumerate() {
                *slot = (r as u16 * 37 + c as u16 * 13 + 5) % Q;
            }
        }
        let s_expected = s_vec;
        let (mut p0, mut p1) = compute_dual_parities(&s_vec);
        let p0_expected = p0;
        let p1_expected = p1;

        // Corrupt data shard 2 col 11 AND parity p1 col 77 simultaneously
        s_vec[2][11] = mod_add(s_vec[2][11], 777);
        p1[77] = mod_add(p1[77], 1234);

        let (healed, unrec) = verify_and_heal_dual_syndrome(&mut s_vec, &mut p0, &mut p1);
        assert_eq!(healed, 2);
        assert_eq!(unrec, 0);
        assert_eq!(s_vec, s_expected);
        assert_eq!(p0, p0_expected);
        assert_eq!(p1, p1_expected);

        // 4. eBPF/XDP SipHash-2-4 wire header roundtrip & tamper rejection
        let mut hdr = build_xdp_header(42, 0xdead_beef, 1, 0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210);
        assert!(verify_xdp_header(&hdr, 42, 0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210));
        assert!(!verify_xdp_header(&hdr, 43, 0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210));
        hdr[10] ^= 0x80;
        assert!(!verify_xdp_header(&hdr, 42, 0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210));

        // 5. Bijective S-Box DDT evaluation
        let mut id_sbox = [0u8; 256];
        for (idx, slot) in id_sbox.iter_mut().enumerate() {
            *slot = idx as u8;
        }
        assert_eq!(evaluate_bijective_sbox_ddt(&id_sbox), Some(256));
    }
}
