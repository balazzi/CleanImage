//! Zero-Dependency `#![no_std]` NIST FIPS 203 Final ML-KEM-768 & FIPS 202 Keccak-f[1600]
//! Fixed stack arrays only; zero heap allocations; constant-time compression & FO selection.

use crate::keccak_xof::KeccakXof;
use crate::kernel::{
    ct_select_u16, mod_add, mod_mul, mod_sub, ntt_forward, ntt_inverse, N, Q, ZETAS,
};

pub const K768: usize = 3;
pub const DU768: usize = 10;
pub const DV768: usize = 4;
pub const EK768_BYTES: usize = 384 * K768 + 32; // 1184
pub const DK_PKE768_BYTES: usize = 384 * K768; // 1152
pub const DK768_BYTES: usize = DK_PKE768_BYTES + EK768_BYTES + 32 + 32; // 2400
pub const CT768_BYTES: usize = 32 * DU768 * K768 + 32 * DV768; // 1088

// ==================== FIPS 202 KECCAK-f[1600] SPONGE ====================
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

fn keccak_sponge(rate: usize, ds: u8, inputs: &[&[u8]], out: &mut [u8]) {
    let mut st = [0u64; 25];
    let mut block = [0u8; 168];
    let mut pos = 0usize;

    for &inp in inputs {
        for &byte in inp {
            block[pos] = byte;
            pos += 1;
            if pos == rate {
                for i in 0..(rate / 8) {
                    let mut le = [0u8; 8];
                    le.copy_from_slice(&block[i * 8..i * 8 + 8]);
                    st[i] ^= u64::from_le_bytes(le);
                }
                keccak_f1600(&mut st);
                pos = 0;
            }
        }
    }

    for i in pos..rate {
        block[i] = 0;
    }
    block[pos] ^= ds;
    block[rate - 1] ^= 0x80;
    for i in 0..(rate / 8) {
        let mut le = [0u8; 8];
        le.copy_from_slice(&block[i * 8..i * 8 + 8]);
        st[i] ^= u64::from_le_bytes(le);
    }
    keccak_f1600(&mut st);

    let mut out_pos = 0usize;
    while out_pos < out.len() {
        let take = core::cmp::min(rate, out.len() - out_pos);
        for i in 0..take {
            let lane = st[i / 8].to_le_bytes();
            out[out_pos + i] = lane[i % 8];
        }
        out_pos += take;
        if out_pos < out.len() {
            keccak_f1600(&mut st);
        }
    }
}

pub fn sha3_256(inputs: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    keccak_sponge(136, 0x06, inputs, &mut out);
    out
}

pub fn sha3_512(inputs: &[&[u8]]) -> [u8; 64] {
    let mut out = [0u8; 64];
    keccak_sponge(72, 0x06, inputs, &mut out);
    out
}

pub fn shake128(inputs: &[&[u8]], out: &mut [u8]) {
    keccak_sponge(168, 0x1F, inputs, out);
}

pub fn shake256(inputs: &[&[u8]], out: &mut [u8]) {
    keccak_sponge(136, 0x1F, inputs, out);
}

// ==================== FIPS 203 POLYNOMIAL & CODEC PRIMITIVES ====================
#[inline(always)]
fn compress_d(x: u16, d: u32) -> u16 {
    // Exact constant-time division by 3329 via M = ceil(2^35 / 3329) = 10321340
    let num = ((x as u64) << d) + 1664;
    let quot = ((num * 10_321_340u64) >> 35) as u16;
    quot & ((1u16 << d) - 1)
}

#[inline(always)]
fn decompress_d(y: u16, d: u32) -> u16 {
    ((((y as u32) * (Q as u32)) + (1u32 << (d - 1))) >> d) as u16
}

fn byte_encode(coeffs: &[u16; N], d: usize, out: &mut [u8]) {
    for b in out.iter_mut() {
        *b = 0;
    }
    let mut bit_idx = 0usize;
    for &c in coeffs.iter() {
        let mut val = c;
        for _ in 0..d {
            out[bit_idx >> 3] |= ((val & 1) as u8) << (bit_idx & 7);
            val >>= 1;
            bit_idx += 1;
        }
    }
}

fn byte_decode(data: &[u8], d: usize) -> [u16; N] {
    let mut out = [0u16; N];
    let mut bit_idx = 0usize;
    for i in 0..N {
        let mut val: u16 = 0;
        for j in 0..d {
            let bit = ((data[bit_idx >> 3] >> (bit_idx & 7)) & 1) as u16;
            val |= bit << j;
            bit_idx += 1;
        }
        out[i] = if d == 12 {
            ct_select_u16((val >= Q) as u16, val.wrapping_sub(Q), val)
        } else {
            val
        };
    }
    out
}

fn ntt_poly_mul(f: &[u16; N], g: &[u16; N]) -> [u16; N] {
    let mut h = [0u16; N];
    for i in 0..128 {
        let z = ZETAS[64 + (i >> 1)];
        let gamma = if (i & 1) == 0 { z } else { mod_sub(0, z) };
        let (a0, a1) = (f[2 * i], f[2 * i + 1]);
        let (b0, b1) = (g[2 * i], g[2 * i + 1]);
        h[2 * i] = mod_add(mod_mul(a0, b0), mod_mul(mod_mul(a1, b1), gamma));
        h[2 * i + 1] = mod_add(mod_mul(a0, b1), mod_mul(a1, b0));
    }
    h
}

fn poly_add_arr(a: &[u16; N], b: &[u16; N]) -> [u16; N] {
    let mut out = [0u16; N];
    for i in 0..N {
        out[i] = mod_add(a[i], b[i]);
    }
    out
}

fn poly_sub_arr(a: &[u16; N], b: &[u16; N]) -> [u16; N] {
    let mut out = [0u16; N];
    for i in 0..N {
        out[i] = mod_sub(a[i], b[i]);
    }
    out
}

fn sample_ntt(rho: &[u8; 32], col_j: u8, row_i: u8) -> [u16; N] {
    let mut xof = KeccakXof::new_shake128();
    xof.absorb(rho);
    xof.absorb(&[col_j, row_i]);
    let mut poly = [0u16; N];
    let mut idx = 0usize;
    while idx < N {
        let b0 = xof.squeeze_byte() as u16;
        let b1 = xof.squeeze_byte() as u16;
        let b2 = xof.squeeze_byte() as u16;
        let d1 = b0 | ((b1 & 0x0F) << 8);
        let d2 = (b1 >> 4) | (b2 << 4);
        if d1 < Q { poly[idx] = d1; idx += 1; }
        if d2 < Q && idx < N { poly[idx] = d2; idx += 1; }
    }
    poly
}

fn sample_cbd_eta2(seed: &[u8; 32], nonce: u8) -> [u16; N] {
    let mut buf = [0u8; 128];
    let n_arr = [nonce];
    shake256(&[seed, &n_arr], &mut buf);
    let mut poly = [0u16; N];
    for i in 0..N {
        let base = 4 * i;
        let b = |off: usize| -> u16 { ((buf[(base + off) >> 3] >> ((base + off) & 7)) & 1) as u16 };
        let x = b(0) + b(1);
        let y = b(2) + b(3);
        poly[i] = mod_sub(x, y);
    }
    poly
}

// ==================== FIPS 203 ML-KEM-768 K-PKE & IND-CCA2 KEM ====================
fn kpke_keygen(d: &[u8; 32]) -> ([u8; EK768_BYTES], [u8; DK_PKE768_BYTES]) {
    let k_byte = [K768 as u8];
    let g = sha3_512(&[d, &k_byte]);
    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g[..32]);
    sigma.copy_from_slice(&g[32..]);

    let mut s_hat = [[0u16; N]; K768];
    let mut e_hat = [[0u16; N]; K768];
    for i in 0..K768 {
        s_hat[i] = sample_cbd_eta2(&sigma, i as u8);
        ntt_forward(&mut s_hat[i]);
        e_hat[i] = sample_cbd_eta2(&sigma, (K768 + i) as u8);
        ntt_forward(&mut e_hat[i]);
    }

    let mut ek = [0u8; EK768_BYTES];
    let mut dk_pke = [0u8; DK_PKE768_BYTES];
    for i in 0..K768 {
        let mut acc = [0u16; N];
        for j in 0..K768 {
            let a_ij = sample_ntt(&rho, j as u8, i as u8);
            acc = poly_add_arr(&acc, &ntt_poly_mul(&a_ij, &s_hat[j]));
        }
        let t_i = poly_add_arr(&acc, &e_hat[i]);
        byte_encode(&t_i, 12, &mut ek[384 * i..384 * (i + 1)]);
        byte_encode(&s_hat[i], 12, &mut dk_pke[384 * i..384 * (i + 1)]);
    }
    ek[384 * K768..].copy_from_slice(&rho);
    (ek, dk_pke)
}

fn kpke_encrypt(ek: &[u8; EK768_BYTES], m: &[u8; 32], r: &[u8; 32]) -> [u8; CT768_BYTES] {
    let mut t_hat = [[0u16; N]; K768];
    for i in 0..K768 {
        t_hat[i] = byte_decode(&ek[384 * i..384 * (i + 1)], 12);
    }
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek[384 * K768..]);

    let mut y_hat = [[0u16; N]; K768];
    let mut e1 = [[0u16; N]; K768];
    for i in 0..K768 {
        y_hat[i] = sample_cbd_eta2(r, i as u8);
        ntt_forward(&mut y_hat[i]);
        e1[i] = sample_cbd_eta2(r, (K768 + i) as u8);
    }
    let e2 = sample_cbd_eta2(r, (2 * K768) as u8);

    let mut ct = [0u8; CT768_BYTES];
    for i in 0..K768 {
        let mut acc = [0u16; N];
        for j in 0..K768 {
            let a_ji = sample_ntt(&rho, i as u8, j as u8);
            acc = poly_add_arr(&acc, &ntt_poly_mul(&a_ji, &y_hat[j]));
        }
        ntt_inverse(&mut acc);
        let u_i = poly_add_arr(&acc, &e1[i]);
        let mut comp = [0u16; N];
        for idx in 0..N {
            comp[idx] = compress_d(u_i[idx], DU768 as u32);
        }
        byte_encode(&comp, DU768, &mut ct[32 * DU768 * i..32 * DU768 * (i + 1)]);
    }

    let m_bits = byte_decode(m, 1);
    let mut mu = [0u16; N];
    for idx in 0..N {
        mu[idx] = decompress_d(m_bits[idx], 1);
    }
    let mut v_acc = [0u16; N];
    for i in 0..K768 {
        v_acc = poly_add_arr(&v_acc, &ntt_poly_mul(&t_hat[i], &y_hat[i]));
    }
    ntt_inverse(&mut v_acc);
    let v = poly_add_arr(&poly_add_arr(&v_acc, &e2), &mu);
    let mut comp_v = [0u16; N];
    for idx in 0..N {
        comp_v[idx] = compress_d(v[idx], DV768 as u32);
    }
    byte_encode(&comp_v, DV768, &mut ct[32 * DU768 * K768..]);
    ct
}

fn kpke_decrypt(dk_pke: &[u8; DK_PKE768_BYTES], ct: &[u8; CT768_BYTES]) -> [u8; 32] {
    let mut su_hat = [0u16; N];
    for i in 0..K768 {
        let s_i = byte_decode(&dk_pke[384 * i..384 * (i + 1)], 12);
        let u_dec = byte_decode(&ct[32 * DU768 * i..32 * DU768 * (i + 1)], DU768);
        let mut u_p = [0u16; N];
        for idx in 0..N {
            u_p[idx] = decompress_d(u_dec[idx], DU768 as u32);
        }
        ntt_forward(&mut u_p);
        su_hat = poly_add_arr(&su_hat, &ntt_poly_mul(&s_i, &u_p));
    }
    ntt_inverse(&mut su_hat);

    let v_dec = byte_decode(&ct[32 * DU768 * K768..], DV768);
    let mut v_p = [0u16; N];
    for idx in 0..N {
        v_p[idx] = decompress_d(v_dec[idx], DV768 as u32);
    }
    let w = poly_sub_arr(&v_p, &su_hat);
    let mut m_bits = [0u16; N];
    for idx in 0..N {
        m_bits[idx] = compress_d(w[idx], 1);
    }
    let mut out = [0u8; 32];
    byte_encode(&m_bits, 1, &mut out);
    out
}

pub fn mlkem768_keygen_internal(d: &[u8; 32], z: &[u8; 32]) -> ([u8; EK768_BYTES], [u8; DK768_BYTES]) {
    let (ek, dk_pke) = kpke_keygen(d);
    let h_ek = sha3_256(&[&ek]);
    let mut dk = [0u8; DK768_BYTES];
    dk[..DK_PKE768_BYTES].copy_from_slice(&dk_pke);
    dk[DK_PKE768_BYTES..DK_PKE768_BYTES + EK768_BYTES].copy_from_slice(&ek);
    dk[DK_PKE768_BYTES + EK768_BYTES..DK_PKE768_BYTES + EK768_BYTES + 32].copy_from_slice(&h_ek);
    dk[DK768_BYTES - 32..].copy_from_slice(z);
    (ek, dk)
}

pub fn mlkem768_encaps_internal(ek: &[u8; EK768_BYTES], m: &[u8; 32]) -> ([u8; 32], [u8; CT768_BYTES]) {
    let h_ek = sha3_256(&[ek]);
    let g = sha3_512(&[m, &h_ek]);
    let mut k_ss = [0u8; 32];
    let mut r = [0u8; 32];
    k_ss.copy_from_slice(&g[..32]);
    r.copy_from_slice(&g[32..]);
    let ct = kpke_encrypt(ek, m, &r);
    (k_ss, ct)
}

pub fn mlkem768_decaps_internal(dk: &[u8; DK768_BYTES], ct: &[u8; CT768_BYTES]) -> [u8; 32] {
    let mut dk_pke = [0u8; DK_PKE768_BYTES];
    let mut ek = [0u8; EK768_BYTES];
    let mut h_ek = [0u8; 32];
    let mut z = [0u8; 32];
    dk_pke.copy_from_slice(&dk[..DK_PKE768_BYTES]);
    ek.copy_from_slice(&dk[DK_PKE768_BYTES..DK_PKE768_BYTES + EK768_BYTES]);
    h_ek.copy_from_slice(&dk[DK_PKE768_BYTES + EK768_BYTES..DK_PKE768_BYTES + EK768_BYTES + 32]);
    z.copy_from_slice(&dk[DK768_BYTES - 32..]);

    let m_p = kpke_decrypt(&dk_pke, ct);
    let g = sha3_512(&[&m_p, &h_ek]);
    let mut k_p = [0u8; 32];
    let mut r_p = [0u8; 32];
    k_p.copy_from_slice(&g[..32]);
    r_p.copy_from_slice(&g[32..]);

    let mut k_bar = [0u8; 32];
    shake256(&[&z, ct], &mut k_bar);
    let ct_re = kpke_encrypt(&ek, &m_p, &r_p);

    // Branchless constant-time FO ciphertext comparison
    let mut diff: u8 = 0;
    for i in 0..CT768_BYTES {
        diff |= ct[i] ^ ct_re[i];
    }
    let eq = (((diff as u32) | (diff as u32).wrapping_neg()) >> 31) ^ 1;
    let mask = (eq as u8).wrapping_neg();
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (k_p[i] & mask) | (k_bar[i] & !mask);
    }
    out
}
