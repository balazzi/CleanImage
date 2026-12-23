//! NIST FIPS 204 ML-DSA-87 (Category 5 Lattice Signature Scheme) — Zero-Dependency `#![no_std]`.
//! Parameters: q=8380417, n=256, k=8, l=7, d=13, tau=60, eta=2, gamma1=2^19, gamma2=(q-1)/32, beta=120, omega=75.
//! Encoded Sizes: Public Key = 2,592 bytes | Secret Key = 4,896 bytes | Signature = 4,627 bytes.
#![allow(clippy::needless_range_loop)]

use alloc::vec;
use alloc::vec::Vec;

use crate::ct::{ct_eq, pack_bits, unpack_bits};
use crate::keccak::{shake256_fill, Sponge};

pub const N: usize = 256;
pub const Q: i32 = 8_380_417;
pub const D: usize = 13;
pub const K: usize = 8;
pub const L: usize = 7;
pub const TAU: usize = 60;
pub const ETA: i32 = 2;
pub const GAMMA1: i32 = 1 << 19; // 524,288
pub const GAMMA2: i32 = (Q - 1) / 32; // 261,888
pub const BETA: i32 = 120; // tau * eta = 60 * 2
pub const OMEGA: usize = 75;
pub const C_TILDE_BYTES: usize = 64; // lambda / 4 = 256 / 4

pub const PK_BYTES: usize = 32 + K * 320; // 2,592
pub const SK_BYTES: usize = 32 + 32 + 64 + L * 96 + K * 96 + K * 416; // 4,896
pub const SIG_BYTES: usize = C_TILDE_BYTES + L * 640 + OMEGA + K; // 4,627

const ZETA_ROOT: u64 = 1753;
const INV_256_MOD_Q: i32 = 8_347_681; // 256^-1 mod 8380417

type Poly = [i32; N];

const fn bit_rev_8(mut x: usize) -> usize {
    let mut r = 0usize;
    let mut i = 0;
    while i < 8 {
        r = (r << 1) | (x & 1);
        x >>= 1;
        i += 1;
    }
    r
}

const fn pow_mod_q(mut base: u64, mut exp: usize) -> i32 {
    let mut res = 1u64;
    let m = Q as u64;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = (res * base) % m;
        }
        base = (base * base) % m;
        exp >>= 1;
    }
    res as i32
}

const fn compute_zetas() -> [i32; 256] {
    let mut table = [0i32; 256];
    let mut i = 0;
    while i < 256 {
        table[i] = pow_mod_q(ZETA_ROOT, bit_rev_8(i));
        i += 1;
    }
    table
}

const ZETAS: [i32; 256] = compute_zetas();

#[inline]
fn add_mod(a: i32, b: i32) -> i32 {
    let s = a + b;
    if s >= Q { s - Q } else { s }
}

#[inline]
fn sub_mod(a: i32, b: i32) -> i32 {
    let d = a - b;
    if d < 0 { d + Q } else { d }
}

#[inline]
fn mul_mod(a: i32, b: i32) -> i32 {
    ((a as i64 * b as i64).rem_euclid(Q as i64)) as i32
}

#[inline]
fn reduce_pos(a: i32) -> i32 {
    a.rem_euclid(Q)
}

#[inline]
fn center_mod(a: i32) -> i32 {
    let r = reduce_pos(a);
    if r > (Q - 1) / 2 { r - Q } else { r }
}

fn poly_ntt(a: &Poly) -> Poly {
    let mut w = [0i32; N];
    for i in 0..N {
        w[i] = reduce_pos(a[i]);
    }
    let mut m = 0usize;
    let mut len = 128usize;
    while len >= 1 {
        let mut start = 0usize;
        while start < N {
            m += 1;
            let z = ZETAS[m];
            for j in start..start + len {
                let t = mul_mod(z, w[j + len]);
                w[j + len] = sub_mod(w[j], t);
                w[j] = add_mod(w[j], t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    w
}

fn poly_inv_ntt(a: &Poly) -> Poly {
    let mut w = *a;
    let mut m = 256usize;
    let mut len = 1usize;
    while len < N {
        let mut start = 0usize;
        while start < N {
            m -= 1;
            let z_inv = sub_mod(0, ZETAS[m]);
            for j in start..start + len {
                let t = w[j];
                w[j] = add_mod(t, w[j + len]);
                w[j + len] = mul_mod(z_inv, sub_mod(t, w[j + len]));
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for coeff in &mut w {
        *coeff = mul_mod(*coeff, INV_256_MOD_Q);
    }
    w
}

fn poly_pointwise_mul(a: &Poly, b: &Poly) -> Poly {
    let mut c = [0i32; N];
    for i in 0..N {
        c[i] = mul_mod(a[i], b[i]);
    }
    c
}

fn poly_add_pos(a: &Poly, b: &Poly) -> Poly {
    let mut c = [0i32; N];
    for i in 0..N {
        c[i] = reduce_pos(a[i] + b[i]);
    }
    c
}

fn poly_sub_pos(a: &Poly, b: &Poly) -> Poly {
    let mut c = [0i32; N];
    for i in 0..N {
        c[i] = reduce_pos(a[i] - b[i]);
    }
    c
}

fn poly_inf_norm(a: &Poly) -> i32 {
    let mut max_v = 0i32;
    for &c in a {
        let v = center_mod(c).abs();
        if v > max_v {
            max_v = v;
        }
    }
    max_v
}

#[inline]
fn power2round(r: i32) -> (i32, i32) {
    let rp = reduce_pos(r);
    let mut r0 = rp & ((1 << D) - 1);
    if r0 > (1 << (D - 1)) {
        r0 -= 1 << D;
    }
    let r1 = (rp - r0) >> D;
    (r1, r0)
}

#[inline]
fn decompose(r: i32) -> (i32, i32) {
    let rp = reduce_pos(r);
    let two_g2 = 2 * GAMMA2;
    let mut r0 = rp % two_g2;
    if r0 > GAMMA2 {
        r0 -= two_g2;
    }
    if rp - r0 == Q - 1 {
        (0, r0 - 1)
    } else {
        ((rp - r0) / two_g2, r0)
    }
}

#[inline]
fn high_bits(r: i32) -> i32 {
    decompose(r).0
}

#[inline]
fn low_bits(r: i32) -> i32 {
    decompose(r).1
}

#[inline]
fn make_hint(z: i32, r: i32) -> u8 {
    let r1 = high_bits(r);
    let v1 = high_bits(reduce_pos(r + z));
    u8::from(r1 != v1)
}

#[inline]
fn use_hint(h: u8, r: i32) -> i32 {
    let m = (Q - 1) / (2 * GAMMA2); // 16
    let (r1, r0) = decompose(r);
    if h == 1 {
        if r0 > 0 {
            (r1 + 1) % m
        } else {
            (r1 + m - 1) % m
        }
    } else {
        r1
    }
}

fn expand_a(rho: &[u8; 32]) -> Vec<Poly> {
    let mut mat = vec![[0i32; N]; K * L];
    for r in 0..K {
        for s in 0..L {
            let mut xof = Sponge::shake128();
            xof.absorb(rho);
            xof.absorb(&[s as u8, r as u8]);
            xof.finalize_xof(0x1f);
            let mut poly = [0i32; N];
            let mut j = 0usize;
            let mut buf = [0u8; 3];
            while j < N {
                xof.squeeze(&mut buf);
                let val = (buf[0] as i32)
                    | ((buf[1] as i32) << 8)
                    | (((buf[2] & 0x7f) as i32) << 16);
                if val < Q {
                    poly[j] = val;
                    j += 1;
                }
            }
            mat[r * L + s] = poly;
        }
    }
    mat
}

fn rej_bounded_poly(rho_prime: &[u8; 64], nonce: u16) -> Poly {
    let mut xof = Sponge::shake256();
    xof.absorb(rho_prime);
    xof.absorb(&nonce.to_le_bytes());
    xof.finalize_xof(0x1f);

    let mut poly = [0i32; N];
    let mut j = 0usize;
    let mut b = [0u8; 1];
    while j < N {
        xof.squeeze(&mut b);
        let z0 = b[0] & 0x0f;
        let z1 = b[0] >> 4;
        if z0 < 15 {
            poly[j] = ETA - (z0 % 5) as i32;
            j += 1;
        }
        if z1 < 15 && j < N {
            poly[j] = ETA - (z1 % 5) as i32;
            j += 1;
        }
    }
    poly
}

fn expand_mask(rho_dp: &[u8; 64], kappa: u16) -> [Poly; L] {
    let mut y = [[0i32; N]; L];
    let mut raw = [0u8; 640];
    let mut unpacked = [0u32; N];
    for r in 0..L {
        let mut xof = Sponge::shake256();
        xof.absorb(rho_dp);
        xof.absorb(&(kappa + r as u16).to_le_bytes());
        xof.finalize_xof(0x1f);
        xof.squeeze(&mut raw);
        unpack_bits(&raw, 20, &mut unpacked);
        for i in 0..N {
            y[r][i] = GAMMA1 - unpacked[i] as i32;
        }
    }
    y
}

fn sample_in_ball(c_tilde: &[u8; C_TILDE_BYTES]) -> Poly {
    let mut xof = Sponge::shake256();
    xof.absorb(c_tilde);
    xof.finalize_xof(0x1f);

    let mut sign_bytes = [0u8; 8];
    xof.squeeze(&mut sign_bytes);
    let mut signs = u64::from_le_bytes(sign_bytes);

    let mut c = [0i32; N];
    let mut j_byte = [0u8; 1];
    for i in (N - TAU)..N {
        loop {
            xof.squeeze(&mut j_byte);
            let j = j_byte[0] as usize;
            if j <= i {
                c[i] = c[j];
                c[j] = if (signs & 1) == 1 { -1 } else { 1 };
                signs >>= 1;
                break;
            }
        }
    }
    c
}

fn encode_w1(w1: &[Poly; K]) -> [u8; K * 128] {
    let mut out = [0u8; K * 128];
    let mut vals = [0u32; N];
    for r in 0..K {
        for i in 0..N {
            vals[i] = w1[r][i] as u32;
        }
        pack_bits(&vals, 4, &mut out[r * 128..(r + 1) * 128]);
    }
    out
}

fn encode_pk(rho: &[u8; 32], t1: &[Poly; K]) -> [u8; PK_BYTES] {
    let mut pk = [0u8; PK_BYTES];
    pk[..32].copy_from_slice(rho);
    let mut vals = [0u32; N];
    for r in 0..K {
        for i in 0..N {
            vals[i] = t1[r][i] as u32;
        }
        pack_bits(&vals, 10, &mut pk[32 + r * 320..32 + (r + 1) * 320]);
    }
    pk
}

fn decode_pk(pk: &[u8; PK_BYTES]) -> ([u8; 32], [Poly; K]) {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk[..32]);
    let mut t1 = [[0i32; N]; K];
    let mut vals = [0u32; N];
    for r in 0..K {
        unpack_bits(&pk[32 + r * 320..32 + (r + 1) * 320], 10, &mut vals);
        for i in 0..N {
            t1[r][i] = vals[i] as i32;
        }
    }
    (rho, t1)
}

fn encode_sk(
    rho: &[u8; 32],
    k_seed: &[u8; 32],
    tr: &[u8; 64],
    s1: &[Poly; L],
    s2: &[Poly; K],
    t0: &[Poly; K],
) -> [u8; SK_BYTES] {
    let mut sk = [0u8; SK_BYTES];
    let mut off = 0usize;
    sk[off..off + 32].copy_from_slice(rho);
    off += 32;
    sk[off..off + 32].copy_from_slice(k_seed);
    off += 32;
    sk[off..off + 64].copy_from_slice(tr);
    off += 64;

    let mut vals = [0u32; N];
    for r in 0..L {
        for i in 0..N {
            vals[i] = (ETA - s1[r][i]) as u32;
        }
        pack_bits(&vals, 3, &mut sk[off..off + 96]);
        off += 96;
    }
    for r in 0..K {
        for i in 0..N {
            vals[i] = (ETA - s2[r][i]) as u32;
        }
        pack_bits(&vals, 3, &mut sk[off..off + 96]);
        off += 96;
    }
    for r in 0..K {
        for i in 0..N {
            vals[i] = ((1 << (D - 1)) - t0[r][i]) as u32;
        }
        pack_bits(&vals, D, &mut sk[off..off + 416]);
        off += 416;
    }
    sk
}

struct DecodedSk {
    rho: [u8; 32],
    k_seed: [u8; 32],
    tr: [u8; 64],
    s1: [Poly; L],
    s2: [Poly; K],
    t0: [Poly; K],
}

fn decode_sk(sk: &[u8; SK_BYTES]) -> DecodedSk {
    let mut off = 0usize;
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&sk[off..off + 32]);
    off += 32;
    let mut k_seed = [0u8; 32];
    k_seed.copy_from_slice(&sk[off..off + 32]);
    off += 32;
    let mut tr = [0u8; 64];
    tr.copy_from_slice(&sk[off..off + 64]);
    off += 64;

    let mut vals = [0u32; N];
    let mut s1 = [[0i32; N]; L];
    for r in 0..L {
        unpack_bits(&sk[off..off + 96], 3, &mut vals);
        off += 96;
        for i in 0..N {
            s1[r][i] = ETA - vals[i] as i32;
        }
    }
    let mut s2 = [[0i32; N]; K];
    for r in 0..K {
        unpack_bits(&sk[off..off + 96], 3, &mut vals);
        off += 96;
        for i in 0..N {
            s2[r][i] = ETA - vals[i] as i32;
        }
    }
    let mut t0 = [[0i32; N]; K];
    for r in 0..K {
        unpack_bits(&sk[off..off + 416], D, &mut vals);
        off += 416;
        for i in 0..N {
            t0[r][i] = (1 << (D - 1)) - vals[i] as i32;
        }
    }
    DecodedSk {
        rho,
        k_seed,
        tr,
        s1,
        s2,
        t0,
    }
}

fn encode_sig(c_tilde: &[u8; C_TILDE_BYTES], z: &[Poly; L], h: &[[u8; N]; K]) -> [u8; SIG_BYTES] {
    let mut sig = [0u8; SIG_BYTES];
    sig[..C_TILDE_BYTES].copy_from_slice(c_tilde);
    let mut off = C_TILDE_BYTES;
    let mut vals = [0u32; N];
    for r in 0..L {
        for i in 0..N {
            vals[i] = (GAMMA1 - z[r][i]) as u32;
        }
        pack_bits(&vals, 20, &mut sig[off..off + 640]);
        off += 640;
    }
    let hint_slice = &mut sig[off..off + OMEGA + K];
    let mut idx = 0usize;
    for r in 0..K {
        for j in 0..N {
            if h[r][j] != 0 {
                hint_slice[idx] = j as u8;
                idx += 1;
            }
        }
        hint_slice[OMEGA + r] = idx as u8;
    }
    sig
}

type DecodedSig = ([u8; C_TILDE_BYTES], [Poly; L], [[u8; N]; K]);

fn decode_sig(sig: &[u8; SIG_BYTES]) -> Option<DecodedSig> {
    let mut c_tilde = [0u8; C_TILDE_BYTES];
    c_tilde.copy_from_slice(&sig[..C_TILDE_BYTES]);
    let mut off = C_TILDE_BYTES;

    let mut z = [[0i32; N]; L];
    let mut vals = [0u32; N];
    for r in 0..L {
        unpack_bits(&sig[off..off + 640], 20, &mut vals);
        off += 640;
        for i in 0..N {
            z[r][i] = GAMMA1 - vals[i] as i32;
        }
    }

    let hint_slice = &sig[off..off + OMEGA + K];
    let mut h = [[0u8; N]; K];
    let mut idx = 0usize;
    for r in 0..K {
        let limit = hint_slice[OMEGA + r] as usize;
        if limit < idx || limit > OMEGA {
            return None;
        }
        let first = idx;
        while idx < limit {
            if idx > first && hint_slice[idx] <= hint_slice[idx - 1] {
                return None;
            }
            h[r][hint_slice[idx] as usize] = 1;
            idx += 1;
        }
    }
    for j in idx..OMEGA {
        if hint_slice[j] != 0 {
            return None;
        }
    }
    Some((c_tilde, z, h))
}

#[derive(Clone)]
pub struct MlDsa87Keypair {
    pub public_key: [u8; PK_BYTES],
    pub secret_key: [u8; SK_BYTES],
}

/// FIPS 204 Algorithm 6 (`ML-DSA.KeyGen_internal`) from a 32-byte seed `xi`.
pub fn keygen_from_seed(xi: &[u8; 32]) -> MlDsa87Keypair {
    let mut expanded = [0u8; 128];
    shake256_fill(&[xi, &[K as u8, L as u8]], &mut expanded);

    let mut rho = [0u8; 32];
    let mut rho_prime = [0u8; 64];
    let mut k_seed = [0u8; 32];
    rho.copy_from_slice(&expanded[0..32]);
    rho_prime.copy_from_slice(&expanded[32..96]);
    k_seed.copy_from_slice(&expanded[96..128]);

    let a_hat = expand_a(&rho);
    let mut s1 = [[0i32; N]; L];
    let mut s1_hat = [[0i32; N]; L];
    for r in 0..L {
        s1[r] = rej_bounded_poly(&rho_prime, r as u16);
        s1_hat[r] = poly_ntt(&s1[r]);
    }
    let mut s2 = [[0i32; N]; K];
    for r in 0..K {
        s2[r] = rej_bounded_poly(&rho_prime, (L + r) as u16);
    }

    let mut t1 = [[0i32; N]; K];
    let mut t0 = [[0i32; N]; K];
    for r in 0..K {
        let mut acc = [0i32; N];
        for s in 0..L {
            let prod = poly_pointwise_mul(&a_hat[r * L + s], &s1_hat[s]);
            acc = poly_add_pos(&acc, &prod);
        }
        let t_r = poly_add_pos(&poly_inv_ntt(&acc), &s2[r]);
        for i in 0..N {
            let (hi, lo) = power2round(t_r[i]);
            t1[r][i] = hi;
            t0[r][i] = lo;
        }
    }

    let public_key = encode_pk(&rho, &t1);
    let mut tr = [0u8; 64];
    shake256_fill(&[&public_key], &mut tr);
    let secret_key = encode_sk(&rho, &k_seed, &tr, &s1, &s2, &t0);

    MlDsa87Keypair {
        public_key,
        secret_key,
    }
}

/// FIPS 204 Algorithm 2 + Algorithm 7 (Pure ML-DSA-87 Sign; `rnd = [0; 32]` for deterministic mode).
pub fn sign(
    sk: &[u8; SK_BYTES],
    message: &[u8],
    ctx: &[u8],
    rnd: &[u8; 32],
) -> Result<[u8; SIG_BYTES], &'static str> {
    if ctx.len() > 255 {
        return Err("MLDSA87_CTX_TOO_LONG");
    }
    let dsk = decode_sk(sk);
    let a_hat = expand_a(&dsk.rho);

    let mut s1_hat = [[0i32; N]; L];
    for r in 0..L {
        s1_hat[r] = poly_ntt(&dsk.s1[r]);
    }
    let mut s2_hat = [[0i32; N]; K];
    let mut t0_hat = [[0i32; N]; K];
    for r in 0..K {
        s2_hat[r] = poly_ntt(&dsk.s2[r]);
        t0_hat[r] = poly_ntt(&dsk.t0[r]);
    }

    let ctx_hdr = [0u8, ctx.len() as u8];
    let mut mu = [0u8; 64];
    shake256_fill(&[&dsk.tr, &ctx_hdr, ctx, message], &mut mu);

    let mut rho_dp = [0u8; 64];
    shake256_fill(&[&dsk.k_seed, rnd, &mu], &mut rho_dp);

    let mut kappa = 0u16;
    loop {
        let y = expand_mask(&rho_dp, kappa);
        kappa = kappa.wrapping_add(L as u16);

        let mut y_hat = [[0i32; N]; L];
        for r in 0..L {
            y_hat[r] = poly_ntt(&y[r]);
        }

        let mut w = [[0i32; N]; K];
        let mut w1 = [[0i32; N]; K];
        for r in 0..K {
            let mut acc = [0i32; N];
            for s in 0..L {
                let prod = poly_pointwise_mul(&a_hat[r * L + s], &y_hat[s]);
                acc = poly_add_pos(&acc, &prod);
            }
            w[r] = poly_inv_ntt(&acc);
            for i in 0..N {
                w1[r][i] = high_bits(w[r][i]);
            }
        }

        let w1_packed = encode_w1(&w1);
        let mut c_tilde = [0u8; C_TILDE_BYTES];
        shake256_fill(&[&mu, &w1_packed], &mut c_tilde);

        let c = sample_in_ball(&c_tilde);
        let c_hat = poly_ntt(&c);

        // Compute z = y + c*s1 and check ||z||_inf < gamma1 - beta
        let mut z = [[0i32; N]; L];
        let mut z_ok = true;
        for r in 0..L {
            let cs1_r = poly_inv_ntt(&poly_pointwise_mul(&c_hat, &s1_hat[r]));
            for i in 0..N {
                z[r][i] = y[r][i] + center_mod(cs1_r[i]);
            }
            if poly_inf_norm(&z[r]) >= GAMMA1 - BETA {
                z_ok = false;
                break;
            }
        }
        if !z_ok {
            continue;
        }

        // Compute w - c*s2 and check ||LowBits(w - c*s2)||_inf < gamma2 - beta
        let mut w_minus_cs2 = [[0i32; N]; K];
        let mut r0_ok = true;
        for r in 0..K {
            let cs2_r = poly_inv_ntt(&poly_pointwise_mul(&c_hat, &s2_hat[r]));
            w_minus_cs2[r] = poly_sub_pos(&w[r], &cs2_r);
            for i in 0..N {
                if low_bits(w_minus_cs2[r][i]).abs() >= GAMMA2 - BETA {
                    r0_ok = false;
                    break;
                }
            }
            if !r0_ok {
                break;
            }
        }
        if !r0_ok {
            continue;
        }

        // Compute c*t0, check ||c*t0||_inf < gamma2, and construct hint vector h
        let mut h = [[0u8; N]; K];
        let mut hint_ones = 0usize;
        let mut ct0_ok = true;
        for r in 0..K {
            let ct0_r = poly_inv_ntt(&poly_pointwise_mul(&c_hat, &t0_hat[r]));
            if poly_inf_norm(&ct0_r) >= GAMMA2 {
                ct0_ok = false;
                break;
            }
            for i in 0..N {
                let ct0_c = center_mod(ct0_r[i]);
                let arg_r = reduce_pos(w_minus_cs2[r][i] + ct0_c);
                let hb = make_hint(-ct0_c, arg_r);
                h[r][i] = hb;
                hint_ones += hb as usize;
            }
        }
        if !ct0_ok || hint_ones > OMEGA {
            continue;
        }

        return Ok(encode_sig(&c_tilde, &z, &h));
    }
}

/// FIPS 204 Algorithm 3 + Algorithm 8 (Pure ML-DSA-87 Verify).
pub fn verify(pk: &[u8; PK_BYTES], message: &[u8], ctx: &[u8], sig: &[u8; SIG_BYTES]) -> bool {
    if ctx.len() > 255 {
        return false;
    }
    let Some((c_tilde, z, h)) = decode_sig(sig) else {
        return false;
    };
    for r in 0..L {
        if poly_inf_norm(&z[r]) >= GAMMA1 - BETA {
            return false;
        }
    }

    let (rho, t1) = decode_pk(pk);
    let a_hat = expand_a(&rho);

    let mut tr = [0u8; 64];
    shake256_fill(&[pk], &mut tr);

    let ctx_hdr = [0u8, ctx.len() as u8];
    let mut mu = [0u8; 64];
    shake256_fill(&[&tr, &ctx_hdr, ctx, message], &mut mu);

    let c = sample_in_ball(&c_tilde);
    let c_hat = poly_ntt(&c);

    let mut z_hat = [[0i32; N]; L];
    for r in 0..L {
        z_hat[r] = poly_ntt(&z[r]);
    }

    let mut w1_prime = [[0i32; N]; K];
    for r in 0..K {
        let mut az = [0i32; N];
        for s in 0..L {
            let prod = poly_pointwise_mul(&a_hat[r * L + s], &z_hat[s]);
            az = poly_add_pos(&az, &prod);
        }
        let mut t1_shifted = [0i32; N];
        for i in 0..N {
            t1_shifted[i] = t1[r][i] << D;
        }
        let ct1 = poly_pointwise_mul(&c_hat, &poly_ntt(&t1_shifted));
        let w_approx = poly_inv_ntt(&poly_sub_pos(&az, &ct1));
        for i in 0..N {
            w1_prime[r][i] = use_hint(h[r][i], w_approx[i]);
        }
    }

    let w1_packed = encode_w1(&w1_prime);
    let mut c_tilde_check = [0u8; C_TILDE_BYTES];
    shake256_fill(&[&mu, &w1_packed], &mut c_tilde_check);

    ct_eq(&c_tilde, &c_tilde_check)
}
