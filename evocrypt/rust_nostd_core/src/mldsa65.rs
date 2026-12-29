//! Zero-Dependency `#![no_std]` NIST FIPS 204 Final (ML-DSA-65) Engine
//! Exact wire sizes: PK = 1952 bytes, SIG = 3309 bytes. Zero heap allocations.

use crate::keccak_xof::KeccakXof;
use crate::mlkem768::shake256;

pub const Q_DSA: u32 = 8_380_417; // 2^23 - 2^13 + 1
pub const N_DSA: usize = 256;
pub const D_BITS: u32 = 13;
pub const K_65: usize = 6;
pub const L_65: usize = 5;
pub const ETA_65: i32 = 4;
pub const TAU_65: usize = 49;
pub const BETA_65: i32 = 196; // TAU_65 * ETA_65
pub const GAMMA1_65: u32 = 1 << 19; // 524288
pub const GAMMA2_65: u32 = (Q_DSA - 1) / 32; // 261888
pub const OMEGA_65: usize = 55;
pub const C_TILDE_BYTES: usize = 48; // 2*lambda/8 for ML-DSA-65 (lambda = 192)
pub const INV_256_DSA: u32 = 8_347_681; // 256^-1 mod 8380417

pub const MLDSA65_PK_BYTES: usize = 32 + K_65 * 320; // 1952 bytes
pub const MLDSA65_SIG_BYTES: usize = C_TILDE_BYTES + L_65 * 640 + OMEGA_65 + K_65; // 3309 bytes

// ==================== COMPILE-TIME ARITHMETIC & NTT TWIDDLES ====================
#[inline(always)]
const fn mod_add(a: u32, b: u32) -> u32 {
    let s = a + b;
    if s >= Q_DSA { s - Q_DSA } else { s }
}

#[inline(always)]
const fn mod_sub(a: u32, b: u32) -> u32 {
    let d = a + Q_DSA - b;
    if d >= Q_DSA { d - Q_DSA } else { d }
}

#[inline(always)]
const fn mod_mul(a: u32, b: u32) -> u32 {
    (((a as u64) * (b as u64)) % (Q_DSA as u64)) as u32
}

const fn bit_rev_8(mut x: usize) -> u32 {
    let mut r = 0u32;
    let mut i = 0;
    while i < 8 {
        r = (r << 1) | ((x & 1) as u32);
        x >>= 1;
        i += 1;
    }
    r
}

const fn mod_pow_const(mut base: u32, mut exp: u32) -> u32 {
    let mut res = 1u32;
    while exp > 0 {
        if (exp & 1) == 1 {
            res = mod_mul(res, base);
        }
        base = mod_mul(base, base);
        exp >>= 1;
    }
    res
}

const fn build_zetas_dsa() -> [u32; N_DSA] {
    let mut z = [0u32; N_DSA];
    let mut i = 0;
    while i < N_DSA {
        z[i] = mod_pow_const(1753, bit_rev_8(i));
        i += 1;
    }
    z
}

const ZETAS_DSA: [u32; N_DSA] = build_zetas_dsa();

#[inline(always)]
fn center_mod(v: u32) -> i32 {
    let r = v % Q_DSA;
    if r > Q_DSA / 2 { (r as i32) - (Q_DSA as i32) } else { r as i32 }
}

#[inline(always)]
fn from_signed(v: i32) -> u32 {
    if v < 0 { (v + Q_DSA as i32) as u32 } else { (v as u32) % Q_DSA }
}

fn poly_inf_norm(p: &[u32; N_DSA]) -> i32 {
    let mut m = 0i32;
    for &c in p.iter() {
        let a = center_mod(c).abs();
        if a > m { m = a; }
    }
    m
}

pub fn ntt_dsa(a: &mut [u32; N_DSA]) {
    let mut k = 0usize;
    let mut len = 128usize;
    while len >= 1 {
        let mut start = 0usize;
        while start < N_DSA {
            k += 1;
            let zeta = ZETAS_DSA[k];
            let mut j = start;
            while j < start + len {
                let t = mod_mul(zeta, a[j + len]);
                a[j + len] = mod_sub(a[j], t);
                a[j] = mod_add(a[j], t);
                j += 1;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

pub fn inv_ntt_dsa(a: &mut [u32; N_DSA]) {
    let mut k = 256usize;
    let mut len = 1usize;
    while len < N_DSA {
        let mut start = 0usize;
        while start < N_DSA {
            k -= 1;
            let zeta = mod_sub(0, ZETAS_DSA[k]);
            let mut j = start;
            while j < start + len {
                let t = a[j];
                a[j] = mod_add(t, a[j + len]);
                a[j + len] = mod_mul(zeta, mod_sub(t, a[j + len]));
                j += 1;
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for coeff in a.iter_mut() {
        *coeff = mod_mul(*coeff, INV_256_DSA);
    }
}

fn poly_pw_mul(a: &[u32; N_DSA], b: &[u32; N_DSA]) -> [u32; N_DSA] {
    let mut out = [0u32; N_DSA];
    for i in 0..N_DSA {
        out[i] = mod_mul(a[i], b[i]);
    }
    out
}

fn poly_add(a: &[u32; N_DSA], b: &[u32; N_DSA]) -> [u32; N_DSA] {
    let mut out = [0u32; N_DSA];
    for i in 0..N_DSA {
        out[i] = mod_add(a[i], b[i]);
    }
    out
}

fn poly_sub(a: &[u32; N_DSA], b: &[u32; N_DSA]) -> [u32; N_DSA] {
    let mut out = [0u32; N_DSA];
    for i in 0..N_DSA {
        out[i] = mod_sub(a[i], b[i]);
    }
    out
}

// ==================== FIPS 204 ROUNDING & HINT PRIMITIVES ====================
fn power2round(r: u32) -> (u32, i32) {
    let r_plus = r % Q_DSA;
    let r0_rem = r_plus & ((1u32 << D_BITS) - 1);
    let half = 1u32 << (D_BITS - 1);
    let r0 = if r0_rem > half { (r0_rem as i32) - (1i32 << D_BITS) } else { r0_rem as i32 };
    let r1 = ((r_plus as i32 - r0) >> D_BITS) as u32;
    (r1, r0)
}

fn decompose(r: u32) -> (u32, i32) {
    let r_plus = r % Q_DSA;
    let alpha = 2 * GAMMA2_65;
    let rem = r_plus % alpha;
    let r0 = if rem > GAMMA2_65 { (rem as i32) - (alpha as i32) } else { rem as i32 };
    let diff = (r_plus as i32) - r0;
    if diff == (Q_DSA as i32 - 1) {
        (0, r0 - 1)
    } else {
        ((diff / (alpha as i32)) as u32, r0)
    }
}

fn make_hint_poly(z: &[u32; N_DSA], r: &[u32; N_DSA]) -> ([u8; N_DSA], usize) {
    let mut h = [0u8; N_DSA];
    let mut weight = 0usize;
    for i in 0..N_DSA {
        let r1 = decompose(r[i]).0;
        let v1 = decompose(mod_add(r[i], z[i])).0;
        if r1 != v1 {
            h[i] = 1;
            weight += 1;
        }
    }
    (h, weight)
}

fn use_hint_poly(h: &[u8; N_DSA], r: &[u32; N_DSA]) -> [u32; N_DSA] {
    let m: u32 = (Q_DSA - 1) / (2 * GAMMA2_65); // 16
    let mut out = [0u32; N_DSA];
    for i in 0..N_DSA {
        let (r1, r0) = decompose(r[i]);
        out[i] = if h[i] == 1 {
            if r0 > 0 { (r1 + 1) % m } else { (r1 + m - 1) % m }
        } else {
            r1
        };
    }
    out
}

// ==================== SAMPLING & FIPS 204 BIT PACKING ====================
fn rej_ntt_poly(rho: &[u8; 32], col_j: u8, row_i: u8) -> [u32; N_DSA] {
    let mut xof = KeccakXof::new_shake128();
    xof.absorb(rho);
    xof.absorb(&[col_j, row_i]);
    let mut poly = [0u32; N_DSA];
    let mut cnt = 0usize;
    while cnt < N_DSA {
        let b0 = xof.squeeze_byte() as u32;
        let b1 = xof.squeeze_byte() as u32;
        let b2 = (xof.squeeze_byte() & 0x7F) as u32;
        let val = b0 | (b1 << 8) | (b2 << 16);
        if val < Q_DSA { poly[cnt] = val; cnt += 1; }
    }
    poly
}

fn sample_eta4_poly(rho_prime: &[u8; 64], nonce: u16) -> [u32; N_DSA] {
    let mut buf = [0u8; 408];
    let nb = nonce.to_le_bytes();
    shake256(&[rho_prime, &nb], &mut buf);
    let mut poly = [0u32; N_DSA];
    let mut cnt = 0usize;
    for &byte in buf.iter() {
        let d0 = (byte & 0x0F) as i32;
        let d1 = (byte >> 4) as i32;
        if d0 < 9 && cnt < N_DSA {
            poly[cnt] = from_signed(ETA_65 - d0);
            cnt += 1;
        }
        if d1 < 9 && cnt < N_DSA {
            poly[cnt] = from_signed(ETA_65 - d1);
            cnt += 1;
        }
        if cnt == N_DSA { break; }
    }
    poly
}

fn expand_mask_poly(rho_pp: &[u8; 64], nonce: u16) -> [u32; N_DSA] {
    let mut buf = [0u8; 640];
    let nb = nonce.to_le_bytes();
    shake256(&[rho_pp, &nb], &mut buf);
    let mut poly = [0u32; N_DSA];
    for i in 0..128 {
        let b = &buf[5 * i..5 * i + 5];
        let v0 = (b[0] as u32) | ((b[1] as u32) << 8) | (((b[2] & 0x0F) as u32) << 16);
        let v1 = ((b[2] >> 4) as u32) | ((b[3] as u32) << 4) | ((b[4] as u32) << 12);
        poly[2 * i] = mod_sub(GAMMA1_65, v0);
        poly[2 * i + 1] = mod_sub(GAMMA1_65, v1);
    }
    poly
}

fn sample_in_ball(c_tilde: &[u8; C_TILDE_BYTES]) -> [u32; N_DSA] {
    let mut xof = KeccakXof::new_shake256();
    xof.absorb(c_tilde);
    let mut sign_bytes = [0u8; 8];
    xof.squeeze_bytes(&mut sign_bytes);
    let mut signs = u64::from_le_bytes(sign_bytes);
    let mut c = [0u32; N_DSA];
    for i in (N_DSA - TAU_65)..N_DSA {
        let mut j = xof.squeeze_byte() as usize;
        while j > i {
            j = xof.squeeze_byte() as usize;
        }
        c[i] = c[j];
        c[j] = if (signs & 1) == 1 { Q_DSA - 1 } else { 1 };
        signs >>= 1;
    }
    c
}

fn pack_t1(t1: &[[u32; N_DSA]; K_65], out: &mut [u8]) {
    for p_idx in 0..K_65 {
        let dst = &mut out[p_idx * 320..(p_idx + 1) * 320];
        for i in 0..64 {
            let (a, b, c, d) = (t1[p_idx][4 * i], t1[p_idx][4 * i + 1], t1[p_idx][4 * i + 2], t1[p_idx][4 * i + 3]);
            dst[5 * i] = (a & 0xFF) as u8;
            dst[5 * i + 1] = (((a >> 8) & 0x03) | ((b & 0x3F) << 2)) as u8;
            dst[5 * i + 2] = (((b >> 6) & 0x0F) | ((c & 0x0F) << 4)) as u8;
            dst[5 * i + 3] = (((c >> 4) & 0x3F) | ((d & 0x03) << 6)) as u8;
            dst[5 * i + 4] = ((d >> 2) & 0xFF) as u8;
        }
    }
}

fn unpack_t1(data: &[u8]) -> [[u32; N_DSA]; K_65] {
    let mut t1 = [[0u32; N_DSA]; K_65];
    for p_idx in 0..K_65 {
        let src = &data[p_idx * 320..(p_idx + 1) * 320];
        for i in 0..64 {
            let b = &src[5 * i..5 * i + 5];
            t1[p_idx][4 * i] = ((b[0] as u32) | ((b[1] as u32) << 8)) & 0x3FF;
            t1[p_idx][4 * i + 1] = (((b[1] >> 2) as u32) | ((b[2] as u32) << 6)) & 0x3FF;
            t1[p_idx][4 * i + 2] = (((b[2] >> 4) as u32) | ((b[3] as u32) << 4)) & 0x3FF;
            t1[p_idx][4 * i + 3] = (((b[3] >> 6) as u32) | ((b[4] as u32) << 2)) & 0x3FF;
        }
    }
    t1
}

fn pack_w1(w1: &[[u32; N_DSA]; K_65]) -> [u8; K_65 * 128] {
    let mut out = [0u8; K_65 * 128];
    for p_idx in 0..K_65 {
        for i in 0..128 {
            out[p_idx * 128 + i] = ((w1[p_idx][2 * i] & 0x0F) | ((w1[p_idx][2 * i + 1] & 0x0F) << 4)) as u8;
        }
    }
    out
}

fn pack_z(z: &[[u32; N_DSA]; L_65], out: &mut [u8]) {
    for p_idx in 0..L_65 {
        let dst = &mut out[p_idx * 640..(p_idx + 1) * 640];
        for i in 0..128 {
            let v0 = (GAMMA1_65 as i32 - center_mod(z[p_idx][2 * i])) as u32;
            let v1 = (GAMMA1_65 as i32 - center_mod(z[p_idx][2 * i + 1])) as u32;
            dst[5 * i] = (v0 & 0xFF) as u8;
            dst[5 * i + 1] = ((v0 >> 8) & 0xFF) as u8;
            dst[5 * i + 2] = (((v0 >> 16) & 0x0F) | ((v1 & 0x0F) << 4)) as u8;
            dst[5 * i + 3] = ((v1 >> 4) & 0xFF) as u8;
            dst[5 * i + 4] = ((v1 >> 12) & 0xFF) as u8;
        }
    }
}

fn unpack_z(data: &[u8]) -> [[u32; N_DSA]; L_65] {
    let mut z = [[0u32; N_DSA]; L_65];
    for p_idx in 0..L_65 {
        let src = &data[p_idx * 640..(p_idx + 1) * 640];
        for i in 0..128 {
            let b = &src[5 * i..5 * i + 5];
            let v0 = (b[0] as u32) | ((b[1] as u32) << 8) | (((b[2] & 0x0F) as u32) << 16);
            let v1 = ((b[2] >> 4) as u32) | ((b[3] as u32) << 4) | ((b[4] as u32) << 12);
            z[p_idx][2 * i] = mod_sub(GAMMA1_65, v0);
            z[p_idx][2 * i + 1] = mod_sub(GAMMA1_65, v1);
        }
    }
    z
}

fn pack_hint(h: &[[u8; N_DSA]; K_65], out: &mut [u8]) {
    for b in out.iter_mut() { *b = 0; }
    let mut idx = 0usize;
    for i in 0..K_65 {
        for j in 0..N_DSA {
            if h[i][j] != 0 {
                out[idx] = j as u8;
                idx += 1;
            }
        }
        out[OMEGA_65 + i] = idx as u8;
    }
}

fn unpack_hint(data: &[u8]) -> Option<[[u8; N_DSA]; K_65]> {
    let mut h = [[0u8; N_DSA]; K_65];
    let mut idx = 0usize;
    for i in 0..K_65 {
        let limit = data[OMEGA_65 + i] as usize;
        if limit < idx || limit > OMEGA_65 {
            return None;
        }
        let first = idx;
        while idx < limit {
            if idx > first && data[idx] <= data[idx - 1] {
                return None; // Reject unsorted or duplicate hint indices (non-malleability)
            }
            h[i][data[idx] as usize] = 1;
            idx += 1;
        }
    }
    for i in idx..OMEGA_65 {
        if data[i] != 0 {
            return None; // Reject non-zero trailing padding
        }
    }
    Some(h)
}

// ==================== ML-DSA-65 KEYGEN, SIGN & VERIFY ====================
pub struct MlDsa65SecretKey {
    pub rho: [u8; 32],
    pub k_seed: [u8; 32],
    pub tr: [u8; 64],
    pub s1_hat: [[u32; N_DSA]; L_65],
    pub s2_hat: [[u32; N_DSA]; K_65],
    pub t0_hat: [[u32; N_DSA]; K_65],
}

pub fn mldsa65_keygen_internal(xi: &[u8; 32]) -> ([u8; MLDSA65_PK_BYTES], MlDsa65SecretKey) {
    let kl = [K_65 as u8, L_65 as u8];
    let mut expanded = [0u8; 128];
    shake256(&[xi, &kl], &mut expanded);

    let mut rho = [0u8; 32];
    let mut rho_prime = [0u8; 64];
    let mut k_seed = [0u8; 32];
    rho.copy_from_slice(&expanded[0..32]);
    rho_prime.copy_from_slice(&expanded[32..96]);
    k_seed.copy_from_slice(&expanded[96..128]);

    let mut s1_hat = [[0u32; N_DSA]; L_65];
    for j in 0..L_65 {
        s1_hat[j] = sample_eta4_poly(&rho_prime, j as u16);
        ntt_dsa(&mut s1_hat[j]);
    }

    let mut s2 = [[0u32; N_DSA]; K_65];
    let mut s2_hat = [[0u32; N_DSA]; K_65];
    for i in 0..K_65 {
        s2[i] = sample_eta4_poly(&rho_prime, (L_65 + i) as u16);
        s2_hat[i] = s2[i];
        ntt_dsa(&mut s2_hat[i]);
    }

    let mut t1 = [[0u32; N_DSA]; K_65];
    let mut t0_hat = [[0u32; N_DSA]; K_65];
    for i in 0..K_65 {
        let mut acc = [0u32; N_DSA];
        for j in 0..L_65 {
            let a_ij = rej_ntt_poly(&rho, j as u8, i as u8);
            acc = poly_add(&acc, &poly_pw_mul(&a_ij, &s1_hat[j]));
        }
        inv_ntt_dsa(&mut acc);
        let t_i = poly_add(&acc, &s2[i]);
        for c_idx in 0..N_DSA {
            let (r1, r0) = power2round(t_i[c_idx]);
            t1[i][c_idx] = r1;
            t0_hat[i][c_idx] = from_signed(r0);
        }
        ntt_dsa(&mut t0_hat[i]);
    }

    let mut pk = [0u8; MLDSA65_PK_BYTES];
    pk[0..32].copy_from_slice(&rho);
    pack_t1(&t1, &mut pk[32..]);

    let mut tr = [0u8; 64];
    shake256(&[&pk], &mut tr);

    let sk = MlDsa65SecretKey { rho, k_seed, tr, s1_hat, s2_hat, t0_hat };
    (pk, sk)
}

pub fn mldsa65_sign_internal(
    sk: &MlDsa65SecretKey,
    msg: &[u8],
    rnd: &[u8; 32],
) -> [u8; MLDSA65_SIG_BYTES] {
    let prefix = [0u8, 0u8]; // Pure ML-DSA empty context domain separation
    let mut mu = [0u8; 64];
    shake256(&[&sk.tr, &prefix, msg], &mut mu);

    let mut rho_pp = [0u8; 64];
    shake256(&[&sk.k_seed, rnd, &mu], &mut rho_pp);

    let mut kappa = 0u16;
    loop {
        let mut y = [[0u32; N_DSA]; L_65];
        let mut y_hat = [[0u32; N_DSA]; L_65];
        for j in 0..L_65 {
            y[j] = expand_mask_poly(&rho_pp, kappa.wrapping_add(j as u16));
            y_hat[j] = y[j];
            ntt_dsa(&mut y_hat[j]);
        }
        kappa = kappa.wrapping_add(L_65 as u16);

        let mut w = [[0u32; N_DSA]; K_65];
        let mut w1 = [[0u32; N_DSA]; K_65];
        for i in 0..K_65 {
            let mut acc = [0u32; N_DSA];
            for j in 0..L_65 {
                let a_ij = rej_ntt_poly(&sk.rho, j as u8, i as u8);
                acc = poly_add(&acc, &poly_pw_mul(&a_ij, &y_hat[j]));
            }
            inv_ntt_dsa(&mut acc);
            w[i] = acc;
            for c_idx in 0..N_DSA {
                w1[i][c_idx] = decompose(w[i][c_idx]).0;
            }
        }

        let w1_packed = pack_w1(&w1);
        let mut c_tilde = [0u8; C_TILDE_BYTES];
        shake256(&[&mu, &w1_packed], &mut c_tilde);

        let mut c_hat = sample_in_ball(&c_tilde);
        ntt_dsa(&mut c_hat);

        // Gate 1: ||z||_inf < GAMMA1 - BETA
        let mut z = [[0u32; N_DSA]; L_65];
        let mut z_ok = true;
        for j in 0..L_65 {
            let mut cs1 = poly_pw_mul(&c_hat, &sk.s1_hat[j]);
            inv_ntt_dsa(&mut cs1);
            z[j] = poly_add(&y[j], &cs1);
            if poly_inf_norm(&z[j]) >= (GAMMA1_65 as i32) - BETA_65 {
                z_ok = false;
                break;
            }
        }
        if !z_ok { continue; }

        // Gate 2: ||LowBits(w - c*s2)||_inf < GAMMA2 - BETA
        let mut w_minus_cs2 = [[0u32; N_DSA]; K_65];
        let mut r0_ok = true;
        for i in 0..K_65 {
            let mut cs2 = poly_pw_mul(&c_hat, &sk.s2_hat[i]);
            inv_ntt_dsa(&mut cs2);
            w_minus_cs2[i] = poly_sub(&w[i], &cs2);
            for c_idx in 0..N_DSA {
                if decompose(w_minus_cs2[i][c_idx]).1.abs() >= (GAMMA2_65 as i32) - BETA_65 {
                    r0_ok = false;
                    break;
                }
            }
            if !r0_ok { break; }
        }
        if !r0_ok { continue; }

        // Gate 3 & 4: ||c*t0||_inf < GAMMA2 and Hint weight <= OMEGA
        let mut h = [[0u8; N_DSA]; K_65];
        let mut total_hints = 0usize;
        let mut hint_ok = true;
        for i in 0..K_65 {
            let mut ct0 = poly_pw_mul(&c_hat, &sk.t0_hat[i]);
            inv_ntt_dsa(&mut ct0);
            if poly_inf_norm(&ct0) >= GAMMA2_65 as i32 {
                hint_ok = false;
                break;
            }
            let neg_ct0 = poly_sub(&[0u32; N_DSA], &ct0);
            let r_arg = poly_add(&w_minus_cs2[i], &ct0);
            let (h_i, w_i) = make_hint_poly(&neg_ct0, &r_arg);
            h[i] = h_i;
            total_hints += w_i;
            if total_hints > OMEGA_65 {
                hint_ok = false;
                break;
            }
        }
        if !hint_ok { continue; }

        let mut sig = [0u8; MLDSA65_SIG_BYTES];
        sig[0..C_TILDE_BYTES].copy_from_slice(&c_tilde);
        pack_z(&z, &mut sig[C_TILDE_BYTES..C_TILDE_BYTES + L_65 * 640]);
        pack_hint(&h, &mut sig[C_TILDE_BYTES + L_65 * 640..]);
        return sig;
    }
}

pub fn mldsa65_verify_internal(
    pk: &[u8; MLDSA65_PK_BYTES],
    msg: &[u8],
    sig: &[u8; MLDSA65_SIG_BYTES],
) -> bool {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk[0..32]);
    let t1 = unpack_t1(&pk[32..]);

    let mut c_tilde = [0u8; C_TILDE_BYTES];
    c_tilde.copy_from_slice(&sig[0..C_TILDE_BYTES]);
    let z = unpack_z(&sig[C_TILDE_BYTES..C_TILDE_BYTES + L_65 * 640]);

    for j in 0..L_65 {
        if poly_inf_norm(&z[j]) >= (GAMMA1_65 as i32) - BETA_65 {
            return false;
        }
    }
    let h = match unpack_hint(&sig[C_TILDE_BYTES + L_65 * 640..]) {
        Some(val) => val,
        None => return false,
    };

    let mut tr = [0u8; 64];
    shake256(&[pk], &mut tr);
    let prefix = [0u8, 0u8];
    let mut mu = [0u8; 64];
    shake256(&[&tr, &prefix, msg], &mut mu);

    let mut c_hat = sample_in_ball(&c_tilde);
    ntt_dsa(&mut c_hat);

    let mut z_hat = z;
    for j in 0..L_65 {
        ntt_dsa(&mut z_hat[j]);
    }

    let mut w1_prime = [[0u32; N_DSA]; K_65];
    for i in 0..K_65 {
        let mut az = [0u32; N_DSA];
        for j in 0..L_65 {
            let a_ij = rej_ntt_poly(&rho, j as u8, i as u8);
            az = poly_add(&az, &poly_pw_mul(&a_ij, &z_hat[j]));
        }
        let mut t1_2d = [0u32; N_DSA];
        for c_idx in 0..N_DSA {
            t1_2d[c_idx] = (t1[i][c_idx] << D_BITS) % Q_DSA;
        }
        ntt_dsa(&mut t1_2d);
        let ct1 = poly_pw_mul(&c_hat, &t1_2d);
        let mut w_approx = poly_sub(&az, &ct1);
        inv_ntt_dsa(&mut w_approx);
        w1_prime[i] = use_hint_poly(&h[i], &w_approx);
    }

    let w1_packed = pack_w1(&w1_prime);
    let mut c_tilde_check = [0u8; C_TILDE_BYTES];
    shake256(&[&mu, &w1_packed], &mut c_tilde_check);

    let mut diff: u8 = 0;
    for i in 0..C_TILDE_BYTES {
        diff |= c_tilde[i] ^ c_tilde_check[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fips204_mldsa65_keygen_sign_verify_and_tamper() {
        let xi = [0x42u8; 32];
        let rnd = [0x00u8; 32]; // Deterministic KAT mode
        let msg = b"EVOCRYPT_V2_FIPS204_MLDSA65_SOVEREIGN_CBOM_RECORD";

        let (pk, sk) = mldsa65_keygen_internal(&xi);
        assert_eq!(pk.len(), 1952);

        let sig = mldsa65_sign_internal(&sk, msg, &rnd);
        assert_eq!(sig.len(), 3309);
        assert!(mldsa65_verify_internal(&pk, msg, &sig));

        // Re-sign deterministically -> bit-identical signature
        let sig2 = mldsa65_sign_internal(&sk, msg, &rnd);
        assert_eq!(sig, sig2);

        // Tampered message must fail
        assert!(!mldsa65_verify_internal(&pk, b"TAMPERED_RECORD", &sig));

        // Tampered signature byte must fail
        let mut sig_bad = sig;
        sig_bad[100] ^= 0x01;
        assert!(!mldsa65_verify_internal(&pk, msg, &sig_bad));
    }
}
