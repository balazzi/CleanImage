//! NIST FIPS 203 ML-KEM-1024 (Category 5 Key Encapsulation Mechanism) — Zero-Dependency `#![no_std]`.
//! Parameters: n=256, q=3329, k=4, eta1=2, eta2=2, du=11, dv=5.
//! Encoded Sizes: EK = 1,568 B | DK = 3,168 B | Ciphertext = 1,568 B | Shared Secret = 32 B.
#![allow(clippy::needless_range_loop)]

use crate::ct::{ct_eq, ct_select_bytes, pack_bits, unpack_bits};
use crate::keccak::{sha3_256, sha3_512, shake256_fill, Sponge};

pub const N: usize = 256;
pub const Q: i32 = 3329;
pub const K: usize = 4;
pub const DU: usize = 11;
pub const DV: usize = 5;

pub const EK_BYTES: usize = 384 * K + 32; // 1,568
pub const DK_PKE_BYTES: usize = 384 * K; // 1,536
pub const DK_BYTES: usize = DK_PKE_BYTES + EK_BYTES + 32 + 32; // 3,168
pub const CT_BYTES: usize = 32 * (DU * K + DV); // 1,568
pub const SS_BYTES: usize = 32;

const INV_128_MOD_Q: i32 = 3303;

type Poly = [u16; N];

const fn bit_rev_7(mut x: usize) -> usize {
    let mut r = 0usize;
    let mut i = 0;
    while i < 7 {
        r = (r << 1) | (x & 1);
        x >>= 1;
        i += 1;
    }
    r
}

const fn pow_mod_q(mut base: u32, mut exp: usize) -> u16 {
    let mut res = 1u32;
    let m = Q as u32;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = (res * base) % m;
        }
        base = (base * base) % m;
        exp >>= 1;
    }
    res as u16
}

const fn compute_zetas() -> [u16; 128] {
    let mut z = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        z[i] = pow_mod_q(17, bit_rev_7(i));
        i += 1;
    }
    z
}

const fn compute_gammas() -> [u16; 128] {
    let mut g = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        g[i] = pow_mod_q(17, 2 * bit_rev_7(i) + 1);
        i += 1;
    }
    g
}

const ZETAS: [u16; 128] = compute_zetas();
const GAMMAS: [u16; 128] = compute_gammas();

#[inline]
fn add_q(a: u16, b: u16) -> u16 {
    let s = a as i32 + b as i32;
    (if s >= Q { s - Q } else { s }) as u16
}

#[inline]
fn sub_q(a: u16, b: u16) -> u16 {
    let d = a as i32 - b as i32;
    (if d < 0 { d + Q } else { d }) as u16
}

#[inline]
fn mul_q(a: u16, b: u16) -> u16 {
    ((a as u32 * b as u32) % (Q as u32)) as u16
}

fn ntt(a: &Poly) -> Poly {
    let mut f = *a;
    let mut i = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < N {
            let z = ZETAS[i];
            i += 1;
            for j in start..start + len {
                let t = mul_q(z, f[j + len]);
                f[j + len] = sub_q(f[j], t);
                f[j] = add_q(f[j], t);
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    f
}

fn inv_ntt(a: &Poly) -> Poly {
    let mut f = *a;
    let mut i = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < N {
            let z = ZETAS[i];
            i = i.saturating_sub(1);
            for j in start..start + len {
                let t = f[j];
                f[j] = add_q(t, f[j + len]);
                f[j + len] = mul_q(z, sub_q(f[j + len], t));
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for coeff in &mut f {
        *coeff = mul_q(*coeff, INV_128_MOD_Q as u16);
    }
    f
}

fn mul_ntts(f: &Poly, g: &Poly) -> Poly {
    let mut h = [0u16; N];
    for i in 0..128 {
        let a0 = f[2 * i];
        let a1 = f[2 * i + 1];
        let b0 = g[2 * i];
        let b1 = g[2 * i + 1];
        let gamma = GAMMAS[i];
        h[2 * i] = add_q(mul_q(a0, b0), mul_q(mul_q(a1, b1), gamma));
        h[2 * i + 1] = add_q(mul_q(a0, b1), mul_q(a1, b0));
    }
    h
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0u16; N];
    for i in 0..N {
        out[i] = add_q(a[i], b[i]);
    }
    out
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0u16; N];
    for i in 0..N {
        out[i] = sub_q(a[i], b[i]);
    }
    out
}

#[inline]
fn compress(x: u16, d: usize) -> u32 {
    let num = ((x as u64) << (d + 1)) + (Q as u64);
    let q_res = (num / (2 * Q as u64)) as u32;
    q_res & ((1u32 << d) - 1)
}

#[inline]
fn decompress(y: u32, d: usize) -> u16 {
    (((Q as u32) * y + (1u32 << (d - 1))) >> d) as u16
}

fn sample_ntt(rho: &[u8; 32], b0: u8, b1: u8) -> Poly {
    let mut xof = Sponge::shake128();
    xof.absorb(rho);
    xof.absorb(&[b0, b1]);
    xof.finalize_xof(0x1f);

    let mut poly = [0u16; N];
    let mut j = 0usize;
    let mut buf = [0u8; 3];
    while j < N {
        xof.squeeze(&mut buf);
        let d1 = (buf[0] as u16) + 256 * ((buf[1] & 0x0f) as u16);
        let d2 = ((buf[1] >> 4) as u16) + 16 * (buf[2] as u16);
        if (d1 as i32) < Q {
            poly[j] = d1;
            j += 1;
        }
        if (d2 as i32) < Q && j < N {
            poly[j] = d2;
            j += 1;
        }
    }
    poly
}

fn sample_cbd_eta2(sigma: &[u8; 32], nonce: u8) -> Poly {
    let mut raw = [0u8; 128];
    shake256_fill(&[sigma, &[nonce]], &mut raw);
    let mut poly = [0u16; N];
    for i in 0..128 {
        let byte = raw[i];
        let a0 = (byte & 1) + ((byte >> 1) & 1);
        let b0 = ((byte >> 2) & 1) + ((byte >> 3) & 1);
        poly[2 * i] = sub_q(a0 as u16, b0 as u16);

        let a1 = ((byte >> 4) & 1) + ((byte >> 5) & 1);
        let b1 = ((byte >> 6) & 1) + ((byte >> 7) & 1);
        poly[2 * i + 1] = sub_q(a1 as u16, b1 as u16);
    }
    poly
}

fn encode_poly_12(p: &Poly, out: &mut [u8]) {
    let mut vals = [0u32; N];
    for i in 0..N {
        vals[i] = p[i] as u32;
    }
    pack_bits(&vals, 12, out);
}

fn decode_poly_12_checked(inp: &[u8]) -> Option<Poly> {
    let mut vals = [0u32; N];
    unpack_bits(inp, 12, &mut vals);
    let mut poly = [0u16; N];
    for i in 0..N {
        if vals[i] >= Q as u32 {
            return None;
        }
        poly[i] = vals[i] as u16;
    }
    Some(poly)
}

fn kpke_encrypt(ek: &[u8; EK_BYTES], msg: &[u8; 32], r_seed: &[u8; 32]) -> Option<[u8; CT_BYTES]> {
    let mut t_hat = [[0u16; N]; K];
    for i in 0..K {
        t_hat[i] = decode_poly_12_checked(&ek[i * 384..(i + 1) * 384])?;
    }
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek[384 * K..EK_BYTES]);

    let mut nonce = 0u8;
    let mut y_hat = [[0u16; N]; K];
    for i in 0..K {
        y_hat[i] = ntt(&sample_cbd_eta2(r_seed, nonce));
        nonce += 1;
    }
    let mut e1 = [[0u16; N]; K];
    for i in 0..K {
        e1[i] = sample_cbd_eta2(r_seed, nonce);
        nonce += 1;
    }
    let e2 = sample_cbd_eta2(r_seed, nonce);

    // u = NTT^-1(A^T * y_hat) + e1
    let mut ct = [0u8; CT_BYTES];
    let mut u_vals = [0u32; N];
    for i in 0..K {
        let mut acc = [0u16; N];
        for j in 0..K {
            let a_t_ij = sample_ntt(&rho, i as u8, j as u8);
            acc = poly_add(&acc, &mul_ntts(&a_t_ij, &y_hat[j]));
        }
        let u_i = poly_add(&inv_ntt(&acc), &e1[i]);
        for idx in 0..N {
            u_vals[idx] = compress(u_i[idx], DU);
        }
        pack_bits(&u_vals, DU, &mut ct[i * 352..(i + 1) * 352]);
    }

    // v = NTT^-1(t_hat^T * y_hat) + e2 + Decompress_1(msg)
    let mut v_acc = [0u16; N];
    for j in 0..K {
        v_acc = poly_add(&v_acc, &mul_ntts(&t_hat[j], &y_hat[j]));
    }
    let mut mu_bits = [0u32; N];
    unpack_bits(msg, 1, &mut mu_bits);
    let mut mu_poly = [0u16; N];
    for i in 0..N {
        mu_poly[i] = decompress(mu_bits[i], 1);
    }
    let v = poly_add(&poly_add(&inv_ntt(&v_acc), &e2), &mu_poly);
    let mut v_vals = [0u32; N];
    for i in 0..N {
        v_vals[i] = compress(v[i], DV);
    }
    pack_bits(&v_vals, DV, &mut ct[K * 352..CT_BYTES]);

    Some(ct)
}

fn kpke_decrypt(dk_pke: &[u8; DK_PKE_BYTES], ct: &[u8; CT_BYTES]) -> [u8; 32] {
    let mut s_hat = [[0u16; N]; K];
    for i in 0..K {
        // Decapsulation key polynomials are internally validated mod q
        let mut vals = [0u32; N];
        unpack_bits(&dk_pke[i * 384..(i + 1) * 384], 12, &mut vals);
        for j in 0..N {
            s_hat[i][j] = (vals[j] % Q as u32) as u16;
        }
    }

    let mut su_acc = [0u16; N];
    let mut u_vals = [0u32; N];
    for i in 0..K {
        unpack_bits(&ct[i * 352..(i + 1) * 352], DU, &mut u_vals);
        let mut u_i = [0u16; N];
        for j in 0..N {
            u_i[j] = decompress(u_vals[j], DU);
        }
        su_acc = poly_add(&su_acc, &mul_ntts(&s_hat[i], &ntt(&u_i)));
    }

    let mut v_vals = [0u32; N];
    unpack_bits(&ct[K * 352..CT_BYTES], DV, &mut v_vals);
    let mut v = [0u16; N];
    for j in 0..N {
        v[j] = decompress(v_vals[j], DV);
    }

    let w = poly_sub(&v, &inv_ntt(&su_acc));
    let mut m_bits = [0u32; N];
    for j in 0..N {
        m_bits[j] = compress(w[j], 1);
    }
    let mut msg = [0u8; 32];
    pack_bits(&m_bits, 1, &mut msg);
    msg
}

#[derive(Clone)]
pub struct MlKem1024Keypair {
    pub encapsulation_key: [u8; EK_BYTES],
    pub decapsulation_key: [u8; DK_BYTES],
}

/// FIPS 203 Algorithm 16 (`ML-KEM.KeyGen_internal`) from 32-byte seeds `d` and `z`.
pub fn keygen_from_seeds(d: &[u8; 32], z: &[u8; 32]) -> MlKem1024Keypair {
    let mut d_dom = [0u8; 33];
    d_dom[..32].copy_from_slice(d);
    d_dom[32] = K as u8;
    let g = sha3_512(&d_dom);

    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g[..32]);
    sigma.copy_from_slice(&g[32..64]);

    let mut nonce = 0u8;
    let mut s_hat = [[0u16; N]; K];
    for i in 0..K {
        s_hat[i] = ntt(&sample_cbd_eta2(&sigma, nonce));
        nonce += 1;
    }
    let mut e_hat = [[0u16; N]; K];
    for i in 0..K {
        e_hat[i] = ntt(&sample_cbd_eta2(&sigma, nonce));
        nonce += 1;
    }

    let mut ek = [0u8; EK_BYTES];
    let mut dk_pke = [0u8; DK_PKE_BYTES];
    for i in 0..K {
        let mut t_i = e_hat[i];
        for j in 0..K {
            let a_ij = sample_ntt(&rho, j as u8, i as u8);
            t_i = poly_add(&t_i, &mul_ntts(&a_ij, &s_hat[j]));
        }
        encode_poly_12(&t_i, &mut ek[i * 384..(i + 1) * 384]);
        encode_poly_12(&s_hat[i], &mut dk_pke[i * 384..(i + 1) * 384]);
    }
    ek[384 * K..EK_BYTES].copy_from_slice(&rho);

    let h_ek = sha3_256(&ek);
    let mut dk = [0u8; DK_BYTES];
    dk[0..DK_PKE_BYTES].copy_from_slice(&dk_pke);
    dk[DK_PKE_BYTES..DK_PKE_BYTES + EK_BYTES].copy_from_slice(&ek);
    dk[DK_PKE_BYTES + EK_BYTES..DK_PKE_BYTES + EK_BYTES + 32].copy_from_slice(&h_ek);
    dk[DK_PKE_BYTES + EK_BYTES + 32..DK_BYTES].copy_from_slice(z);

    MlKem1024Keypair {
        encapsulation_key: ek,
        decapsulation_key: dk,
    }
}

/// FIPS 203 Algorithm 17 (`ML-KEM.Encaps_internal`) from encapsulation key and 32-byte seed `m`.
pub fn encaps_deterministic(
    ek: &[u8; EK_BYTES],
    m: &[u8; 32],
) -> Result<([u8; SS_BYTES], [u8; CT_BYTES]), &'static str> {
    let h_ek = sha3_256(ek);
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(m);
    buf[32..64].copy_from_slice(&h_ek);
    let g = sha3_512(&buf);

    let mut ss = [0u8; SS_BYTES];
    let mut r = [0u8; 32];
    ss.copy_from_slice(&g[..32]);
    r.copy_from_slice(&g[32..64]);

    let ct = kpke_encrypt(ek, m, &r).ok_or("MLKEM1024_INVALID_EK_MODULUS")?;
    Ok((ss, ct))
}

/// FIPS 203 Algorithm 18 (`ML-KEM.Decaps_internal`) with implicit constant-time rejection.
pub fn decaps(dk: &[u8; DK_BYTES], ct: &[u8; CT_BYTES]) -> [u8; SS_BYTES] {
    let mut dk_pke = [0u8; DK_PKE_BYTES];
    dk_pke.copy_from_slice(&dk[0..DK_PKE_BYTES]);

    let mut ek = [0u8; EK_BYTES];
    ek.copy_from_slice(&dk[DK_PKE_BYTES..DK_PKE_BYTES + EK_BYTES]);

    let h_ek = &dk[DK_PKE_BYTES + EK_BYTES..DK_PKE_BYTES + EK_BYTES + 32];
    let z = &dk[DK_PKE_BYTES + EK_BYTES + 32..DK_BYTES];

    let m_prime = kpke_decrypt(&dk_pke, ct);

    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(&m_prime);
    buf[32..64].copy_from_slice(h_ek);
    let g = sha3_512(&buf);

    let mut ss_prime = [0u8; SS_BYTES];
    let mut r_prime = [0u8; 32];
    ss_prime.copy_from_slice(&g[..32]);
    r_prime.copy_from_slice(&g[32..64]);

    let mut ss_reject = [0u8; SS_BYTES];
    shake256_fill(&[z, ct], &mut ss_reject);

    let matches = match kpke_encrypt(&ek, &m_prime, &r_prime) {
        Some(ct_prime) => ct_eq(ct, &ct_prime),
        None => false,
    };

    ct_select_bytes(matches, &ss_prime, &ss_reject)
}
