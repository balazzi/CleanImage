//! Zero-Dependency `#![no_std]` SipHash-2-4 eBPF/XDP Wire Header Codec
//! Bit-identical to `evocrypt_ebpf_xdp.c` and `evocrypt_p2p_daemon.py`.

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
    let mut v0 = 0x736f6d6570736575u64 ^ k0;
    let mut v1 = 0x646f72616e646f6du64 ^ k1;
    let mut v2 = 0x6c7967656e657261u64 ^ k0;
    let mut v3 = 0x7465646279746573u64 ^ k1;

    v3 ^= m0;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= m0;

    v3 ^= m1;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= m1;

    let b = 16u64 << 56;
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

pub fn pack_xdp_header(epoch_id: u64, sip_k0: u64, sip_k1: u64, nonce_salt: u32, flags: u32) -> [u8; 24] {
    let m1 = ((nonce_salt as u64) << 32) | (flags as u64);
    let mac = siphash24_16bytes(sip_k0, sip_k1, epoch_id, m1);
    let mut hdr = [0u8; 24];
    hdr[0..8].copy_from_slice(&epoch_id.to_be_bytes());
    hdr[8..16].copy_from_slice(&mac.to_be_bytes());
    hdr[16..20].copy_from_slice(&nonce_salt.to_be_bytes());
    hdr[20..24].copy_from_slice(&flags.to_be_bytes());
    hdr
}

pub fn verify_xdp_header(hdr: &[u8; 24], min_epoch: u64, sip_k0: u64, sip_k1: u64) -> bool {
    let epoch = u64::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7]]);
    if epoch == 0 || epoch < min_epoch {
        return false;
    }
    let got_mac = u64::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15]]);
    let nonce = u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let flags = u32::from_be_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);
    let m1 = ((nonce as u64) << 32) | (flags as u64);
    (siphash24_16bytes(sip_k0, sip_k1, epoch, m1) ^ got_mac) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mlkem768::*;

    #[test]
    fn test_fips202_sha3_256_empty_kat() {
        let h = sha3_256(&[b""]);
        let expected: [u8; 32] = [
            0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66,
            0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61, 0xd6, 0x62,
            0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa,
            0x82, 0xd8, 0x0a, 0x4b, 0x80, 0xf8, 0x43, 0x4a,
        ];
        assert_eq!(h, expected);
    }

    #[test]
    fn test_fips203_mlkem768_kat_and_implicit_reject() {
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        let mut m = [0u8; 32];
        for i in 0..32 {
            d[i] = i as u8;
            z[i] = (i + 32) as u8;
            m[i] = (i + 64) as u8;
        }
        let (ek, dk) = mlkem768_keygen_internal(&d, &z);
        let (k_enc, ct) = mlkem768_encaps_internal(&ek, &m);
        let k_dec = mlkem768_decaps_internal(&dk, &ct);
        assert_eq!(k_enc, k_dec);

        // Tamper 1 bit of ciphertext -> must equal SHAKE256(z || ct_bad)
        let mut ct_bad = ct;
        ct_bad[0] ^= 0x01;
        let k_rej = mlkem768_decaps_internal(&dk, &ct_bad);
        let mut k_exp = [0u8; 32];
        shake256(&[&z, &ct_bad], &mut k_exp);
        assert_eq!(k_rej, k_exp);
        assert_ne!(k_rej, k_enc);
    }

    #[test]
    fn test_xdp_siphash_roundtrip_and_tamper() {
        let mut hdr = pack_xdp_header(42, 0x0123456789abcdef, 0xfedcba9876543210, 9999, 1);
        assert!(verify_xdp_header(&hdr, 42, 0x0123456789abcdef, 0xfedcba9876543210));
        assert!(!verify_xdp_header(&hdr, 43, 0x0123456789abcdef, 0xfedcba9876543210));
        hdr[12] ^= 0x80;
        assert!(!verify_xdp_header(&hdr, 42, 0x0123456789abcdef, 0xfedcba9876543210));
    }
}
