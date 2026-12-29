//! SSUOE v4.0 — Domain-Agnostic Universal Orchestrator Core Engine
//! Zero external dependencies | `#![no_std]` + `alloc` | `#![forbid(unsafe_code)]`

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod ct;
pub mod evocrypt_v3;
pub mod keccak;
pub mod ml_dsa_87;
pub mod ml_kem_1024;
pub mod ring_buffer;
pub mod sha256;
pub mod shamir;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ct::{from_hex, to_hex_lower};
    use crate::keccak::{sha3_256, sha3_512};
    use crate::ring_buffer::SupervisorRingBuffer;
    use crate::sha256::{hmac_sha256, sha256_hex};
    use crate::shamir::{reconstruct_secret, split_secret};

    #[test]
    fn kat_fips_180_4_sha256_and_hmac() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231 Test Case 2 ("Jefe" / "what do ya want for nothing?")
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            to_hex_lower(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn kat_fips_202_sha3_256_and_sha3_512() {
        assert_eq!(
            to_hex_lower(&sha3_256(b"")),
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
        assert_eq!(
            to_hex_lower(&sha3_256(b"abc")),
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
        );
        assert_eq!(
            to_hex_lower(&sha3_512(b"")),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
             15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
    }

    #[test]
    fn fips_204_mldsa87_keygen_sign_verify_and_tamper_rejection() {
        let seed = [0x42u8; 32];
        let kp = ml_dsa_87::keygen_from_seed(&seed);
        assert_eq!(kp.public_key.len(), 2592);
        assert_eq!(kp.secret_key.len(), 4896);

        let msg = b"SSUOE v4.0 domain-agnostic compliance attestation frame #001";
        let ctx = b"ssuoe.v4.audit";
        let rnd = [0u8; 32]; // Deterministic FIPS 204 signing

        let sig = ml_dsa_87::sign(&kp.secret_key, msg, ctx, &rnd).expect("sign must succeed");
        assert_eq!(sig.len(), 4627);

        // 1. Valid signature MUST verify
        assert!(ml_dsa_87::verify(&kp.public_key, msg, ctx, &sig));

        // 2. Tampered message MUST fail
        assert!(!ml_dsa_87::verify(&kp.public_key, b"tampered-message", ctx, &sig));

        // 3. Tampered context MUST fail
        assert!(!ml_dsa_87::verify(&kp.public_key, msg, b"wrong-ctx", &sig));

        // 4. Bit-flipped signature MUST fail
        let mut bad_sig = sig;
        bad_sig[100] ^= 0x01;
        assert!(!ml_dsa_87::verify(&kp.public_key, msg, ctx, &bad_sig));

        // 5. Wrong public key MUST fail
        let rogue_kp = ml_dsa_87::keygen_from_seed(&[0x99u8; 32]);
        assert!(!ml_dsa_87::verify(&rogue_kp.public_key, msg, ctx, &sig));
    }

    #[test]
    fn fips_203_mlkem1024_roundtrip_and_implicit_rejection() {
        let d = [0x11u8; 32];
        let z = [0x22u8; 32];
        let m = [0x33u8; 32];

        let kp = ml_kem_1024::keygen_from_seeds(&d, &z);
        assert_eq!(kp.encapsulation_key.len(), 1568);
        assert_eq!(kp.decapsulation_key.len(), 3168);

        let (ss_sender, ct) = ml_kem_1024::encaps_deterministic(&kp.encapsulation_key, &m)
            .expect("encaps must succeed");
        assert_eq!(ct.len(), 1568);

        let ss_receiver = ml_kem_1024::decaps(&kp.decapsulation_key, &ct);
        assert_eq!(ss_sender, ss_receiver);

        // Tampered ciphertext MUST trigger implicit rejection (different shared secret)
        let mut bad_ct = ct;
        bad_ct[0] ^= 0x80;
        let ss_rejected = ml_kem_1024::decaps(&kp.decapsulation_key, &bad_ct);
        assert_ne!(ss_sender, ss_rejected);
    }

    #[test]
    fn shamir_gf256_3_of_5_quorum_split_and_reconstruct() {
        let cold_root_seed = from_hex(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        let entropy = [0x7au8; 32];
        let shares = split_secret(&cold_root_seed, 3, 5, &entropy).expect("split must succeed");
        assert_eq!(shares.len(), 5);

        // Any 3 shares recover exact secret
        let recovered_a = reconstruct_secret(&[
            shares[0].clone(),
            shares[2].clone(),
            shares[4].clone(),
        ])
        .expect("reconstruct 3-of-5 must succeed");
        assert_eq!(recovered_a, cold_root_seed);

        // Fewer than threshold shares MUST NOT recover the secret
        let insufficient = reconstruct_secret(&[shares[0].clone(), shares[1].clone()]).unwrap();
        assert_ne!(insufficient, cold_root_seed);
    }

    #[test]
    fn universal_supervisor_ring_buffer_hash_chain_and_wrap() {
        let mut rb: SupervisorRingBuffer<4> = SupervisorRingBuffer::new();
        for i in 0..6u64 {
            let app = if i % 2 == 0 { "host-alpha" } else { "host-beta" };
            rb.push_event(app, 1_764_358_000 + i, b"{\"status\":\"nominal\"}");
        }
        assert_eq!(rb.len(), 4);
        assert_eq!(rb.evicted_count(), 2);
        assert!(rb.verify_chain_integrity());
    }
}
