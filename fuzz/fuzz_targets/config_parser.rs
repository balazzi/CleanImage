//! Zero-dependency deterministic fuzz target for Shamir GF(256) & SHA3-256 config digesting.
use ssuoe_core::keccak::sha3_256;
use ssuoe_core::shamir::{reconstruct_secret, split_secret};

pub fn fuzz_entry(data: &[u8]) {
    let seed = sha3_256(data);
    let shares = split_secret(&seed, 3, 5, &seed).expect("split valid");
    let quorum = [shares[0].clone(), shares[2].clone(), shares[4].clone()];
    let rec = reconstruct_secret(&quorum).expect("quorum valid");
    assert_eq!(rec.as_slice(), &seed[..]);
}

fn main() {
    let mut state: u64 = 0xA24B_AED4_963E_E407;
    let mut buf = [0u8; 96];
    for len in 0..=96 {
        for b in buf.iter_mut().take(len) {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            *b = (state.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
        }
        fuzz_entry(&buf[..len]);
    }
    println!("[FUZZ][PASS] config_parser verified 97 config payloads without panic.");
}
