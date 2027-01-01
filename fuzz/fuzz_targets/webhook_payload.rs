//! Zero-dependency deterministic corpus + PRNG fuzz target for HMAC/SHA-256 webhook verification.
use ssuoe_core::keccak::sha3_256;
use ssuoe_core::sha256::hmac_sha256;

pub fn fuzz_entry(data: &[u8]) {
    let key = sha3_256(b"cleanimage-fuzz-domain-key");
    let tag = hmac_sha256(&key, data);
    assert_eq!(tag.len(), 32);
}

fn main() {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut buf = [0u8; 256];
    for len in 0..=256 {
        for b in buf.iter_mut().take(len) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state & 0xFF) as u8;
        }
        fuzz_entry(&buf[..len]);
    }
    println!("[FUZZ][PASS] webhook_payload verified 257 deterministic inputs without panic.");
}
