//! Zero-dependency deterministic fuzz target for SSUOE IPC/EvoCrypt XDP packet inspection.
use ssuoe_core::evocrypt_v3::verify_xdp_header;

pub fn fuzz_entry(data: &[u8]) {
    let mut hdr = [0u8; 24];
    let n = data.len().min(24);
    hdr[..n].copy_from_slice(&data[..n]);
    let _ = verify_xdp_header(&hdr, 0, 0x0123_4567_89AB_CDEF, 0xFEDC_BA98_7654_3210);
}

fn main() {
    let mut state: u64 = 0xD1B5_4A32_D192_ED03;
    let mut pkt = [0u8; 128];
    for len in 0..=128 {
        for b in pkt.iter_mut().take(len) {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (state >> 56) as u8;
        }
        fuzz_entry(&pkt[..len]);
    }
    println!("[FUZZ][PASS] ipc_command verified 129 packet frames without panic.");
}
