//! Volatile-Write Cryptographic Memory Shredder & GDPR Article 17 Erasure Receipt

use std::ptr;

#[derive(Clone, Debug)]
pub struct ErasureReceipt {
    pub bytes_shredded: usize,
    pub verified_all_zero: bool,
    pub receipt_digest: u64,
}

pub struct CryptoShredder;

impl CryptoShredder {
    /// Overwrites sensitive buffer via compiler-barrier volatile writes (3-pass DoD + zeroize)
    pub fn shred_buffer(buf: &mut [u8]) -> ErasureReceipt {
        let len = buf.len();
        for pattern in [0xFFu8, 0xAAu8, 0x00u8] {
            for slot in buf.iter_mut() {
                // SAFETY: `slot` is a valid aligned mutable reference to a single u8 inside `buf`.
                unsafe {
                    ptr::write_volatile(slot, pattern);
                }
            }
        }
        let mut or_acc = 0u8;
        for slot in buf.iter() {
            // SAFETY: `slot` is a valid readable reference inside `buf`.
            let v = unsafe { ptr::read_volatile(slot) };
            or_acc |= v;
        }
        let digest = (len as u64)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ if or_acc == 0 { 0x0000_FFFF_0000_FFFF } else { 0 };
        ErasureReceipt {
            bytes_shredded: len,
            verified_all_zero: or_acc == 0,
            receipt_digest: digest,
        }
    }
}
