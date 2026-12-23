//! Constant-time primitives, hex codec, and LSB-first bit packing (FIPS 203 / FIPS 204).

use alloc::string::String;
use alloc::vec::Vec;

/// Constant-time byte slice equality. Returns `true` iff lengths and every byte match.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Constant-time byte-wise conditional selection: returns `a` if `select_a` is true, else `b`.
#[inline]
pub fn ct_select_bytes<const N: usize>(select_a: bool, a: &[u8; N], b: &[u8; N]) -> [u8; N] {
    let mask = 0u8.wrapping_sub(u8::from(select_a));
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = (a[i] & mask) | (b[i] & !mask);
    }
    out
}

/// Zeroizes a mutable byte slice using a volatile-style write barrier.
#[inline]
pub fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Lowercase hexadecimal encoding with zero dependencies.
pub fn to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Strict hexadecimal decoding rejecting non-hex characters or odd lengths.
#[allow(clippy::manual_is_multiple_of)]
pub fn from_hex(hex: &str) -> Result<Vec<u8>, &'static str> {
    let raw = hex.as_bytes();
    if raw.len() % 2 != 0 {
        return Err("HEX_ODD_LENGTH");
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    let mut i = 0;
    while i < raw.len() {
        let hi = nibble(raw[i])?;
        let lo = nibble(raw[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

#[inline]
fn nibble(c: u8) -> Result<u8, &'static str> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err("HEX_INVALID_CHAR"),
    }
}

/// Generic LSB-first bit packer matching FIPS 203 ByteEncode and FIPS 204 SimpleBitPack.
pub fn pack_bits(vals: &[u32], bits: usize, out: &mut [u8]) {
    out.fill(0);
    let mut bit_pos = 0usize;
    for &v in vals {
        for b in 0..bits {
            if ((v >> b) & 1) != 0 {
                out[bit_pos >> 3] |= 1u8 << (bit_pos & 7);
            }
            bit_pos += 1;
        }
    }
}

/// Generic LSB-first bit unpacker matching FIPS 203 ByteDecode and FIPS 204 SimpleBitUnpack.
pub fn unpack_bits(inp: &[u8], bits: usize, out: &mut [u32]) {
    let mut bit_pos = 0usize;
    for slot in out.iter_mut() {
        let mut v = 0u32;
        for b in 0..bits {
            if ((inp[bit_pos >> 3] >> (bit_pos & 7)) & 1) != 0 {
                v |= 1u32 << b;
            }
            bit_pos += 1;
        }
        *slot = v;
    }
}
