//! Bare-Metal Append-Only Castagnoli CRC32C Write-Ahead Log (WAL) with Tamper Detection

const CRC32C_POLY_REV: u32 = 0x82F6_3B78;

#[derive(Clone, Debug)]
pub struct WalFrame {
    pub seq: u64,
    pub payload: Vec<u8>,
    pub crc32c: u32,
}

#[derive(Clone, Debug, Default)]
pub struct LocalCrc32cWal {
    pub frames: Vec<WalFrame>,
    pub next_seq: u64,
}

impl LocalCrc32cWal {
    pub fn new() -> Self {
        Self {
            frames: Vec::new(),
            next_seq: 1,
        }
    }

    /// Zero-dependency Castagnoli CRC32C checksum
    pub fn crc32c(data: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &byte in data {
            crc ^= byte as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (CRC32C_POLY_REV & mask);
            }
        }
        !crc
    }

    pub fn append(&mut self, payload: &[u8]) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        let mut buf = Vec::with_capacity(8 + payload.len());
        buf.extend_from_slice(&seq.to_le_bytes());
        buf.extend_from_slice(payload);
        let crc = Self::crc32c(&buf);
        self.frames.push(WalFrame {
            seq,
            payload: payload.to_vec(),
            crc32c: crc,
        });
        seq
    }

    /// Replays entire WAL and verifies every frame's CRC32C + strictly monotonic sequence
    pub fn verify_integrity(&self) -> Result<usize, usize> {
        for (expected_seq, (idx, frame)) in (1u64..).zip(self.frames.iter().enumerate()) {
            if frame.seq != expected_seq {
                return Err(idx);
            }
            let mut buf = Vec::with_capacity(8 + frame.payload.len());
            buf.extend_from_slice(&frame.seq.to_le_bytes());
            buf.extend_from_slice(&frame.payload);
            if Self::crc32c(&buf) != frame.crc32c {
                return Err(idx);
            }
        }
        Ok(self.frames.len())
    }
}
