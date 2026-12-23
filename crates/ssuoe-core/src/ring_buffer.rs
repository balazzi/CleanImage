//! Fixed-capacity `#![no_std]` Supervisor Telemetry Ring Buffer with SHA-256 Hash Chaining.
//! Completely domain-agnostic: tracks monotonic events for any host application and subsystem.

use crate::sha256::Sha256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TelemetryFrame {
    pub sequence: u64,
    pub timestamp_unix: u64,
    pub host_app_hash: [u8; 32],
    pub prev_event_hash: [u8; 32],
    pub event_hash: [u8; 32],
    pub payload_digest: [u8; 32],
}

pub struct SupervisorRingBuffer<const CAP: usize> {
    slots: [Option<TelemetryFrame>; CAP],
    head: usize,
    count: usize,
    next_seq: u64,
    evicted_count: u64,
    last_event_hash: [u8; 32],
}

impl<const CAP: usize> Default for SupervisorRingBuffer<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> SupervisorRingBuffer<CAP> {
    pub const fn new() -> Self {
        Self {
            slots: [None; CAP],
            head: 0,
            count: 0,
            next_seq: 1,
            evicted_count: 0,
            last_event_hash: [0u8; 32],
        }
    }

    pub fn push_event(
        &mut self,
        host_app_id: &str,
        timestamp_unix: u64,
        payload: &[u8],
    ) -> TelemetryFrame {
        let mut app_h = Sha256::new();
        app_h.update(host_app_id.as_bytes());
        let host_app_hash = app_h.finalize();

        let mut pay_h = Sha256::new();
        pay_h.update(payload);
        let payload_digest = pay_h.finalize();

        let seq = self.next_seq;
        self.next_seq += 1;

        let mut chain_h = Sha256::new();
        chain_h.update(&seq.to_le_bytes());
        chain_h.update(&timestamp_unix.to_le_bytes());
        chain_h.update(&host_app_hash);
        chain_h.update(&self.last_event_hash);
        chain_h.update(&payload_digest);
        let event_hash = chain_h.finalize();

        let frame = TelemetryFrame {
            sequence: seq,
            timestamp_unix,
            host_app_hash,
            prev_event_hash: self.last_event_hash,
            event_hash,
            payload_digest,
        };

        if self.count == CAP {
            self.evicted_count += 1;
        } else {
            self.count += 1;
        }

        self.slots[self.head] = Some(frame);
        self.head = (self.head + 1) % CAP;
        self.last_event_hash = event_hash;
        frame
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn evicted_count(&self) -> u64 {
        self.evicted_count
    }

    pub fn last_event_hash(&self) -> [u8; 32] {
        self.last_event_hash
    }

    /// Validates cryptographic continuity across every frame currently resident in the buffer.
    pub fn verify_chain_integrity(&self) -> bool {
        if self.count == 0 {
            return true;
        }
        let start = if self.count < CAP { 0 } else { self.head };
        let mut expected_prev: Option<[u8; 32]> = None;

        for offset in 0..self.count {
            let idx = (start + offset) % CAP;
            let Some(frame) = self.slots[idx] else {
                return false;
            };

            if let Some(prev) = expected_prev {
                if frame.prev_event_hash != prev {
                    return false;
                }
            }

            let mut chain_h = Sha256::new();
            chain_h.update(&frame.sequence.to_le_bytes());
            chain_h.update(&frame.timestamp_unix.to_le_bytes());
            chain_h.update(&frame.host_app_hash);
            chain_h.update(&frame.prev_event_hash);
            chain_h.update(&frame.payload_digest);
            if chain_h.finalize() != frame.event_hash {
                return false;
            }
            expected_prev = Some(frame.event_hash);
        }
        true
    }
}
