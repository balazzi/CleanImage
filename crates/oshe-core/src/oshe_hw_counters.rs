//! Bare-Metal Monotonic Nanosecond & Silicon Hardware Cycle Counter Probe

use std::time::Instant;

pub struct HardwareCycleProbe {
    origin: Instant,
}

impl Default for HardwareCycleProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl HardwareCycleProbe {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }

    /// Reads architectural cycle counter where supported, falling back to monotonic nanoseconds
    #[inline]
    pub fn read_cycles(&self) -> u64 {
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: `_rdtsc` is a side-effect-free architectural timestamp read on x86_64.
            unsafe { std::arch::x86_64::_rdtsc() }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            self.elapsed_ns()
        }
    }

    #[inline]
    pub fn elapsed_ns(&self) -> u64 {
        self.origin.elapsed().as_nanos() as u64
    }
}
