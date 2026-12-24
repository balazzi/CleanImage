//! Autonomous Heartbeat, Hysteresis Circuit-Breaker & Self-Repair Watchdog

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchdogState {
    Healthy,
    DegradedSelfHealing,
    QuarantinedRecovery,
}

#[derive(Clone, Debug)]
pub struct SovereignWatchdog {
    pub state: WatchdogState,
    pub consecutive_failures: u32,
    pub consecutive_recoveries: u32,
    pub total_self_heals: u64,
    pub trip_threshold: u32,
}

impl Default for SovereignWatchdog {
    fn default() -> Self {
        Self::new(3)
    }
}

impl SovereignWatchdog {
    pub fn new(trip_threshold: u32) -> Self {
        Self {
            state: WatchdogState::Healthy,
            consecutive_failures: 0,
            consecutive_recoveries: 0,
            total_self_heals: 0,
            trip_threshold: trip_threshold.max(1),
        }
    }

    pub fn record_probe(&mut self, healthy: bool) -> WatchdogState {
        if healthy {
            self.consecutive_failures = 0;
            self.consecutive_recoveries += 1;
            if self.state != WatchdogState::Healthy && self.consecutive_recoveries >= 2 {
                self.state = WatchdogState::Healthy;
                self.total_self_heals += 1;
            }
        } else {
            self.consecutive_recoveries = 0;
            self.consecutive_failures += 1;
            self.state = if self.consecutive_failures >= self.trip_threshold {
                WatchdogState::QuarantinedRecovery
            } else {
                WatchdogState::DegradedSelfHealing
            };
        }
        self.state
    }
}
