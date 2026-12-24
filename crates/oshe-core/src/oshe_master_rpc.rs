//! Zero-Allocation Sovereign Command RPC Dispatcher with Constant-Time Auth Verification

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcCommand {
    ExecuteCycle,
    RunChaosAudit,
    VerifyIntegrity,
    RotatePqcEpoch,
    Unknown,
}

#[derive(Clone, Debug)]
pub struct RpcDispatchResult {
    pub command: RpcCommand,
    pub authorized: bool,
    pub status_code: u16,
    pub directive: &'static str,
}

pub struct MasterRpcRouter {
    expected_digest: [u8; 8],
}

impl MasterRpcRouter {
    pub fn new(expected_digest: [u8; 8]) -> Self {
        Self { expected_digest }
    }

    /// Constant-time digest verification avoiding timing side channels
    pub fn verify_digest_ct(&self, provided: &[u8; 8]) -> bool {
        let mut diff = 0u8;
        for i in 0..8 {
            diff |= self.expected_digest[i] ^ provided[i];
        }
        diff == 0
    }

    pub fn dispatch(&self, method: &str, provided_digest: &[u8; 8]) -> RpcDispatchResult {
        if !self.verify_digest_ct(provided_digest) {
            return RpcDispatchResult {
                command: RpcCommand::Unknown,
                authorized: false,
                status_code: 403,
                directive: "REJECTED_INVALID_SOVEREIGN_DIGEST",
            };
        }
        let cmd = match method {
            "oshe.cycle" => RpcCommand::ExecuteCycle,
            "oshe.chaos" => RpcCommand::RunChaosAudit,
            "oshe.integrity" => RpcCommand::VerifyIntegrity,
            "oshe.rotate_pqc" => RpcCommand::RotatePqcEpoch,
            _ => RpcCommand::Unknown,
        };
        let (code, dir) = match cmd {
            RpcCommand::ExecuteCycle => (200, "CYCLE_DISPATCHED"),
            RpcCommand::RunChaosAudit => (200, "CHAOS_AUDIT_DISPATCHED"),
            RpcCommand::VerifyIntegrity => (200, "INTEGRITY_VERIFIED"),
            RpcCommand::RotatePqcEpoch => (200, "PQC_EPOCH_ROTATED"),
            RpcCommand::Unknown => (404, "UNKNOWN_RPC_METHOD"),
        };
        RpcDispatchResult {
            command: cmd,
            authorized: true,
            status_code: code,
            directive: dir,
        }
    }
}
