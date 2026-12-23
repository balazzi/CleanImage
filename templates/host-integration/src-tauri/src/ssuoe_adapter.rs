Copy this file directly into any Tauri v2 host application at src-tauri/src/ssuoe_adapter.rs. It delegates sealing to ssuoe_ffi_sdk::seal_universal_attestation through a local #[tauri::command] wrapper so Tauri's macro codegen works cleanly across external crate boundaries.
//! SSUOE v4.0 — Domain-Agnostic Tauri v2 Host Integration Adapter.
//! Drop into `<host-app>/src-tauri/src/ssuoe_adapter.rs`.
#![forbid(unsafe_code)]

use ssuoe_ffi_sdk::{
    seal_universal_attestation, SsuoeCoreSigner, UniversalAttestationEnvelope,
    UniversalOrchestratorState, UniversalTelemetryInput,
};
use std::env;
use std::fs;

fn decode_32_byte_hex_seed(raw_hex: &str) -> Result<[u8; 32], String> {
    let clean: String = raw_hex.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() != 64 {
        return Err(format!(
            "SSUOE_NODE_SEED_INVALID_LEN: expected 64 hex chars (32 bytes), got {}",
            clean.len()
        ));
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in clean.as_bytes().chunks_exact(2).enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|_| "SSUOE_SEED_UTF8_ERR")?;
        out[idx] = u8::from_str_radix(pair, 16)
            .map_err(|_| format!("SSUOE_SEED_HEX_ERR at byte {idx}"))?;
    }
    Ok(out)
}

/// Loads the host node's 32-byte FIPS 204 ML-DSA-87 seed from:
/// 1) `SSUOE_NODE_SEED_FILE` (recommended for production desktop/appliance deployments)
/// 2) `SSUOE_NODE_SEED_HEX` (CI/staging environment injection)
/// Fails closed if no valid 32-byte seed is provisioned.
pub fn init_universal_orchestrator_state(
    default_node_id: &str,
) -> Result<UniversalOrchestratorState<SsuoeCoreSigner>, String> {
    let node_id = env::var("SSUOE_NODE_ID")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| default_node_id.to_string());

    let seed_hex = if let Ok(path) = env::var("SSUOE_NODE_SEED_FILE") {
        fs::read_to_string(&path)
            .map_err(|e| format!("SSUOE_READ_SEED_FILE({path}): {e}"))?
    } else if let Ok(val) = env::var("SSUOE_NODE_SEED_HEX") {
        val
    } else {
        return Err(
            "SSUOE_SEED_NOT_CONFIGURED: set SSUOE_NODE_SEED_FILE or SSUOE_NODE_SEED_HEX (64 hex chars)"
                .to_string(),
        );
    };

    let seed = decode_32_byte_hex_seed(&seed_hex)?;
    Ok(UniversalOrchestratorState::with_core_seed(node_id, &seed))
}

/// Tauri v2 IPC command invoked by `@ssuoe/client-sdk` (`SsuoeUniversalClient`).
#[tauri::command]
pub fn ssuoe_sign_host_attestation(
    input: UniversalTelemetryInput,
    state: tauri::State<'_, UniversalOrchestratorState<SsuoeCoreSigner>>,
) -> Result<UniversalAttestationEnvelope, String> {
    seal_universal_attestation(input, state.inner())
}
