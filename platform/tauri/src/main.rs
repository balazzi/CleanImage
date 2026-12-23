//! CleanImageOS Hardened Tauri v2 Desktop Host Entrypoint
//! Bridges the desktop shell directly to `ssuoe_ffi_sdk` (FIPS 204 ML-DSA-87 + #![no_std] core).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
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

fn init_orchestrator_state() -> Result<UniversalOrchestratorState<SsuoeCoreSigner>, String> {
    let node_id = env::var("SSUOE_NODE_ID")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "cleanimage-desktop-node".to_string());

    let seed_hex = if let Ok(path) = env::var("SSUOE_NODE_SEED_FILE") {
        fs::read_to_string(&path).map_err(|e| format!("SSUOE_READ_SEED_FILE({path}): {e}"))?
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

#[tauri::command]
fn ssuoe_sign_host_attestation(
    input: UniversalTelemetryInput,
    state: tauri::State<'_, UniversalOrchestratorState<SsuoeCoreSigner>>,
) -> Result<UniversalAttestationEnvelope, String> {
    seal_universal_attestation(input, state.inner())
}

fn main() {
    let orchestrator = init_orchestrator_state()
        .expect("CleanImageOS Tauri host refused to start without provisioned SSUOE seed");

    tauri::Builder::default()
        .manage(orchestrator)
        .invoke_handler(tauri::generate_handler![ssuoe_sign_host_attestation])
        .run(tauri::generate_context!())
        .expect("CleanImageOS Tauri desktop runtime encountered a fatal error");
}
