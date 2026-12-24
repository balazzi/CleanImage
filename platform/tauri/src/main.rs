//! CleanImageOS Hardened Tauri v2 Desktop Host Entrypoint
//! Bridges the desktop shell directly to `ssuoe_ffi_sdk` (FIPS 204 ML-DSA-87 + #![no_std] core)
//! and `oshe_core` (55-module bare-metal OMNI-SOVEREIGN HYPER-SUPERVISOR ENGINE).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

use oshe_core::oshe_chaos_injector::ChaosInjector;
use oshe_core::oshe_closed_loop::ClosedLoopSovereignKernel;
use ssuoe_ffi_sdk::{
    seal_universal_attestation, SsuoeCoreSigner, UniversalAttestationEnvelope,
    UniversalOrchestratorState, UniversalTelemetryInput,
};
use std::env;
use std::fs;
use std::sync::Mutex;

pub struct OsheKernelState(pub Mutex<ClosedLoopSovereignKernel>);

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

#[tauri::command]
fn oshe_execute_autonomous_cycle(
    state: tauri::State<'_, OsheKernelState>,
) -> Result<serde_json::Value, String> {
    let mut kernel = state.0.lock().map_err(|e| e.to_string())?;
    let report = kernel.tick();
    Ok(serde_json::json!({
        "engine": "OSHE_TAURI_NATIVE",
        "activeModulesCount": report.active_modules_count,
        "cycleNumber": report.cycle_number,
        "latencyNs": report.latency_ns,
        "status": report.core.system_autonomous_status,
        "mlweSignatureNorm": report.core.mlwe_signature_norm,
        "groundStateEnergy": report.core.ground_state_energy,
        "topologicalBetti0": report.core.topological_betti_0,
        "topologicalBetti1": report.core.topological_betti_1,
        "entropyProduction": report.core.entropy_production,
        "quantumPurity": report.core.quantum_purity,
        "sheafCohomologyError": report.core.sheaf_cohomology_error,
        "anyonBraidUnitarity": report.anyon_braid_unitarity,
        "qecLogicalClean": report.qec_logical_clean,
        "reynoldsNumber": report.reynolds_number,
        "trafficRegime": report.traffic_regime,
        "selfCheckPassed": report.self_check_passed,
        "zkLarsVerified": report.zk_lars_verified
    }))
}

#[tauri::command]
fn oshe_run_chaos_campaign(
    state: tauri::State<'_, OsheKernelState>,
) -> Result<serde_json::Value, String> {
    let mut kernel = state.0.lock().map_err(|e| e.to_string())?;
    let chaos = ChaosInjector::run_full_chaos_campaign(&mut kernel);
    Ok(serde_json::json!({
        "scenariosExecuted": chaos.scenarios_executed,
        "scenariosSurvived": chaos.scenarios_survived,
        "qecBitflipRecovered": chaos.qec_bitflip_recovered,
        "canaryTamperHealed": chaos.canary_tamper_quarantined_and_healed,
        "splitBrainReconverged": chaos.split_brain_sheaf_reconverged,
        "synFloodXdpDropped": chaos.syn_flood_xdp_dropped,
        "spacelikeReplayBlocked": chaos.spacelike_replay_blocked,
        "walTamperDetected": chaos.wal_tamper_detected,
        "allPassed": chaos.all_passed
    }))
}

fn main() {
    let orchestrator = init_orchestrator_state()
        .expect("CleanImageOS Tauri host refused to start without provisioned SSUOE seed");
    let oshe_kernel = OsheKernelState(Mutex::new(ClosedLoopSovereignKernel::bootstrap()));

    tauri::Builder::default()
        .manage(orchestrator)
        .manage(oshe_kernel)
        .invoke_handler(tauri::generate_handler![
            ssuoe_sign_host_attestation,
            oshe_execute_autonomous_cycle,
            oshe_run_chaos_campaign
        ])
        .run(tauri::generate_context!())
        .expect("CleanImageOS Tauri desktop runtime encountered a fatal error");
}
