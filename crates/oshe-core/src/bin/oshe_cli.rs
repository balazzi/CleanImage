//! Bare-Metal Zero-Dependency CLI for the OMNI-SOVEREIGN HYPER-SUPERVISOR ENGINE (OSHE)
//! Usage:
//!   oshe_cli              # Human-readable sovereign report
//!   oshe_cli --json       # Structured JSON snapshot for Node/Tauri/Cloudflare bridges
//!   oshe_cli --chaos      # Run 6-scenario adversarial chaos campaign (supports --json)

use oshe_core::oshe_chaos_injector::ChaosInjector;
use oshe_core::oshe_closed_loop::ClosedLoopSovereignKernel;
use oshe_core::oshe_watchdog::WatchdogState;

fn watchdog_str(w: WatchdogState) -> &'static str {
    match w {
        WatchdogState::Healthy => "HEALTHY",
        WatchdogState::DegradedSelfHealing => "DEGRADED_SELF_HEALING",
        WatchdogState::QuarantinedRecovery => "QUARANTINED_RECOVERY",
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let json_mode = args.iter().any(|a| a == "--json");
    let chaos_mode = args.iter().any(|a| a == "--chaos");

    let mut kernel = ClosedLoopSovereignKernel::bootstrap();
    let report = kernel.tick();

    if chaos_mode {
        let chaos = ChaosInjector::run_full_chaos_campaign(&mut kernel);
        if json_mode {
            println!(
                "{{\"engine\":\"OSHE_BARE_METAL_RUST\",\"mode\":\"chaos\",\"scenariosExecuted\":{},\"scenariosSurvived\":{},\"qecBitflipRecovered\":{},\"canaryTamperHealed\":{},\"splitBrainReconverged\":{},\"synFloodXdpDropped\":{},\"spacelikeReplayBlocked\":{},\"walTamperDetected\":{},\"allPassed\":{},\"latencyNs\":{}}}",
                chaos.scenarios_executed,
                chaos.scenarios_survived,
                chaos.qec_bitflip_recovered,
                chaos.canary_tamper_quarantined_and_healed,
                chaos.split_brain_sheaf_reconverged,
                chaos.syn_flood_xdp_dropped,
                chaos.spacelike_replay_blocked,
                chaos.wal_tamper_detected,
                chaos.all_passed,
                report.latency_ns
            );
        } else {
            println!("OSHE CHAOS CAMPAIGN: {}/{} SURVIVED (all_passed={})", chaos.scenarios_survived, chaos.scenarios_executed, chaos.all_passed);
        }
        if !chaos.all_passed {
            std::process::exit(1);
        }
        return;
    }

    if json_mode {
        println!(
            "{{\"engine\":\"OSHE_BARE_METAL_RUST\",\"version\":\"4.0.0\",\"activeModulesCount\":{},\"cycleNumber\":{},\"latencyNs\":{},\"status\":\"{}\",\"mlweSignatureNorm\":{},\"groundStateEnergy\":{:.6},\"topologicalBetti0\":{},\"topologicalBetti1\":{},\"entropyProduction\":{:.6},\"quantumPurity\":{:.6},\"sheafCohomologyError\":{:.6},\"vqeEnergy\":{:.6},\"mpsEntanglementEntropy\":{:.6},\"anyonBraidUnitarity\":{:.10},\"qecLogicalClean\":{},\"reynoldsNumber\":{:.3},\"trafficRegime\":\"{}\",\"fiedlerLambda2\":{:.4},\"kamTorusStable\":{},\"floquetEpoch\":{},\"floquetPhase\":{},\"jarzynskiFreeEnergyMs\":{:.6},\"wassersteinDrift\":{:.6},\"wignerNegativity\":{:.6},\"malliavinExpectedArrUsd\":{:.2},\"mfgEquilibriumPriceUsd\":{:.2},\"rmtSignalSpikes\":{},\"chernSimonsWinding\":{},\"walVerifiedFrames\":{},\"selfCheckPassed\":{},\"zkLarsVerified\":{},\"monoidalWaves\":{},\"watchdogState\":\"{}\"}}",
            report.active_modules_count,
            report.cycle_number,
            report.latency_ns,
            report.core.system_autonomous_status,
            report.core.mlwe_signature_norm,
            report.core.ground_state_energy,
            report.core.topological_betti_0,
            report.core.topological_betti_1,
            report.core.entropy_production,
            report.core.quantum_purity,
            report.core.sheaf_cohomology_error,
            report.vqe_energy,
            report.mps_entanglement_entropy,
            report.anyon_braid_unitarity,
            report.qec_logical_clean,
            report.reynolds_number,
            report.traffic_regime,
            report.fiedler_lambda_2,
            report.kam_torus_stable,
            report.floquet_epoch,
            report.floquet_phase,
            report.jarzynski_free_energy_ms,
            report.wasserstein_drift,
            report.wigner_negativity,
            report.malliavin_expected_arr_usd,
            report.mfg_equilibrium_price_usd,
            report.rmt_signal_spikes,
            report.chern_simons_winding,
            report.wal_verified_frames,
            report.self_check_passed,
            report.zk_lars_verified,
            report.monoidal_waves,
            watchdog_str(report.watchdog_state)
        );
    } else {
        println!("==================================================================");
        println!("OMNI-SOVEREIGN HYPER-SUPERVISOR ENGINE (OSHE v4.0) — BARE METAL");
        println!("==================================================================");
        println!("Status             : {} ({})", report.core.system_autonomous_status, watchdog_str(report.watchdog_state));
        println!("Active Modules     : {} zero-dependency Rust modules", report.active_modules_count);
        println!("Cycle Latency      : {} ns", report.latency_ns);
        println!("M-LWE Norm ||t||   : {} (Z_3329[X]/(X^256+1))", report.core.mlwe_signature_norm);
        println!("Ising Ground H_f   : {:.5} | VQE: {:.5}", report.core.ground_state_energy, report.vqe_energy);
        println!("Betti (b0, b1)     : ({}, {}) | Fiedler λ2: {:.3}", report.core.topological_betti_0, report.core.topological_betti_1, report.fiedler_lambda_2);
        println!("Lindblad Purity    : {:.2}% | Entropy S_gen: {:.6}", report.core.quantum_purity * 100.0, report.core.entropy_production);
        println!("Sheaf H1 Residual  : {:.6} | QEC Clean: {}", report.core.sheaf_cohomology_error, report.qec_logical_clean);
        println!("Traffic Regime     : {} (Re={:.2}) | KAM Stable: {}", report.traffic_regime, report.reynolds_number, report.kam_torus_stable);
        println!("Malliavin ARR Est  : ${:.2} | MFG Price: ${:.2}", report.malliavin_expected_arr_usd, report.mfg_equilibrium_price_usd);
    }
}
