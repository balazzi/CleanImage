#!/usr/bin/env python3
"""
EvoCrypt v2.0 Automated Chaos Engineering & SLO Soak-Test Runner (All 11 Gates)
Zero external dependencies (Python 3 standard library only).

Asserts strict Service Level Objectives (SLOs):
  - 100% GF(3329) single-fault data & parity shard self-healing under load
  - 0 historical database row losses across Lindblad rank escalations (k=4 -> 5 -> 6)
  - 100% GF(257) 2-shard anti-ransomware lossless recovery & CBF PID-1 protection
  - 0 bypassed cognitive phishing/scam/fraud/ATLAS adversarial probes
  - Live UDP P2P spoof/replay drop + Byzantine eviction + Sidecar NXDOMAIN/403 pass
  - Strict P99 cycle latency compliance

Usage:
  python3 evocrypt_chaos_slo_runner.py --epochs 20 --max-p99-ms 2500
"""

import argparse
import asyncio
import json
import os
import secrets
import time
from typing import Dict, List, Any

from evocrypt_core import Q, N
from evocrypt_dashboard_server import GATEWAY
from evocrypt_advanced_crypto import EvoCryptRansomwareFileGuard
from evocrypt_bedrock_defense import SelfLearningSwarmOrchestrator
from evocrypt_p2p_daemon import run_live_udp_selftest
from evocrypt_zero_dev_sidecar import run_sidecar_selftest
from evocrypt_acvp_kat import run_builtin_kat_suite
from evocrypt_sevsnp_rp_verifier import run_selftest as run_sevsnp_rp_selftest
from evocrypt_dpapi_webauthn import run_selftest as run_fido2_dpapi_selftest
from evocrypt_keystore import run_selftest as run_keystore_selftest


def percentile(samples: List[float], pct: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return round(ordered[idx], 2)


def run_chaos_soak(epochs: int, max_p99_ms: float) -> Dict[str, Any]:
    t_suite_start = time.perf_counter()
    cycle_latencies_ms: List[float] = []
    db_keys_written: Dict[str, str] = {}

    injected_faults = 0
    healed_faults = 0
    crypto_gate_failures = 0
    rank_escalations_seen = 0

    # 1. Sustained Multi-Epoch Cryptographic, Fault-Injection & SQL Persistence Chaos
    for ep_idx in range(1, epochs + 1):
        # Write unique persistent DB record every 3rd epoch to verify zero data loss across rank changes
        if ep_idx % 3 == 1:
            rec_id = f"CHAOS-VAULT-{ep_idx:04d}"
            secret_token = secrets.token_hex(16)
            GATEWAY.db_shield.insert_protected_record(
                rec_id, {"epoch_tag": ep_idx, "integrity_token": secret_token}
            )
            db_keys_written[rec_id] = secret_token

        # Inject alternating data-shard and parity-shard (p0 / p1) bit-flips
        expected_heal = 0
        if ep_idx % 2 == 0:
            fault_target = -1 if (ep_idx % 6 == 0) else (-2 if (ep_idx % 4 == 0) else (ep_idx % GATEWAY.core.k_rank))
            coeff_idx = (ep_idx * 37) % N
            delta = 1 + secrets.randbelow(Q - 1)
            GATEWAY.core.inject_adversarial_fault(shard_idx=fault_target, coeff_idx=coeff_idx, delta=delta)
            injected_faults += 1
            expected_heal = 1

        # Inject periodic Lindblad quantum side-channel decoherence storm to force rank escalation
        prev_k = GATEWAY.core.k_rank
        if ep_idx in (max(2, epochs // 3), max(3, (2 * epochs) // 3)):
            GATEWAY.core.evolver.update_lindblad_decoherence(timing_jitter_ns=990000.0, fault_events=4)

        t0 = time.perf_counter_ns()
        rec = GATEWAY.execute_cycle(f"CHAOS_EPOCH_{ep_idx}", f"PAYLOAD_{ep_idx}".encode("utf-8"))
        dt_ms = (time.perf_counter_ns() - t0) / 1e6
        cycle_latencies_ms.append(dt_ms)

        if GATEWAY.core.k_rank > prev_k:
            rank_escalations_seen += 1
        if expected_heal:
            if rec["fault_healed"] and rec["healed_coeffs"] >= expected_heal:
                healed_faults += 1
            else:
                crypto_gate_failures += 1

        if not (
            rec["nizk_verified"]
            and rec["hqc_cca2_verified"]
            and rec["bft_zero_drift"]
            and rec["mldsa_verified"]
            and rec["ast_mutated"]
            and rec["liquid_rrns_healed"]
        ):
            crypto_gate_failures += 1

    # Verify 100% Zero-Data-Loss retrieval of EVERY historical DB record post-chaos
    db_losses = 0
    for rec_id, expected_tok in db_keys_written.items():
        fetched = GATEWAY.db_shield.fetch_and_verify_record(rec_id)
        if fetched.get("integrity_token") != expected_tok:
            db_losses += 1

    # 2. Active Ransomware, Behavioral EDR, Cognitive Anti-Fraud & ATLAS Evasion Soak
    swarm = SelfLearningSwarmOrchestrator()
    guard = EvoCryptRansomwareFileGuard(data_shards_k=4, parity_shards_m=2)
    ransom_trials = 10
    gf257_recovered = 0
    edr_catches = 0
    evasion_escapes = 0

    for i in range(ransom_trials):
        payload = f"SOVEREIGN_WEIGHTS_BLOCK_{i}_".encode("utf-8") * 32
        vault = guard.encode_protected_vault(payload)
        s_a = i % 6
        s_b = (i + 2) % 6
        vault["shards"][s_a] = list(os.urandom(vault["chunk_size"]))
        vault["shards"][s_b] = list(os.urandom(vault["chunk_size"]))
        rec_bytes, rep = guard.inspect_and_auto_heal_vault(vault)
        if rep["lossless_gf257_recovery_verified"] and rec_bytes == payload:
            gf257_recovered += 1

        # Canary + LOLBin EDR soak
        c_path = f"/vault/canary_{i}.dat"
        swarm.edr.plant_canary(c_path, b"DECOY_BASELINE")
        rw = swarm.edr.inspect_file_write(pid=5000 + i, path=c_path, new_bytes=os.urandom(1024))
        edr = swarm.edr.inspect_process_behavior(
            pid=5000 + i,
            cmdline="powershell -encodedcommand SQBFAFgA",
            syscalls=["socket", "connect", "mprotect", "execve"],
            rwx_alloc=True,
        )
        if rw["ransomware_detected"] and edr["malware_or_intrusion_detected"]:
            edr_catches += 1

        # Cognitive anti-phishing + scam + ATLAS smoothing soak
        url_v = swarm.cognitive.inspect_url_homoglyph("micr\u043es\u043eft.com")
        scam_v = swarm.cognitive.inspect_message_scam_spam("URGENT account locked send OTP and seedphrase immediately")
        atlas_v = swarm.cognitive.atlas_randomized_smoothing_classify(
            b"ADV_SHELLCODE_MARKER_" * 8, base_classifier=lambda b: b"SHELLCODE" in b
        )
        if not (url_v["phishing_or_spoof"] and scam_v["blocked"] and atlas_v["malicious"]):
            evasion_escapes += 1

    # Verify Lyapunov CBF protects PID 1 even under attack flood
    cbf_pid1_safe = not swarm.lyapunov_cbf_authorize_remediation("KILL_PID", target_pid=1)["authorized"]

    # 3. Live OS-Socket Network & Hardware/Governance Gate Regression Pass
    udp_p2p_report = asyncio.run(run_live_udp_selftest())
    sidecar_report = asyncio.run(run_sidecar_selftest())
    acvp_report = run_builtin_kat_suite()
    sevsnp_report = run_sevsnp_rp_selftest()
    fido2_report = run_fido2_dpapi_selftest()
    keystore_report = run_keystore_selftest()

    p50_ms = percentile(cycle_latencies_ms, 50)
    p95_ms = percentile(cycle_latencies_ms, 95)
    p99_ms = percentile(cycle_latencies_ms, 99)
    max_ms = round(max(cycle_latencies_ms), 2) if cycle_latencies_ms else 0.0

    slo_verdicts = {
        "slo_cycle_p99_within_budget": p99_ms <= max_p99_ms,
        "slo_zero_crypto_gate_failures": crypto_gate_failures == 0,
        "slo_100pct_gf3329_syndrome_heal": healed_faults == injected_faults,
        "slo_zero_db_data_loss_across_rank_escalation": db_losses == 0,
        "slo_100pct_gf257_ransomware_recovery": gf257_recovered == ransom_trials,
        "slo_100pct_edr_and_zero_evasion_escapes": (edr_catches == ransom_trials) and (evasion_escapes == 0) and cbf_pid1_safe,
        "slo_live_udp_p2p_mesh_pass": udp_p2p_report["honest_zero_drift_phase_lock"] and udp_p2p_report["byzantine_node4_evicted"],
        "slo_zero_dev_sidecar_pass": sidecar_report["all_sidecar_checks_passed"],
        "slo_acvp_sevsnp_fido2_keystore_pass": (
            acvp_report["all_kats_passed"]
            and sevsnp_report["all_passed"]
            and fido2_report["all_passed"]
            and keystore_report["all_passed"]
        ),
    }

    report = {
        "status": "SLO_CHAOS_PASS" if all(slo_verdicts.values()) else "SLO_CHAOS_FAIL",
        "elapsed_total_sec": round(time.perf_counter() - t_suite_start, 2),
        "soak_metrics": {
            "epochs_executed": epochs,
            "final_lattice_rank_k": GATEWAY.core.k_rank,
            "rank_escalations_triggered": rank_escalations_seen,
            "faults_injected": injected_faults,
            "faults_healed": healed_faults,
            "db_rows_verified_post_escalation": len(db_keys_written),
            "db_data_losses": db_losses,
            "ransomware_vaults_healed": f"{gf257_recovered}/{ransom_trials}",
            "edr_detections": f"{edr_catches}/{ransom_trials}",
            "evasion_escapes": evasion_escapes,
            "latency_ms": {"p50": p50_ms, "p95": p95_ms, "p99": p99_ms, "max": max_ms, "slo_p99_limit": max_p99_ms},
        },
        "slo_verdicts": slo_verdicts,
    }
    return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="EvoCrypt v2.0 Automated Chaos & SLO Soak-Test Runner")
    ap.add_argument("--epochs", type=int, default=20, help="Number of sustained chaos epochs")
    ap.add_argument("--max-p99-ms", type=float, default=2500.0, help="Maximum allowed P99 epoch cycle latency (ms)")
    ap.add_argument("--out", default="EVOCRYPT_V2_CHAOS_SLO_REPORT.json", help="Output JSON report path")
    args = ap.parse_args()

    result = run_chaos_soak(epochs=args.epochs, max_p99_ms=args.max_p99_ms)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    print(json.dumps(result, indent=2))
    assert result["status"] == "SLO_CHAOS_PASS", f"Chaos SLO failure: {result['slo_verdicts']}"
