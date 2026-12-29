#!/usr/bin/env python3
"""
EvoCrypt v2.0 Deep Layer 10: Constant-Time Welch's t-Test (dudect),
Differential Algebraic Fuzzer, and 12-Layer Adversarial Red-Team Chaos Suite.
Zero external dependencies.
"""

import hmac
import json
import math
import os
import secrets
import time
from typing import Dict, Any

from evocrypt_core import (
    Q, N, EvoCryptEngine, LatticeSyndromeHealer,
    ntt_forward, ntt_inverse, ntt_poly_mul, poly_add, poly_sub,
)
from evocrypt_signatures import EvoCryptMLDSA, EvoCryptSLHDSARoot, LatticeZKComplianceProver
from evocrypt_advanced_crypto import (
    EvoCryptHQCFailoverEngine,
    EvoCryptFHEBlindCompute,
    EvoCryptSiliconTEEVault,
    EvoCryptRansomwareFileGuard,
    EvoCryptDatabaseShield,
    T_PLAIN_FHE,
)
from evocrypt_p2p_bft import ShamirLatticeThresholdEngine, EvoCryptP2PMeshBFT
from evocrypt_autonomous_engines import (
    EvoCryptASTMutator,
    EvoCryptLiquidComputeEngine,
    DynamicResourceOptimizer,
)


class OnlineMoments:
    """Welford's online algorithm for numerically stable streaming variance."""

    def __init__(self):
        self.n = 0
        self.mean = 0.0
        self.m2 = 0.0

    def push(self, x: float) -> None:
        self.n += 1
        delta = x - self.mean
        self.mean += delta / self.n
        self.m2 += delta * (x - self.mean)

    @property
    def variance(self) -> float:
        return self.m2 / (self.n - 1) if self.n > 1 else 0.0


class EvoCryptConstantTimeAndChaosAuditor:
    @staticmethod
    def run_dudect_timing_audit(trials: int = 600) -> Dict[str, Any]:
        """
        Pre-generates both classes before timing so CSPRNG overhead never skews
        Welch's t-statistic, and trims top 5% OS scheduler jitter outliers.
        """
        base_fixed = [((i * 73 + 512) % (Q - 260)) + 260 for i in range(N)]
        fixed_polys = [list(base_fixed) for _ in range(trials // 2)]
        random_polys = [[260 + secrets.randbelow(Q - 260) for _ in range(N)] for _ in range(trials // 2)]
        schedule = [0] * (trials // 2) + [1] * (trials // 2)
        for idx in range(len(schedule) - 1, 0, -1):
            sw = secrets.randbelow(idx + 1)
            schedule[idx], schedule[sw] = schedule[sw], schedule[idx]
        fixed_samples, rand_samples = [], []
        fi = ri = 0

        for step, cls in enumerate(schedule):
            if cls == 0:
                fp = fixed_polys[fi]
                fi += 1
                t0 = time.perf_counter_ns()
                _ = ntt_inverse(ntt_forward(fp))
                dt = float(time.perf_counter_ns() - t0)
                if step >= 40:
                    fixed_samples.append(dt)
            else:
                rp = random_polys[ri]
                ri += 1
                t0 = time.perf_counter_ns()
                _ = ntt_inverse(ntt_forward(rp))
                dt = float(time.perf_counter_ns() - t0)
                if step >= 40:
                    rand_samples.append(dt)

        # Trim upper 5% OS preemption spikes (standard dudect cropping)
        def trim_stats(vals):
            s = sorted(vals)
            cut = max(1, int(len(s) * 0.95))
            m = OnlineMoments()
            for v in s[:cut]:
                m.push(v)
            return m

        m_fix = trim_stats(fixed_samples)
        m_rnd = trim_stats(rand_samples)
        denom = math.sqrt((m_fix.variance / m_fix.n) + (m_rnd.variance / m_rnd.n))
        t_stat = abs(m_fix.mean - m_rnd.mean) / max(denom, 1e-9)

        return {
            "samples_per_class": m_fix.n,
            "welch_t_statistic": round(t_stat, 4),
            "constant_time_threshold": 4.5,
            "timing_leakage_free": t_stat < 4.5,
        }

    @staticmethod
    def run_differential_algebraic_fuzzer(iterations: int = 100) -> Dict[str, Any]:
        """Single-pass algebraic fuzzer covering NTT linearity, data-shard heal, and parity-shard heal."""
        healer = LatticeSyndromeHealer(k_rank=4)
        ntt_passes = 0
        data_heal_passes = 0
        parity_heal_passes = 0

        for _ in range(iterations):
            a = [secrets.randbelow(Q) for _ in range(N)]
            b = [secrets.randbelow(Q) for _ in range(N)]
            if ntt_inverse(poly_add(ntt_forward(a), ntt_forward(b))) == poly_add(a, b):
                ntt_passes += 1

            s_orig = [[secrets.randbelow(Q) for _ in range(N)] for _ in range(4)]
            p0, p1 = healer.compute_parities(s_orig)

            # Fuzz single data-shard fault
            s_bad = [list(p) for p in s_orig]
            sh, cf, dl = secrets.randbelow(4), secrets.randbelow(N), 1 + secrets.randbelow(Q - 1)
            s_bad[sh][cf] = (s_bad[sh][cf] + dl) % Q
            hs, hp0, hp1, det, cnt, unrec = healer.verify_and_heal(s_bad, p0, p1)
            if det and cnt == 1 and not unrec and hs == s_orig and hp0 == p0 and hp1 == p1:
                data_heal_passes += 1

            # Fuzz single parity-shard fault (p0 or p1)
            p0_bad, p1_bad = list(p0), list(p1)
            cf2, dl2 = secrets.randbelow(N), 1 + secrets.randbelow(Q - 1)
            if secrets.randbits(1) == 0:
                p0_bad[cf2] = (p0_bad[cf2] + dl2) % Q
            else:
                p1_bad[cf2] = (p1_bad[cf2] + dl2) % Q
            hs2, hp02, hp12, det2, cnt2, unrec2 = healer.verify_and_heal(s_orig, p0_bad, p1_bad)
            if det2 and cnt2 == 1 and not unrec2 and hs2 == s_orig and hp02 == p0 and hp12 == p1:
                parity_heal_passes += 1

        return {
            "fuzz_iterations": iterations,
            "ntt_linearity_pass": f"{ntt_passes}/{iterations}",
            "gf3329_data_shard_heal_pass": f"{data_heal_passes}/{iterations}",
            "gf3329_parity_shard_heal_pass": f"{parity_heal_passes}/{iterations}",
            "zero_algebraic_failures": (
                ntt_passes == iterations
                and data_heal_passes == iterations
                and parity_heal_passes == iterations
            ),
        }

    @staticmethod
    def run_redteam_adversarial_suite() -> Dict[str, bool]:
        """Attacks every cryptographic & systems boundary to verify fail-closed enforcement."""
        results: Dict[str, bool] = {}

        # 1. ML-KEM IND-CCA2 Tampered Ciphertext Implicit Rejection
        core = EvoCryptEngine(initial_k=4, initial_eta=2)
        ct, ss_good = core.mlkem_encapsulate()
        ct_tampered = {"u": [list(p) for p in ct["u"]], "v": list(ct["v"]), "ct_hash": ct["ct_hash"]}
        ct_tampered["v"][0] = (ct_tampered["v"][0] + 1) % Q
        results["mlkem_cca2_tamper_rejected"] = not hmac.compare_digest(ss_good, core.mlkem_decapsulate(ct_tampered))

        # 2. HQC IND-CCA2 Tampered Ciphertext Implicit Rejection & No Plaintext Leak
        hqc = EvoCryptHQCFailoverEngine(core.immutable_root_kek)
        hct, hk_good = hqc.encapsulate_code_based()
        hct_bad = {"u": hct["u"] ^ 1, "v": hct["v"], "d_hex": hct["d_hex"]}
        results["hqc_no_plaintext_leak"] = "m_check" not in hct
        results["hqc_cca2_tamper_rejected"] = not hmac.compare_digest(hk_good, hqc.decapsulate_code_based(hct_bad))

        # 3. ML-DSA Signature Tamper & Malformed Shape Rejection
        mldsa = EvoCryptMLDSA(core.immutable_root_kek)
        sig = mldsa.sign_cbom_record(b"VALID_CBOM")
        results["mldsa_valid_pass"] = mldsa.verify_cbom_signature(b"VALID_CBOM", sig)
        results["mldsa_tamper_rejected"] = not mldsa.verify_cbom_signature(b"TAMPERED_CBOM", sig)
        results["mldsa_bad_shape_rejected"] = not mldsa.verify_cbom_signature(b"VALID_CBOM", {"c_tilde_hex": "00" * 32, "z": []})

        # 4. SLH-DSA Multi-Layer Hypertree Tamper Rejection
        slh = EvoCryptSLHDSARoot(core.immutable_root_kek + b"0123456789ABCDEF")
        slh_sig = slh.sign_sovereign_artifact(mldsa.tr)
        results["slhdsa_valid_pass"] = EvoCryptSLHDSARoot.verify_sovereign_artifact(mldsa.tr, slh_sig)
        results["slhdsa_tamper_rejected"] = not EvoCryptSLHDSARoot.verify_sovereign_artifact(mldsa.tr + b"X", slh_sig)

        # 5. Lattice NIZK Forgery Rejection
        zk = LatticeZKComplianceProver.generate_nizk_proof(core.A_ntt, core.s_vec, core.e_vec, core.b_ntt, 1)
        results["nizk_valid_pass"] = LatticeZKComplianceProver.verify_nizk_proof(core.A_ntt, core.b_ntt, zk)
        zk_bad = dict(zk, epoch_id=999)
        results["nizk_replay_epoch_rejected"] = not LatticeZKComplianceProver.verify_nizk_proof(core.A_ntt, core.b_ntt, zk_bad)

        # 6. Full-Modulus BFV Homomorphic Computation Accuracy (mod 257)
        fhe = EvoCryptFHEBlindCompute(core.immutable_root_kek)
        v1, v2 = [12, 44, 100, 250, 7, 19, 88, 3], [5, 199, 20, 10, 99, 1, 42, 200]
        ct_sum = fhe.homomorphic_add(fhe.homomorphic_scalar_mul(fhe.encrypt_vector(v1), 3), fhe.encrypt_vector(v2))
        results["bfv_fhe_exact_eval"] = fhe.decrypt_vector(ct_sum, 8) == [(3 * a + b) % T_PLAIN_FHE for a, b in zip(v1, v2)]

        # 7. DB Shield Tamper Detection + Persistence Across Rank Escalation
        db = EvoCryptDatabaseShield(":memory:", engine=core)
        db.insert_protected_record("VAULT-1", {"secret": "ALPHA"})
        core.evolver.update_lindblad_decoherence(990000.0, fault_events=4)
        core.autonomous_cycle_and_encapsulate(b"TRIGGER_RANK_UP")
        results["db_survives_rank_escalation"] = (db.fetch_and_verify_record("VAULT-1")["secret"] == "ALPHA")
        with db.conn:
            db.conn.execute("UPDATE sovereign_vault_records SET ciphertext_hex = 'deadbeef' WHERE record_id = 'VAULT-1'")
        try:
            db.fetch_and_verify_record("VAULT-1")
            results["db_tamper_detected"] = False
        except RuntimeError:
            results["db_tamper_detected"] = True

        # 8. GF(257) File Guard 2-Shard Ransomware Destruction Recovery
        guard = EvoCryptRansomwareFileGuard(4, 2)
        payload = bytes(range(256)) * 2
        vault = guard.encode_protected_vault(payload)
        vault["shards"][1] = list(os.urandom(vault["chunk_size"]))
        vault["shards"][4] = list(os.urandom(vault["chunk_size"]))
        rec_bytes, rep = guard.inspect_and_auto_heal_vault(vault)
        results["ransomware_2shard_heal"] = rep["lossless_gf257_recovery_verified"] and (rec_bytes == payload)

        # 9. Silicon TEE Order-d Masking & Zeroization
        raw_k, ch = secrets.token_bytes(32), secrets.token_bytes(32)
        tee = EvoCryptSiliconTEEVault(raw_k, masking_order_d=4)
        results["tee_masked_xor_exact"] = tee.execute_masked_xor_transform(ch) == bytes(a ^ b for a, b in zip(ch, raw_k))
        tee.wipe()
        results["tee_ram_zeroized"] = all(all(b == 0 for b in sh) for sh in tee.shares)

        # 10. Asymmetric ML-DSA BFT P2P Mesh + Shamir (5-of-7)
        shamir = ShamirLatticeThresholdEngine(7, 5)
        sh_map = shamir.split_lattice_secret(core.s_vec[:4])
        results["shamir_5of7_exact"] = shamir.lagrange_reconstruct({i: sh_map[i] for i in (1, 3, 4, 6, 7)}) == core.s_vec[:4]
        mesh = EvoCryptP2PMeshBFT(core.immutable_root_kek, 7, 2)
        bft_rep = mesh.run_bft_gossip_epoch()
        results["bft_asymmetric_lock_and_isolate"] = (
            bft_rep["zero_drift_phase_lock_verified"] and bft_rep["byzantine_nodes_isolated"] == [6, 7]
        )

        # 11. AST-Mutator Rollback Safety + Liquid Compute RRNS/CRT + Optimizer
        fn_ok, ast_meta = EvoCryptASTMutator.mutate_and_verify(
            "def f(x):\n    return (x * 17 + 42) % 3329\n", "f", b"SEED" * 8, [((10,), 212)]
        )
        shards = EvoCryptLiquidComputeEngine.rrns_encode(98765432)
        shards[5] = (shards[5] + 77) % 281
        val_rec, healed, bad = EvoCryptLiquidComputeEngine.rrns_decode_and_heal(shards)
        plan = EvoCryptLiquidComputeEngine.sinkhorn_optimal_transport([0.5, 0.5], [0.5, 0.5], [[0.1, 0.9], [0.8, 0.2]])
        opt = DynamicResourceOptimizer().optimize_step(45.0, 0.72, 4, 30.0)
        results["ast_mutator_verified"] = ast_meta["mutated"] and fn_ok(10) == 212
        results["liquid_rrns_and_sinkhorn_ok"] = healed and bad == [5] and val_rec == 98765432 and plan[0][0] > plan[0][1]
        results["optimizer_cnsa_floor_ok"] = opt["recommended_rank_k"] >= 5

        return results


if __name__ == "__main__":
    ct = EvoCryptConstantTimeAndChaosAuditor.run_dudect_timing_audit(trials=600)
    fuzz = EvoCryptConstantTimeAndChaosAuditor.run_differential_algebraic_fuzzer(iterations=100)
    red = EvoCryptConstantTimeAndChaosAuditor.run_redteam_adversarial_suite()

    report = {
        "dudect_audit": ct,
        "differential_fuzzer": fuzz,
        "redteam_chaos_suite": red,
        "all_redteam_passed": all(red.values()),
    }
    print(json.dumps(report, indent=2))
    assert fuzz["zero_algebraic_failures"], "Algebraic fuzzer detected a failure!"
    assert report["all_redteam_passed"], f"Red-team failures: {[k for k, v in red.items() if not v]}"
