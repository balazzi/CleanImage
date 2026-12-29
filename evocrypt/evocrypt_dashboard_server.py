#!/usr/bin/env python3
"""
EvoCrypt v3.0 Unified Sovereign Command Center, Bedrock Orchestrator & Observability Server
Zero external dependencies (Python 3 standard library only).

Endpoints:
  GET  /                       -> Embedded void-black Sovereign Ops Console
  GET  /api/state              -> Live CBOM history, edge spool stats, HW attestation & Bedrock status
  GET  /api/bedrock/status     -> Active EDR, Cognitive Anti-Fraud, Swarm CBF & OTA slot status
  GET  /metrics                -> OpenMetrics 1.0 / Prometheus 0.0.4 telemetry exporter
  POST /api/step               -> Execute full 12-layer + Autonomous Engines cycle
  POST /api/inject_fault       -> Inject dual data + parity GF(3329) fault (tests in-flight auto-heal)
  POST /api/decohere           -> Trigger Lindblad decoherence spike (tests rank k escalation)
  POST /api/telemetry/event    -> Ingest EDR / Sidecar / Syndrome telemetry into Prometheus + SIEM JSONL
  POST /api/webauthn/{register,challenge,verify} -> FIDO2 hardware-key release gate
"""

import hmac
import json
import os
import secrets
import threading
import time
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Any, List
from urllib.parse import urlparse

from evocrypt_core import EvoCryptEngine
from evocrypt_signatures import EvoCryptMLDSA, EvoCryptSLHDSARoot, LatticeZKComplianceProver
from evocrypt_advanced_crypto import (
    EvoCryptHQCFailoverEngine,
    EvoCryptFHEBlindCompute,
    EvoCryptDatabaseShield,
)
from evocrypt_p2p_bft import EvoCryptP2PMeshBFT
from evocrypt_autonomous_engines import (
    EvoCryptASTMutator,
    EvoCryptLiquidComputeEngine,
    DynamicResourceOptimizer,
)
from evocrypt_bedrock_defense import SelfLearningSwarmOrchestrator
from evocrypt_edge_shipper import EvoCryptEdgeTelemetryShipper
from evocrypt_observability import EvoCryptMetricsRegistry, EvoCryptSIEMAuditSink
from evocrypt_dpapi_webauthn import WebAuthnHardwareReleaseGate, b64url_decode


class SovereignUnifiedGateway:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.node_id = os.environ.get("EVOCRYPT_NODE_ID", "sovereign-primary-01")
        self.api_token = os.environ.get("EVOCRYPT_API_TOKEN") or secrets.token_hex(24)
        self.metrics_token = os.environ.get("EVOCRYPT_METRICS_TOKEN", "")
        self.cors_origin = os.environ.get("EVOCRYPT_CORS_ORIGIN", "http://127.0.0.1:8088")

        data_dir = "/app/data" if os.path.isdir("/app/data") else "."
        ks_path = os.environ.get("EVOCRYPT_KEYSTORE_PATH", os.path.join(data_dir, "evocrypt_root_kek.keystore.json"))
        spool_path = os.environ.get("EVOCRYPT_SPOOL_DB", os.path.join(data_dir, "evocrypt_edge_spool.db"))
        siem_path = os.environ.get("EVOCRYPT_SIEM_JSONL_PATH", os.path.join(data_dir, "evocrypt_siem_audit.jsonl"))

        # 1. Core PQC + Yoshida Symplectic Engine backed by Persistent DPAPI/PCR Keystore
        self.core = EvoCryptEngine(initial_k=4, initial_eta=2, keystore_path=ks_path)
        self.slh_root = EvoCryptSLHDSARoot(self.core.immutable_root_kek + secrets.token_bytes(16))
        self.mldsa = EvoCryptMLDSA(self.core.immutable_root_kek)
        self.root_cert = self.slh_root.sign_sovereign_artifact(self.mldsa.tr)
        self.hqc = EvoCryptHQCFailoverEngine(self.core.immutable_root_kek)
        self.fhe = EvoCryptFHEBlindCompute(self.core.immutable_root_kek)
        self.bft_mesh = EvoCryptP2PMeshBFT(self.core.immutable_root_kek, total_nodes=7, max_byzantine_f=2)
        self.db_shield = EvoCryptDatabaseShield(db_path=":memory:", engine=self.core)
        self.optimizer = DynamicResourceOptimizer()
        self.swarm = SelfLearningSwarmOrchestrator()

        # 2. Observability, SIEM JSONL, Offline Edge Shipper & FIDO2 Release Gate
        self.metrics = EvoCryptMetricsRegistry(node_id=self.node_id)
        self.siem_sink = EvoCryptSIEMAuditSink(log_path=siem_path, node_id=self.node_id)
        self.edge_shipper = EvoCryptEdgeTelemetryShipper(node_id=self.node_id, spool_db_path=spool_path)
        self.edge_shipper.start()

        rp_id = os.environ.get("EVOCRYPT_WEBAUTHN_RP_ID", "localhost")
        origins = set(
            os.environ.get(
                "EVOCRYPT_WEBAUTHN_ORIGINS",
                "http://127.0.0.1:8080,http://localhost:8080,http://127.0.0.1:8088,http://localhost:8088",
            ).split(",")
        )
        self.fido2_gate = WebAuthnHardwareReleaseGate(rp_id=rp_id, allowed_origins=origins, require_uv=True)
        self.history: List[Dict[str, Any]] = []

    def execute_cycle(self, operation: str, payload: bytes) -> Dict[str, Any]:
        with self.lock:
            t0 = time.perf_counter_ns()
            cycle_res, att = self.core.autonomous_cycle_and_encapsulate(payload)

            zk_proof = LatticeZKComplianceProver.generate_nizk_proof(
                self.core.A_ntt, self.core.s_vec, self.core.e_vec, self.core.b_ntt, self.core.epoch
            )
            zk_ok = LatticeZKComplianceProver.verify_nizk_proof(self.core.A_ntt, self.core.b_ntt, zk_proof)

            hqc_ct, k_hqc_enc = self.hqc.encapsulate_code_based()
            hqc_ok = hmac.compare_digest(k_hqc_enc, self.hqc.decapsulate_code_based(hqc_ct))

            bft_res = self.bft_mesh.run_bft_gossip_epoch()

            _, ast_meta = EvoCryptASTMutator.mutate_and_verify(
                "def mix_tag(x):\n    return (x * 17 + 3329) % 3329\n",
                "mix_tag",
                bytes.fromhex(att.attestation_hash),
                [((42,), (42 * 17 + 3329) % 3329), ((999,), (999 * 17 + 3329) % 3329)],
            )
            shards = EvoCryptLiquidComputeEngine.rrns_encode(123456789)
            shards[2] = (shards[2] + 99) % 269
            rec_val, rrns_healed, _ = EvoCryptLiquidComputeEngine.rrns_decode_and_heal(shards)

            hw_meta = self.db_shield.tee_kek.get_attestation_metadata()
            bundle = json.dumps({
                "operation": operation,
                "attestation": asdict(att),
                "hw_attestation": hw_meta,
                "zk_c_seed": zk_proof["c_seed_hex"],
                "bft_hash": bft_res["synchronized_cluster_key_hash"],
            }, sort_keys=True).encode("utf-8")
            sig = self.mldsa.sign_cbom_record(bundle)
            sig_ok = self.mldsa.verify_cbom_signature(bundle, sig)

            latency_ms = round((time.perf_counter_ns() - t0) / 1e6, 2)
            opt = self.optimizer.optimize_step(latency_ms, att.lindblad_vn_entropy, self.core.k_rank, cpu_load_pct=22.0)

            record = {
                "node_id": self.node_id,
                "epoch": self.core.epoch,
                "operation": operation,
                "posture": cycle_res["posture"],
                "module_rank_k": cycle_res["module_rank_k"],
                "core_svp_bits": cycle_res["core_svp_quantum_bits"],
                "lindblad_vn_entropy": att.lindblad_vn_entropy,
                "sp800_90b_min_entropy": att.sp800_90b_min_entropy_bpb,
                "prev_ledger_hash": att.prev_ledger_hash,
                "cbom_hash": att.attestation_hash,
                "hw_attestation_mode": hw_meta["hw_attestation_mode"],
                "keystore_mode": self.core.keystore_mode,
                "fault_healed": cycle_res["fault_detected_and_healed"],
                "healed_coeffs": cycle_res["healed_coefficients"],
                "nizk_verified": zk_ok,
                "nizk_zs_norm": zk_proof["max_zs_norm"],
                "hqc_cca2_verified": hqc_ok,
                "bft_zero_drift": bft_res["zero_drift_phase_lock_verified"],
                "bft_isolated_nodes": bft_res["byzantine_nodes_isolated"],
                "ast_mutated": ast_meta["mutated"],
                "liquid_rrns_healed": rrns_healed and (rec_val == 123456789),
                "mldsa_verified": sig_ok,
                "mldsa_c_tilde": sig["c_tilde_hex"],
                "slhdsa_root": self.root_cert["pk_root_hex"],
                "optimizer": opt,
                "latency_ms": latency_ms,
                "phase_q": [round(x, 4) for x in self.core.oscillator.q_phase[:12]],
                "phase_p": [round(x, 4) for x in self.core.oscillator.p_phase[:12]],
            }
            if len(self.history) >= 1000:
                self.history = self.history[-500:]
            self.history.append(record)
            self.edge_shipper.enqueue_epoch(record)
            self.metrics.record_cycle(record)

            st = self.edge_shipper.get_stats()
            self.metrics.update_edge_spool(st["pending_count"], st["shipped_count"], st["oldest_pending_lag_seconds"])
            self.siem_sink.emit(
                event_type="cbom_epoch",
                severity="high" if record["fault_healed"] else "info",
                outcome="success",
                details={
                    "epoch": record["epoch"],
                    "posture": record["posture"],
                    "module_rank_k": record["module_rank_k"],
                    "core_svp_bits": record["core_svp_bits"],
                    "lindblad_vn_entropy": record["lindblad_vn_entropy"],
                    "healed_coeffs": record["healed_coeffs"],
                    "cbom_hash": record["cbom_hash"],
                    "hw_attestation_mode": record["hw_attestation_mode"],
                },
            )
            return record


GATEWAY = SovereignUnifiedGateway()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _add_cors(self) -> None:
        self.send_header("Access-Control-Allow-Origin", GATEWAY.cors_origin)
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-EvoCrypt-Token, Authorization")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")

    def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self._add_cors()
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _check_auth(self) -> bool:
        tok = self.headers.get("X-EvoCrypt-Token", "")
        return hmac.compare_digest(tok, GATEWAY.api_token)

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._add_cors()
        self.end_headers()

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/state":
            self._send_json(200, {
                "node_id": GATEWAY.node_id,
                "history": GATEWAY.history[-50:],
                "edge_shipper": GATEWAY.edge_shipper.get_stats(),
                "hw_attestation": GATEWAY.db_shield.tee_kek.get_attestation_metadata(),
                "keystore_mode": GATEWAY.core.keystore_mode,
            })
        elif path == "/api/bedrock/status":
            self._send_json(200, {
                "contained_pids": sorted(GATEWAY.swarm.edr.contained_pids),
                "cbf_availability_budget": round(GATEWAY.swarm.service_availability_budget, 3),
                "swarm_weights": GATEWAY.swarm.global_weights,
                "siem_events_emitted": GATEWAY.siem_sink.seq,
            })
        elif path == "/metrics":
            if GATEWAY.metrics_token:
                auth = self.headers.get("Authorization", "")
                got = auth[7:].strip() if auth.startswith("Bearer ") else self.headers.get("X-EvoCrypt-Token", "")
                if not hmac.compare_digest(got, GATEWAY.metrics_token):
                    self.send_error(401, "UNAUTHORIZED_METRICS_SCRAPE")
                    return
            st = GATEWAY.edge_shipper.get_stats()
            GATEWAY.metrics.update_edge_spool(st["pending_count"], st["shipped_count"], st["oldest_pending_lag_seconds"])
            accept = self.headers.get("Accept", "")
            use_om = ("application/openmetrics-text" in accept) or ("text/plain" not in accept)
            ctype, body = GATEWAY.metrics.render(openmetrics=use_om)
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/":
            msg = json.dumps({
                "service": "EvoCrypt v3.0 Sovereign Command Center",
                "endpoints": ["/api/state", "/api/bedrock/status", "/metrics", "/api/step", "/api/inject_fault", "/api/decohere", "/api/telemetry/event", "/api/webauthn/register"],
                "webgpu_hud": GATEWAY.cors_origin,
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)
        else:
            self.send_error(404)

    def do_POST(self) -> None:
        if not self._check_auth():
            self._send_json(401, {"error": "UNAUTHORIZED_MISSING_EVOCRYPT_TOKEN"})
            return
        path = urlparse(self.path).path
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "INVALID_CONTENT_LENGTH"})
            return
        if length < 0 or length > 65_536:
            self._send_json(413, {"error": "PAYLOAD_TOO_LARGE"})
            return
        if length > 0:
            try:
                parsed_body = json.loads(self.rfile.read(length).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                self._send_json(400, {"error": "INVALID_JSON_BODY"})
                return
            if not isinstance(parsed_body, dict):
                self._send_json(400, {"error": "EXPECTED_JSON_OBJECT"})
                return
            body = parsed_body
        else:
            body = {}

        if path == "/api/step":
            GATEWAY.execute_cycle("SOVEREIGN_TX", b"NOMINAL_TX")
            self._send_json(200, {"history": GATEWAY.history[-50:]})
        elif path == "/api/inject_fault":
            GATEWAY.core.inject_adversarial_fault(shard_idx=1, coeff_idx=77, delta=1888)
            GATEWAY.core.inject_adversarial_fault(shard_idx=-2, coeff_idx=12, delta=555)
            GATEWAY.execute_cycle("FAULT_RECOVERY_TX", b"FAULT_TEST")
            self._send_json(200, {"history": GATEWAY.history[-50:]})
        elif path == "/api/decohere":
            GATEWAY.core.evolver.update_lindblad_decoherence(980000.0, fault_events=3)
            GATEWAY.core.inject_adversarial_fault(shard_idx=2, coeff_idx=19, delta=1444)
            GATEWAY.execute_cycle("QUANTUM_ESCALATION_TX", b"DECOHERE_TEST")
            self._send_json(200, {"history": GATEWAY.history[-50:]})
        elif path == "/api/telemetry/event":
            ev_type = str(body.get("type", ""))
            try:
                count = max(0, min(10_000, int(body.get("count", 1))))
            except (TypeError, ValueError):
                self._send_json(400, {"error": "INVALID_EVENT_COUNT"})
                return
            if ev_type == "edr_block":
                GATEWAY.metrics.inc_edr_block(str(body.get("category", "malware")), count)
                GATEWAY.siem_sink.emit("edr_block", "critical", "success", body)
            elif ev_type == "sidecar_drop":
                GATEWAY.metrics.inc_sidecar_drop(str(body.get("reason", "http_scam_atlas")), count)
                GATEWAY.siem_sink.emit("sidecar_drop", "high", "success", body)
            elif ev_type == "syndrome_heal":
                GATEWAY.metrics.inc_syndrome_heal(str(body.get("target", "data_shard")), count)
                GATEWAY.siem_sink.emit("syndrome_heal", "high", "success", body)
            else:
                self._send_json(400, {"error": "UNSUPPORTED_TELEMETRY_EVENT_TYPE"})
                return
            self._send_json(202, {"accepted": True, "siem_seq": GATEWAY.siem_sink.seq})
        elif path in ("/api/webauthn/register", "/api/webauthn/challenge", "/api/webauthn/verify"):
            try:
                if path == "/api/webauthn/register":
                    cid = GATEWAY.fido2_gate.register_credential_sec1(
                        b64url_decode(body["credential_id_b64u"]),
                        body["operator_name"],
                        b64url_decode(body["sec1_pub_b64u"]),
                    )
                    self._send_json(200, {"registered": True, "credential_id": cid})
                elif path == "/api/webauthn/challenge":
                    self._send_json(200, GATEWAY.fido2_gate.issue_release_challenge(body["operation"], body["artifact_sha3_hex"]))
                else:
                    receipt = GATEWAY.fido2_gate.verify_release_assertion(
                        body["credential_id_b64u"],
                        b64url_decode(body["authenticator_data_b64u"]),
                        b64url_decode(body["client_data_json_b64u"]),
                        b64url_decode(body["signature_der_b64u"]),
                        body["expected_artifact_sha3_hex"],
                    )
                    GATEWAY.siem_sink.emit("fido2_release_authorized", "info", "success", receipt)
                    self._send_json(200, receipt)
            except (KeyError, TypeError, ValueError) as exc:
                self._send_json(400, {"error": str(exc)})
        else:
            self.send_error(404)


if __name__ == "__main__":
    GATEWAY.execute_cycle("BOOT_GENESIS_ATTESTATION", b"EVOCRYPT_V3_BOOT")
    host = os.environ.get("EVOCRYPT_HOST", "127.0.0.1")
    port = int(os.environ.get("EVOCRYPT_PORT", "8080"))
    srv = ThreadingHTTPServer((host, port), Handler)
    print(f"[+] EvoCrypt v3.0 Unified Sovereign Server listening on http://{host}:{port}", flush=True)
    srv.serve_forever()
