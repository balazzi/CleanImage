#!/usr/bin/env python3
"""
EvoCrypt v2.0 Zero-Dependency Live E2E Integration Test Against `wrangler dev`
Exercises:
  1. `evocrypt_edge_shipper.py`  -> Offline WAL SQLite spool -> FIFO `/v2/cbom/ingest`
  2. `evocrypt_r2_archiver.py`   -> `/v2/archive/worm` (201 commit + 409 WORM overwrite lock)
  3. `/v2/alerts/webhook`        -> Bearer/HMAC auth + R2 WORM archival + live Slack/Discord POSTs
  4. `/v2/cbom/latest` & `/v2/archive/receipts` -> End-to-end Merkle & receipt verification

Modes:
  - Auto-spawn isolated `wrangler dev` (default):
      python3 test_edge_e2e_wrangler.py
  - Attach to an already-running `wrangler dev` server:
      python3 test_edge_e2e_wrangler.py --worker-url http://127.0.0.1:8787 --no-spawn
"""

import argparse
import hashlib
import hmac
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
from urllib.parse import urlparse, parse_qs

from evocrypt_core import EvoCryptEngine
from evocrypt_signatures import EvoCryptMLDSA, EvoCryptSLHDSARoot
from evocrypt_edge_shipper import EvoCryptEdgeTelemetryShipper
from evocrypt_r2_archiver import archive_file_to_r2_worm

TEST_HMAC_SECRET = hashlib.sha256(b"evocrypt-e2e-fixture-hmac").hexdigest()[:32]
TEST_ALERT_BEARER = hashlib.sha256(b"evocrypt-e2e-fixture-alert").hexdigest()[:32]
TEST_NODE_ID = "e2e-wrangler-node-01"


# ==================== 1. EMBEDDED MOCK SUPABASE + SLACK + DISCORD ====================
class DownstreamMockState:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.supabase_rows: List[Dict[str, Any]] = []
        self.slack_deliveries: List[Dict[str, Any]] = []
        self.discord_deliveries: List[Dict[str, Any]] = []


def start_mock_downstream_server() -> Tuple[ThreadingHTTPServer, DownstreamMockState, int]:
    state = DownstreamMockState()

    class MockHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _read_json(self) -> Dict[str, Any]:
            n = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(n) if n > 0 else b"{}"
            return json.loads(raw.decode("utf-8"))

        def _send(self, code: int, body: Any) -> None:
            data = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")
            ctype = "text/plain" if isinstance(body, str) else "application/json"
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/rest/v1/evocrypt_cbom_ledger":
                qs = parse_qs(parsed.query)
                node_param = qs.get("node_id", [""])[0]
                node_id = node_param[3:] if node_param.startswith("eq.") else node_param
                with state.lock:
                    rows = sorted(
                        (r for r in state.supabase_rows if r["node_id"] == node_id),
                        key=lambda r: r["epoch_id"],
                        reverse=True,
                    )
                self._send(200, rows[:1])
                return
            self._send(404, {"error": "MOCK_GET_NOT_FOUND"})

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/rest/v1/evocrypt_cbom_ledger":
                row = self._read_json()
                with state.lock:
                    existing = sorted(
                        (r for r in state.supabase_rows if r["node_id"] == row["node_id"]),
                        key=lambda r: r["epoch_id"],
                        reverse=True,
                    )
                    if existing:
                        last = existing[0]
                        if row["epoch_id"] <= last["epoch_id"]:
                            self._send(409, "EVOCRYPT_REPLAY_REJECTED: duplicate key or stale epoch")
                            return
                        if row["prev_ledger_hash"] != last["attestation_hash"]:
                            self._send(409, "EVOCRYPT_CHAIN_FORK_REJECTED: prev_ledger_hash mismatch")
                            return
                    state.supabase_rows.append(row)
                self._send(201, [row])
                return

            if parsed.path == "/mock/slack":
                with state.lock:
                    state.slack_deliveries.append(self._read_json())
                self._send(200, "ok")
                return

            if parsed.path == "/mock/discord":
                with state.lock:
                    state.discord_deliveries.append(self._read_json())
                self.send_response(204)
                self.end_headers()
                return

            self._send(404, {"error": "MOCK_POST_NOT_FOUND"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, name="evocrypt-mock-downstream", daemon=True)
    thread.start()
    return server, state, port


# ==================== 2. WRANGLER DEV PROCESS LIFECYCLE ====================
def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def resolve_wrangler_cmd() -> List[str]:
    if os.name == "nt":
        for exe in ("wrangler.cmd", "wrangler"):
            found = shutil.which(exe)
            if found:
                return [found]
        npx = shutil.which("npx.cmd") or shutil.which("npx")
        if npx:
            return [npx, "--yes", "wrangler"]
    else:
        found = shutil.which("wrangler")
        if found:
            return [found]
        npx = shutil.which("npx")
        if npx:
            return [npx, "--yes", "wrangler"]
    raise RuntimeError("Neither `wrangler` nor `npx` was found in PATH.")


def spawn_wrangler_dev(
    worker_dir: Path,
    worker_port: int,
    mock_port: int,
    persist_dir: Path,
) -> subprocess.Popen:
    cmd = resolve_wrangler_cmd() + [
        "dev",
        "--ip", "127.0.0.1",
        "--port", str(worker_port),
        "--persist-to", str(persist_dir),
        "--var", f"SUPABASE_URL:http://127.0.0.1:{mock_port}",
        "--var", f"SUPABASE_SERVICE_ROLE_KEY:{hashlib.sha256(b'e2e-sr').hexdigest()[:16]}",
        "--var", f"EVOCRYPT_INGEST_HMAC_SECRET:{TEST_HMAC_SECRET}",
        "--var", f"ALERTMANAGER_BEARER_TOKEN:{TEST_ALERT_BEARER}",
        "--var", f"SLACK_WEBHOOK_URL:http://127.0.0.1:{mock_port}/mock/slack",
        "--var", f"DISCORD_WEBHOOK_URL:http://127.0.0.1:{mock_port}/mock/discord",
    ]
    return subprocess.Popen(
        cmd,
        cwd=str(worker_dir),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def terminate_process_tree(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    else:
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()


def wait_for_worker_ready(worker_url: str, proc: Optional[subprocess.Popen], timeout_sec: float = 35.0) -> None:
    deadline = time.time() + timeout_sec
    probe_url = f"{worker_url.rstrip('/')}/v2/archive/receipts?node_id=readiness-probe"
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            logs = proc.stdout.read() if proc.stdout else ""
            raise RuntimeError(f"wrangler dev exited prematurely (rc={proc.returncode}):\n{logs[-1500:]}")
        try:
            with urllib.request.urlopen(probe_url, timeout=1.5) as resp:
                if resp.status == 200:
                    return
        except urllib.error.HTTPError as exc:
            if exc.code in (200, 400, 401, 404):
                return
        except Exception:
            time.sleep(0.4)
    raise TimeoutError(f"wrangler dev did not become ready at {worker_url} within {timeout_sec}s.")


# ==================== 3. HTTP HELPERS ====================
def http_json(url: str, method: str = "GET", headers: Optional[Dict[str, str]] = None, body: Optional[bytes] = None) -> Tuple[int, Dict[str, Any]]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="ignore")
        try:
            return exc.code, json.loads(raw)
        except ValueError:
            return exc.code, {"raw_error": raw}


def generate_real_evocrypt_records(count: int = 3) -> List[Dict[str, Any]]:
    """Generates authentic EvoCrypt v2.0 CBOM epochs using real SHA3-256 + ML-DSA + SLH-DSA."""
    core = EvoCryptEngine(initial_k=4, initial_eta=2)
    slh_root = EvoCryptSLHDSARoot(core.immutable_root_kek + b"E2E_SLH_ROOT_PAD")
    mldsa = EvoCryptMLDSA(core.immutable_root_kek)
    root_cert = slh_root.sign_sovereign_artifact(mldsa.tr)

    records: List[Dict[str, Any]] = []
    for idx in range(1, count + 1):
        if idx == 2:
            core.inject_adversarial_fault(shard_idx=1, coeff_idx=25, delta=1111)
        cycle_res, att = core.autonomous_cycle_and_encapsulate(f"WRANGLER_E2E_FRAME_{idx}".encode("utf-8"))
        sig = mldsa.sign_cbom_record(att.attestation_hash.encode("utf-8"))
        records.append({
            "epoch": att.epoch_id,
            "posture": att.algorithm_suite,
            "module_rank_k": att.module_rank_k,
            "core_svp_bits": att.core_svp_quantum_bits,
            "sp800_90b_min_entropy": att.sp800_90b_min_entropy_bpb,
            "lindblad_vn_entropy": att.lindblad_vn_entropy,
            "nizk_verified": True,
            "hqc_cca2_verified": True,
            "bft_zero_drift": True,
            "mldsa_verified": mldsa.verify_cbom_signature(att.attestation_hash.encode("utf-8"), sig),
            "prev_ledger_hash": att.prev_ledger_hash,
            "cbom_hash": att.attestation_hash,
            "slhdsa_root": root_cert["pk_root_hex"],
            "mldsa_c_tilde": sig["c_tilde_hex"],
        })
    return records


# ==================== 4. LIVE E2E INTEGRATION PIPELINE ====================
def run_e2e_suite(worker_url: str, mock_state: Optional[DownstreamMockState], tmp_dir: Path) -> Dict[str, Any]:
    worker_url = worker_url.rstrip("/")

    # ------------------------------------------------------------------
    # PHASE 1: evocrypt_edge_shipper.py (Offline Spool -> FIFO Live Sync)
    # ------------------------------------------------------------------
    spool_db = tmp_dir / "e2e_edge_spool.db"
    records = generate_real_evocrypt_records(count=3)

    # Enqueue all 3 epochs while shipper is stopped (simulates offline queue backlog)
    shipper = EvoCryptEdgeTelemetryShipper(
        worker_url=worker_url,
        hmac_secret=TEST_HMAC_SECRET,
        node_id=TEST_NODE_ID,
        spool_db_path=str(spool_db),
    )
    for rec in records:
        shipper.enqueue_epoch(rec)
    pre_stats = shipper.get_stats()
    assert pre_stats["pending_count"] == 3 and pre_stats["shipped_count"] == 0, f"Unexpected pre-start spool: {pre_stats}"

    # Start background FIFO shipper -> drains all 3 epochs live through `wrangler dev`
    shipper.start()
    deadline = time.time() + 15.0
    while time.time() < deadline:
        st = shipper.get_stats()
        if st["shipped_count"] == 3 and st["pending_count"] == 0:
            break
        time.sleep(0.25)
    post_stats = shipper.get_stats()
    shipper.stop()

    assert post_stats["shipped_count"] == 3 and post_stats["pending_count"] == 0, (
        f"Edge shipper failed to drain 3 epochs: {post_stats}"
    )
    assert post_stats["last_merkle_root"] and len(post_stats["last_merkle_root"]) == 64

    # Verify GET /v2/cbom/latest returns Epoch 3 with exact Merkle chain parity
    st_latest, latest_rows = http_json(f"{worker_url}/v2/cbom/latest?node_id={TEST_NODE_ID}")
    assert st_latest == 200 and isinstance(latest_rows, list) and len(latest_rows) == 1
    assert latest_rows[0]["epoch_id"] == 3
    assert latest_rows[0]["attestation_hash"] == records[-1]["cbom_hash"]
    assert latest_rows[0]["merkle_root"] == post_stats["last_merkle_root"]

    # Verify forked prev_ledger_hash is rejected with HTTP 409
    forked_obj = {
        "node_id": TEST_NODE_ID,
        "epoch": 4,
        "posture": records[-1]["posture"],
        "module_rank_k": 4,
        "core_svp_bits": records[-1]["core_svp_bits"],
        "sp800_90b_min_entropy": records[-1]["sp800_90b_min_entropy"],
        "lindblad_vn_entropy": records[-1]["lindblad_vn_entropy"],
        "syndrome_clean": True,
        "nizk_verified": True,
        "hqc_cca2_verified": True,
        "bft_zero_drift": True,
        "mldsa_verified": True,
        "prev_ledger_hash": "00" * 32,
        "slhdsa_root": records[-1]["slhdsa_root"],
        "mldsa_c_tilde": records[-1]["mldsa_c_tilde"],
    }
    canon_fork = (
        f"4|{forked_obj['posture']}|4|256|3329|"
        f"{forked_obj['sp800_90b_min_entropy']:.4f}|{forked_obj['core_svp_bits']:.2f}|"
        f"true|{forked_obj['lindblad_vn_entropy']:.4f}|{'00' * 32}"
    )
    forked_obj["cbom_hash"] = hashlib.sha3_256(canon_fork.encode("utf-8")).hexdigest()
    fork_raw = json.dumps(forked_obj, separators=(",", ":")).encode("utf-8")
    fork_ts = str(int(time.time()))
    fork_sig = hmac.new(TEST_HMAC_SECRET.encode(), f"{fork_ts}.".encode() + fork_raw, hashlib.sha256).hexdigest()
    fork_code, fork_body = http_json(
        f"{worker_url}/v2/cbom/ingest",
        method="POST",
        headers={"Content-Type": "application/json", "X-EvoCrypt-Timestamp": fork_ts, "X-EvoCrypt-Ingest-Sig": fork_sig},
        body=fork_raw,
    )
    assert fork_code == 409 and fork_body.get("error") == "SUPABASE_LEDGER_REJECTED", f"Fork not blocked: {fork_code} {fork_body}"

    # ------------------------------------------------------------------
    # PHASE 2: evocrypt_r2_archiver.py (201 WORM Commit + 409 Overwrite Lock)
    # ------------------------------------------------------------------
    sbom_file = tmp_dir / "EVOCRYPT_E2E_SBOM.json"
    sbom_content = json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "release": "v2.0.0-e2e",
        "nonce": os.urandom(8).hex(),
    }, sort_keys=True)
    sbom_file.write_text(sbom_content, encoding="utf-8")

    arch_resp = archive_file_to_r2_worm(
        file_path=sbom_file,
        artifact_type="sbom",
        release_tag="v2.0.0-e2e",
        node_id=TEST_NODE_ID,
        worker_url=worker_url,
        hmac_secret=TEST_HMAC_SECRET,
    )
    assert arch_resp["status"] == "ARCHIVED_R2_WORM"
    assert arch_resp["receipt"]["sha3_256"] == hashlib.sha3_256(sbom_file.read_bytes()).hexdigest()

    # Duplicate upload MUST fail closed with HTTP 409 WORM_OVERWRITE_PROHIBITED
    worm_409_blocked = False
    try:
        archive_file_to_r2_worm(
            file_path=sbom_file,
            artifact_type="sbom",
            release_tag="v2.0.0-e2e",
            node_id=TEST_NODE_ID,
            worker_url=worker_url,
            hmac_secret=TEST_HMAC_SECRET,
        )
    except urllib.error.HTTPError as exc:
        err_txt = exc.read().decode("utf-8", errors="ignore")
        worm_409_blocked = (exc.code == 409) and ("WORM_OVERWRITE_PROHIBITED" in err_txt)
    assert worm_409_blocked, "Duplicate R2 WORM overwrite was not blocked with HTTP 409!"

    # ------------------------------------------------------------------
    # PHASE 3: /v2/alerts/webhook (Auth + Critical R2 WORM + Slack/Discord)
    # ------------------------------------------------------------------
    alert_url = f"{worker_url}/v2/alerts/webhook"
    crit_payload = {
        "version": "4",
        "groupKey": "e2e-critical-group",
        "status": "firing",
        "receiver": "soc-critical-pager",
        "commonLabels": {"severity": "critical", "node": TEST_NODE_ID, "domain": "bedrock_edr"},
        "alerts": [{
            "status": "firing",
            "fingerprint": f"e2e{os.urandom(4).hex()}",
            "labels": {"alertname": "EvoCryptEdrRansomwareBlocked", "severity": "critical", "node": TEST_NODE_ID},
            "annotations": {
                "summary": f"Active ransomware contained on {TEST_NODE_ID}",
                "description": "Live Wrangler E2E test canary trip and SIGSTOP containment.",
            },
            "startsAt": "2026-12-28T23:59:00Z",
        }],
    }
    crit_raw = json.dumps(crit_payload).encode("utf-8")

    # 3A. Invalid Bearer token -> HTTP 401
    bad_auth_code, _ = http_json(
        alert_url, method="POST",
        headers={"Authorization": "Bearer invalid-token", "Content-Type": "application/json"},
        body=crit_raw,
    )
    assert bad_auth_code == 401, f"Expected 401 on bad Bearer, got {bad_auth_code}"

    # 3B. Valid Bearer + Valid Optional HMAC-SHA256 -> 200 + R2 WORM + Slack/Discord
    crit_hmac = hmac.new(TEST_HMAC_SECRET.encode(), crit_raw, hashlib.sha256).hexdigest()
    crit_code, crit_resp = http_json(
        alert_url, method="POST",
        headers={
            "Authorization": f"Bearer {TEST_ALERT_BEARER}",
            "X-EvoCrypt-Alert-Sig": crit_hmac,
            "Content-Type": "application/json",
        },
        body=crit_raw,
    )
    assert crit_code == 200 and crit_resp["worm_status"] == "ARCHIVED_R2_WORM", f"Critical alert failed: {crit_code} {crit_resp}"

    # 3C. Warning alert -> 200 + SKIPPED_NON_CRITICAL + #ffd700 formatting
    warn_payload = {
        "version": "4",
        "groupKey": "e2e-warn-group",
        "status": "firing",
        "receiver": "soc-ops-webhook",
        "commonLabels": {"severity": "warning", "node": TEST_NODE_ID, "domain": "edge_telemetry"},
        "alerts": [{
            "status": "firing",
            "fingerprint": "warn0001",
            "labels": {"alertname": "EvoCryptEdgeSpoolLagWarning", "severity": "warning", "node": TEST_NODE_ID},
            "annotations": {"summary": "Edge spool lag warning E2E"},
        }],
    }
    warn_code, warn_resp = http_json(
        alert_url, method="POST",
        headers={"Authorization": f"Bearer {TEST_ALERT_BEARER}", "Content-Type": "application/json"},
        body=json.dumps(warn_payload).encode("utf-8"),
    )
    assert warn_code == 200 and warn_resp["worm_status"] == "SKIPPED_NON_CRITICAL"

    # ------------------------------------------------------------------
    # PHASE 4: Verify Live Durable Object Receipts & Downstream Webhook Deliveries
    # ------------------------------------------------------------------
    rec_code, rec_json = http_json(f"{worker_url}/v2/archive/receipts?node_id={TEST_NODE_ID}")
    assert rec_code == 200 and rec_json["count"] >= 2, f"Expected >=2 WORM receipts (SBOM + Critical Alert): {rec_json}"
    receipt_types = {r["artifact_type"] for r in rec_json["receipts"]}
    assert {"sbom", "alert_incident"}.issubset(receipt_types)

    downstream_checks: Dict[str, Any] = {"mode": "external_worker_no_local_mock"}
    if mock_state is not None:
        with mock_state.lock:
            assert len(mock_state.supabase_rows) == 3
            assert len(mock_state.slack_deliveries) == 2
            assert len(mock_state.discord_deliveries) == 2
            assert mock_state.slack_deliveries[0]["attachments"][0]["color"] == "#ff3366"
            assert mock_state.slack_deliveries[1]["attachments"][0]["color"] == "#ffd700"
            assert mock_state.discord_deliveries[0]["embeds"][0]["color"] == 0xFF3366
            assert mock_state.discord_deliveries[1]["embeds"][0]["color"] == 0xFFD700
            downstream_checks = {
                "supabase_rows_committed": len(mock_state.supabase_rows),
                "slack_deliveries_verified": len(mock_state.slack_deliveries),
                "discord_deliveries_verified": len(mock_state.discord_deliveries),
            }

    return {
        "status": "LIVE_WRANGLER_E2E_PASS",
        "worker_url": worker_url,
        "phase1_edge_shipper": {
            "offline_spooled_and_drained_epochs": post_stats["shipped_count"],
            "latest_merkle_root": post_stats["last_merkle_root"],
            "forked_chain_rejected_409": True,
        },
        "phase2_r2_worm_archiver": {
            "sbom_r2_key": arch_resp["receipt"]["r2_key"],
            "duplicate_overwrite_blocked_409": worm_409_blocked,
        },
        "phase3_alertmanager_webhook": {
            "bad_bearer_rejected_401": True,
            "critical_alert_worm_key": crit_resp["worm_receipt"]["r2_key"],
            "warning_skipped_worm": True,
        },
        "phase4_durable_object_receipts": {
            "total_receipts": rec_json["count"],
            "worm_merkle_root": rec_json["worm_merkle_root"],
            "artifact_types": sorted(receipt_types),
        },
        "downstream_verifications": downstream_checks,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="EvoCrypt v2.0 Live E2E Integration Test Against `wrangler dev`")
    ap.add_argument("--worker-dir", default="./cloudflare-cbom-sink", help="Path to Cloudflare Worker directory")
    ap.add_argument("--worker-url", default="", help="Existing wrangler dev URL (requires --no-spawn)")
    ap.add_argument("--no-spawn", action="store_true", help="Do not spawn wrangler dev; connect to --worker-url")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="evocrypt_wrangler_e2e_") as td:
        tmp_dir = Path(td)
        mock_srv: Optional[ThreadingHTTPServer] = None
        mock_state: Optional[DownstreamMockState] = None
        wrangler_proc: Optional[subprocess.Popen] = None

        try:
            if args.no_spawn:
                if not args.worker_url:
                    raise SystemExit("--worker-url is required when using --no-spawn.")
                worker_url = args.worker_url
            else:
                mock_srv, mock_state, mock_port = start_mock_downstream_server()
                worker_port = pick_free_port()
                worker_url = f"http://127.0.0.1:{worker_port}"
                persist_dir = tmp_dir / "wrangler_state"
                persist_dir.mkdir(parents=True, exist_ok=True)

                print(f"[+] Mock Supabase/Slack/Discord listening on http://127.0.0.1:{mock_port}")
                print(f"[+] Spawning isolated `wrangler dev` on {worker_url} ...")
                wrangler_proc = spawn_wrangler_dev(Path(args.worker_dir), worker_port, mock_port, persist_dir)
                wait_for_worker_ready(worker_url, wrangler_proc, timeout_sec=35.0)
                print("[+] `wrangler dev` ready. Executing live 4-phase E2E suite ...")

            report = run_e2e_suite(worker_url, mock_state, tmp_dir)
            print(json.dumps(report, indent=2))
        finally:
            if wrangler_proc is not None:
                terminate_process_tree(wrangler_proc)
            if mock_srv is not None:
                mock_srv.shutdown()
                mock_srv.server_close()


if __name__ == "__main__":
    main()
