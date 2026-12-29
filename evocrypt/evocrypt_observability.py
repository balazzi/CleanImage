#!/usr/bin/env python3
"""
EvoCrypt v2.0 Zero-Dependency OpenMetrics 1.0 / Prometheus Exporter & Hash-Chained SIEM JSONL Sink
Exposes:
  - Lattice rank k, Core-SVP quantum bits, SP 800-90B min-entropy
  - Lindblad Von Neumann entropy S(rho) & BFT isolated node count
  - GF(3329) syndrome healed coefficient counters (data / parity / total)
  - Behavioral EDR blocks (ransomware / malware / cbf_protected)
  - Zero-Dev Sidecar drops (dns_homoglyph / https_phishing / http_scam_atlas)
  - Offline SQLite edge spool pending count, shipped counter & real wall-clock lag (seconds)
  - Fixed-bucket cycle execution duration histogram

Zero external dependencies (Python 3 standard library only).
Run self-test:
  python3 evocrypt_observability.py --selftest
"""

import datetime
import hashlib
import hmac
import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Dict, List, Tuple, Any, Optional

OPENMETRICS_CONTENT_TYPE = "application/openmetrics-text; version=1.0.0; charset=utf-8"
PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
LATENCY_BUCKETS_SEC = (0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)


def _escape_label(val: str) -> str:
    return val.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _fmt_labels(labels: Dict[str, str]) -> str:
    if not labels:
        return ""
    pairs = [f'{k}="{_escape_label(str(v))}"' for k, v in sorted(labels.items())]
    return "{" + ",".join(pairs) + "}"


class EvoCryptMetricsRegistry:
    """Thread-safe zero-dependency OpenMetrics 1.0 & Prometheus 0.0.4 registry."""

    def __init__(self, node_id: str = "sovereign-primary-01"):
        self._lock = threading.RLock()
        self.node_id = node_id
        self.created_ts = round(time.time(), 3)

        # Core cryptographic & physics gauges
        self.lattice_rank_k: int = 4
        self.core_svp_bits: float = 299.18
        self.lindblad_vn_entropy: float = 0.0
        self.sp800_90b_min_entropy: float = 0.0
        self.bft_isolated_nodes: int = 0
        self.hw_attestation_mode: str = "OS_KERNEL_SOFTWARE_PCR"
        self.compliance_gates: Dict[str, int] = {"nizk": 1, "hqc": 1, "bft": 1, "mldsa": 1}

        # Monotonic counters (OpenMetrics `_total` semantics)
        self.epochs_total: int = 0
        self.syndrome_healed_total: Dict[str, int] = {"data_shard": 0, "parity_shard": 0, "combined": 0}
        self.edr_blocks_total: Dict[str, int] = {"ransomware": 0, "malware": 0, "cbf_protected": 0}
        self.sidecar_drops_total: Dict[str, int] = {"dns_homoglyph": 0, "https_phishing": 0, "http_scam_atlas": 0}

        # Edge spool lag gauges & counter
        self.edge_spool_pending: int = 0
        self.edge_spool_shipped_total: int = 0
        self.edge_spool_lag_seconds: float = 0.0

        # Cycle duration histogram (seconds)
        self._bucket_counts: List[int] = [0] * (len(LATENCY_BUCKETS_SEC) + 1)
        self._latency_sum_sec: float = 0.0
        self._latency_count: int = 0

    def record_cycle(self, rec: Dict[str, Any]) -> None:
        with self._lock:
            self.epochs_total += 1
            self.lattice_rank_k = int(rec.get("module_rank_k", self.lattice_rank_k))
            self.core_svp_bits = float(rec.get("core_svp_bits", self.core_svp_bits))
            self.lindblad_vn_entropy = float(rec.get("lindblad_vn_entropy", self.lindblad_vn_entropy))
            self.sp800_90b_min_entropy = float(rec.get("sp800_90b_min_entropy", self.sp800_90b_min_entropy))
            self.bft_isolated_nodes = len(rec.get("bft_isolated_nodes", []))
            if "hw_attestation_mode" in rec:
                self.hw_attestation_mode = str(rec["hw_attestation_mode"])

            self.compliance_gates["nizk"] = 1 if rec.get("nizk_verified") else 0
            self.compliance_gates["hqc"] = 1 if rec.get("hqc_cca2_verified") else 0
            self.compliance_gates["bft"] = 1 if rec.get("bft_zero_drift") else 0
            self.compliance_gates["mldsa"] = 1 if rec.get("mldsa_verified") else 0

            healed = int(rec.get("healed_coeffs", 0))
            if healed > 0:
                self.syndrome_healed_total["combined"] += healed

            dur_sec = max(0.0, float(rec.get("latency_ms", 0.0)) / 1000.0)
            self._latency_sum_sec += dur_sec
            self._latency_count += 1
            for i, bound in enumerate(LATENCY_BUCKETS_SEC):
                if dur_sec <= bound:
                    self._bucket_counts[i] += 1
            self._bucket_counts[-1] += 1

    def inc_syndrome_heal(self, target: str, count: int = 1) -> None:
        with self._lock:
            key = target if target in self.syndrome_healed_total else "combined"
            self.syndrome_healed_total[key] += max(0, int(count))

    def inc_edr_block(self, category: str, count: int = 1) -> None:
        with self._lock:
            key = category if category in self.edr_blocks_total else "malware"
            self.edr_blocks_total[key] += max(0, int(count))

    def inc_sidecar_drop(self, reason: str, count: int = 1) -> None:
        with self._lock:
            key = reason if reason in self.sidecar_drops_total else "http_scam_atlas"
            self.sidecar_drops_total[key] += max(0, int(count))

    def update_edge_spool(self, pending: int, shipped_total: int, lag_seconds: float) -> None:
        with self._lock:
            self.edge_spool_pending = max(0, int(pending))
            self.edge_spool_shipped_total = max(self.edge_spool_shipped_total, int(shipped_total))
            self.edge_spool_lag_seconds = max(0.0, round(float(lag_seconds), 3))

    def render(self, openmetrics: bool = True) -> Tuple[str, bytes]:
        """Renders either OpenMetrics 1.0 (with # UNIT and # EOF) or Prometheus 0.0.4 text."""
        with self._lock:
            lines: List[str] = []
            base_lbl = {"node": self.node_id}

            def emit_gauge(name: str, help_txt: str, samples: List[Tuple[Dict[str, str], Any]], unit: str = "") -> None:
                lines.append(f"# HELP {name} {help_txt}")
                lines.append(f"# TYPE {name} gauge")
                if openmetrics and unit:
                    lines.append(f"# UNIT {name} {unit}")
                for lbls, val in samples:
                    merged = dict(base_lbl, **lbls)
                    lines.append(f"{name}{_fmt_labels(merged)} {val}")

            def emit_counter(name: str, help_txt: str, samples: List[Tuple[Dict[str, str], int]]) -> None:
                family = name if openmetrics else f"{name}_total"
                lines.append(f"# HELP {family} {help_txt}")
                lines.append(f"# TYPE {family} counter")
                for lbls, val in samples:
                    merged = dict(base_lbl, **lbls)
                    lbl_str = _fmt_labels(merged)
                    lines.append(f"{name}_total{lbl_str} {val}")
                    if openmetrics:
                        lines.append(f"{name}_created{lbl_str} {self.created_ts}")

            emit_gauge("evocrypt_lattice_rank_k", "Active Module-LWE lattice rank k (CNSA 2.0 floor >= 4).", [({}, self.lattice_rank_k)])
            emit_gauge("evocrypt_core_svp_quantum_bits", "Estimated Core-SVP quantum hardness in bits.", [({}, self.core_svp_bits)])
            emit_gauge("evocrypt_lindblad_von_neumann_entropy", "Lindblad open quantum system decoherence entropy S(rho).", [({}, round(self.lindblad_vn_entropy, 6))])
            emit_gauge("evocrypt_sp800_90b_min_entropy_bpb", "Live NIST SP 800-90B MCV min-entropy (bits per byte).", [({}, round(self.sp800_90b_min_entropy, 4))])
            emit_gauge("evocrypt_bft_isolated_nodes", "Number of Byzantine mesh nodes currently isolated.", [({}, self.bft_isolated_nodes)])
            emit_gauge(
                "evocrypt_compliance_gate_pass",
                "Cryptographic compliance precondition gate status (1=pass, 0=fail).",
                [({"gate": g}, v) for g, v in sorted(self.compliance_gates.items())],
            )
            emit_gauge(
                "evocrypt_hw_attestation_info",
                "Active silicon/OS hardware attestation mode indicator.",
                [({"mode": self.hw_attestation_mode}, 1)],
            )

            emit_counter("evocrypt_epochs", "Total EvoCrypt symplectic cryptographic epochs executed.", [({}, self.epochs_total)])
            emit_counter(
                "evocrypt_syndrome_healed_coefficients",
                "Total GF(3329) polynomial coefficients healed in-flight by Cauchy-Vandermonde syndrome repair.",
                [({"target": t}, c) for t, c in sorted(self.syndrome_healed_total.items())],
            )
            emit_counter(
                "evocrypt_edr_blocks",
                "Total active ransomware, malware, and CBF-guarded containment events.",
                [({"category": k}, v) for k, v in sorted(self.edr_blocks_total.items())],
            )
            emit_counter(
                "evocrypt_sidecar_drops",
                "Total Zero-Dev Sidecar DNS/HTTP/HTTPS blocks.",
                [({"reason": k}, v) for k, v in sorted(self.sidecar_drops_total.items())],
            )

            emit_gauge("evocrypt_edge_spool_pending_epochs", "Unshipped CBOM epochs queued in offline SQLite WAL spool.", [({}, self.edge_spool_pending)])
            emit_counter("evocrypt_edge_spool_shipped", "Total CBOM epochs shipped to Cloudflare + Supabase ledger.", [({}, self.edge_spool_shipped_total)])
            emit_gauge(
                "evocrypt_edge_spool_lag_seconds",
                "Age in seconds of the oldest pending CBOM epoch waiting in the offline edge spool.",
                [({}, self.edge_spool_lag_seconds)],
                unit="seconds",
            )

            # Cycle execution latency histogram
            h_name = "evocrypt_cycle_duration_seconds"
            lines.append(f"# HELP {h_name} End-to-end EvoCrypt protected cycle latency in seconds.")
            lines.append(f"# TYPE {h_name} histogram")
            if openmetrics:
                lines.append(f"# UNIT {h_name} seconds")
            for idx, bound in enumerate(LATENCY_BUCKETS_SEC):
                b_lbl = _fmt_labels(dict(base_lbl, le=str(bound)))
                lines.append(f"{h_name}_bucket{b_lbl} {self._bucket_counts[idx]}")
            inf_lbl = _fmt_labels(dict(base_lbl, le="+Inf"))
            lines.append(f"{h_name}_bucket{inf_lbl} {self._bucket_counts[-1]}")
            lines.append(f"{h_name}_sum{_fmt_labels(base_lbl)} {round(self._latency_sum_sec, 6)}")
            lines.append(f"{h_name}_count{_fmt_labels(base_lbl)} {self._latency_count}")

            if openmetrics:
                lines.append("# EOF")
                ctype = OPENMETRICS_CONTENT_TYPE
            else:
                ctype = PROMETHEUS_CONTENT_TYPE

            return ctype, ("\n".join(lines) + "\n").encode("utf-8")


class EvoCryptSIEMAuditSink:
    """
    Zero-Dependency Tamper-Evident SIEM JSON-Lines (JSONL) Audit Sink.
    Compatible with Splunk, Elastic ECS/Filebeat, Datadog, and Microsoft Sentinel.
    Each JSONL line is cryptographically chained via SHA3-256 (`prev_event_sha3` -> `event_sha3`).
    """

    def __init__(
        self,
        log_path: str = "evocrypt_siem_audit.jsonl",
        node_id: str = "sovereign-primary-01",
        max_bytes: int = 10 * 1024 * 1024,
        backup_count: int = 5,
    ):
        self._lock = threading.RLock()
        self.path = Path(log_path)
        self.node_id = node_id
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self.seq = 0
        self.prev_event_sha3 = hashlib.sha3_256(f"EVOCRYPT_SIEM_GENESIS|{node_id}".encode("utf-8")).hexdigest()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._resume_chain_if_exists()

    def _resume_chain_if_exists(self) -> None:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return
        try:
            last_line = ""
            with self.path.open("r", encoding="utf-8") as f:
                for ln in f:
                    if ln.strip():
                        last_line = ln.strip()
            if last_line:
                obj = json.loads(last_line)
                self.seq = int(obj.get("event_seq", 0))
                self.prev_event_sha3 = str(obj.get("event_sha3", self.prev_event_sha3))
        except Exception:
            pass

    def _rotate_if_needed(self) -> None:
        if not self.path.exists() or self.path.stat().st_size < self.max_bytes:
            return
        for idx in range(self.backup_count - 1, 0, -1):
            src = Path(f"{self.path}.{idx}")
            dst = Path(f"{self.path}.{idx + 1}")
            if src.exists():
                src.replace(dst)
        self.path.replace(Path(f"{self.path}.1"))

    def emit(self, event_type: str, severity: str, outcome: str, details: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._rotate_if_needed()
            self.seq += 1
            body = {
                "@timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "ecs.version": "8.11.0",
                "service.name": "evocrypt-v2-sovereign",
                "host.name": self.node_id,
                "event.kind": "alert" if severity in ("high", "critical") else "event",
                "event.category": "security",
                "event.action": event_type,
                "event.severity": severity,
                "event.outcome": outcome,
                "event_seq": self.seq,
                "prev_event_sha3": self.prev_event_sha3,
                "evocrypt": details,
            }
            canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
            event_sha3 = hashlib.sha3_256(canonical).hexdigest()
            body["event_sha3"] = event_sha3
            self.prev_event_sha3 = event_sha3

            line = json.dumps(body, sort_keys=True, separators=(",", ":")) + "\n"
            fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, line.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            return body

    @staticmethod
    def verify_jsonl_chain(log_path: str, node_id: str) -> Tuple[bool, int]:
        """Offline forensic verifier confirming zero tampering across all JSONL lines."""
        expected_prev = hashlib.sha3_256(f"EVOCRYPT_SIEM_GENESIS|{node_id}".encode("utf-8")).hexdigest()
        count = 0
        with open(log_path, "r", encoding="utf-8") as f:
            for raw_line in f:
                if not raw_line.strip():
                    continue
                obj = json.loads(raw_line)
                stored_hash = obj.pop("event_sha3", "")
                if not hmac.compare_digest(obj.get("prev_event_sha3", ""), expected_prev):
                    return False, count
                recomputed = hashlib.sha3_256(
                    json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
                ).hexdigest()
                if not hmac.compare_digest(stored_hash, recomputed):
                    return False, count
                expected_prev = stored_hash
                count += 1
        return True, count


def run_selftest() -> Dict[str, Any]:
    reg = EvoCryptMetricsRegistry(node_id="test-node-01")
    reg.record_cycle({
        "module_rank_k": 5,
        "core_svp_bits": 334.48,
        "lindblad_vn_entropy": 0.6812,
        "sp800_90b_min_entropy": 7.8124,
        "bft_isolated_nodes": [6, 7],
        "healed_coeffs": 2,
        "nizk_verified": True,
        "hqc_cca2_verified": True,
        "bft_zero_drift": True,
        "mldsa_verified": True,
        "latency_ms": 42.5,
    })
    reg.inc_edr_block("ransomware", 1)
    reg.inc_sidecar_drop("dns_homoglyph", 3)
    reg.update_edge_spool(pending=2, shipped_total=14, lag_seconds=12.45)

    om_ct, om_body = reg.render(openmetrics=True)
    om_text = om_body.decode("utf-8")
    prom_ct, prom_body = reg.render(openmetrics=False)
    prom_text = prom_body.decode("utf-8")

    assert om_ct == OPENMETRICS_CONTENT_TYPE and om_text.endswith("# EOF\n")
    assert prom_ct == PROMETHEUS_CONTENT_TYPE and not prom_text.endswith("# EOF\n")
    for required in (
        'evocrypt_lattice_rank_k{node="test-node-01"} 5',
        'evocrypt_lindblad_von_neumann_entropy{node="test-node-01"} 0.6812',
        'evocrypt_syndrome_healed_coefficients_total{node="test-node-01",target="combined"} 2',
        'evocrypt_edr_blocks_total{category="ransomware",node="test-node-01"} 1',
        'evocrypt_sidecar_drops_total{node="test-node-01",reason="dns_homoglyph"} 3',
        'evocrypt_edge_spool_lag_seconds{node="test-node-01"} 12.45',
    ):
        assert required in om_text, f"Missing metric line: {required}"

    with tempfile.TemporaryDirectory() as td:
        siem_path = os.path.join(td, "siem.jsonl")
        sink = EvoCryptSIEMAuditSink(log_path=siem_path, node_id="test-node-01")
        sink.emit("cbom_epoch", "info", "success", {"epoch": 1, "rank_k": 5})
        sink.emit("edr_block", "critical", "success", {"pid": 4421, "category": "ransomware"})
        sink.emit("sidecar_drop", "high", "success", {"reason": "dns_homoglyph", "domain": "micr\u043es\u043eft.com"})

        chain_ok, lines_n = EvoCryptSIEMAuditSink.verify_jsonl_chain(siem_path, "test-node-01")
        assert chain_ok and lines_n == 3

        # Tamper 1 byte in SIEM log -> forensic chain verifier must detect it
        txt = Path(siem_path).read_text(encoding="utf-8").replace('"rank_k":5', '"rank_k":4')
        Path(siem_path).write_text(txt, encoding="utf-8")
        tamper_detected = not EvoCryptSIEMAuditSink.verify_jsonl_chain(siem_path, "test-node-01")[0]
        assert tamper_detected

    return {
        "openmetrics_v1_valid": True,
        "prometheus_v004_fallback_valid": True,
        "siem_jsonl_chain_verified_events": lines_n,
        "siem_tamper_detected": tamper_detected,
        "all_passed": True,
    }


if __name__ == "__main__":
    if "--selftest" in sys.argv or len(sys.argv) == 1:
        print(json.dumps(run_selftest(), indent=2))
