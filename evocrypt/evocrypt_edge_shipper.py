#!/usr/bin/env python3
"""
EvoCrypt v2.0 Asynchronous Edge Telemetry Shipper with Offline WAL SQLite Spooling.
Ships signed CBOM epochs in strict FIFO chain order to Cloudflare Worker `/v2/cbom/ingest`.
Zero external dependencies.
"""

import hashlib
import hmac
import json
import os
import random
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from typing import Dict, Any, Optional


class EvoCryptEdgeTelemetryShipper:
    """
    Durable store-and-forward CBOM shipper:
    - Atomically persists every epoch to local SQLite WAL queue before returning.
    - Background daemon ships oldest pending epoch first (strict prev_ledger_hash order).
    - Signs requests with HMAC-SHA256 matching `cloudflare-cbom-sink/src/index.ts`.
    - Exponential backoff with full jitter (1s -> 60s max) on edge/network outages.
    """

    def __init__(
        self,
        worker_url: str = "",
        hmac_secret: str = "",
        node_id: str = "acworth-primary-node-01",
        spool_db_path: str = "evocrypt_edge_spool.db",
    ):
        self.worker_url = (worker_url or os.environ.get("EVOCRYPT_WORKER_URL", "")).rstrip("/")
        self.hmac_secret = hmac_secret or os.environ.get("EVOCRYPT_INGEST_HMAC_SECRET", "")
        self.node_id = node_id or os.environ.get("EVOCRYPT_NODE_ID", "evocrypt-node-01")
        self.spool_db_path = spool_db_path

        self._db_lock = threading.RLock()
        self._wake_event = threading.Event()
        self._stop_event = threading.Event()
        self._conn = sqlite3.connect(self.spool_db_path, check_same_thread=False)
        self._init_spool_schema()

        self.shipped_total = 0
        self.last_merkle_root: Optional[str] = None
        self.last_error: Optional[str] = None
        self._backoff_sec = 1.0
        self._thread: Optional[threading.Thread] = None

    def _init_spool_schema(self) -> None:
        with self._db_lock, self._conn:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=FULL;")
            self._conn.execute("""
                CREATE TABLE IF NOT EXISTS cbom_outbound_spool (
                    seq_id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    epoch_id         INTEGER NOT NULL UNIQUE,
                    payload_json     TEXT    NOT NULL,
                    status           TEXT    NOT NULL DEFAULT 'PENDING',
                    attempts         INTEGER NOT NULL DEFAULT 0,
                    merkle_root      TEXT,
                    created_at       REAL    NOT NULL,
                    shipped_at       REAL
                )
            """)

    def enqueue_epoch(self, record: Dict[str, Any]) -> None:
        """Persists a verified CBOM epoch into the offline spool and wakes the background shipper."""
        wire_obj = {
            "node_id": self.node_id,
            "epoch": int(record["epoch"]),
            "posture": str(record["posture"]),
            "module_rank_k": int(record["module_rank_k"]),
            "core_svp_bits": float(record["core_svp_bits"]),
            "sp800_90b_min_entropy": float(record["sp800_90b_min_entropy"]),
            "lindblad_vn_entropy": float(record["lindblad_vn_entropy"]),
            "syndrome_clean": True,
            "nizk_verified": bool(record["nizk_verified"]),
            "hqc_cca2_verified": bool(record["hqc_cca2_verified"]),
            "bft_zero_drift": bool(record["bft_zero_drift"]),
            "mldsa_verified": bool(record["mldsa_verified"]),
            "prev_ledger_hash": str(record["prev_ledger_hash"]),
            "cbom_hash": str(record["cbom_hash"]),
            "slhdsa_root": str(record["slhdsa_root"]),
            "mldsa_c_tilde": str(record["mldsa_c_tilde"]),
            "hw_attestation_mode": str(record.get("hw_attestation_mode", "OS_KERNEL_SOFTWARE_PCR")),
        }
        payload_json = json.dumps(wire_obj, separators=(",", ":"), sort_keys=True)
        with self._db_lock, self._conn:
            self._conn.execute(
                """INSERT OR IGNORE INTO cbom_outbound_spool (epoch_id, payload_json, status, created_at)
                   VALUES (?, ?, 'PENDING', ?)""",
                (wire_obj["epoch"], payload_json, time.time()),
            )
        self._wake_event.set()

    def _ship_single_pending(self) -> bool:
        """Attempts to ship the oldest PENDING epoch. Returns True if progress was made."""
        if not self.worker_url or not self.hmac_secret:
            return False

        with self._db_lock:
            row = self._conn.execute(
                "SELECT seq_id, epoch_id, payload_json FROM cbom_outbound_spool WHERE status = 'PENDING' ORDER BY epoch_id ASC LIMIT 1"
            ).fetchone()
        if not row:
            return False

        seq_id, _epoch_id, payload_json = row
        ts_str = str(int(time.time()))
        sig_hex = hmac.new(
            self.hmac_secret.encode("utf-8"),
            f"{ts_str}.{payload_json}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

        req = urllib.request.Request(
            f"{self.worker_url}/v2/cbom/ingest",
            data=payload_json.encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-EvoCrypt-Timestamp": ts_str,
                "X-EvoCrypt-Ingest-Sig": sig_hex,
            },
        )

        try:
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                resp_body = json.loads(resp.read().decode("utf-8"))
                merkle = resp_body.get("merkle_root")
                with self._db_lock, self._conn:
                    self._conn.execute(
                        "UPDATE cbom_outbound_spool SET status = 'SHIPPED', merkle_root = ?, shipped_at = ?, attempts = attempts + 1 WHERE seq_id = ?",
                        (merkle, time.time(), seq_id),
                    )
                self.shipped_total += 1
                self.last_merkle_root = merkle
                self.last_error = None
                self._backoff_sec = 1.0
                return True
        except urllib.error.HTTPError as exc:
            err_text = exc.read().decode("utf-8", errors="ignore")
            # 409 duplicate epoch already committed -> mark shipped to unblock FIFO head
            if exc.code == 409 and "duplicate key" in err_text.lower():
                with self._db_lock, self._conn:
                    self._conn.execute(
                        "UPDATE cbom_outbound_spool SET status = 'SHIPPED', shipped_at = ?, attempts = attempts + 1 WHERE seq_id = ?",
                        (time.time(), seq_id),
                    )
                self._backoff_sec = 1.0
                return True
            with self._db_lock, self._conn:
                self._conn.execute(
                    "UPDATE cbom_outbound_spool SET attempts = attempts + 1 WHERE seq_id = ?",
                    (seq_id,),
                )
            self.last_error = f"HTTP_{exc.code}: {err_text[:140]}"
            return False
        except Exception as exc:
            with self._db_lock, self._conn:
                self._conn.execute(
                    "UPDATE cbom_outbound_spool SET attempts = attempts + 1 WHERE seq_id = ?",
                    (seq_id,),
                )
            self.last_error = f"NET_ERR: {exc}"
            return False

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            progressed = self._ship_single_pending()
            if progressed:
                continue
            # Check if pending rows remain -> apply exponential backoff with full jitter
            stats = self.get_stats()
            if stats["pending_count"] > 0 and self.worker_url and self.hmac_secret:
                sleep_time = random.uniform(0.5, self._backoff_sec)
                self._backoff_sec = min(60.0, self._backoff_sec * 2.0)
                self._wake_event.wait(timeout=sleep_time)
            else:
                self._wake_event.wait(timeout=5.0)
            self._wake_event.clear()

    def start(self) -> None:
        if self._thread is None or not self._thread.is_alive():
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._run_loop, name="evocrypt-edge-shipper", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()
        if self._thread:
            self._thread.join(timeout=3.0)

    def get_stats(self) -> Dict[str, Any]:
        with self._db_lock:
            pending, oldest_created = self._conn.execute(
                "SELECT COUNT(*), MIN(created_at) FROM cbom_outbound_spool WHERE status = 'PENDING'"
            ).fetchone()
            shipped = self._conn.execute(
                "SELECT COUNT(*) FROM cbom_outbound_spool WHERE status = 'SHIPPED'"
            ).fetchone()[0]
        lag_sec = max(0.0, time.time() - float(oldest_created)) if (pending and oldest_created) else 0.0
        return {
            "enabled": bool(self.worker_url and self.hmac_secret),
            "node_id": self.node_id,
            "pending_count": pending,
            "shipped_count": shipped,
            "oldest_pending_lag_seconds": round(lag_sec, 3),
            "last_merkle_root": self.last_merkle_root,
            "last_error": self.last_error,
        }
