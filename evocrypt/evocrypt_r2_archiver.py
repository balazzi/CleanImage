#!/usr/bin/env python3
"""
EvoCrypt v2.0 Zero-Dependency Cloudflare R2 WORM SBOM/CBOM Uploader
Usage:
  python3 evocrypt_r2_archiver.py --file ./dist_airgapped/EVOCRYPT_V2_SBOM_SIGNED.json \
      --type sbom --tag v2.0.0 --node-id acworth-primary-node-01
"""

import argparse
import hashlib
import hmac
import json
import os
import time
import urllib.request
from pathlib import Path


def archive_file_to_r2_worm(
    file_path: Path, artifact_type: str, release_tag: str, node_id: str, worker_url: str, hmac_secret: str
) -> dict:
    raw = file_path.read_bytes()
    sha3_hex = hashlib.sha3_256(raw).hexdigest()
    ts = str(int(time.time()))
    sig = hmac.new(hmac_secret.encode("utf-8"), f"{ts}.".encode("utf-8") + raw, hashlib.sha256).hexdigest()

    req = urllib.request.Request(
        f"{worker_url.rstrip('/')}/v2/archive/worm",
        data=raw,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-EvoCrypt-Timestamp": ts,
            "X-EvoCrypt-Ingest-Sig": sig,
            "X-EvoCrypt-Node-Id": node_id,
            "X-EvoCrypt-Artifact-Type": artifact_type,
            "X-EvoCrypt-Release-Tag": release_tag,
            "X-EvoCrypt-Sha3-256": sha3_hex,
        },
    )
    with urllib.request.urlopen(req, timeout=15.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True)
    ap.add_argument("--type", required=True, choices=["sbom", "cbom_ledger", "release_audit", "sevsnp_report"])
    ap.add_argument("--tag", required=True)
    ap.add_argument("--node-id", default=os.environ.get("EVOCRYPT_NODE_ID", "acworth-primary-node-01"))
    args = ap.parse_args()
    out = archive_file_to_r2_worm(
        Path(args.file),
        args.type,
        args.tag,
        args.node_id,
        os.environ["EVOCRYPT_WORKER_URL"],
        os.environ["EVOCRYPT_INGEST_HMAC_SECRET"],
    )
    print(json.dumps(out, indent=2))
