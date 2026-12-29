#!/usr/bin/env python3
"""
EvoCrypt v2.0 Master Repository Auditor, CycloneDX SHA3-256 SBOM Generator & Air-Gapped Packager
Zero external dependencies (Python 3 standard library only).

Usage:
  python3 build_evocrypt_master_repo.py --workspace ./evocrypt_v2 --out ./dist_airgapped
"""

import argparse
import ast
import datetime
import hashlib
import json
import os
import re
import sys
import tarfile
import zipfile
from pathlib import Path
from typing import Dict, List, Tuple, Any

# Complete 22-Requirement RTM File Manifest (Required vs. Platform-Optional)
RTM_MANIFEST: List[Tuple[str, str, List[str], bool]] = [
    ("REQ-01", "FIPS 203 ML-KEM-768/1024", ["evocrypt_core.py", "evocrypt_acvp_kat.py", "rust_nostd_core/src/mlkem768.rs"], True),
    ("REQ-02", "FIPS 204 ML-DSA-65", ["evocrypt_signatures.py", "evocrypt_mldsa65_acvp.py", "rust_nostd_core/src/mldsa65.rs"], True),
    ("REQ-03", "FIPS 205 SLH-DSA Root", ["evocrypt_signatures.py"], True),
    ("REQ-04", "NIST HQC-4099 Failover", ["evocrypt_advanced_crypto.py"], True),
    ("REQ-05", "Yoshida Symplectic MTD", ["evocrypt_core.py"], True),
    ("REQ-06", "GF(3329) Syndrome Self-Heal", ["evocrypt_core.py", "rust_nostd_core/src/lib.rs"], True),
    ("REQ-07", "Lattice NIZK Compliance", ["evocrypt_signatures.py"], True),
    ("REQ-08", "SP800-90B & dudect Verifier", ["evocrypt_core.py", "evocrypt_ct_fuzzer.py"], True),
    ("REQ-09", "RLWE-BFV Blind Compute", ["evocrypt_advanced_crypto.py"], True),
    ("REQ-10", "TEE Order-d Vault & Hardware Attest", ["evocrypt_advanced_crypto.py", "evocrypt_hw_attest/src/lib.rs"], False),
    ("REQ-11", "Rank-Safe Zero-Trust SQL Shield", ["evocrypt_advanced_crypto.py"], True),
    ("REQ-12", "GF(257) Anti-Ransomware Vault", ["evocrypt_advanced_crypto.py"], True),
    ("REQ-13", "OS Anti-Ransomware Kernel/Sensors", ["evocrypt_ebpf_lsm.c", "evocrypt_fanotify_sensor.c", "evocrypt_win_sensor.rs"], False),
    ("REQ-14", "Behavioral Malware/Hacking EDR", ["evocrypt_bedrock_defense.py"], True),
    ("REQ-15", "Anti-Fraud/Scam/Phishing & ATLAS", ["evocrypt_bedrock_defense.py", "evocrypt_zero_dev_sidecar.py"], True),
    ("REQ-16", "XDP Guard & AsyncIO UDP P2P BFT", ["evocrypt_ebpf_xdp.c", "evocrypt_p2p_bft.py", "evocrypt_p2p_daemon.py", "rust_nostd_core/src/siphash_xdp.rs"], True),
    ("REQ-17", "AST-Mutator, Liquid RRNS & Optimizer", ["evocrypt_autonomous_engines.py"], True),
    ("REQ-18", "Auto-Threat-Modeler & Swarm CBF", ["evocrypt_bedrock_defense.py"], True),
    ("REQ-19", "Threshold P2P Atomic A/B OTA", ["evocrypt_bedrock_defense.py"], True),
    ("REQ-20", "Cloudflare + Supabase Edge Ledger", ["evocrypt_edge_shipper.py", "cloudflare-cbom-sink/src/index.ts", "supabase/migrations/20261228_evocrypt_cbom_ledger.sql"], False),
    ("REQ-21", "Native Mobile/Tauri & 3D WebGPU HUD", ["rust_nostd_core/src/jni_android.rs", "frontend/src/components/EvoCryptSymplecticHUD.tsx"], False),
    ("REQ-22", "Zero-Dev Sidecar, CI/CD & IaC", ["evocrypt_dashboard_server.py", "run_sovereign_audit.py", "deploy_evocrypt_v2.sh", "Dockerfile", "main.tf"], True),
]

SECRET_PATTERNS = [
    ("AWS_ACCESS_KEY", re.compile("AK" + r"IA[0-9A-Z]{16}")),
    ("PRIVATE_KEY_PEM", re.compile("-----BE" + r"GIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("STRIPE_LIVE_KEY", re.compile("sk_" + r"live_[0-9a-zA-Z]{24,}")),
    ("GITHUB_PAT", re.compile("gh" + r"[pousr]_[A-Za-z0-9_]{36,}")),
    ("SUPABASE_JWT", re.compile("eyJhbGciOi" + r"JIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}")),
]

INCLUDE_EXTS = {".py", ".rs", ".toml", ".c", ".h", ".ts", ".tsx", ".kt", ".swift", ".sh", ".sql", ".yml", ".yaml", ".tf", ".md"}
INCLUDE_NAMES = {"Dockerfile", "docker-compose.yml", ".gitignore"}
SKIP_DIRS = {".git", "__pycache__", "target", "node_modules", "dist_airgapped", ".venv"}


def collect_repo_files(root: Path) -> List[Path]:
    files: List[Path] = []
    for p in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        if p.is_file() and (p.suffix in INCLUDE_EXTS or p.name in INCLUDE_NAMES):
            files.append(p)
    return files


def audit_workspace(root: Path) -> Dict[str, Any]:
    files = collect_repo_files(root)
    rel_set = {p.relative_to(root).as_posix() for p in files}

    # 1. RTM Traceability Audit
    rtm_report = []
    missing_mandatory = []
    for req_id, title, expected_files, mandatory in RTM_MANIFEST:
        present = [f for f in expected_files if f in rel_set]
        missing = [f for f in expected_files if f not in rel_set]
        if mandatory and missing:
            missing_mandatory.extend(f"{req_id}:{m}" for m in missing)
        rtm_report.append({
            "req_id": req_id,
            "domain": title,
            "mandatory": mandatory,
            "present": present,
            "missing": missing,
            "complete": len(missing) == 0,
        })

    # 2. Python Syntax AST Verification + Anti-Leak Secret Scan
    syntax_errors = []
    secret_leaks = []
    components = []

    for fpath in files:
        rel = fpath.relative_to(root).as_posix()
        raw = fpath.read_bytes()
        text = raw.decode("utf-8", errors="ignore")

        if fpath.suffix == ".py":
            try:
                ast.parse(text, filename=rel)
            except SyntaxError as exc:
                syntax_errors.append(f"{rel}:{exc.lineno}: {exc.msg}")

        for label, rx in SECRET_PATTERNS:
            if rx.search(text):
                secret_leaks.append(f"{rel}:{label}")

        components.append({
            "type": "file",
            "name": rel,
            "sizeBytes": len(raw),
            "hashes": [
                {"alg": "SHA-256", "content": hashlib.sha256(raw).hexdigest()},
                {"alg": "SHA3-256", "content": hashlib.sha3_256(raw).hexdigest()},
            ],
        })

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "component": {
                "type": "application",
                "name": "evocrypt-v2-sovereign-bedrock",
                "version": "2.0.0",
                "description": "Zero-Dependency Post-Quantum & Universal Bedrock Defense Ecosystem",
            },
            "properties": [
                {"name": "evocrypt:third_party_dependencies", "value": "0"},
                {"name": "evocrypt:rtm_requirements_checked", "value": str(len(RTM_MANIFEST))},
                {"name": "evocrypt:files_hashed", "value": str(len(components))},
            ],
        },
        "components": components,
        "dependencies": [],  # Strictly zero external dependencies
        "rtm_traceability": rtm_report,
    }

    return {
        "files": files,
        "sbom": sbom,
        "missing_mandatory": missing_mandatory,
        "syntax_errors": syntax_errors,
        "secret_leaks": secret_leaks,
    }


def sign_sbom_if_available(root: Path, sbom_bytes: bytes) -> Dict[str, Any]:
    """Signs the SBOM digest using EvoCrypt FIPS 204 ML-DSA + FIPS 205 SLH-DSA if present."""
    sys.path.insert(0, str(root))
    try:
        from evocrypt_signatures import EvoCryptMLDSA, EvoCryptSLHDSARoot
        sbom_hash = hashlib.sha3_256(sbom_bytes).digest()
        slh = EvoCryptSLHDSARoot(hashlib.shake_256(sbom_hash + b"SBOM_ROOT_CEREMONY").digest(48))
        mldsa = EvoCryptMLDSA(hashlib.sha3_256(sbom_hash + b"SBOM_MLDSA_KEY").digest())
        root_cert = slh.sign_sovereign_artifact(mldsa.tr)
        mldsa_sig = mldsa.sign_cbom_record(sbom_bytes, hedged=False)
        assert EvoCryptSLHDSARoot.verify_sovereign_artifact(mldsa.tr, root_cert)
        assert mldsa.verify_cbom_signature(sbom_bytes, mldsa_sig)
        return {
            "signed": True,
            "sbom_sha3_256": sbom_hash.hex(),
            "slhdsa_root_hex": root_cert["pk_root_hex"],
            "mldsa_c_tilde_hex": mldsa_sig["c_tilde_hex"],
        }
    except Exception as exc:
        return {
            "signed": False,
            "sbom_sha3_256": hashlib.sha3_256(sbom_bytes).hexdigest(),
            "note": f"Unsigned fallback ({exc})",
        }


def package_airgapped_bundles(root: Path, out_dir: Path, files: List[Path], sbom_path: Path) -> Tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    tgz_path = out_dir / "evocrypt_v2_airgapped_bundle.tar.gz"
    zip_path = out_dir / "evocrypt_v2_airgapped_bundle.zip"

    with tarfile.open(tgz_path, "w:gz") as tf:
        for f in files:
            rel = f.relative_to(root).as_posix()
            tf.add(f, arcname=f"evocrypt_v2/{rel}")
        tf.add(sbom_path, arcname=f"evocrypt_v2/{sbom_path.name}")

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for f in files:
            rel = f.relative_to(root).as_posix()
            zf.write(f, arcname=f"evocrypt_v2/{rel}")
        zf.write(sbom_path, arcname=f"evocrypt_v2/{sbom_path.name}")

    return tgz_path, zip_path


def main() -> None:
    ap = argparse.ArgumentParser(description="EvoCrypt v2.0 RTM Auditor, SBOM Generator & Air-Gapped Packager")
    ap.add_argument("--workspace", default=".", help="Path to evocrypt_v2 workspace")
    ap.add_argument("--out", default="./dist_airgapped", help="Output directory for release artifacts")
    ap.add_argument("--strict-rtm", action="store_true", help="Fail if any mandatory RTM file is missing")
    args = ap.parse_args()

    root = Path(args.workspace).resolve()
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    audit = audit_workspace(root)
    if audit["secret_leaks"]:
        raise SystemExit(f"[ANTI-LEAK HALT] Secret patterns found: {audit['secret_leaks']}")
    if audit["syntax_errors"]:
        raise SystemExit(f"[SYNTAX HALT] Python AST errors found: {audit['syntax_errors']}")
    if args.strict_rtm and audit["missing_mandatory"]:
        raise SystemExit(f"[RTM HALT] Missing mandatory RTM files: {audit['missing_mandatory']}")

    sbom_bytes = json.dumps(audit["sbom"], indent=2, sort_keys=True).encode("utf-8")
    sig_meta = sign_sbom_if_available(root, sbom_bytes)
    audit["sbom"]["sovereign_pqc_signature"] = sig_meta

    sbom_path = out_dir / "EVOCRYPT_V2_SBOM_SIGNED.json"
    sbom_path.write_text(json.dumps(audit["sbom"], indent=2), encoding="utf-8")

    tgz_path, zip_path = package_airgapped_bundles(root, out_dir, audit["files"], sbom_path)

    print("=" * 84)
    print(" EVOCRYPT v2.0 AIR-GAPPED RELEASE & CYCLONEDX SBOM SUMMARY")
    print("=" * 84)
    print(f" [+] Workspace Audited     : {root}")
    print(f" [+] Files Packaged        : {len(audit['files'])} (0 syntax errors, 0 secret leaks)")
    print(f" [+] Missing Mandatory RTM : {len(audit['missing_mandatory'])}")
    print(f" [+] SBOM SHA3-256         : {sig_meta['sbom_sha3_256']}")
    print(f" [+] PQC Signed (204/205)  : {sig_meta['signed']}")
    print(f" [+] Tarball Bundle        : {tgz_path} ({hashlib.sha3_256(tgz_path.read_bytes()).hexdigest()[:24]}...)")
    print(f" [+] Zip Bundle            : {zip_path} ({hashlib.sha3_256(zip_path.read_bytes()).hexdigest()[:24]}...)")
    print("=" * 84)


if __name__ == "__main__":
    main()
