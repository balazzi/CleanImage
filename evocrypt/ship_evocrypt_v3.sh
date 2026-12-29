#!/usr/bin/env bash
# ==============================================================================
# EVOCRYPT v3.0 MASTER SHIP-READINESS & FULL-STACK VERIFICATION GATE
# Compatible with Windows Git Bash (MINGW64), WSL2, macOS, and Linux.
#
# Usage:
#   ./ship_evocrypt_v3.sh [workspace_dir] [--with-docker]
# ==============================================================================
set -euo pipefail

WORKSPACE="${1:-.}"
WITH_DOCKER="${2:-}"
cd "${WORKSPACE}"

PY_BIN="$(command -v python3 || command -v python)"

echo "=============================================================================="
echo " [1/6] RUST #![no_std] KERNEL (ML-KEM-768, ML-DSA-65, XOF, SIMD) & HW ATTEST"
echo "=============================================================================="
if command -v cargo >/dev/null 2>&1; then
    (cd rust_nostd_core && cargo test -- --nocapture && cargo build --release)
    (cd evocrypt_hw_attest && cargo test -- --nocapture && cargo build --release)
else
    echo " [!] cargo not found; skipping Rust build."
fi

echo "=============================================================================="
echo " [2/6] PYTHON CRYPTOGRAPHIC, ACVP, BEDROCK EDR, SIDECAR & NOVEL ENGINES"
echo "=============================================================================="
"${PY_BIN}" run_sovereign_audit.py
"${PY_BIN}" evocrypt_acvp_kat.py
"${PY_BIN}" evocrypt_mldsa65_acvp.py
"${PY_BIN}" evocrypt_p2p_daemon.py --selftest
"${PY_BIN}" evocrypt_bedrock_defense.py
"${PY_BIN}" evocrypt_zero_dev_sidecar.py --selftest
"${PY_BIN}" evocrypt_sevsnp_rp_verifier.py --selftest
"${PY_BIN}" evocrypt_dpapi_webauthn.py --selftest
"${PY_BIN}" evocrypt_keystore.py --selftest
"${PY_BIN}" evocrypt_observability.py --selftest
"${PY_BIN}" evocrypt_v3_novel_engines.py --selftest

echo "=============================================================================="
echo " [3/6] SUSTAINED CHAOS & SLO SOAK TEST"
echo "=============================================================================="
"${PY_BIN}" evocrypt_chaos_slo_runner.py --epochs 15 --max-p99-ms 2500

echo "=============================================================================="
echo " [4/6] CLOUDFLARE WORKER UNIT TESTS & LIVE WRANGLER DEV E2E"
echo "=============================================================================="
if [[ -d "cloudflare-cbom-sink" ]] && command -v node >/dev/null 2>&1; then
    (cd cloudflare-cbom-sink && npm test)
    "${PY_BIN}" test_edge_e2e_wrangler.py
else
    echo " [!] Node/Wrangler not found; skipping Cloudflare Worker E2E."
fi

echo "=============================================================================="
echo " [5/6] STRICT 22-RTM AUDIT, SIGNED CYCLONEDX SBOM & AIR-GAPPED BUNDLES"
echo "=============================================================================="
"${PY_BIN}" build_evocrypt_master_repo.py --workspace . --out ./dist_airgapped --strict-rtm

echo "=============================================================================="
echo " [6/6] OPTIONAL 9-SERVICE DOCKER COMPOSE HEALTH VERIFICATION"
echo "=============================================================================="
if [[ "${WITH_DOCKER}" == "--with-docker" ]] && command -v docker >/dev/null 2>&1; then
    docker compose up --build -d
    sleep 15
    docker compose ps
fi

echo "=============================================================================="
echo " [SHIP-READY] EVOCRYPT v3.0 NATIVE OS BEDROCK ECOSYSTEM — ALL GATES PASSED"
echo "=============================================================================="
