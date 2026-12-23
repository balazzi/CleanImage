#!/usr/bin/env bash
# ==============================================================================
# SSUOE v4.0 — Master MINGW64 Preflight Audit Script (Core Packages A through K)
# Validates:
#   Stage 1: Complete file inventory across Core Packages A-K + offline sync test
#   Stage 2: LF line-ending audit across all shell/Node automation scripts
#   Stage 3: Rust workspace + --features mobile-ffi Clippy (-D warnings), KAT/PQC/JNI tests & release CLI
#   Stage 4: 20-artifact assurance index & CycloneDX 1.5 SBOM verification
#   Stage 5: npm workspace builds (SDK, Edge, dist-public, dist-owner) + COOP/COEP
#   Stage 6: Root-relative C-ABI alignment, mobile-ffi guard & dist-public/ firewall gate
#   Stage 7: Epoch 1 -> Epoch 2 Dual-Pin Rotation, 5-Vector Tamper & npm run test:offline-sync
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

FIX_CRLF=0
SKIP_NPM_INSTALL=0
OUT_REPORT="${REPO_ROOT}/.local-preflight-report.json"
SANDBOX_DIR=""

usage() {
  cat <<'EOF'
Usage:
  ./scripts/ssuoe-preflight-check.sh [--fix-crlf] [--skip-npm-install] [--out-report PATH]
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --fix-crlf)         FIX_CRLF=1; shift 1 ;;
    --skip-npm-install) SKIP_NPM_INSTALL=1; shift 1 ;;
    --out-report)       OUT_REPORT="${2:-}"; shift 2 ;;
    -h|--help)          usage ;;
    *)                  echo "[PREFLIGHT][FAIL] Unknown argument: $1" >&2; usage ;;
  esac
done

log_stage() { printf '\n==============================================================================\n[PREFLIGHT][STAGE %s] %s\n==============================================================================\n' "$1" "$2"; }
log_pass()  { printf '[PREFLIGHT][PASS] %s\n' "$1"; }
log_warn()  { printf '[PREFLIGHT][WARN] %s\n' "$1"; }
log_fail()  { printf '[PREFLIGHT][FAIL] %s\n' "$1" >&2; }

cleanup() {
  if [[ -n "${SANDBOX_DIR}" && -d "${SANDBOX_DIR}" ]]; then
    rm -rf "${SANDBOX_DIR}"
  fi
}
trap cleanup EXIT

cd "${REPO_ROOT}"

# ==============================================================================
# STAGE 1: Complete File Inventory Across Core Packages A through K + Offline Sync
# ==============================================================================
log_stage "1/7" "Auditing Complete File Inventory (Core Packages A-K + Offline Sync Test)"

REQUIRED_FILES=(
  # Core Package A
  "Cargo.toml"
  "crates/ssuoe-core/Cargo.toml"
  "crates/ssuoe-core/src/ct.rs"
  "crates/ssuoe-core/src/sha256.rs"
  "crates/ssuoe-core/src/keccak.rs"
  "crates/ssuoe-core/src/ml_dsa_87.rs"
  "crates/ssuoe-core/src/ml_kem_1024.rs"
  "crates/ssuoe-core/src/shamir.rs"
  "crates/ssuoe-core/src/ring_buffer.rs"
  "crates/ssuoe-core/src/lib.rs"

  # Core Package B
  "crates/ssuoe-ffi-sdk/Cargo.toml"
  "crates/ssuoe-ffi-sdk/src/lib.rs"
  "crates/pqc-compliance-cli/Cargo.toml"
  "crates/pqc-compliance-cli/src/json.rs"
  "crates/pqc-compliance-cli/src/var_engine.rs"
  "crates/pqc-compliance-cli/src/bundle.rs"
  "crates/pqc-compliance-cli/src/main.rs"

  # Core Package C
  "scripts/generate-cyclonedx-sbom.mjs"
  "scripts/verify-r2-archive-offline.sh"
  "scripts/bootstrap-ssuoe-compliance-artifacts.sh"
  "scripts/verify-ffi-alignment-and-paths.mjs"
  ".github/workflows/ssuoe-abi-and-alignment-gate.yml"
  ".github/workflows/ssuoe-monthly-compliance-archive.yml"

  # Core Package D
  ".gitignore"
  "package.json"
  "packages/ssuoe-client-sdk/package.json"
  "packages/ssuoe-client-sdk/tsconfig.json"
  "packages/ssuoe-client-sdk/src/ssuoeTelemetryClient.ts"
  "packages/ssuoe-client-sdk/src/index.ts"
  "supabase/migrations/20261128_ssuoe_universal_attestations_rls.sql"
  "edge/ssuoe-telemetry-sink/package.json"
  "edge/ssuoe-telemetry-sink/tsconfig.json"
  "edge/ssuoe-telemetry-sink/wrangler.jsonc"
  "edge/ssuoe-telemetry-sink/src/index.ts"
  "apps/owner-console/package.json"
  "apps/owner-console/tsconfig.json"
  "apps/owner-console/vite.config.ts"
  "apps/owner-console/index.html"
  "apps/owner-console/public/_headers"
  "apps/owner-console/src/vite-env.d.ts"
  "apps/owner-console/src/main.tsx"
  "apps/owner-console/src/entries/PublicEntry.tsx"
  "apps/owner-console/src/entries/OwnerEntry.tsx"
  "apps/owner-console/src/components/SsuoeComplianceMonitor.tsx"

  # Core Package E
  "templates/host-integration/ssuoe-host-manifest.json"
  "templates/host-integration/src-tauri/Cargo.snippet.toml"
  "templates/host-integration/src-tauri/src/ssuoe_adapter.rs"
  "templates/host-integration/src-tauri/src/lib.snippet.rs"
  "templates/host-integration/src/lib/hostSsuoeBridge.ts"

  # Core Package F
  "scripts/ceremony-cold-root-mldsa87.sh"

  # Core Package G
  "scripts/smoke-test-edge-sink.mjs"

  # Core Package H
  "keys/cold-root-epoch-registry.example.json"
  "scripts/ceremony-rotate-cold-root-mldsa87.sh"
  "scripts/verify-r2-archive-dual-pin.sh"

  # Core Package I
  "templates/mobile-capacitor/capacitor.config.snippet.ts"
  "templates/mobile-capacitor/src/lib/mobileSsuoeBridge.ts"
  "templates/mobile-capacitor/android/SsuoeKeystorePlugin.kt"
  "templates/mobile-capacitor/ios/SsuoeKeychainPlugin.swift"
  "templates/mobile-capacitor/.github/workflows/ssuoe-capacitor-mobile-build.yml"

  # Core Package K (Zero-Dependency Rust C-ABI / Android JNI Mobile Exports)
  "crates/ssuoe-ffi-sdk/src/mobile_ffi.rs"
  "crates/ssuoe-ffi-sdk/include/ssuoe_ffi_sdk.h"
  "crates/ssuoe-ffi-sdk/include/module.modulemap"
  "scripts/build-mobile-android-so.sh"
  "scripts/build-mobile-ios-xcframework.sh"
  ".github/workflows/ssuoe-mobile-native-artifacts.yml"

  # Offline Ring-Buffer & Hash-Chain Integration Test
  "scripts/test-offline-ring-buffer-sync.mjs"
)

MISSING_COUNT=0
for rel in "${REQUIRED_FILES[@]}"; do
  if [[ ! -f "${REPO_ROOT}/${rel}" ]]; then
    log_fail "Missing file: ${rel}"
    MISSING_COUNT=$((MISSING_COUNT + 1))
  fi
done

if [[ "${MISSING_COUNT}" -gt 0 ]]; then
  log_fail "${MISSING_COUNT} required file(s) missing across Core Packages A-K. Copy them before proceeding."
  exit 10
fi

# Verify Core Package K header/modulemap and Swift C-ABI binding are synchronized
grep -Fq 'header "ssuoe_ffi_sdk.h"' "${REPO_ROOT}/crates/ssuoe-ffi-sdk/include/module.modulemap" \
  || { log_fail "module.modulemap does not reference ssuoe_ffi_sdk.h."; exit 10; }
grep -Fq 'import SsuoeFfiSdk' "${REPO_ROOT}/templates/mobile-capacitor/ios/SsuoeKeychainPlugin.swift" \
  || { log_fail "SsuoeKeychainPlugin.swift is stale (missing Core Package K 'import SsuoeFfiSdk')."; exit 10; }

log_pass "All ${#REQUIRED_FILES[@]} files across Core Packages A-K + offline sync test verified present."

# Advisory check for optional third-party RFP packet (Package 4)
for opt_rfp in \
  "compliance/rfp/SSUOE-v4-CREST-OSCP-Pentest-RoE.md" \
  "compliance/rfp/SSUOE-v4-ISO17025-EMC-Environmental-RFQ.md"; do
  if [[ ! -f "${REPO_ROOT}/${opt_rfp}" ]]; then
    log_warn "Optional procurement RFP not present yet: ${opt_rfp}"
  fi
done

# ==============================================================================
# STAGE 2: Windows CRLF Line-Ending Audit
# ==============================================================================
log_stage "2/7" "Checking LF Line Endings on All Shell & Node Automation Scripts"

CRLF_HITS=0
for script_f in scripts/*.sh scripts/*.mjs; do
  [[ -f "${script_f}" ]] || continue
  if grep -q $'\r' "${script_f}"; then
    if [[ "${FIX_CRLF}" -eq 1 ]]; then
      sed -i 's/\r$//' "${script_f}"
      chmod +x "${script_f}"
      log_pass "Normalized CRLF -> LF: ${script_f}"
    else
      log_fail "CRLF detected in ${script_f} (re-run with --fix-crlf to normalize automatically)."
      CRLF_HITS=$((CRLF_HITS + 1))
    fi
  fi
done

if [[ "${CRLF_HITS}" -gt 0 ]]; then
  exit 11
fi
log_pass "All automation scripts verified LF-clean for MINGW64/Linux execution."

# ==============================================================================
# STAGE 3: Rust Workspace + --features mobile-ffi Clippy, Tests & Release CLI Build
# ==============================================================================
log_stage "3/7" "Running Rust Clippy (-D warnings), Workspace + mobile-ffi Tests & Release Build"

cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p ssuoe-ffi-sdk --all-targets --features mobile-ffi -- -D warnings
cargo test --workspace -- --nocapture
cargo test -p ssuoe-ffi-sdk --features mobile-ffi -- --nocapture
cargo build --release --bin pqc_compliance_cli

CLI_BIN="${REPO_ROOT}/target/release/pqc_compliance_cli.exe"
[[ -f "${CLI_BIN}" ]] || CLI_BIN="${REPO_ROOT}/target/release/pqc_compliance_cli"
[[ -f "${CLI_BIN}" ]] || { log_fail "Compiled pqc_compliance_cli binary not found."; exit 12; }
log_pass "Default workspace + --features mobile-ffi Clippy, KAT/PQC/JNI tests, and release CLI passed (${CLI_BIN})."

# ==============================================================================
# STAGE 4: 20-Artifact Assurance Index & CycloneDX 1.5 SBOM Verification
# ==============================================================================
log_stage "4/7" "Verifying 20-Artifact Assurance Index & CycloneDX 1.5 SBOM Generation"

if [[ ! -f "${REPO_ROOT}/compliance/artifacts/ARTIFACT_INDEX.json" ]]; then
  bash "${REPO_ROOT}/scripts/bootstrap-ssuoe-compliance-artifacts.sh"
fi

SANDBOX_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ssuoe-preflight.XXXXXX")"
node "${REPO_ROOT}/scripts/generate-cyclonedx-sbom.mjs" \
  --out "${SANDBOX_DIR}/preflight.cdx.sbom.json"
grep -Eq '"bomFormat"[[:space:]]*:[[:space:]]*"CycloneDX"' "${SANDBOX_DIR}/preflight.cdx.sbom.json"
grep -Eq '"specVersion"[[:space:]]*:[[:space:]]*"1\.5"' "${SANDBOX_DIR}/preflight.cdx.sbom.json"
log_pass "20-artifact index present and CycloneDX 1.5 SBOM generated cleanly."

# ==============================================================================
# STAGE 5: npm Workspaces, Dual-Build Firewall & COOP/COEP Header Verification
# ==============================================================================
log_stage "5/7" "Building SDK, Typechecking Edge/Console, Building dist-public/ & dist-owner/"

if [[ "${SKIP_NPM_INSTALL}" -eq 0 && ! -d "${REPO_ROOT}/node_modules" ]]; then
  npm install
fi

npm run build:all

for hdr_file in "${REPO_ROOT}/dist-public/_headers" "${REPO_ROOT}/dist-owner/_headers"; do
  [[ -f "${hdr_file}" ]] || { log_fail "Missing Cloudflare Pages _headers file: ${hdr_file}"; exit 13; }
  grep -Eq 'Cross-Origin-Opener-Policy:[[:space:]]*same-origin' "${hdr_file}" \
    || { log_fail "Missing COOP same-origin in ${hdr_file}"; exit 13; }
  grep -Eq 'Cross-Origin-Embedder-Policy:[[:space:]]*require-corp' "${hdr_file}" \
    || { log_fail "Missing COEP require-corp in ${hdr_file}"; exit 13; }
done
log_pass "Verified dist-public/ & dist-owner/ builds plus COOP/COEP isolation headers."

# ==============================================================================
# STAGE 6: Root-Relative ABI Alignment, Artifact Integrity & Firewall Gate
# ==============================================================================
log_stage "6/7" "Running Root-Relative Alignment, Artifact Index & Firewall Gate (Root + Nested CWD)"

node "${REPO_ROOT}/scripts/verify-ffi-alignment-and-paths.mjs"
(cd "${REPO_ROOT}/scripts" && node ./verify-ffi-alignment-and-paths.mjs)
log_pass "Alignment, CWD independence, 20-artifact SHA-256, and dist-public/ firewall gates passed."

# ==============================================================================
# STAGE 7: Dual-Pin Rotation + 5-Vector Tamper + Offline Ring-Buffer Sync Test
# ==============================================================================
log_stage "7/7" "Rehearsing Epoch 1 -> Epoch 2 Dual-Pin Rotation, 5-Vector Tamper & Offline Ring-Buffer Sync"

build_test_archive() {
  local period="$1"
  local seed_file="$2"
  local out_tar="$3"
  local stage="${SANDBOX_DIR}/stage-${period}"
  mkdir -p "${stage}"

  cp "${SANDBOX_DIR}/preflight.cdx.sbom.json" "${stage}/ssuoe-v4-${period}.cdx.sbom.json"
  "${CLI_BIN}" export \
    --period "${period}" \
    --seed-file "${seed_file}" \
    --simulations 250 \
    --out-bundle "${stage}/ssuoe-v4-compliance-bundle-${period}.json" \
    --out-audit-log "${stage}/ssuoe-v4-audit-${period}.jsonl" \
    --out-sig "${stage}/ssuoe-v4-compliance-bundle-${period}.sig" >/dev/null

  (
    cd "${stage}"
    sha256sum \
      "ssuoe-v4-compliance-bundle-${period}.json" \
      "ssuoe-v4-compliance-bundle-${period}.sig" \
      "ssuoe-v4-${period}.cdx.sbom.json" \
      "ssuoe-v4-audit-${period}.jsonl" > SHA256SUMS
    local b_sha s_sha c_sha l_sha
    b_sha="$(sha256sum "ssuoe-v4-compliance-bundle-${period}.json" | awk '{print $1}')"
    s_sha="$(sha256sum "ssuoe-v4-compliance-bundle-${period}.sig" | awk '{print $1}')"
    c_sha="$(sha256sum "ssuoe-v4-${period}.cdx.sbom.json" | awk '{print $1}')"
    l_sha="$(sha256sum "ssuoe-v4-audit-${period}.jsonl" | awk '{print $1}')"
    printf '{"schema":"ssuoe.v4.compliance-manifest/1.0","period":"%s","artifacts":{"ssuoe-v4-compliance-bundle-%s.json":"%s","ssuoe-v4-compliance-bundle-%s.sig":"%s","ssuoe-v4-%s.cdx.sbom.json":"%s","ssuoe-v4-audit-%s.jsonl":"%s"}}\n' \
      "${period}" "${period}" "${b_sha}" "${period}" "${s_sha}" "${period}" "${c_sha}" "${period}" "${l_sha}" \
      > "manifest-${period}.json"
  )
  tar -czf "${out_tar}" -C "${stage}" .
}

# 7a. Bootstrap Epoch 1 (effective 2026-12)
bash "${REPO_ROOT}/scripts/ceremony-rotate-cold-root-mldsa87.sh" \
  --init-epoch-1 \
  --effective-period 2026-12 \
  --out-dir "${SANDBOX_DIR}/ep1" \
  --cli-bin "${CLI_BIN}" >/dev/null

# 7b. Rotate Epoch 1 -> Epoch 2 (effective 2027-12, 1-month overlap through 2028-01)
bash "${REPO_ROOT}/scripts/ceremony-rotate-cold-root-mldsa87.sh" \
  --prev-registry "${SANDBOX_DIR}/ep1/public-handoff/cold-root-epoch-registry.json" \
  --prev-keys-dir "${SANDBOX_DIR}/ep1/public-handoff" \
  --effective-period 2027-12 \
  --overlap-months 1 \
  --out-dir "${SANDBOX_DIR}/ep2" \
  --cli-bin "${CLI_BIN}" >/dev/null

REG_E2="${SANDBOX_DIR}/ep2/public-handoff/cold-root-epoch-registry.json"
KEYS_E2="${SANDBOX_DIR}/ep2/public-handoff"

# 7c. Build historical Epoch 1 archive (2027-06) + active Epoch 2 archive (2027-12)
build_test_archive "2027-06" "${SANDBOX_DIR}/ep1/offline-vault-epoch-01/cold-root-mldsa87.seed.hex" "${SANDBOX_DIR}/archive-ep1.tar.gz"
build_test_archive "2027-12" "${SANDBOX_DIR}/ep2/offline-vault-epoch-02/cold-root-mldsa87.seed.hex" "${SANDBOX_DIR}/archive-ep2.tar.gz"

# 7d. Verify BOTH archives via the dual-pin registry verifier + 5-vector tamper suite
bash "${REPO_ROOT}/scripts/verify-r2-archive-dual-pin.sh" \
  --archive "${SANDBOX_DIR}/archive-ep1.tar.gz" \
  --registry "${REG_E2}" \
  --keys-dir "${KEYS_E2}" \
  --cli-bin "${CLI_BIN}" \
  --run-tamper-tests \
  --out-receipt "${SANDBOX_DIR}/receipt-ep1.json"

bash "${REPO_ROOT}/scripts/verify-r2-archive-dual-pin.sh" \
  --archive "${SANDBOX_DIR}/archive-ep2.tar.gz" \
  --registry "${REG_E2}" \
  --keys-dir "${KEYS_E2}" \
  --cli-bin "${CLI_BIN}" \
  --run-tamper-tests \
  --out-receipt "${SANDBOX_DIR}/receipt-ep2.json"

log_pass "Dual-Pin Epoch 1 historical + Epoch 2 active archives verified (5/5 tamper rejections each)."

# 7e. Execute Automated Offline Ring-Buffer Outage & Hash-Chain Reconnect Integration Test
grep -Fq '"test:offline-sync"' "${REPO_ROOT}/package.json" \
  || { log_fail "Missing \"test:offline-sync\" script entry in root package.json."; exit 14; }
npm run test:offline-sync
log_pass "Offline ring-buffer outage, restart recovery, and ML-DSA-87 hash-chain sync test passed."

# ==============================================================================
# Emit Machine-Readable Preflight Report
# ==============================================================================
UTC_NOW="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
cat > "${OUT_REPORT}" <<EOF
{
  "schema": "ssuoe.v4.preflight-audit-report/1.0",
  "verified_at_utc": "${UTC_NOW}",
  "verdict": "PASS",
  "packages_verified": ["A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K"],
  "required_files_checked": ${#REQUIRED_FILES[@]},
  "checks": {
    "file_inventory": "PASS",
    "lf_line_endings": "PASS",
    "rust_clippy_kat_mldsa87_mlkem1024": "PASS",
    "mobile_ffi_c_abi_and_jni_vtable": "PASS",
    "cyclonedx_1_5_sbom_and_20_artifacts": "PASS",
    "dual_build_firewall_and_coop_coep": "PASS",
    "ffi_8byte_alignment_and_cwd_independence": "PASS",
    "dual_pin_epoch_rotation_and_5_vector_tamper": "PASS",
    "offline_ring_buffer_hash_chain_sync": "PASS"
  }
}
EOF

echo ""
echo "=============================================================================="
echo "[PREFLIGHT][COMPLETE] SSUOE v4.0 MASTER PREFLIGHT AUDIT PASSED (${UTC_NOW})"
echo "  Report written to: ${OUT_REPORT}"
echo "=============================================================================="
