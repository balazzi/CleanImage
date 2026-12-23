#!/usr/bin/env bash
# ==============================================================================
# SSUOE v4.0 — Domain-Agnostic Offline R2 Compliance Archive Auditor Verifier
# Target Platforms : Windows Git Bash (MINGW64), Linux, macOS (Air-Gapped)
# Cryptographic Std: NIST FIPS 204 ML-DSA-87 (PK: 2,592 B | Sig: 4,627 B)
# Compliance Scope : ISO 27001 / SOC 2 + CycloneDX 1.5 SBOM + Hash-Chained Ledger
# ==============================================================================
set -euo pipefail

# --- Air-Gap Guard: Strip network and cloud credentials from child processes ---
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy
unset CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
unset SUPABASE_URL SUPABASE_SERVICE_ROLE_KEY MLDSA87_SIGNING_KEY_HEX

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# --- FIPS 204 ML-DSA-87 Constants ---
readonly MLDSA87_PK_RAW_BYTES=2592
readonly MLDSA87_PK_HEX_CHARS=5184
readonly MLDSA87_SIG_RAW_BYTES=4627
readonly MLDSA87_SIG_HEX_CHARS=9254

# --- Defaults ---
ARCHIVE_INPUT=""
PUBKEY_FILE=""
PINNED_PK_SHA256="${PINNED_ROOT_PK_SHA256:-}"
CLI_BIN=""
OUT_RECEIPT=""
RUN_TAMPER_TESTS=0
WORK_DIR=""

usage() {
  cat <<'EOF'
Usage:
  ./scripts/verify-r2-archive-offline.sh \
    --archive PATH_TO_TAR_GZ_OR_DIR \
    --pubkey PATH_TO_COLD_ROOT_MLDSA87_PUB \
    --pinned-pk-sha256 EXPECTED_64_HEX_SHA256 \
    [--cli-bin PATH_TO_pqc_compliance_cli] \
    [--out-receipt PATH_TO_RECEIPT_JSON] \
    [--run-tamper-tests]
EOF
  exit 2
}

log_info() { printf '[SSUOE-AUDIT][INFO] %s\n' "$1"; }
log_pass() { printf '[SSUOE-AUDIT][PASS] %s\n' "$1"; }
log_fail() { printf '[SSUOE-AUDIT][FAIL] %s\n' "$1" >&2; }

cleanup() {
  if [[ -n "${WORK_DIR}" && -d "${WORK_DIR}" ]]; then
    rm -rf "${WORK_DIR}"
  fi
}
trap cleanup EXIT

while [[ $# -gt 0 ]]; do
  case "$1" in
    --archive)          ARCHIVE_INPUT="${2:-}"; shift 2 ;;
    --pubkey)           PUBKEY_FILE="${2:-}"; shift 2 ;;
    --pinned-pk-sha256) PINNED_PK_SHA256="${2:-}"; shift 2 ;;
    --cli-bin)          CLI_BIN="${2:-}"; shift 2 ;;
    --out-receipt)      OUT_RECEIPT="${2:-}"; shift 2 ;;
    --run-tamper-tests) RUN_TAMPER_TESTS=1; shift 1 ;;
    -h|--help)          usage ;;
    *)                  log_fail "Unknown argument: $1"; usage ;;
  esac
done

calc_sha256() {
  local target="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$target" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$target" | awk '{print tolower($1)}'
  else
    log_fail "Neither sha256sum nor shasum found on auditor workstation."
    exit 10
  fi
}

file_byte_size() {
  wc -c < "$1" | tr -d '[:space:]'
}

resolve_cli_binary() {
  if [[ -n "${CLI_BIN}" ]]; then
    [[ -f "${CLI_BIN}" ]] && { echo "${CLI_BIN}"; return 0; }
    log_fail "Specified --cli-bin does not exist: ${CLI_BIN}"
    exit 11
  fi

  local candidates=(
    "${REPO_ROOT}/target/release/pqc_compliance_cli.exe"
    "${REPO_ROOT}/target/release/pqc_compliance_cli"
    "${REPO_ROOT}/target/debug/pqc_compliance_cli.exe"
    "${REPO_ROOT}/target/debug/pqc_compliance_cli"
  )

  for c in "${candidates[@]}"; do
    if [[ -f "$c" ]]; then
      echo "$c"
      return 0
    fi
  done

  if command -v pqc_compliance_cli.exe >/dev/null 2>&1; then
    command -v pqc_compliance_cli.exe
    return 0
  elif command -v pqc_compliance_cli >/dev/null 2>&1; then
    command -v pqc_compliance_cli
    return 0
  fi

  log_fail "Could not locate pqc_compliance_cli. Build with 'cargo build --release --bin pqc_compliance_cli' or pass --cli-bin."
  exit 11
}

# --- Input & Air-Gap Validation ---
[[ -n "${ARCHIVE_INPUT}" ]] || { log_fail "Missing --archive"; usage; }
[[ -n "${PUBKEY_FILE}" ]] || { log_fail "Missing --pubkey"; usage; }
[[ -n "${PINNED_PK_SHA256}" ]] || { log_fail "Missing --pinned-pk-sha256 (fail-closed policy requires a pinned cold-root key digest)."; exit 12; }

if [[ "${ARCHIVE_INPUT}" =~ ^(https?|s3|r2|ftp):// || "${PUBKEY_FILE}" =~ ^(https?|s3|r2|ftp):// ]]; then
  log_fail "Air-gap violation: remote URIs are prohibited. Export artifacts locally before verification."
  exit 13
fi

[[ -e "${ARCHIVE_INPUT}" ]] || { log_fail "Archive path not found: ${ARCHIVE_INPUT}"; exit 14; }
[[ -f "${PUBKEY_FILE}" ]] || { log_fail "Public key file not found: ${PUBKEY_FILE}"; exit 14; }

PINNED_PK_SHA256="$(printf '%s' "${PINNED_PK_SHA256}" | tr '[:upper:]' '[:lower:]')"
if [[ ! "${PINNED_PK_SHA256}" =~ ^[0-9a-f]{64}$ ]]; then
  log_fail "Invalid --pinned-pk-sha256 format: must be a 64-character SHA-256 hex digest."
  exit 12
fi

CLI_BIN="$(resolve_cli_binary)"
log_info "Using offline Rust verifier: ${CLI_BIN}"

# --- Gate 1: Cold-Root ML-DSA-87 Public Key Size & Pin Verification ---
verify_cold_root_key() {
  local pk_path="$1"
  local expected_sha="$2"
  local pk_size stripped_hex_len actual_sha

  pk_size="$(file_byte_size "${pk_path}")"
  stripped_hex_len="$(tr -d '[:space:]' < "${pk_path}" | wc -c | tr -d '[:space:]')"

  if [[ "${pk_size}" -ne "${MLDSA87_PK_RAW_BYTES}" && "${stripped_hex_len}" -ne "${MLDSA87_PK_HEX_CHARS}" ]]; then
    log_fail "FIPS 204 ML-DSA-87 key size mismatch: got ${pk_size} bytes (expected ${MLDSA87_PK_RAW_BYTES} raw bytes or ${MLDSA87_PK_HEX_CHARS} hex chars)."
    return 1
  fi

  actual_sha="$(calc_sha256 "${pk_path}")"
  if [[ "${actual_sha}" != "${expected_sha}" ]]; then
    log_fail "Cold-root public key pin mismatch! Expected ${expected_sha}, got ${actual_sha}."
    return 1
  fi
  return 0
}

locate_artifact() {
  local dir="$1"
  local pattern="$2"
  find "$dir" -maxdepth 3 -type f -name "$pattern" | sort | head -n 1
}

# --- Gate 2: CycloneDX 1.5 SBOM Structure Check ---
verify_cyclonedx_sbom() {
  local sbom_path="$1"
  if ! grep -Eq '"bomFormat"[[:space:]]*:[[:space:]]*"CycloneDX"' "${sbom_path}"; then
    log_fail "SBOM missing bomFormat=CycloneDX: ${sbom_path}"
    return 1
  fi
  if ! grep -Eq '"specVersion"[[:space:]]*:[[:space:]]*"1\.5"' "${sbom_path}"; then
    log_fail "SBOM missing specVersion=1.5: ${sbom_path}"
    return 1
  fi
  return 0
}

# --- Gate 3: Reconcile SHA-256 Digests (SHA256SUMS + manifest.json) ---
verify_manifest_digests() {
  local bundle_dir="$1"
  local manifest_file="$2"
  local checked_count=0

  local sums_file
  sums_file="$(locate_artifact "${bundle_dir}" "SHA256SUMS")"
  if [[ -n "${sums_file}" ]]; then
    local sums_dir
    sums_dir="$(dirname "${sums_file}")"
    while IFS= read -r line; do
      [[ -z "${line}" || "${line}" =~ ^[[:space:]]*# ]] && continue
      local expected_hash rel_file target_path actual_hash
      expected_hash="$(printf '%s' "${line}" | awk '{print tolower($1)}')"
      rel_file="$(printf '%s' "${line}" | awk '{print $2}' | sed 's/^\*//')"
      target_path="${sums_dir}/${rel_file}"
      if [[ ! -f "${target_path}" ]]; then
        log_fail "Missing artifact referenced in SHA256SUMS: ${rel_file}"
        return 1
      fi
      actual_hash="$(calc_sha256 "${target_path}")"
      if [[ "${actual_hash}" != "${expected_hash}" ]]; then
        log_fail "SHA-256 digest mismatch for ${rel_file}: expected ${expected_hash}, got ${actual_hash}"
        return 1
      fi
      checked_count=$((checked_count + 1))
    done < "${sums_file}"
  fi

  local manifest_dir
  manifest_dir="$(dirname "${manifest_file}")"
  local pairs
  pairs="$(grep -Eo '"[^"]+\.(json|jsonl|cdx\.json|sig|bin|tar\.gz)"[[:space:]]*:[[:space:]]*"[0-9a-fA-F]{64}"' "${manifest_file}" || true)"

  if [[ -n "${pairs}" ]]; then
    while IFS= read -r pair; do
      [[ -z "${pair}" ]] && continue
      local fname expected_hash candidate actual_hash
      fname="$(printf '%s' "${pair}" | sed -E 's/^"([^"]+)".*/\1/')"
      expected_hash="$(printf '%s' "${pair}" | sed -E 's/.*:[[:space:]]*"([0-9a-fA-F]{64})"$/\1/' | tr '[:upper:]' '[:lower:]')"

      if [[ -f "${manifest_dir}/${fname}" ]]; then
        candidate="${manifest_dir}/${fname}"
      else
        candidate="$(locate_artifact "${bundle_dir}" "$(basename "${fname}")")"
      fi

      if [[ -z "${candidate}" || ! -f "${candidate}" ]]; then
        log_fail "Manifest references missing artifact: ${fname}"
        return 1
      fi

      actual_hash="$(calc_sha256 "${candidate}")"
      if [[ "${actual_hash}" != "${expected_hash}" ]]; then
        log_fail "Manifest digest mismatch for ${fname}: expected ${expected_hash}, got ${actual_hash}"
        return 1
      fi
      checked_count=$((checked_count + 1))
    done <<< "${pairs}"
  fi

  if [[ "${checked_count}" -eq 0 ]]; then
    log_fail "No SHA-256 artifact digests found in SHA256SUMS or manifest (fail-closed)."
    return 1
  fi
  return 0
}

# --- Gate 4: Detached ML-DSA-87 Signature Length & Bundle Cross-Check ---
verify_detached_sig() {
  local bundle_dir="$1"
  local bundle_json="$2"
  local sig_file
  sig_file="$(locate_artifact "${bundle_dir}" "*.sig")"
  if [[ -n "${sig_file}" ]]; then
    local sig_size sig_hex
    sig_size="$(file_byte_size "${sig_file}")"
    if [[ "${sig_size}" -eq "${MLDSA87_SIG_RAW_BYTES}" ]]; then
      sig_hex="$(od -An -tx1 "${sig_file}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
    else
      sig_hex="$(tr -d '[:space:]' < "${sig_file}" | tr '[:upper:]' '[:lower:]')"
      if [[ "${#sig_hex}" -ne "${MLDSA87_SIG_HEX_CHARS}" ]]; then
        log_fail "Detached ML-DSA-87 signature length invalid (${sig_file}): got ${sig_size} bytes."
        return 1
      fi
    fi

    if ! grep -Fq "\"signature\":\"${sig_hex}\"" "${bundle_json}"; then
      log_fail "Detached signature (${sig_file}) does not match verified signature embedded in compliance bundle."
      return 1
    fi
  fi
  return 0
}

# --- Full Verification Pipeline (Reusable in Tamper Sandbox) ---
run_verification_pipeline() {
  local bundle_dir="$1"
  local pk_path="$2"
  local pinned_sha="$3"
  local quiet="${4:-0}"

  if ! verify_cold_root_key "${pk_path}" "${pinned_sha}" >/dev/null 2>&1; then
    [[ "${quiet}" -eq 0 ]] && verify_cold_root_key "${pk_path}" "${pinned_sha}"
    return 21
  fi

  local manifest_file bundle_json sbom_file audit_log
  manifest_file="$(locate_artifact "${bundle_dir}" "*manifest*.json")"
  bundle_json="$(locate_artifact "${bundle_dir}" "*compliance*bundle*.json")"
  sbom_file="$(locate_artifact "${bundle_dir}" "*sbom*.json")"
  audit_log="$(locate_artifact "${bundle_dir}" "*audit*.jsonl")"

  if [[ -z "${manifest_file}" || -z "${bundle_json}" || -z "${sbom_file}" ]]; then
    [[ "${quiet}" -eq 0 ]] && log_fail "Missing required compliance artifact(s) in ${bundle_dir}."
    return 22
  fi

  if [[ -n "${audit_log}" && ! -s "${audit_log}" ]]; then
    [[ "${quiet}" -eq 0 ]] && log_fail "Audit log file is empty: ${audit_log}"
    return 23
  fi

  if ! verify_cyclonedx_sbom "${sbom_file}" >/dev/null 2>&1; then
    [[ "${quiet}" -eq 0 ]] && verify_cyclonedx_sbom "${sbom_file}"
    return 24
  fi

  if ! verify_manifest_digests "${bundle_dir}" "${manifest_file}" >/dev/null 2>&1; then
    [[ "${quiet}" -eq 0 ]] && verify_manifest_digests "${bundle_dir}" "${manifest_file}"
    return 25
  fi

  if ! verify_detached_sig "${bundle_dir}" "${bundle_json}" >/dev/null 2>&1; then
    [[ "${quiet}" -eq 0 ]] && verify_detached_sig "${bundle_dir}" "${bundle_json}"
    return 26
  fi

  # Core Cryptographic Audit via Zero-Dependency Rust CLI with explicit cold-root key pin
  if [[ "${quiet}" -eq 1 ]]; then
    if ! "${CLI_BIN}" verify "${bundle_json}" --pubkey "${pk_path}" >/dev/null 2>&1; then
      return 27
    fi
  else
    if ! "${CLI_BIN}" verify "${bundle_json}" --pubkey "${pk_path}"; then
      log_fail "pqc_compliance_cli rejected bundle: ${bundle_json}"
      return 27
    fi
  fi

  return 0
}

# --- Prepare Isolated Extraction Workspace ---
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ssuoe-r2-audit.XXXXXX")"
STAGING_DIR="${WORK_DIR}/archive"
mkdir -p "${STAGING_DIR}"

ARCHIVE_SHA256="0000000000000000000000000000000000000000000000000000000000000000"
if [[ -f "${ARCHIVE_INPUT}" ]]; then
  ARCHIVE_SHA256="$(calc_sha256 "${ARCHIVE_INPUT}")"
  log_info "Archive SHA-256: ${ARCHIVE_SHA256}"
  tar -xzf "${ARCHIVE_INPUT}" -C "${STAGING_DIR}"
elif [[ -d "${ARCHIVE_INPUT}" ]]; then
  cp -R "${ARCHIVE_INPUT}/." "${STAGING_DIR}/"
fi

# --- Execute Primary Verification ---
log_info "Stage 1/5: Verifying pinned cold-root ML-DSA-87 public key (2,592 bytes)..."
verify_cold_root_key "${PUBKEY_FILE}" "${PINNED_PK_SHA256}"
log_pass "Cold-root public key size and SHA-256 pin verified."

MANIFEST_PATH="$(locate_artifact "${STAGING_DIR}" "*manifest*.json")"
BUNDLE_PATH="$(locate_artifact "${STAGING_DIR}" "*compliance*bundle*.json")"
SBOM_PATH="$(locate_artifact "${STAGING_DIR}" "*sbom*.json")"

[[ -n "${MANIFEST_PATH}" ]] || { log_fail "No *manifest*.json found in archive."; exit 22; }
[[ -n "${BUNDLE_PATH}" ]]   || { log_fail "No *compliance*bundle*.json found in archive."; exit 22; }
[[ -n "${SBOM_PATH}" ]]     || { log_fail "No *sbom*.json found in archive."; exit 22; }

log_info "Stage 2/5: Validating CycloneDX 1.5 SBOM metadata..."
verify_cyclonedx_sbom "${SBOM_PATH}"
log_pass "CycloneDX 1.5 SBOM structure verified ($(basename "${SBOM_PATH}"))."

log_info "Stage 3/5: Reconciling SHA-256 digests across manifest and bundled artifacts..."
verify_manifest_digests "${STAGING_DIR}" "${MANIFEST_PATH}"
log_pass "All manifest and SHA256SUMS artifact digests matched."

log_info "Stage 4/5: Cross-checking detached ML-DSA-87 signature (if present)..."
verify_detached_sig "${STAGING_DIR}" "${BUNDLE_PATH}"
log_pass "Detached signature verified against bundle."

log_info "Stage 5/5: Running zero-dependency Rust CLI (pqc_compliance_cli verify --pubkey)..."
"${CLI_BIN}" verify "${BUNDLE_PATH}" --pubkey "${PUBKEY_FILE}"
log_pass "pqc_compliance_cli verified hash-chained ledger, VaR figures, and ML-DSA-87 signature."

# --- Optional 5-Vector Mechanized Tamper-Rejection Test Suite ---
TAMPER_STATUS="SKIPPED"
if [[ "${RUN_TAMPER_TESTS}" -eq 1 ]]; then
  log_info "Running 5-vector mechanized tamper-rejection suite..."

  # T1: Rogue 2,592-byte public key substitution
  T1_KEY="${WORK_DIR}/rogue_pk.bin"
  dd if=/dev/zero bs=1 count="${MLDSA87_PK_RAW_BYTES}" of="${T1_KEY}" 2>/dev/null
  if run_verification_pipeline "${STAGING_DIR}" "${T1_KEY}" "${PINNED_PK_SHA256}" 1; then
    log_fail "T1_PUBKEY_SUBSTITUTION FAILED: Rogue public key was accepted!"
    exit 31
  fi
  log_pass "T1_PUBKEY_SUBSTITUTION rejected as expected."

  # T2: Manifest digest corruption
  T2_DIR="${WORK_DIR}/t2_manifest"
  cp -R "${STAGING_DIR}" "${T2_DIR}"
  T2_MAN="$(locate_artifact "${T2_DIR}" "*manifest*.json")"
  sed -E 's/[0-9a-f]{64}/0000000000000000000000000000000000000000000000000000000000000000/' "${T2_MAN}" > "${T2_MAN}.tmp" && mv "${T2_MAN}.tmp" "${T2_MAN}"
  if run_verification_pipeline "${T2_DIR}" "${PUBKEY_FILE}" "${PINNED_PK_SHA256}" 1; then
    log_fail "T2_MANIFEST_TAMPER FAILED: Tampered manifest digest was accepted!"
    exit 32
  fi
  log_pass "T2_MANIFEST_TAMPER rejected as expected."

  # T3: CycloneDX 1.5 SBOM payload injection
  T3_DIR="${WORK_DIR}/t3_sbom"
  cp -R "${STAGING_DIR}" "${T3_DIR}"
  T3_SBOM="$(locate_artifact "${T3_DIR}" "*sbom*.json")"
  printf '\n ' >> "${T3_SBOM}"
  if run_verification_pipeline "${T3_DIR}" "${PUBKEY_FILE}" "${PINNED_PK_SHA256}" 1; then
    log_fail "T3_SBOM_TAMPER FAILED: Tampered CycloneDX SBOM was accepted!"
    exit 33
  fi
  log_pass "T3_SBOM_TAMPER rejected as expected."

  # T4: Compliance bundle ledger / payload mutation (portable awk mutation)
  T4_DIR="${WORK_DIR}/t4_bundle"
  cp -R "${STAGING_DIR}" "${T4_DIR}"
  T4_BUN="$(locate_artifact "${T4_DIR}" "*compliance*bundle*.json")"
  awk '{ if (!done && sub(/"seq":1/, "\"seq\":9")) done=1; print }' "${T4_BUN}" > "${T4_BUN}.tmp" && mv "${T4_BUN}.tmp" "${T4_BUN}"
  if run_verification_pipeline "${T4_DIR}" "${PUBKEY_FILE}" "${PINNED_PK_SHA256}" 1; then
    log_fail "T4_BUNDLE_LEDGER_TAMPER FAILED: Tampered compliance ledger was accepted!"
    exit 34
  fi
  log_pass "T4_BUNDLE_LEDGER_TAMPER rejected as expected."

  # T5: ML-DSA-87 signature bit-flip (corrupt both detached .sig if present and embedded signature)
  T5_DIR="${WORK_DIR}/t5_sig"
  cp -R "${STAGING_DIR}" "${T5_DIR}"
  T5_SIG="$(locate_artifact "${T5_DIR}" "*.sig")"
  if [[ -n "${T5_SIG}" ]]; then
    printf '\xff' | dd of="${T5_SIG}" bs=1 count=1 conv=notrunc 2>/dev/null
  fi
  T5_BUN="$(locate_artifact "${T5_DIR}" "*compliance*bundle*.json")"
  sed -E 's/("signature"[[:space:]]*:[[:space:]]*")([0-9a-fA-F]{4})/\1dead/' "${T5_BUN}" > "${T5_BUN}.tmp" && mv "${T5_BUN}.tmp" "${T5_BUN}"
  if run_verification_pipeline "${T5_DIR}" "${PUBKEY_FILE}" "${PINNED_PK_SHA256}" 1; then
    log_fail "T5_MLDSA87_SIG_TAMPER FAILED: Corrupted ML-DSA-87 signature was accepted!"
    exit 35
  fi
  log_pass "T5_MLDSA87_SIG_TAMPER rejected as expected."

  TAMPER_STATUS="PASSED_5_OF_5"
fi

# --- Emit Auditor Attestation Receipt ---
UTC_NOW="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
MANIFEST_SHA="$(calc_sha256 "${MANIFEST_PATH}")"
BUNDLE_SHA="$(calc_sha256 "${BUNDLE_PATH}")"
SBOM_SHA="$(calc_sha256 "${SBOM_PATH}")"

if [[ -n "${OUT_RECEIPT}" ]]; then
  mkdir -p "$(dirname "${OUT_RECEIPT}")"
  cat > "${OUT_RECEIPT}" <<EOF
{
  "schema": "ssuoe.v4.offline-audit-receipt/1.0",
  "verified_at_utc": "${UTC_NOW}",
  "verdict": "PASS",
  "air_gapped_mode": true,
  "pqc_algorithm": "NIST-FIPS-204-ML-DSA-87",
  "cold_root_pubkey_sha256": "${PINNED_PK_SHA256}",
  "archive_sha256": "${ARCHIVE_SHA256}",
  "artifacts": {
    "manifest": {
      "file": "$(basename "${MANIFEST_PATH}")",
      "sha256": "${MANIFEST_SHA}"
    },
    "compliance_bundle": {
      "file": "$(basename "${BUNDLE_PATH}")",
      "sha256": "${BUNDLE_SHA}"
    },
    "cyclonedx_sbom": {
      "file": "$(basename "${SBOM_PATH}")",
      "spec_version": "1.5",
      "sha256": "${SBOM_SHA}"
    }
  },
  "tamper_rejection_suite": "${TAMPER_STATUS}",
  "verifier_binary": "$(basename "${CLI_BIN}")"
}
EOF
  log_pass "Auditor attestation receipt written to: ${OUT_RECEIPT}"
fi

log_pass "OFFLINE R2 COMPLIANCE AUDIT COMPLETE — VERDICT: PASS (${UTC_NOW})"
