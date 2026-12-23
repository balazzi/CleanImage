#!/usr/bin/env bash
# ==============================================================================
# SSUOE v4.0 — Air-Gapped FIPS 204 ML-DSA-87 Cold-Root Key Ceremony Script
# Platform : Windows Git Bash (MINGW64), Linux, macOS
# Security : Zero network calls, 3-of-5 Shamir GF(256) quorum split + proof
# ==============================================================================
set -euo pipefail

# --- Strict Air-Gap Environment Scrub ---
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy
unset CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID SUPABASE_URL SUPABASE_SERVICE_ROLE_KEY
unset GH_TOKEN GITHUB_TOKEN

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

OUT_ROOT="${REPO_ROOT}/.local-ceremony-$(date -u '+%Y%m%dT%H%M%SZ')"
THRESHOLD=3
TOTAL_SHARES=5
CLI_BIN=""
ALLOW_ONLINE=0

usage() {
  cat <<'EOF'
Usage:
  ./scripts/ceremony-cold-root-mldsa87.sh \
    [--out-dir PATH] \
    [--threshold 3] \
    [--shares 5] \
    [--cli-bin PATH_TO_pqc_compliance_cli] \
    [--i-confirm-airgap-disabled-for-staging]

Outputs:
  <out-dir>/offline-vault/    -> PRIVATE key, seed, and Shamir shares (NEVER upload/commit)
  <out-dir>/public-handoff/   -> PUBLIC 2,592 B key, Base64, SHA-256 pin, and ceremony transcript
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir)    OUT_ROOT="${2:-}"; shift 2 ;;
    --threshold)  THRESHOLD="${2:-3}"; shift 2 ;;
    --shares)     TOTAL_SHARES="${2:-5}"; shift 2 ;;
    --cli-bin)    CLI_BIN="${2:-}"; shift 2 ;;
    --i-confirm-airgap-disabled-for-staging) ALLOW_ONLINE=1; shift 1 ;;
    -h|--help)    usage ;;
    *)            echo "[CEREMONY][FAIL] Unknown argument: $1" >&2; usage ;;
  esac
done

resolve_cli() {
  if [[ -n "${CLI_BIN}" && -f "${CLI_BIN}" ]]; then
    echo "${CLI_BIN}"; return 0
  fi
  for candidate in \
    "${REPO_ROOT}/target/release/pqc_compliance_cli.exe" \
    "${REPO_ROOT}/target/release/pqc_compliance_cli"; do
    if [[ -f "${candidate}" ]]; then
      echo "${candidate}"; return 0
    fi
  done
  echo "[CEREMONY][FAIL] Build release binary first: cargo build --release --bin pqc_compliance_cli" >&2
  exit 11
}

calc_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  else
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  fi
}

encode_b64_single_line() {
  base64 "$1" | tr -d '\r\n'
}

CLI_BIN="$(resolve_cli)"

if ! command -v openssl >/dev/null 2>&1; then
  echo "[CEREMONY][FAIL] openssl is required for CSPRNG 256-bit seed generation." >&2
  exit 12
fi

if [[ "${ALLOW_ONLINE}" -eq 0 ]]; then
  echo "[CEREMONY][CHECK] Disconnect Wi-Fi / Ethernet now for production air-gapped generation."
  echo "[CEREMONY][CHECK] (For non-production staging dry runs, re-run with --i-confirm-airgap-disabled-for-staging.)"
fi

VAULT_DIR="${OUT_ROOT}/offline-vault"
PUBLIC_DIR="${OUT_ROOT}/public-handoff"
VERIFY_DIR="${OUT_ROOT}/.verify-tmp"

mkdir -p "${VAULT_DIR}" "${PUBLIC_DIR}" "${VERIFY_DIR}"
chmod 700 "${VAULT_DIR}" "${VERIFY_DIR}"

cleanup_verify() {
  if [[ -d "${VERIFY_DIR}" ]]; then
    rm -rf "${VERIFY_DIR}"
  fi
}
trap cleanup_verify EXIT

echo "[CEREMONY][1/4] Drawing 256-bit CSPRNG entropy via OpenSSL..."
SEED_HEX="$(openssl rand -hex 32)"
if [[ ! "${SEED_HEX}" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "[CEREMONY][FAIL] Invalid CSPRNG seed output." >&2
  exit 13
fi

echo "[CEREMONY][2/4] Generating FIPS 204 ML-DSA-87 Cold-Root Keypair + ${THRESHOLD}-of-${TOTAL_SHARES} Shamir Shares..."
"${CLI_BIN}" keygen \
  --out-dir "${VAULT_DIR}" \
  --seed-hex "${SEED_HEX}" \
  --shamir "${THRESHOLD}" "${TOTAL_SHARES}"

unset SEED_HEX

PK_FILE="${VAULT_DIR}/cold-root-mldsa87.pub"
PK_SIZE="$(wc -c < "${PK_FILE}" | tr -d '[:space:]')"
if [[ "${PK_SIZE}" -ne 2592 ]]; then
  echo "[CEREMONY][FAIL] Public key size mismatch: expected 2592 bytes, got ${PK_SIZE}." >&2
  exit 14
fi

ORIG_PK_SHA256="$(calc_sha256 "${PK_FILE}")"

echo "[CEREMONY][3/4] Proving ${THRESHOLD}-of-${TOTAL_SHARES} Shamir GF(256) quorum reconstruction..."
SHARE_LIST=""
for idx in $(seq 1 "${THRESHOLD}"); do
  SFILE="${VAULT_DIR}/shamir-share-$(printf '%02d' "${idx}").hex"
  [[ -z "${SHARE_LIST}" ]] && SHARE_LIST="${SFILE}" || SHARE_LIST="${SHARE_LIST},${SFILE}"
done

RECOVERED_SEED="${VERIFY_DIR}/recovered.seed.hex"
"${CLI_BIN}" reconstruct \
  --shares "${SHARE_LIST}" \
  --out-seed "${RECOVERED_SEED}"

"${CLI_BIN}" keygen \
  --out-dir "${VERIFY_DIR}/derived" \
  --seed-file "${RECOVERED_SEED}" >/dev/null

DERIVED_PK_SHA256="$(calc_sha256 "${VERIFY_DIR}/derived/cold-root-mldsa87.pub")"
if [[ "${ORIG_PK_SHA256}" != "${DERIVED_PK_SHA256}" ]]; then
  echo "[CEREMONY][FAIL] CRITICAL: Shamir reconstruction public key mismatch!" >&2
  exit 15
fi
echo "[CEREMONY][PASS] Quorum recovery verified: derived PK SHA-256 matches ${ORIG_PK_SHA256}."

echo "[CEREMONY][4/4] Writing Public Handoff Packet (Zero Private Material)..."
cp "${PK_FILE}" "${PUBLIC_DIR}/cold-root-mldsa87.pub"
printf '%s\n' "${ORIG_PK_SHA256}" > "${PUBLIC_DIR}/cold-root-mldsa87.pub.sha256"
encode_b64_single_line "${PK_FILE}" > "${PUBLIC_DIR}/cold-root-mldsa87.pub.b64"

UTC_NOW="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
cat > "${PUBLIC_DIR}/ceremony-transcript.json" <<EOF
{
  "schema": "ssuoe.v4.cold-root-ceremony-transcript/1.0",
  "executed_utc": "${UTC_NOW}",
  "pqc_algorithm": "NIST-FIPS-204-ML-DSA-87",
  "public_key_bytes": 2592,
  "secret_key_bytes": 4896,
  "signature_bytes": 4627,
  "shamir_quorum": "${THRESHOLD}-of-${TOTAL_SHARES}",
  "quorum_reconstruction_verified": true,
  "pinned_cold_root_pk_sha256": "${ORIG_PK_SHA256}"
}
EOF

echo "=============================================================================="
echo "[CEREMONY][COMPLETE] FIPS 204 ML-DSA-87 Cold-Root Key Ceremony Succeeded"
echo "  Pinned Public Key SHA-256 : ${ORIG_PK_SHA256}"
echo "  Public Handoff Directory  : ${PUBLIC_DIR}"
echo "  OFFLINE VAULT (PRIVATE)   : ${VAULT_DIR}"
echo "=============================================================================="
