#!/usr/bin/env bash
# ==============================================================================
# SSUOE v4.0 — Air-Gapped Multi-Epoch / Dual-Pin R2 Compliance Verifier
# Resolves the authoritative pinned cold-root public key for any historical
# or overlap-window YYYY-MM period, rejecting revoked or unpinned keys.
# ==============================================================================
set -euo pipefail

# --- Strict Air-Gap Environment Scrub ---
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy
unset CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
unset SUPABASE_URL SUPABASE_SERVICE_ROLE_KEY MLDSA87_SIGNING_KEY_HEX

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SINGLE_VERIFIER="${SCRIPT_DIR}/verify-r2-archive-offline.sh"

ARCHIVE_INPUT=""
REGISTRY_FILE=""
KEYS_DIR=""
PERIOD_OVERRIDE=""
CLI_BIN=""
OUT_RECEIPT=""
RUN_TAMPER_TESTS=0
TMP_INSPECT=""

usage() {
  cat <<'EOF'
Usage:
  ./scripts/verify-r2-archive-dual-pin.sh \
    --archive PATH_TO_TAR_GZ_OR_DIR \
    --registry PATH_TO_cold-root-epoch-registry.json \
    --keys-dir PATH_TO_PUBLIC_EPOCH_KEYS_DIR \
    [--period YYYY-MM] \
    [--cli-bin PATH_TO_pqc_compliance_cli] \
    [--out-receipt PATH_TO_RECEIPT_JSON] \
    [--run-tamper-tests]
EOF
  exit 2
}

cleanup() {
  if [[ -n "${TMP_INSPECT}" && -d "${TMP_INSPECT}" ]]; then
    rm -rf "${TMP_INSPECT}"
  fi
}
trap cleanup EXIT

while [[ $# -gt 0 ]]; do
  case "$1" in
    --archive)          ARCHIVE_INPUT="${2:-}"; shift 2 ;;
    --registry)         REGISTRY_FILE="${2:-}"; shift 2 ;;
    --keys-dir)         KEYS_DIR="${2:-}"; shift 2 ;;
    --period)           PERIOD_OVERRIDE="${2:-}"; shift 2 ;;
    --cli-bin)          CLI_BIN="${2:-}"; shift 2 ;;
    --out-receipt)      OUT_RECEIPT="${2:-}"; shift 2 ;;
    --run-tamper-tests) RUN_TAMPER_TESTS=1; shift 1 ;;
    -h|--help)          usage ;;
    *)                  echo "[DUAL-PIN][FAIL] Unknown argument: $1" >&2; usage ;;
  esac
done

[[ -n "${ARCHIVE_INPUT}" && -e "${ARCHIVE_INPUT}" ]] || { echo "[DUAL-PIN][FAIL] Missing or invalid --archive" >&2; exit 40; }
[[ -n "${REGISTRY_FILE}" && -f "${REGISTRY_FILE}" ]] || { echo "[DUAL-PIN][FAIL] Missing or invalid --registry" >&2; exit 40; }
[[ -n "${KEYS_DIR}" && -d "${KEYS_DIR}" ]]           || { echo "[DUAL-PIN][FAIL] Missing or invalid --keys-dir" >&2; exit 40; }
[[ -f "${SINGLE_VERIFIER}" ]]                        || { echo "[DUAL-PIN][FAIL] Missing ${SINGLE_VERIFIER}" >&2; exit 40; }

# Stage read-only inspection copy to read archive period + claimed pubkey_sha256
TMP_INSPECT="$(mktemp -d "${TMPDIR:-/tmp}/ssuoe-dualpin-inspect.XXXXXX")"
if [[ -f "${ARCHIVE_INPUT}" ]]; then
  tar -xzf "${ARCHIVE_INPUT}" -C "${TMP_INSPECT}"
else
  cp -R "${ARCHIVE_INPUT}/." "${TMP_INSPECT}/"
fi

BUNDLE_PATH="$(find "${TMP_INSPECT}" -maxdepth 3 -type f -name '*compliance*bundle*.json' | sort | head -n 1)"
if [[ -z "${BUNDLE_PATH}" ]]; then
  echo "[DUAL-PIN][FAIL] No compliance bundle JSON found inside archive." >&2
  exit 41
fi

# Strictly resolve candidate epoch from the out-of-band registry (rejects REVOKED or unpinned keys)
RESOLUTION="$(node - "${REGISTRY_FILE}" "${BUNDLE_PATH}" "${PERIOD_OVERRIDE}" <<'NODE_EOF'
const fs = require("node:fs");

const [regPath, bundlePath, periodOverride] = process.argv.slice(2);
const registry = JSON.parse(fs.readFileSync(regPath, "utf8"));
const bundle = JSON.parse(fs.readFileSync(bundlePath, "utf8"));

const period = periodOverride || bundle.period || "";
if (!/^\d{4}-\d{2}$/.test(period)) {
  console.error(`INVALID_ARCHIVE_PERIOD: ${period}`);
  process.exit(42);
}

const claimedSha = String(bundle.pubkey_sha256 || "").toLowerCase();
if (!/^[0-9a-f]{64}$/.test(claimedSha)) {
  console.error("INVALID_BUNDLE_PUBKEY_SHA256");
  process.exit(42);
}

const allowedStatuses = new Set(["ACTIVE", "OVERLAP_GRACE", "HISTORICAL_READONLY"]);
const eligible = (registry.epochs || []).filter((ep) => {
  if (!allowedStatuses.has(ep.status)) return false; // REVOKED or unknown rejected fail-closed
  if (ep.valid_from_period && period < ep.valid_from_period) return false;
  if (ep.valid_until_period && period > ep.valid_until_period) return false;
  return true;
});

if (eligible.length === 0) {
  console.error(`NO_ELIGIBLE_EPOCH_FOR_PERIOD: ${period}`);
  process.exit(43);
}

const matched = eligible.find((ep) => String(ep.pubkey_sha256 || "").toLowerCase() === claimedSha);
if (!matched) {
  console.error(
    `UNPINNED_OR_REVOKED_KEY_FOR_PERIOD(${period}): bundle pubkey_sha256=${claimedSha} not in eligible epochs [${eligible.map((e) => `E${e.epoch}:${e.status}`).join(", ")}]`
  );
  process.exit(44);
}

console.log(`${matched.epoch}|${matched.status}|${matched.public_key_file}|${matched.pubkey_sha256.toLowerCase()}|${period}`);
NODE_EOF
)"

IFS='|' read -r MATCHED_EPOCH MATCHED_STATUS MATCHED_PUB_FILE MATCHED_PIN_SHA MATCHED_PERIOD <<< "${RESOLUTION}"
FULL_PUB_PATH="${KEYS_DIR}/${MATCHED_PUB_FILE}"

if [[ ! -f "${FULL_PUB_PATH}" ]]; then
  echo "[DUAL-PIN][FAIL] Resolved Epoch ${MATCHED_EPOCH} public key file missing: ${FULL_PUB_PATH}" >&2
  exit 45
fi

echo "[DUAL-PIN][INFO] Period ${MATCHED_PERIOD} matched Epoch ${MATCHED_EPOCH} (${MATCHED_STATUS}) -> ${MATCHED_PUB_FILE}"
echo "[DUAL-PIN][INFO] Delegating full cryptographic & tamper audit to verify-r2-archive-offline.sh..."

VERIFY_ARGS=(
  --archive "${ARCHIVE_INPUT}"
  --pubkey "${FULL_PUB_PATH}"
  --pinned-pk-sha256 "${MATCHED_PIN_SHA}"
)
[[ -n "${CLI_BIN}" ]]         && VERIFY_ARGS+=(--cli-bin "${CLI_BIN}")
[[ -n "${OUT_RECEIPT}" ]]     && VERIFY_ARGS+=(--out-receipt "${OUT_RECEIPT}")
[[ "${RUN_TAMPER_TESTS}" -eq 1 ]] && VERIFY_ARGS+=(--run-tamper-tests)

bash "${SINGLE_VERIFIER}" "${VERIFY_ARGS[@]}"
echo "[DUAL-PIN][PASS] Dual-Pin Epoch ${MATCHED_EPOCH} (${MATCHED_STATUS}) audit succeeded for period ${MATCHED_PERIOD}."
