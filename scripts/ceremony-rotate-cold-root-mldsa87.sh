#!/usr/bin/env bash
# ==============================================================================
# SSUOE v4.0 — Air-Gapped Annual ML-DSA-87 Cold-Root Key Rotation Ceremony
# Supports : Epoch 1 bootstrap (--init-epoch-1) and Epoch N -> N+1 dual-pin rotation
# Platform : Windows Git Bash (MINGW64), Linux, macOS
# ==============================================================================
set -euo pipefail

# --- Strict Air-Gap Environment Scrub ---
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy
unset CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID SUPABASE_URL SUPABASE_SERVICE_ROLE_KEY
unset GH_TOKEN GITHUB_TOKEN

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PREV_REGISTRY=""
PREV_KEYS_DIR=""
OUT_ROOT="${REPO_ROOT}/.local-rotation-$(date -u '+%Y%m%dT%H%M%SZ')"
EFFECTIVE_PERIOD="$(date -u '+%Y-%m')"
OVERLAP_MONTHS=1
THRESHOLD=3
TOTAL_SHARES=5
INIT_EPOCH_1=0
CLI_BIN=""

usage() {
  cat <<'EOF'
Usage:
  # Bootstrap Epoch 1 Registry:
  ./scripts/ceremony-rotate-cold-root-mldsa87.sh \
    --init-epoch-1 \
    --effective-period YYYY-MM \
    --out-dir PATH \
    [--threshold 3] [--shares 5] [--cli-bin PATH]

  # Rotate Epoch N -> Epoch N+1 (with Dual-Pin Overlap Window):
  ./scripts/ceremony-rotate-cold-root-mldsa87.sh \
    --prev-registry PATH_TO_cold-root-epoch-registry.json \
    --prev-keys-dir PATH_TO_PUBLIC_EPOCH_KEYS_DIR \
    --effective-period YYYY-MM \
    --out-dir PATH \
    [--overlap-months 1] [--threshold 3] [--shares 5] [--cli-bin PATH]
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --init-epoch-1)     INIT_EPOCH_1=1; shift 1 ;;
    --prev-registry)    PREV_REGISTRY="${2:-}"; shift 2 ;;
    --prev-keys-dir)    PREV_KEYS_DIR="${2:-}"; shift 2 ;;
    --effective-period) EFFECTIVE_PERIOD="${2:-}"; shift 2 ;;
    --overlap-months)   OVERLAP_MONTHS="${2:-1}"; shift 2 ;;
    --out-dir)          OUT_ROOT="${2:-}"; shift 2 ;;
    --threshold)        THRESHOLD="${2:-3}"; shift 2 ;;
    --shares)           TOTAL_SHARES="${2:-5}"; shift 2 ;;
    --cli-bin)          CLI_BIN="${2:-}"; shift 2 ;;
    -h|--help)          usage ;;
    *)                  echo "[ROTATE][FAIL] Unknown argument: $1" >&2; usage ;;
  esac
done

if [[ ! "${EFFECTIVE_PERIOD}" =~ ^[0-9]{4}-[0-9]{2}$ ]]; then
  echo "[ROTATE][FAIL] --effective-period must match YYYY-MM (got: ${EFFECTIVE_PERIOD})" >&2
  exit 10
fi

if [[ "${INIT_EPOCH_1}" -eq 0 && ( -z "${PREV_REGISTRY}" || ! -f "${PREV_REGISTRY}" ) ]]; then
  echo "[ROTATE][FAIL] Provide --prev-registry <file> for rotation, or --init-epoch-1 to initialize Epoch 1." >&2
  exit 10
fi

resolve_cli() {
  if [[ -n "${CLI_BIN}" && -f "${CLI_BIN}" ]]; then
    echo "${CLI_BIN}"; return 0
  fi
  for candidate in \
    "${REPO_ROOT}/target/release/pqc_compliance_cli.exe" \
    "${REPO_ROOT}/target/release/pqc_compliance_cli" \
    "${REPO_ROOT}/target/debug/pqc_compliance_cli.exe" \
    "${REPO_ROOT}/target/debug/pqc_compliance_cli"; do
    if [[ -f "${candidate}" ]]; then
      echo "${candidate}"; return 0
    fi
  done
  echo "[ROTATE][FAIL] pqc_compliance_cli binary not found. Run: cargo build --release --bin pqc_compliance_cli" >&2
  exit 11
}

calc_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  else
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  fi
}

CLI_BIN="$(resolve_cli)"

if ! command -v openssl >/dev/null 2>&1; then
  echo "[ROTATE][FAIL] openssl is required for 256-bit CSPRNG seed generation." >&2
  exit 12
fi
if ! command -v node >/dev/null 2>&1; then
  echo "[ROTATE][FAIL] node is required for deterministic registry JSON updates." >&2
  exit 12
fi

# Determine next epoch number
if [[ "${INIT_EPOCH_1}" -eq 1 ]]; then
  NEXT_EPOCH=1
else
  NEXT_EPOCH="$(node -e '
    const fs = require("node:fs");
    const reg = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const maxEp = Math.max(0, ...(reg.epochs || []).map((e) => Number(e.epoch) || 0));
    console.log(maxEp + 1);
  ' "${PREV_REGISTRY}")"
fi

EPOCH_PAD="$(printf '%02d' "${NEXT_EPOCH}")"
VAULT_DIR="${OUT_ROOT}/offline-vault-epoch-${EPOCH_PAD}"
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

echo "[ROTATE][1/4] Generating FIPS 204 ML-DSA-87 keypair + ${THRESHOLD}-of-${TOTAL_SHARES} Shamir shares for Epoch ${NEXT_EPOCH}..."
SEED_HEX="$(openssl rand -hex 32)"
"${CLI_BIN}" keygen \
  --out-dir "${VAULT_DIR}" \
  --seed-hex "${SEED_HEX}" \
  --shamir "${THRESHOLD}" "${TOTAL_SHARES}"
unset SEED_HEX

NEW_PK_FILE="${VAULT_DIR}/cold-root-mldsa87.pub"
NEW_PK_SHA256="$(calc_sha256 "${NEW_PK_FILE}")"

echo "[ROTATE][2/4] Proving ${THRESHOLD}-of-${TOTAL_SHARES} Shamir GF(256) recovery for Epoch ${NEXT_EPOCH}..."
SHARE_LIST=""
for idx in $(seq 1 "${THRESHOLD}"); do
  SFILE="${VAULT_DIR}/shamir-share-$(printf '%02d' "${idx}").hex"
  [[ -z "${SHARE_LIST}" ]] && SHARE_LIST="${SFILE}" || SHARE_LIST="${SHARE_LIST},${SFILE}"
done

RECOVERED_SEED="${VERIFY_DIR}/recovered.seed.hex"
"${CLI_BIN}" reconstruct --shares "${SHARE_LIST}" --out-seed "${RECOVERED_SEED}" >/dev/null
"${CLI_BIN}" keygen --out-dir "${VERIFY_DIR}/derived" --seed-file "${RECOVERED_SEED}" >/dev/null
DERIVED_SHA="$(calc_sha256 "${VERIFY_DIR}/derived/cold-root-mldsa87.pub")"

if [[ "${NEW_PK_SHA256}" != "${DERIVED_SHA}" ]]; then
  echo "[ROTATE][FAIL] Shamir quorum recovery mismatch for Epoch ${NEXT_EPOCH}!" >&2
  exit 15
fi
echo "[ROTATE][PASS] Epoch ${NEXT_EPOCH} Shamir recovery verified (${NEW_PK_SHA256})."

echo "[ROTATE][3/4] Carrying forward prior public epoch keys & materializing Epoch ${NEXT_EPOCH} public artifacts..."
if [[ -n "${PREV_KEYS_DIR}" && -d "${PREV_KEYS_DIR}" ]]; then
  cp "${PREV_KEYS_DIR}"/epoch-*-mldsa87.pub "${PUBLIC_DIR}/" 2>/dev/null || true
fi

EPOCH_PUB_NAME="epoch-${EPOCH_PAD}-mldsa87.pub"
cp "${NEW_PK_FILE}" "${PUBLIC_DIR}/${EPOCH_PUB_NAME}"
cp "${NEW_PK_FILE}" "${PUBLIC_DIR}/cold-root-mldsa87.pub"
printf '%s\n' "${NEW_PK_SHA256}" > "${PUBLIC_DIR}/${EPOCH_PUB_NAME}.sha256"
base64 "${NEW_PK_FILE}" | tr -d '\r\n' > "${PUBLIC_DIR}/${EPOCH_PUB_NAME}.b64"

echo "[ROTATE][4/4] Updating Cold-Root Epoch Registry (Dual-Pin Overlap: ${OVERLAP_MONTHS} month(s))..."
UTC_NOW="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
NEW_REGISTRY="${PUBLIC_DIR}/cold-root-epoch-registry.json"

node - "${INIT_EPOCH_1}" "${PREV_REGISTRY}" "${NEW_REGISTRY}" "${NEXT_EPOCH}" "${EPOCH_PUB_NAME}" "${NEW_PK_SHA256}" "${EFFECTIVE_PERIOD}" "${OVERLAP_MONTHS}" "${THRESHOLD}-of-${TOTAL_SHARES}" "${UTC_NOW}" <<'NODE_EOF'
const fs = require("node:fs");

const [
  initFlag,
  prevRegPath,
  outRegPath,
  nextEpochStr,
  pubName,
  pubSha,
  effPeriod,
  overlapMonthsStr,
  quorumLabel,
  utcNow,
] = process.argv.slice(2);

const nextEpoch = Number(nextEpochStr);
const overlapMonths = Math.max(0, Number(overlapMonthsStr));

function addMonths(ym, delta) {
  const [y, m] = ym.split("-").map(Number);
  const total = y * 12 + (m - 1) + delta;
  const ny = Math.floor(total / 12);
  const nm = (total % 12) + 1;
  return `${String(ny).padStart(4, "0")}-${String(nm).padStart(2, "0")}`;
}

let registry;
if (initFlag === "1") {
  registry = {
    schema: "ssuoe.v4.cold-root-epoch-registry/1.0",
    updated_utc: utcNow,
    pqc_algorithm: "NIST-FIPS-204-ML-DSA-87",
    active_epoch: nextEpoch,
    epochs: [],
  };
} else {
  registry = JSON.parse(fs.readFileSync(prevRegPath, "utf8"));
  registry.updated_utc = utcNow;
  const overlapUntil = addMonths(effPeriod, overlapMonths);

  for (const ep of registry.epochs) {
    if (ep.status === "ACTIVE") {
      ep.status = overlapMonths > 0 ? "OVERLAP_GRACE" : "HISTORICAL_READONLY";
      ep.valid_until_period = overlapMonths > 0 ? overlapUntil : effPeriod;
    } else if (ep.status === "OVERLAP_GRACE") {
      ep.status = "HISTORICAL_READONLY";
    }
  }
  registry.active_epoch = nextEpoch;
}

registry.epochs.push({
  epoch: nextEpoch,
  status: "ACTIVE",
  public_key_file: pubName,
  pubkey_sha256: pubSha,
  valid_from_period: effPeriod,
  valid_until_period: null,
  shamir_quorum: quorumLabel,
  rotated_from_epoch: nextEpoch > 1 ? nextEpoch - 1 : null,
  created_utc: utcNow,
});

fs.writeFileSync(outRegPath, `${JSON.stringify(registry, null, 2)}\n`, "utf8");
console.log(`[ROTATE][PASS] Wrote updated Epoch Registry (active_epoch=${nextEpoch}) -> ${outRegPath}`);
NODE_EOF

echo "=============================================================================="
echo "[ROTATE][COMPLETE] Epoch ${NEXT_EPOCH} Ready for Dual-Pin Deployment"
echo "  Active Epoch              : ${NEXT_EPOCH} (effective ${EFFECTIVE_PERIOD})"
echo "  New Public Key SHA-256    : ${NEW_PK_SHA256}"
echo "  Public Handoff Directory  : ${PUBLIC_DIR}"
echo "  OFFLINE VAULT (PRIVATE)   : ${VAULT_DIR}"
echo "=============================================================================="
