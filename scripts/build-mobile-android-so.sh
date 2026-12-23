#!/usr/bin/env bash
# ==============================================================================
# SSUOE v4.0 — Android Native JNI (.so) Builder (arm64-v8a + optional ABIs)
# Platform: Windows Git Bash (MINGW64) & Linux CI Runners
# Output  : dist/mobile/android/jniLibs/arm64-v8a/libssuoe_ffi_sdk.so
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

OUT_JNI_DIR="${REPO_ROOT}/dist/mobile/android/jniLibs"
ABIS=("arm64-v8a")
ANDROID_PLATFORM="${ANDROID_PLATFORM:-26}"

usage() {
  cat <<'EOF'
Usage:
  ./scripts/build-mobile-android-so.sh [--out-dir PATH] [--all-abis] [--platform 26]
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir)  OUT_JNI_DIR="${2:-}"; shift 2 ;;
    --all-abis) ABIS=("arm64-v8a" "armeabi-v7a" "x86_64"); shift 1 ;;
    --platform) ANDROID_PLATFORM="${2:-26}"; shift 2 ;;
    -h|--help)  usage ;;
    *)          echo "[ANDROID-SO][FAIL] Unknown arg: $1" >&2; usage ;;
  esac
done

if ! command -v cargo-ndk >/dev/null 2>&1; then
  echo "[ANDROID-SO][FAIL] cargo-ndk is required. Install once with: cargo install cargo-ndk --locked" >&2
  exit 10
fi

if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
  if [[ -n "${ANDROID_NDK_LATEST_HOME:-}" && -d "${ANDROID_NDK_LATEST_HOME}" ]]; then
    export ANDROID_NDK_HOME="${ANDROID_NDK_LATEST_HOME}"
  elif [[ -n "${ANDROID_NDK_ROOT:-}" && -d "${ANDROID_NDK_ROOT}" ]]; then
    export ANDROID_NDK_HOME="${ANDROID_NDK_ROOT}"
  fi
fi

if [[ -z "${ANDROID_NDK_HOME:-}" || ! -d "${ANDROID_NDK_HOME}" ]]; then
  echo "[ANDROID-SO][FAIL] Set ANDROID_NDK_HOME (or ANDROID_NDK_ROOT) to your installed Android NDK r26+ path." >&2
  exit 11
fi
export ANDROID_NDK_ROOT="${ANDROID_NDK_HOME}"
echo "[ANDROID-SO][INFO] Using Android NDK: ${ANDROID_NDK_HOME}"

cd "${REPO_ROOT}"

# Ensure Rust Android compilation targets are installed
for abi in "${ABIS[@]}"; do
  case "${abi}" in
    arm64-v8a)   rustup target add aarch64-linux-android ;;
    armeabi-v7a) rustup target add armv7-linux-androideabi ;;
    x86_64)      rustup target add x86_64-linux-android ;;
  esac
done

mkdir -p "${OUT_JNI_DIR}"

NDK_ARGS=()
for abi in "${ABIS[@]}"; do
  NDK_ARGS+=(-t "${abi}")
done

echo "[ANDROID-SO][INFO] Building libssuoe_ffi_sdk.so (--features mobile-ffi, API ${ANDROID_PLATFORM})..."
cargo ndk "${NDK_ARGS[@]}" \
  --platform "${ANDROID_PLATFORM}" \
  -o "${OUT_JNI_DIR}" \
  build --release -p ssuoe-ffi-sdk --features mobile-ffi

SO_ARM64="${OUT_JNI_DIR}/arm64-v8a/libssuoe_ffi_sdk.so"
if [[ ! -f "${SO_ARM64}" ]]; then
  echo "[ANDROID-SO][FAIL] Expected output missing: ${SO_ARM64}" >&2
  exit 12
fi

# Verify exported JNI symbol names match SsuoeKeystorePlugin.kt exactly
NM_TOOL=""
if command -v llvm-nm >/dev/null 2>&1; then
  NM_TOOL="llvm-nm"
elif command -v nm >/dev/null 2>&1; then
  NM_TOOL="nm"
fi

if [[ -n "${NM_TOOL}" ]]; then
  echo "[ANDROID-SO][INFO] Verifying exported JNI symbols via ${NM_TOOL}..."
  SYM_DUMP="$("${NM_TOOL}" -D "${SO_ARM64}" 2>/dev/null || true)"
  for req_sym in \
    "Java_com_ssuoe_mobile_capacitor_SsuoeKeystorePlugin_nativeDerivePubkeySha256" \
    "Java_com_ssuoe_mobile_capacitor_SsuoeKeystorePlugin_nativeSealUniversalAttestation"; do
    if ! grep -Fq "${req_sym}" <<< "${SYM_DUMP}"; then
      echo "[ANDROID-SO][FAIL] Missing required JNI symbol in ${SO_ARM64}: ${req_sym}" >&2
      exit 13
    fi
  done
  echo "[ANDROID-SO][PASS] Exported JNI symbols verified in ${SO_ARM64}."
fi

sha256sum "${SO_ARM64}" > "${OUT_JNI_DIR}/arm64-v8a/libssuoe_ffi_sdk.so.sha256"
ls -lh "${SO_ARM64}"
echo "[ANDROID-SO][COMPLETE] Copy ${OUT_JNI_DIR}/ into your host Capacitor app at android/app/src/main/jniLibs/"
