#!/usr/bin/env bash
# ==============================================================================
# SSUOE v4.0 — iOS XCFramework Builder (Device ARM64 + Simulator Universal)
# Platform: GitHub Actions macos-15 Runner (No Local Mac Required)
# Output  : dist/mobile/ios/SsuoeFfiSdk.xcframework
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${REPO_ROOT}/dist/mobile/ios"
XCFRAMEWORK_PATH="${OUT_DIR}/SsuoeFfiSdk.xcframework"
HEADERS_DIR="${REPO_ROOT}/crates/ssuoe-ffi-sdk/include"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "[IOS-XCFW][FAIL] Must run on macOS (use .github/workflows/ssuoe-mobile-native-artifacts.yml on macos-15)." >&2
  exit 10
fi

cd "${REPO_ROOT}"

echo "[IOS-XCFW][1/4] Adding Apple iOS Rust targets..."
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios

echo "[IOS-XCFW][2/4] Compiling libssuoe_ffi_sdk.a (--features mobile-ffi, pure Mach-O no-bitcode) for device & simulators..."
# Disable LLVM bitcode embedding & LTO on staticlib targets so Apple's Xcode nm/ld (older LLVM reader)
# never rejects newer Rust LLVM bitcode attribute kinds while preserving full O3 Mach-O codegen.
IOS_RUSTFLAGS="${RUSTFLAGS:-} -C embed-bitcode=no -C lto=off"
RUSTFLAGS="${IOS_RUSTFLAGS}" cargo build --release -p ssuoe-ffi-sdk --features mobile-ffi --target aarch64-apple-ios
RUSTFLAGS="${IOS_RUSTFLAGS}" cargo build --release -p ssuoe-ffi-sdk --features mobile-ffi --target aarch64-apple-ios-sim
RUSTFLAGS="${IOS_RUSTFLAGS}" cargo build --release -p ssuoe-ffi-sdk --features mobile-ffi --target x86_64-apple-ios

echo "[IOS-XCFW][3/4] Creating universal simulator static library via lipo..."
SIM_DIR="${OUT_DIR}/sim-universal"
mkdir -p "${SIM_DIR}"
lipo -create \
  "${REPO_ROOT}/target/aarch64-apple-ios-sim/release/libssuoe_ffi_sdk.a" \
  "${REPO_ROOT}/target/x86_64-apple-ios/release/libssuoe_ffi_sdk.a" \
  -output "${SIM_DIR}/libssuoe_ffi_sdk.a"

# Verify exported C-ABI symbols exist in device archive using rustc's matching llvm-nm
# (avoids Apple Xcode nm LLVM-17 vs rustc LLVM-23 bitcode reader mismatch on prebuilt compiler_builtins)
echo "[IOS-XCFW][INFO] Verifying C-ABI symbols in aarch64-apple-ios staticlib..."
HOST_TRIPLE="$(rustc -vV | awk '/^host:/{print $2}')"
RUST_LLVM_NM="$(rustc --print sysroot)/lib/rustlib/${HOST_TRIPLE}/bin/llvm-nm"
if [[ -x "${RUST_LLVM_NM}" ]]; then
  echo "[IOS-XCFW][INFO] Using Rust sysroot llvm-nm: ${RUST_LLVM_NM}"
  SYM_DUMP="$("${RUST_LLVM_NM}" -g --defined-only "${REPO_ROOT}/target/aarch64-apple-ios/release/libssuoe_ffi_sdk.a")"
else
  echo "[IOS-XCFW][INFO] Falling back to Apple nm -gU (ignoring prebuilt compiler_builtins LLVM bitcode warnings)..."
  SYM_DUMP="$(nm -gU --no-llvm-bc "${REPO_ROOT}/target/aarch64-apple-ios/release/libssuoe_ffi_sdk.a" 2>/dev/null || nm -gU "${REPO_ROOT}/target/aarch64-apple-ios/release/libssuoe_ffi_sdk.a" 2>/dev/null || true)"
fi
for req_sym in \
  "_ssuoe_verify_abi_alignment" \
  "_ssuoe_derive_pubkey_sha256" \
  "_ssuoe_seal_universal_attestation" \
  "_ssuoe_free_string"; do
  if ! grep -Fq "${req_sym}" <<< "${SYM_DUMP}"; then
    echo "[IOS-XCFW][FAIL] Missing required C-ABI symbol: ${req_sym}" >&2
    exit 12
  fi
done
echo "[IOS-XCFW][PASS] Verified all 4 required C-ABI symbols in aarch64-apple-ios Mach-O staticlib."

echo "[IOS-XCFW][INFO] Host: $(uname -m) | Xcode: $(xcode-select -p 2>/dev/null || echo unknown)"
echo "[IOS-XCFW][4/4] Packaging SsuoeFfiSdk.xcframework..."
rm -rf "${XCFRAMEWORK_PATH}" "${OUT_DIR}/SsuoeFfiSdk.xcframework.zip"
xcodebuild -create-xcframework \
  -library "${REPO_ROOT}/target/aarch64-apple-ios/release/libssuoe_ffi_sdk.a" \
  -headers "${HEADERS_DIR}" \
  -library "${SIM_DIR}/libssuoe_ffi_sdk.a" \
  -headers "${HEADERS_DIR}" \
  -output "${XCFRAMEWORK_PATH}"

rm -rf "${SIM_DIR}"
(cd "${OUT_DIR}" && zip -rq SsuoeFfiSdk.xcframework.zip SsuoeFfiSdk.xcframework)
shasum -a 256 "${OUT_DIR}/SsuoeFfiSdk.xcframework.zip" > "${OUT_DIR}/SsuoeFfiSdk.xcframework.zip.sha256"

echo "[IOS-XCFW][COMPLETE] Built ${XCFRAMEWORK_PATH} and ${OUT_DIR}/SsuoeFfiSdk.xcframework.zip"
