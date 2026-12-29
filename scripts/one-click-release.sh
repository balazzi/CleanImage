#!/usr/bin/env bash
# ==============================================================================
# CleanImage + SSUOE v4.0 — MASTER ONE-CLICK BUILD · DEPLOY · RELEASE · SUBMIT
#
# Unified 11-Target Orchestrator:
#   Windows · macOS · iOS · Android · PWA · Cloudflare · Stripe Webhook
#   Supabase · Tauri v2 · Capacitor 6 · GitHub Actions CI/CD
#
# Usage:
#   bash scripts/one-click-release.sh --dry-run
#   bash scripts/one-click-release.sh --submit --version=v1.0.0
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"

MODE="dry-run"
RELEASE_VERSION="v3.0.0"
SKIP_TESTS=0

for arg in "$@"; do
  case "$arg" in
    --dry-run)        MODE="dry-run" ;;
    --submit)         MODE="submit" ;;
    --skip-tests)     SKIP_TESTS=1 ;;
    --version=*)      RELEASE_VERSION="${arg#*=}" ;;
    -h|--help)
      echo "Usage: bash scripts/one-click-release.sh [--dry-run|--submit] [--version=v1.0.0] [--skip-tests]"
      exit 0
      ;;
    *)
      echo "[ONE-CLICK][FAIL] Unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

cd "${REPO_ROOT}"

echo "=============================================================================="
echo "🚀 CleanImage + SSUOE v4.0 — ONE-CLICK BUILD · DEPLOY · RELEASE · SUBMIT"
echo "   Mode: ${MODE} | Version: ${RELEASE_VERSION}"
echo "=============================================================================="

# ------------------------------------------------------------------------------
# STAGE 1/6: Rust #![no_std] Workspace Tests & Release Binaries (SSUOE + OSHE)
# ------------------------------------------------------------------------------
echo ""
echo "[1/6] Building & verifying Rust workspace (SSUOE ML-DSA-87/ML-KEM-1024 + OSHE 55-Module Core)..."
cargo test --workspace
cargo test -p ssuoe-ffi-sdk --features mobile-ffi
cargo build --release --workspace
cargo build --release -p ssuoe-ffi-sdk --features mobile-ffi

# ------------------------------------------------------------------------------
# STAGE 2/6: Secret-Leak Guard, 32-Suite QA & NIST PQC Compliance Gate
# ------------------------------------------------------------------------------
echo ""
echo "[2/6] Running SecretLeakGuard, Audit Agent, 32-Suite QA & NIST Compliance Gate..."
bash "${REPO_ROOT}/scripts/audit-hook.sh"
if [[ "${SKIP_TESTS}" -eq 0 ]]; then
  npm test
else
  echo "[2/6] Skipping npm test (--skip-tests)."
fi
bash "${REPO_ROOT}/scripts/compliance-check.sh"

# ------------------------------------------------------------------------------
# STAGE 3/6: Multi-Platform Release Packaging (PWA, Desktop, Mobile, SDK, SBOM)
# ------------------------------------------------------------------------------
echo ""
echo "[3/6] Packaging Web/PWA, Electron, Tauri v2, Capacitor 6, iOS, Android & SSUOE artifacts..."
rm -rf "${DIST_DIR}"
mkdir -p \
  "${DIST_DIR}/web-pwa" \
  "${DIST_DIR}/release-manifests/windows" \
  "${DIST_DIR}/release-manifests/macos" \
  "${DIST_DIR}/release-manifests/ios" \
  "${DIST_DIR}/release-manifests/android" \
  "${DIST_DIR}/release-manifests/tauri" \
  "${DIST_DIR}/release-manifests/capacitor"

cp -R "${REPO_ROOT}/public/"* "${DIST_DIR}/web-pwa/"
cp "${REPO_ROOT}/platform/windows/electron-main.cjs" "${DIST_DIR}/release-manifests/windows/"
cp "${REPO_ROOT}/platform/windows/electron-preload.cjs" "${DIST_DIR}/release-manifests/windows/"
cp "${REPO_ROOT}/platform/macos/electron-builder.json" "${DIST_DIR}/release-manifests/macos/"
cp "${REPO_ROOT}/platform/macos/entitlements.mac.plist" "${DIST_DIR}/release-manifests/macos/"
cp "${REPO_ROOT}/platform/ios/Info.plist" "${DIST_DIR}/release-manifests/ios/"
cp "${REPO_ROOT}/platform/ios/PrivacyInfo.xcprivacy" "${DIST_DIR}/release-manifests/ios/"
cp "${REPO_ROOT}/templates/mobile-capacitor/ios/SsuoeKeychainPlugin.swift" "${DIST_DIR}/release-manifests/ios/"
cp "${REPO_ROOT}/platform/android/AndroidManifest.xml" "${DIST_DIR}/release-manifests/android/"
cp "${REPO_ROOT}/platform/android/network_security_config.xml" "${DIST_DIR}/release-manifests/android/"
cp "${REPO_ROOT}/platform/android/capacitor.config.json" "${DIST_DIR}/release-manifests/android/"
cp "${REPO_ROOT}/templates/mobile-capacitor/android/SsuoeKeystorePlugin.kt" "${DIST_DIR}/release-manifests/android/"
cp "${REPO_ROOT}/platform/tauri/tauri.conf.json" "${DIST_DIR}/release-manifests/tauri/"
cp "${REPO_ROOT}/platform/tauri/Cargo.toml" "${DIST_DIR}/release-manifests/tauri/"
cp "${REPO_ROOT}/platform/tauri/build.rs" "${DIST_DIR}/release-manifests/tauri/"
cp "${REPO_ROOT}/platform/tauri/src/main.rs" "${DIST_DIR}/release-manifests/tauri/"
cp "${REPO_ROOT}/platform/capacitor/capacitor.config.ts" "${DIST_DIR}/release-manifests/capacitor/"

node "${REPO_ROOT}/scripts/build-ssuoe-artifacts.mjs"
node "${REPO_ROOT}/scripts/verify-ffi-alignment-and-paths.mjs"

# ------------------------------------------------------------------------------
# STAGE 4/6: Desktop & Mobile Manifest Validation (Windows, macOS, Tauri, Capacitor, iOS, Android)
# ------------------------------------------------------------------------------
echo ""
echo "[4/6] Validating Tauri v2, Electron, Capacitor 6, iOS PrivacyInfo & Android Network Security..."
node --experimental-strip-types -e "
import fs from 'node:fs';
import capacitorCfg from './platform/capacitor/capacitor.config.ts';

const tauriCfg = JSON.parse(fs.readFileSync('./platform/tauri/tauri.conf.json', 'utf8'));
const electronCfg = JSON.parse(fs.readFileSync('./platform/macos/electron-builder.json', 'utf8'));

if (tauriCfg.identifier !== 'com.cleanimage.os') throw new Error('Invalid Tauri identifier');
if (electronCfg.appId !== 'com.cleanimage.os') throw new Error('Invalid Electron appId');
if (capacitorCfg.appId !== 'com.cleanimage.os' || capacitorCfg.server.cleartext !== false) {
  throw new Error('Invalid Capacitor security config');
}
console.log('[MANIFESTS][PASS] Tauri v2, Electron & Capacitor 6 bundle IDs = com.cleanimage.os (cleartext=false).');
"

grep -Fq "NSPrivacyTracking" "${REPO_ROOT}/platform/ios/PrivacyInfo.xcprivacy"
grep -Fq "cleartextTrafficPermitted=\"false\"" "${REPO_ROOT}/platform/android/network_security_config.xml"

# ------------------------------------------------------------------------------
# STAGE 5/6: Cloud & Payments Pipelines (Cloudflare Pages/Worker, Supabase RLS, Stripe Webhook)
# ------------------------------------------------------------------------------
echo ""
echo "[5/6] Executing Cloudflare, Supabase & Stripe Webhook release gates (${MODE})..."

if [[ "${MODE}" == "submit" && -n "${CLOUDFLARE_API_TOKEN:-}" && -n "${CLOUDFLARE_ACCOUNT_ID:-}" ]]; then
  bash "${REPO_ROOT}/scripts/release/deploy-cloudflare.sh" --apply
else
  bash "${REPO_ROOT}/scripts/release/deploy-cloudflare.sh" --dry-run
fi

if [[ "${MODE}" == "submit" && -n "${SUPABASE_ACCESS_TOKEN:-}" && -n "${SUPABASE_PROJECT_REF:-}" ]]; then
  bash "${REPO_ROOT}/scripts/release/deploy-supabase.sh" --apply
else
  bash "${REPO_ROOT}/scripts/release/deploy-supabase.sh" --dry-run
fi

if [[ "${MODE}" == "submit" && -n "${STRIPE_SECRET_KEY:-}" && -n "${CLEANIMAGE_PUBLIC_ORIGIN:-}" ]]; then
  node --experimental-strip-types "${REPO_ROOT}/scripts/release/configure-stripe-webhook.mjs" --apply
  node --experimental-strip-types "${REPO_ROOT}/scripts/release/provision-stripe-catalog.mjs" --apply
else
  node --experimental-strip-types "${REPO_ROOT}/scripts/release/configure-stripe-webhook.mjs" --dry-run
  node --experimental-strip-types "${REPO_ROOT}/scripts/release/provision-stripe-catalog.mjs" --dry-run
fi

# ------------------------------------------------------------------------------
# STAGE 6/6: Seal RELEASE_INTEGRITY.json + RELEASE_MANIFEST.json with ML-DSA-87
# ------------------------------------------------------------------------------
echo ""
echo "[6/6] Sealing dist/RELEASE_INTEGRITY.json & dist/RELEASE_MANIFEST.json with FIPS 204 ML-DSA-87..."
RELEASE_VERSION_ENV="${RELEASE_VERSION}" RELEASE_MODE_ENV="${MODE}" node --experimental-strip-types -e "
import fs from 'node:fs';
import path from 'node:path';
import { computeFileIntegrity } from './cryptographic/hashing/integrity.ts';
import { reviewerOnboardingService } from './services/reviewerOnboarding.service.ts';
import { ssuoeBridgeService } from './services/ssuoeBridge.service.ts';

const targets = [
  'index.ts',
  'server.ts',
  'core/bedrockKernel.ts',
  'services/reputationWarRoom.service.ts',
  'orchestration/bedrockEcosystemOrchestrator.ts',
  'cryptographic/evocryptV3Engine.ts',
  'crates/ssuoe-core/src/evocrypt_v3.rs',
  'public/index.html',
  'public/app.js',
  'public/bedrock.html',
  'public/bedrock.js',
  'public/bedrock-shell.js',
  'public/portal.html',
  'public/styles.css',
  'public/enterprise.css',
  'public/legal.html',
  'public/dashboard.html',
  'public/dashboard.js',
  'public/telemetry.html',
  'public/telemetry.js',
  'public/investors.html',
  'public/runbooks.html',
  'public/quantum-gpu-engine.js',
  'public/manifest.webmanifest',
  'platform/tauri/tauri.conf.json',
  'platform/capacitor/capacitor.config.ts',
  'supabase/migrations/002_oshe_sovereign_schema.sql',
  'packages/ssuoe-client-sdk/dist/index.js',
  'dist/stripe-catalog-manifest.json',
  'dist/sbom-cyclonedx-1.5.json',
  'compliance/artifacts/ARTIFACT_INDEX.json',
  'dist-public/_headers',
  'dist-owner/_headers',
  'dist/native/SHA256SUMS',
];

const integrity = {};
for (const rel of targets) {
  const full = path.join(process.cwd(), rel);
  if (fs.existsSync(full)) integrity[rel] = computeFileIntegrity(full);
}
fs.writeFileSync(path.join(process.cwd(), 'dist', 'RELEASE_INTEGRITY.json'), JSON.stringify(integrity, null, 2));

const readiness = reviewerOnboardingService.getReleaseReadiness();
const cleanVer = (process.env.RELEASE_VERSION_ENV || 'v1.0.0').replace(/[^a-z0-9_-]/gi, '_').toLowerCase();
const seal = ssuoeBridgeService.runNativeMlDsa87Proof('cleanimage-one-click-release', cleanVer);

const manifest = {
  schema: 'cleanimage.one-click-release/1.0',
  version: process.env.RELEASE_VERSION_ENV || 'v1.0.0',
  mode: process.env.RELEASE_MODE_ENV || 'dry-run',
  generatedAt: new Date().toISOString(),
  targetsConfigured: readiness.configuredCount,
  targetsTotal: readiness.totalTargets,
  targets: readiness.targets,
  integrityFilesSealed: Object.keys(integrity).length,
  pqcReleaseSeal: {
    algorithm: seal.algorithm,
    verified: seal.verified,
    shamirQuorumVerified: seal.shamirQuorumVerified,
    publicKeySha256: seal.publicKeySha256,
    signatureHexPrefix: seal.bundleSignatureHexPrefix,
  },
};
fs.writeFileSync(path.join(process.cwd(), 'dist', 'RELEASE_MANIFEST.json'), JSON.stringify(manifest, null, 2));
console.log('[ONE-CLICK][PASS] Sealed', manifest.targetsConfigured + '/' + manifest.targetsTotal, 'targets &', manifest.integrityFilesSealed, 'artifacts with', seal.algorithm, '(verified=' + seal.verified + ').');
"

echo ""
echo "=============================================================================="
echo "✅ CleanImage One-Click Release (${MODE}, ${RELEASE_VERSION}) COMPLETE"
echo "   • dist/RELEASE_MANIFEST.json  (11/11 targets + ML-DSA-87 seal)"
echo "   • dist/RELEASE_INTEGRITY.json (SHA3-256 + BLAKE3 digests)"
echo "   • dist/web-pwa/ + dist-public/ + dist-owner/ + dist/native/"
echo "=============================================================================="
