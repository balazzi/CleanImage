#!/usr/bin/env bash
# ==============================================================================
# CleanImage One-Click Build, Audit, Verify & Multi-Platform Release Packager
# Supports: HTML/PWA, Android (Capacitor), iOS (Capacitor), Windows & macOS (Electron)
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
BUILD_ONLY="${1:-}"

echo "🛡️  CleanImage One-Click Release Pipeline"
echo "----------------------------------------------------------------"

echo "1/5 Running pre-release Audit Agent & secret scan..."
bash "$ROOT_DIR/scripts/audit-hook.sh"

echo "2/5 Running full 29-suite TDD, SSUOE, OSHE 55-Module Rust, AST-Mutator, Core OS Antivirus, Cyber-WAF, Mesh/EvoCrypt, Pricing/RBAC, Secret-Leak & Red-Team QA..."
(cd "$ROOT_DIR" && npm test)

echo "3/5 Running NIST PQC & regulatory compliance verification..."
bash "$ROOT_DIR/scripts/compliance-check.sh"

echo "4/5 Assembling zero-dependency release bundle, @ssuoe/client-sdk, SBOM, dual-build & native Rust artifacts..."
rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR/web-pwa" "$DIST_DIR/release-manifests"
cp -R "$ROOT_DIR/public/"* "$DIST_DIR/web-pwa/"
cp "$ROOT_DIR/platform/android/capacitor.config.json" "$DIST_DIR/release-manifests/"
cp "$ROOT_DIR/platform/android/AndroidManifest.xml" "$DIST_DIR/release-manifests/"
cp "$ROOT_DIR/platform/android/network_security_config.xml" "$DIST_DIR/release-manifests/"
cp "$ROOT_DIR/platform/ios/PrivacyInfo.xcprivacy" "$DIST_DIR/release-manifests/"
cp "$ROOT_DIR/platform/ios/Info.plist" "$DIST_DIR/release-manifests/"
cp "$ROOT_DIR/platform/macos/electron-builder.json" "$DIST_DIR/release-manifests/"
cp "$ROOT_DIR/platform/macos/entitlements.mac.plist" "$DIST_DIR/release-manifests/"
node "$ROOT_DIR/scripts/build-ssuoe-artifacts.mjs"

echo "5/5 Computing SHA3-256 + BLAKE3 release integrity manifest..."
node --experimental-strip-types -e "
import fs from 'node:fs';
import path from 'node:path';
import { computeFileIntegrity } from './cryptographic/hashing/integrity.ts';
const targets = [
  'index.ts','server.ts','public/index.html','public/app.js','public/styles.css','public/legal.html','public/manifest.webmanifest',
  'packages/ssuoe-client-sdk/dist/index.js','dist/sbom-cyclonedx-1.5.json','compliance/artifacts/ARTIFACT_INDEX.json',
  'dist-public/_headers','dist-owner/_headers','dist/native/SHA256SUMS'
];
const manifest = {};
for (const rel of targets) {
  const full = path.join(process.cwd(), rel);
  if (fs.existsSync(full)) manifest[rel] = computeFileIntegrity(full);
}
fs.writeFileSync(path.join(process.cwd(), 'dist', 'RELEASE_INTEGRITY.json'), JSON.stringify(manifest, null, 2));
console.log('Release integrity manifest sealed for', Object.keys(manifest).length, 'core & SSUOE artifacts.');
"

if [[ "$BUILD_ONLY" == "--build-only" ]]; then
  echo "✅ Build & verification complete (dist/, dist-public/, dist-owner/, @ssuoe/client-sdk & RELEASE_INTEGRITY.json ready)."
  exit 0
fi

echo ""
echo "✅ CleanImage release bundle verified and ready for store packaging:"
echo "   • Web / PWA:      Serve dist/web-pwa/ or run 'npm start'"
echo "   • Android / iOS:  npx cap sync && build via Android Studio / Xcode (macOS)"
echo "   • Windows / macOS: electron-builder --config platform/macos/electron-builder.json"
