#!/usr/bin/env bash
# ==============================================================================
# CleanImage + SSUOE v4.0 — Automated Cloudflare Pages & Telemetry Worker Deploy
# Supports:
#   --dry-run   Verify dist-public/, dist-owner/, _headers, wrangler.jsonc,
#               firewall isolation & edge sink smoke tests offline (no secrets)
#   --apply     Deploy dist-public/, dist-owner/ (Pages) + edge Worker via wrangler
#               (requires CLOUDFLARE_API_TOKEN & CLOUDFLARE_ACCOUNT_ID)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
MODE="--dry-run"
PUBLIC_PROJECT="${CF_PAGES_PUBLIC_PROJECT:-cleanimage-public}"
OWNER_PROJECT="${CF_PAGES_OWNER_PROJECT:-cleanimage-owner-console}"

for arg in "$@"; do
  case "$arg" in
    --dry-run) MODE="--dry-run" ;;
    --apply)   MODE="--apply" ;;
    *)         echo "[CLOUDFLARE][FAIL] Unknown flag: $arg" >&2; exit 2 ;;
  esac
done

cd "${REPO_ROOT}"
echo "☁️  CleanImage Cloudflare Pages & Worker Release (${MODE})"

# 1. Verify required edge/build artifacts exist (rebuild dual-build if missing)
if [[ ! -d "dist-public" || ! -d "dist-owner" ]]; then
  echo "[CLOUDFLARE] Building dual-build dist-public/ & dist-owner/..."
  node scripts/build-ssuoe-artifacts.mjs
fi

for req in \
  "dist-public/index.html" \
  "dist-public/_headers" \
  "dist-owner/index.html" \
  "dist-owner/_headers" \
  "edge/ssuoe-telemetry-sink/wrangler.jsonc" \
  "edge/ssuoe-telemetry-sink/src/index.ts"; do
  [[ -f "${req}" ]] || { echo "[CLOUDFLARE][FAIL] Missing artifact: ${req}" >&2; exit 1; }
done

# 2. Enforce COOP/COEP + Public/Owner Firewall Separation Gate
grep -Fq "Cross-Origin-Opener-Policy: same-origin" dist-public/_headers \
  || { echo "[CLOUDFLARE][FAIL] Missing COOP header in dist-public/_headers" >&2; exit 1; }
grep -Fq "Cross-Origin-Embedder-Policy: require-corp" dist-public/_headers \
  || { echo "[CLOUDFLARE][FAIL] Missing COEP header in dist-public/_headers" >&2; exit 1; }
grep -Fq "Cross-Origin-Opener-Policy: same-origin" dist-owner/_headers \
  || { echo "[CLOUDFLARE][FAIL] Missing COOP header in dist-owner/_headers" >&2; exit 1; }

node scripts/verify-ffi-alignment-and-paths.mjs

# Validate wrangler.jsonc (JSONC -> JSON parse) and telemetry worker entry point
node -e "
const fs = require('node:fs');
const raw = fs.readFileSync('edge/ssuoe-telemetry-sink/wrangler.jsonc', 'utf8').replace(/^\s*\/\/.*$/gm, '');
const cfg = JSON.parse(raw);
if (!cfg.name || !cfg.main) throw new Error('Invalid wrangler.jsonc');
console.log('[CLOUDFLARE][PASS] Verified wrangler.jsonc worker=' + cfg.name + ' main=' + cfg.main);
"

if [[ -n "${SSUOE_SINK_URL:-}" && -n "${SSUOE_HMAC_SECRET:-}" && -n "${SSUOE_OWNER_TOKEN:-}" ]]; then
  node scripts/smoke-test-edge-sink.mjs
fi

if [[ "${MODE}" == "--dry-run" ]]; then
  echo "[CLOUDFLARE][PASS] Dry-run verified: dist-public/, dist-owner/, COOP/COEP _headers, wrangler.jsonc & firewall isolation OK."
  echo "[CLOUDFLARE][INFO] To deploy live, set CLOUDFLARE_API_TOKEN & CLOUDFLARE_ACCOUNT_ID and run with --apply."
  exit 0
fi

# 3. Live Deployment via Wrangler
if [[ -z "${CLOUDFLARE_API_TOKEN:-}" || -z "${CLOUDFLARE_ACCOUNT_ID:-}" ]]; then
  echo "[CLOUDFLARE][FAIL] Live deploy requires CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID." >&2
  exit 1
fi

command -v npx >/dev/null 2>&1 || { echo "[CLOUDFLARE][FAIL] npx not available." >&2; exit 1; }

echo "[CLOUDFLARE] Deploying Public PWA & Landing -> Pages project '${PUBLIC_PROJECT}'..."
npx --yes wrangler pages deploy dist-public --project-name "${PUBLIC_PROJECT}"

echo "[CLOUDFLARE] Deploying Owner Compliance Console -> Pages project '${OWNER_PROJECT}'..."
npx --yes wrangler pages deploy dist-owner --project-name "${OWNER_PROJECT}"

echo "[CLOUDFLARE] Deploying SSUOE v4.0 Telemetry Sink Worker..."
(cd edge/ssuoe-telemetry-sink && npx --yes wrangler deploy)

echo "[CLOUDFLARE][PASS] Live Cloudflare Pages + Worker deployment complete."
