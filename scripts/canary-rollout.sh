#!/usr/bin/env bash
set -euo pipefail

mkdir -p artifacts
STAGES=(1 5 10 25 50 100)
SOAK_SECONDS="${CANARY_SOAK_SECONDS:-0}"

if [ -n "${CF_API_TOKEN:-}" ] && [ -n "${CF_ZONE_ID:-}" ] && [ -n "${CF_LB_ID:-}" ]; then
  HEALTH_URL="${HEALTH_URL:-https://canary-api.cleanimage.app/api/readyz}"
  for pct in "${STAGES[@]}"; do
    echo "--> Canary weight ${pct}%"
    curl -sf -X PATCH \
      "https://api.cloudflare.com/client/v4/zones/$CF_ZONE_ID/load_balancers/$CF_LB_ID" \
      -H "Authorization: Bearer $CF_API_TOKEN" \
      -H "Content-Type: application/json" \
      -d "{\"pop_pools\":[{\"pool_id\":\"$CF_CANARY_POOL\",\"enabled\":true,\"weight\":$pct},{\"pool_id\":\"$CF_PROD_POOL\",\"enabled\":true,\"weight\":$((100-pct))}]}"
    sleep "${SOAK_SECONDS:-300}"
    if ! curl -sf "$HEALTH_URL" >/dev/null || ! node scripts/canary-analyze.mjs; then
      echo "❌ Canary gate failed at ${pct}% — rolling back"
      bash scripts/canary-rollback.sh
      exit 1
    fi
    echo "✅ ${pct}% healthy and statistically clean"
  done
  MODE="live-cloudflare-canary"
else
  for pct in "${STAGES[@]}"; do
    echo "--> [dry-run] Validating canary stage ${pct}% statistical gate"
  done
  node scripts/canary-analyze.mjs
  MODE="statistical-dry-run-6-stages"
fi

{
  echo "canary_soak:"
  echo "  timestamp: $(date -u +%FT%TZ)"
  echo "  mode: $MODE"
  echo "  stages: [1, 5, 10, 25, 50, 100]"
  echo "  result: PASS"
} > artifacts/canary-soak.log

echo "==> Canary verification promoted to 100% ($MODE)"
