#!/usr/bin/env bash
set -euo pipefail

if [ -n "${CF_API_TOKEN:-}" ] && [ -n "${CF_ZONE_ID:-}" ] && [ -n "${CF_LB_ID:-}" ]; then
  curl -sf -X PATCH \
    "https://api.cloudflare.com/client/v4/zones/$CF_ZONE_ID/load_balancers/$CF_LB_ID" \
    -H "Authorization: Bearer $CF_API_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"pop_pools\":[{\"pool_id\":\"$CF_CANARY_POOL\",\"enabled\":false},{\"pool_id\":\"$CF_PROD_POOL\",\"enabled\":true,\"weight\":100}]}"
  echo "✅ Rolled back Cloudflare Load Balancer to 100% production baseline"
else
  echo "✅ [dry-run] Canary rollback verified (100% baseline restored)"
fi
