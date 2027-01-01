#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"

SCENARIOS=(
  "edge-error-spike"
  "full-outage"
  "rls-attack"
  "region-failure"
  "crash-spike"
  "cost-runaway"
  "fraud-detected"
  "cascade"
)

echo "=== Running All ${#SCENARIOS[@]} CleanImage Runtime Control Plane Chaos Scenarios ==="
for s in "${SCENARIOS[@]}"; do
  node control-plane/simulate/run-scenario.mjs "${s}"
done
echo "✅ All ${#SCENARIOS[@]} chaos governance scenarios PASSED!"
