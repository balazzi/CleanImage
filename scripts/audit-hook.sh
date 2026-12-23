#!/usr/bin/env bash
# CleanImage Pre-Commit Independent Audit Hook (Zero Secrets, Zero eval, Zero innerHTML)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "🔍 CleanImage Pre-Commit Audit Agent..."

(cd "$ROOT_DIR" && node --experimental-strip-types tests/test-runner.ts --suite=audit)

if grep -rnE "sk_live_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|-----BEGIN RSA PRIVATE KEY-----" \
  "$ROOT_DIR/core" "$ROOT_DIR/pqc" "$ROOT_DIR/cryptographic" "$ROOT_DIR/providers" "$ROOT_DIR/public" 2>/dev/null; then
  echo "❌ Hardcoded credential detected! Commit blocked."
  exit 1
fi

echo "✅ Audit Agent pre-commit verification passed."
