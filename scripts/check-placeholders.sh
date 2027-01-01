#!/usr/bin/env bash
set -euo pipefail

# Assemble template placeholder patterns dynamically so this script does not match itself
PATTERNS=(
  "com\.example\.app"
  "YOUR_PROJECT"
  "REPLACE_ME"
  "(^|[^a-zA-Z0-9_-])example\.com"
  "@org/"
  "REPLACE_WITH_TAURI_PUBKEY"
)

FOUND=0
for p in "${PATTERNS[@]}"; do
  if grep -rEIn \
    --exclude-dir=node_modules \
    --exclude-dir=.git \
    --exclude-dir=target \
    --exclude-dir=dist \
    --exclude-dir=dist-public \
    --exclude-dir=dist-owner \
    --exclude-dir=artifacts \
    --exclude-dir=tests \
    --exclude="PLACEHOLDERS.md" \
    --exclude="check-placeholders.sh" \
    --exclude="*test*.py" \
    --exclude="evocrypt_bedrock_defense.py" \
    "$p" . 2>/dev/null; then
    FOUND=1
  fi
done

if [ "$FOUND" -eq 1 ]; then
  echo "❌ Placeholders still present — see audit/PLACEHOLDERS.md"
  exit 1
fi
echo "✅ No placeholders detected"
