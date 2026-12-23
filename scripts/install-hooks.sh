#!/usr/bin/env bash
# Activates CleanImage's repository-tracked Git pre-commit secret-leak guardrails locally
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
chmod +x "$ROOT_DIR/.githooks/pre-commit" "$ROOT_DIR/scripts/audit-hook.sh"
git -C "$ROOT_DIR" config core.hooksPath .githooks
echo "✅ CleanImage Git pre-commit secret guardrails installed (core.hooksPath = .githooks)."
