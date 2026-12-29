#!/usr/bin/env bash
# CleanImage Pre-Commit Independent Audit & Secret/PII/GitHub Leak Scanner
# Zero external dependencies — enforces zero secrets, zero forbidden key files, zero eval/innerHTML.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "🔍 CleanImage Pre-Commit Audit Agent & Secret Leak Guard..."

(
  cd "$ROOT_DIR"
  node --experimental-strip-types -e "
    import { scanRepositoryForLeaks } from './security/secretLeakGuard.ts';
    const res = scanRepositoryForLeaks(process.cwd());
    console.log('SecretLeakGuard scanned', res.filesScanned, 'files -> clean:', res.clean);
    if (!res.clean) {
      if (res.forbiddenFiles.length) console.error('Forbidden files:', res.forbiddenFiles);
      for (const f of res.findings) {
        console.error('  ❌', f.filePath + ':' + (f.line ?? 0), '[' + f.ruleId + ']', f.description, f.maskedPreview);
      }
      process.exit(1);
    }
  "
  node --experimental-strip-types tests/test-runner.ts --suite=audit
  if command -v gitleaks >/dev/null 2>&1; then
    echo "🔒 Running Gitleaks repository & working-tree secret scan..."
    gitleaks detect --source . --config .gitleaks.toml --redact --no-banner
    gitleaks detect --source . --config .gitleaks.toml --no-git --redact --no-banner
  fi
)

echo "✅ Audit Agent, Secret Leak Guard & Gitleaks pre-commit verification passed."
