#!/usr/bin/env bash
# CleanImage Real-Time NIST, BSI, ANSSI, HIPAA, GDPR & FTC Compliance Gate
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

node --experimental-strip-types -e "
import { runRealTimeComplianceCheck } from './orchestration/complianceEngine.ts';
const res = runRealTimeComplianceCheck();
console.log('Compliance Score:', res.score + '/100', '| Compliant:', res.compliant);
for (const fw of res.frameworks) {
  console.log('  ✓', fw.framework.padEnd(16), fw.agency.padEnd(16), fw.status.toUpperCase());
}
if (!res.compliant) process.exit(1);
"
