#!/usr/bin/env node
import { verifyHashChainedLedger } from '../../scripts/lib/zero-dep-governance.mjs';

const LEDGER_PATH = process.argv[2] ?? process.env.LEDGER_PATH ?? 'control-plane/state/ledger.jsonl';

export function verifyLedger(ledgerPath = LEDGER_PATH) {
  return verifyHashChainedLedger(ledgerPath);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const res = verifyLedger(LEDGER_PATH);
  if (!res.valid) {
    console.error(`❌ Ledger tamper verification FAILED (${res.errors.length} error(s)):`);
    for (const err of res.errors) console.error(`  - ${err}`);
    process.exit(1);
  }
  console.log(`✅ Dual-hash audit ledger verified (${res.entries} entries, head=${res.headHash.slice(0, 16)}...)`);
}
