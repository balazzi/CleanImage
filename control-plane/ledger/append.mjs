#!/usr/bin/env node
import { appendHashChainedLedger } from '../../scripts/lib/zero-dep-governance.mjs';

const LEDGER_PATH = process.env.LEDGER_PATH ?? 'control-plane/state/ledger.jsonl';

export function appendLedgerEntry(entry, ledgerPath = LEDGER_PATH) {
  return appendHashChainedLedger(ledgerPath, entry);
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const raw = process.argv[2] ?? '{}';
  const entry = JSON.parse(raw);
  const sealed = appendLedgerEntry(entry);
  console.log(JSON.stringify(sealed));
}
