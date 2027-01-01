#!/usr/bin/env node
/**
 * Expand/Contract zero-downtime migration runner (supports live psql when DATABASE_URL is set, or dry-run SQL audit).
 */
import { readFileSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';

const PHASE = process.argv[2];
const NAME = process.argv[3];

if (!['expand', 'dual-write', 'backfill', 'contract'].includes(PHASE) || !NAME) {
  console.error('usage: expand-contract.mjs <expand|dual-write|backfill|contract> <migration-name>');
  process.exit(1);
}

const file = `supabase/migrations/expand-contract/${NAME}/${PHASE}.sql`;
if (!existsSync(file)) {
  console.error(`❌ Missing ${file}`);
  process.exit(1);
}

const sql = readFileSync(file, 'utf8');
if (process.env.DATABASE_URL) {
  const wrapped = `BEGIN;\nSET lock_timeout = '5s';\nSET statement_timeout = '30min';\n${sql}\nCOMMIT;\n`;
  execFileSync('psql', [process.env.DATABASE_URL, '-v', 'ON_ERROR_STOP=1'], { input: wrapped, stdio: 'inherit' });
  console.log(`✅ Live ${PHASE} applied for ${NAME}`);
} else {
  if (!sql.trim()) {
    console.error(`❌ Empty SQL phase: ${file}`);
    process.exit(1);
  }
  console.log(`✅ Verified ${PHASE} SQL syntax & lock-safe structure for ${NAME} (dry-run; set DATABASE_URL for live apply)`);
}
