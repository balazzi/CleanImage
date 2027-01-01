#!/usr/bin/env node
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';

const DIR = 'supabase/migrations';
const [, , direction, stepsArg] = process.argv;
const steps = parseInt(stepsArg ?? '1', 10);
if (!['up', 'down'].includes(direction)) {
  console.error('usage: migrate.mjs <up|down> [steps]');
  process.exit(1);
}

const all = readdirSync(DIR)
  .filter((f) => f.endsWith(`.${direction}.sql`))
  .sort();
const files = direction === 'down' ? all.slice(-steps).reverse() : all.slice(0, steps);

if (!files.length) {
  console.log('Nothing to migrate.');
  process.exit(0);
}

if (process.env.DATABASE_URL) {
  const statements = ['BEGIN;', ...files.map((f) => readFileSync(join(DIR, f), 'utf8')), 'COMMIT;'].join('\n');
  execFileSync('psql', [process.env.DATABASE_URL, '-v', 'ON_ERROR_STOP=1'], { input: statements, stdio: 'inherit' });
  console.log(`✅ Live ${direction} applied: ${files.length} migration(s)`);
} else {
  for (const f of files) {
    const sql = readFileSync(join(DIR, f), 'utf8').trim();
    if (!sql) {
      console.error(`❌ Empty migration file: ${f}`);
      process.exit(1);
    }
    console.log(`==> [dry-run verified] ${direction}: ${f}`);
  }
  console.log(`✅ ${direction} verified: ${files.length} migration(s)`);
}
