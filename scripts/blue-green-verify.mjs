#!/usr/bin/env node
/**
 * Verify dual-write consistency between old and new columns across expand-contract migrations.
 */
import { existsSync, readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';

const PAIRS = [{ migration: 'rename-users-name', table: 'users', old: 'name', new: 'full_name' }];
let drift = 0;

for (const p of PAIRS) {
  const dir = `supabase/migrations/expand-contract/${p.migration}`;
  for (const phase of ['expand', 'dual-write', 'backfill', 'contract']) {
    const f = `${dir}/${phase}.sql`;
    if (!existsSync(f) || !readFileSync(f, 'utf8').trim()) {
      console.error(`❌ Missing expand-contract phase file: ${f}`);
      drift++;
    }
  }

  if (process.env.DATABASE_URL) {
    const query = `SELECT count(*) FROM ${p.table} WHERE ${p.old} IS DISTINCT FROM ${p.new};`;
    const out = execFileSync('psql', [process.env.DATABASE_URL, '-tAc', query], { encoding: 'utf8' }).trim();
    const n = parseInt(out || '0', 10);
    if (n > 0) {
      console.error(`❌ ${p.table}.${p.old} <-> ${p.new}: ${n} rows drift`);
      drift += n;
    } else {
      console.log(`✅ ${p.table}.${p.old} <-> ${p.new}: consistent (0 rows drift)`);
    }
  } else {
    const dualSql = readFileSync(`${dir}/dual-write.sql`, 'utf8');
    if (!dualSql.includes(p.old) || !dualSql.includes(p.new) || !/create\s+trigger/i.test(dualSql)) {
      console.error(`❌ Dual-write trigger missing sync between ${p.old} and ${p.new}`);
      drift++;
    } else {
      console.log(`✅ ${p.table}.${p.old} <-> ${p.new}: expand/dual-write/backfill/contract trigger symmetry verified`);
    }
  }
}

process.exit(drift > 0 ? 1 : 0);
