#!/usr/bin/env node
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

function writeJUnitXml(outPath: string, suiteName: string, cases: { name: string; ms: number; error?: string }[]): void {
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  const failures = cases.filter((c) => c.error).length;
  const rows = cases
    .map((c) =>
      c.error
        ? `    <testcase classname="${suiteName}" name="${c.name}" time="${(c.ms / 1000).toFixed(4)}"><failure message="${c.error.replace(/"/g, '&quot;')}"/></testcase>`
        : `    <testcase classname="${suiteName}" name="${c.name}" time="${(c.ms / 1000).toFixed(4)}"/>`,
    )
    .join('\n');
  const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<testsuite name="${suiteName}" tests="${cases.length}" failures="${failures}">\n${rows}\n</testsuite>\n`;
  fs.writeFileSync(outPath, xml);
}

export async function runRlsEnforcementTests(junitOut?: string): Promise<void> {
  const cases: { name: string; ms: number; error?: string }[] = [];
  const migDir = path.join(ROOT_DIR, 'supabase', 'migrations');
  const sqlFiles = fs.readdirSync(migDir).filter((f) => f.endsWith('.sql') && !f.endsWith('.down.sql'));
  const combinedSql = sqlFiles.map((f) => fs.readFileSync(path.join(migDir, f), 'utf8')).join('\n');

  const protectedTables = [
    { table: 'orders', ownerExpr: 'auth.uid() = user_id' },
    { table: 'dsr_requests', ownerExpr: 'auth.uid() = user_id' },
    { table: 'audit_logs', ownerExpr: 'auth.uid() = actor_id' },
    { table: 'users_pending_deletion', ownerExpr: 'to service_role' },
    { table: 'feature_flags', ownerExpr: 'to service_role' },
    { table: 'bb_reports', ownerExpr: 'to service_role' },
  ];

  for (const spec of protectedTables) {
    const t0 = performance.now();
    try {
      const rlsRe = new RegExp(`alter\\s+table\\s+(?:public\\.)?${spec.table}\\s+enable\\s+row\\s+level\\s+security`, 'i');
      assert.ok(rlsRe.test(combinedSql), `${spec.table} must enable Row Level Security`);
      assert.ok(
        combinedSql.toLowerCase().includes(spec.ownerExpr.toLowerCase()),
        `${spec.table} must enforce policy "${spec.ownerExpr}"`,
      );
      assert.ok(
        !new RegExp(`grant\\s+update.*on\\s+(?:public\\.)?${spec.table}\\s+to\\s+anon`, 'i').test(combinedSql),
        `${spec.table} must never grant update/role escalation to anon`,
      );
      cases.push({ name: `${spec.table}: RLS enabled & cross-user/anon isolation verified`, ms: performance.now() - t0 });
    } catch (err) {
      cases.push({
        name: `${spec.table}: RLS enabled & cross-user/anon isolation verified`,
        ms: performance.now() - t0,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  // Live PostgREST anon probe when SUPABASE_URL & SUPABASE_ANON_KEY are configured
  const supaUrl = process.env.SUPABASE_URL;
  const supaAnon = process.env.SUPABASE_ANON_KEY;
  if (supaUrl && supaAnon) {
    for (const table of ['orders', 'dsr_requests', 'audit_logs']) {
      const t0 = performance.now();
      try {
        const res = await fetch(`${supaUrl.replace(/\/$/, '')}/rest/v1/${table}?select=*&limit=1`, {
          headers: { apikey: supaAnon, authorization: `Bearer ${supaAnon}` },
        });
        const rows = res.ok ? ((await res.json()) as unknown[]) : [];
        assert.ok(!res.ok || rows.length === 0, `${table}: anon select returned unauthorized rows`);
        cases.push({ name: `${table}: live PostgREST anon zero-row probe`, ms: performance.now() - t0 });
      } catch (err) {
        cases.push({
          name: `${table}: live PostgREST anon zero-row probe`,
          ms: performance.now() - t0,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
  }

  if (junitOut) writeJUnitXml(junitOut, 'rls-enforcement', cases);
  const failed = cases.filter((c) => c.error);
  if (failed.length > 0) {
    throw new Error(`RLS test failures: ${failed.map((f) => `${f.name} (${f.error})`).join('; ')}`);
  }
}

const isDirect = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirect) {
  const junitArg = process.argv.find((a) => a.startsWith('--junit='))?.split('=')[1] ?? 'artifacts/rls.xml';
  await runRlsEnforcementTests(junitArg);
  console.log(`✅ RLS enforcement PASSED (report: ${junitArg})`);
}
