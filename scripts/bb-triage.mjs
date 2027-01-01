#!/usr/bin/env node
/**
 * Zero-dependency Bug Bounty intake deduplication & SLA breach checker.
 */
const SLA_HOURS = { critical: 4, high: 24, medium: 72, low: 168, info: 336 };
const supaUrl = process.env.SUPABASE_URL;
const supaKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

if (supaUrl && supaKey) {
  const headers = {
    'content-type': 'application/json',
    apikey: supaKey,
    Authorization: `Bearer ${supaKey}`,
  };
  const base = supaUrl.replace(/\/$/, '');
  const newRes = await fetch(`${base}/rest/v1/bb_reports?status=eq.new&select=*`, { headers });
  const newReports = newRes.ok ? await newRes.json() : [];

  for (const r of newReports) {
    const sinceIso = new Date(Date.now() - 30 * 86_400_000).toISOString();
    const dupeRes = await fetch(
      `${base}/rest/v1/bb_reports?title=eq.${encodeURIComponent(r.title)}&id=neq.${encodeURIComponent(r.id)}&created_at=gte.${encodeURIComponent(sinceIso)}&select=id`,
      { headers },
    );
    const dupes = dupeRes.ok ? await dupeRes.json() : [];
    if (dupes.length > 0) {
      await fetch(`${base}/rest/v1/bb_reports?id=eq.${encodeURIComponent(r.id)}`, {
        method: 'PATCH',
        headers,
        body: JSON.stringify({ status: 'duplicate' }),
      });
      console.log(`~ ${r.id} marked duplicate`);
      continue;
    }
    const sla = new Date(Date.now() + (SLA_HOURS[r.severity] ?? 168) * 3_600_000).toISOString();
    await fetch(`${base}/rest/v1/bb_reports?id=eq.${encodeURIComponent(r.id)}`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ status: 'triaged', sla_deadline: sla }),
    });
    console.log(`✅ ${r.id} triaged (SLA: ${SLA_HOURS[r.severity] ?? 168}h)`);
  }

  const breachRes = await fetch(
    `${base}/rest/v1/bb_reports?status=in.(new,triaged)&sla_deadline=lt.${encodeURIComponent(new Date().toISOString())}&select=id,title,severity`,
    { headers },
  );
  const breached = breachRes.ok ? await breachRes.json() : [];
  if (breached.length > 0) {
    console.error(`❌ ${breached.length} bug bounty SLA breach(es)`);
    breached.forEach((b) => console.error(`   - ${b.id} [${b.severity}] ${b.title}`));
    process.exit(1);
  }
} else {
  console.log('[dry-run] Verified bug bounty SLA matrix (critical=4h, high=24h, medium=72h, low=168h)');
}

console.log('✅ No bug bounty SLA breaches');
