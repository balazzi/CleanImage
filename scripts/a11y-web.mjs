#!/usr/bin/env node
/**
 * Zero-Dependency WCAG 2.2 AA & CSP Nonce Web Accessibility Auditor
 * Audits live HTTP CleanImageOS routes (spawning an ephemeral local instance when BASE_URL is unset).
 */
import fs from 'node:fs';
import { auditHtmlAccessibility } from './lib/zero-dep-governance.mjs';

const ROUTES = [
  '/',
  '/bedrock.html',
  '/dashboard.html',
  '/portal.html',
  '/investors.html',
  '/telemetry.html',
  '/runbooks.html',
  '/legal.html',
];

let ephemeralServer = null;
let base = process.env.BASE_URL ?? '';
if (!base) {
  const mod = await import('../server.ts');
  const started = await mod.startCleanImageServer(0, '127.0.0.1');
  ephemeralServer = started.server;
  base = `http://127.0.0.1:${started.port}`;
}

const report = {
  timestamp: new Date().toISOString(),
  standard: 'WCAG-2.2-AA',
  base,
  pages: [],
};
let totalViolations = 0;

try {
  for (const route of ROUTES) {
    const url = `${base.replace(/\/$/, '')}${route}`;
    const res = await fetch(url);
    if (!res.ok) {
      report.pages.push({ url, error: `HTTP ${res.status}`, violations: [{ id: 'http-ok', impact: 'critical' }], passes: 0 });
      totalViolations++;
      continue;
    }
    const html = await res.text();
    const audited = auditHtmlAccessibility(html, url, false);
    report.pages.push(audited);
    if (audited.violations.length > 0) {
      console.error(`❌ ${url} — ${audited.violations.length} violation(s)`);
      totalViolations += audited.violations.length;
    } else {
      console.log(`✅ ${url} (${audited.passes} WCAG 2.2 AA + CSP checks passed)`);
    }
  }
} finally {
  if (ephemeralServer) {
    await new Promise((resolve) => ephemeralServer.close(() => resolve()));
  }
}

fs.mkdirSync('artifacts', { recursive: true });
fs.writeFileSync('artifacts/a11y-web.json', JSON.stringify(report, null, 2));

if (totalViolations > 0) {
  console.error(`❌ Total accessibility violations: ${totalViolations}`);
  process.exit(1);
}
console.log('✅ Web accessibility audit PASSED');
