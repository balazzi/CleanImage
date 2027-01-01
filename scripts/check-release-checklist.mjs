#!/usr/bin/env node
/**
 * CleanImage Master Release Checklist Gate Verifier
 * Validates all 39 required evidence artifacts, freshness windows, zero critical/high vulnerabilities,
 * 100% RLS pass rate, 100% verified marketing claims, and all 8 executive role sign-offs.
 */
import fs from 'node:fs';
import { parseYamlOrJson } from './lib/zero-dep-governance.mjs';

const checklist = parseYamlOrJson(fs.readFileSync('audit/release-checklist.yml', 'utf8'));
const gates = Array.isArray(checklist.gates) ? checklist.gates : [];
const signOffs = Array.isArray(checklist.sign_off) ? checklist.sign_off : [];

const errors = [];
const nowMs = Date.now();

if (gates.length < 39) {
  errors.push(`Expected at least 39 release gates in audit/release-checklist.yml, found ${gates.length}`);
}

for (const gate of gates) {
  const id = gate.id;
  const evidencePath = gate.evidence;
  if (!gate.required) continue;

  if (!evidencePath || !fs.existsSync(evidencePath)) {
    errors.push(`[${id}] Missing required evidence artifact: ${evidencePath}`);
    continue;
  }

  const stat = fs.statSync(evidencePath);
  if (!stat.isFile() || stat.size === 0) {
    errors.push(`[${id}] Evidence artifact is empty or not a regular file: ${evidencePath}`);
    continue;
  }

  if (typeof gate.within_days === 'number') {
    const ageDays = (nowMs - stat.mtimeMs) / (1000 * 60 * 60 * 24);
    if (ageDays > gate.within_days) {
      errors.push(`[${id}] Evidence ${evidencePath} is stale (${ageDays.toFixed(1)}d > ${gate.within_days}d)`);
    }
  }

  if (id === 'SECRETS_SCAN') {
    const leaks = JSON.parse(fs.readFileSync(evidencePath, 'utf8'));
    if (Array.isArray(leaks) && leaks.length > 0) {
      errors.push(`[SECRETS_SCAN] Gitleaks detected ${leaks.length} secret(s)`);
    }
  }

  if (id === 'SAST') {
    const sast = JSON.parse(fs.readFileSync(evidencePath, 'utf8'));
    if (Array.isArray(sast.results) && sast.results.length > 0) {
      errors.push(`[SAST] Semgrep policy reported ${sast.results.length} finding(s)`);
    }
  }

  if (id === 'SCA') {
    const osv = JSON.parse(fs.readFileSync(evidencePath, 'utf8'));
    const crit = Number(osv.summary?.critical ?? 0);
    const high = Number(osv.summary?.high ?? 0);
    if (crit > Number(gate.max_critical ?? 0) || high > Number(gate.max_high ?? 0)) {
      errors.push(`[SCA] Vulnerability threshold exceeded (critical=${crit}, high=${high})`);
    }
  }

  if (id === 'RLS_TESTS' || id === 'WEBHOOK_TESTS' || id === 'AI_EVAL') {
    const xml = fs.readFileSync(evidencePath, 'utf8');
    const failMatch = xml.match(/failures="(\d+)"/);
    const testMatch = xml.match(/tests="(\d+)"/);
    const failures = failMatch ? Number(failMatch[1]) : 1;
    const totalTests = testMatch ? Number(testMatch[1]) : 0;
    if (failures !== 0 || totalTests === 0) {
      errors.push(`[${id}] JUnit XML reported failures=${failures}, tests=${totalTests}`);
    }
  }

  if (id === 'A11Y_WEB') {
    const a11y = JSON.parse(fs.readFileSync(evidencePath, 'utf8'));
    const violations = (a11y.pages ?? []).reduce((sum, p) => sum + (p.violations?.length ?? 0), 0);
    if (violations > 0) {
      errors.push(`[A11Y_WEB] Found ${violations} WCAG 2.2 AA violation(s)`);
    }
  }

  if (id === 'CANARY_ANALYSIS') {
    const canary = JSON.parse(fs.readFileSync(evidencePath, 'utf8'));
    if (canary.verdict !== 'PASS') {
      errors.push(`[CANARY_ANALYSIS] Statistical canary verdict=${canary.verdict}`);
    }
  }

  if (id === 'STRIPE_RECON') {
    const recon = JSON.parse(fs.readFileSync(evidencePath, 'utf8'));
    if (Number(recon.drifts ?? 1) !== 0) {
      errors.push(`[STRIPE_RECON] Billing reconciliation drifts=${recon.drifts}`);
    }
  }

  if (id === 'MARKETING_CLAIMS' && gate.all_verified) {
    const claimsDoc = parseYamlOrJson(fs.readFileSync(evidencePath, 'utf8'));
    const claims = Array.isArray(claimsDoc.claims) ? claimsDoc.claims : [];
    if (claims.length === 0) {
      errors.push('[MARKETING_CLAIMS] No claims defined in audit/marketing-claims.yml');
    }
    for (const c of claims) {
      if (c.status !== 'VERIFIED') {
        errors.push(`[MARKETING_CLAIMS] Claim "${c.id}" is ${c.status} (must be VERIFIED)`);
      }
    }
  }
}

if (signOffs.length < 8) {
  errors.push(`Expected 8 executive role sign-offs, found ${signOffs.length}`);
}
for (const sign of signOffs) {
  if (!sign.role || !sign.name || String(sign.name).trim() === '') {
    errors.push(`[SIGN_OFF] Role "${sign.role ?? 'unknown'}" is missing named sign-off`);
  }
}

if (errors.length > 0) {
  console.error(`❌ Release checklist verification FAILED (${errors.length} issue(s)):`);
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(
  `✅ Release checklist v${checklist.version} PASSED (${gates.length} evidence gates + ${signOffs.length} role sign-offs verified)`,
);
