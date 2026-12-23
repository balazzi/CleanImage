import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { securityAIService } from '../../security/securityAI.service.ts';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

function walkSourceFiles(dir: string, acc: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || entry.name === 'node_modules' || entry.name === 'tests' || entry.name === 'dist') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkSourceFiles(full, acc);
    else if (entry.name.endsWith('.ts') || entry.name.endsWith('.js')) acc.push(full);
  }
  return acc;
}

export async function runAuditAgentTest(): Promise<void> {
  const ctx = {
    requestId: 'aud-1', actorId: 'auditor', tenantId: 'cleanimage', role: 'auditor' as const,
    niche: 'medical_practices' as const, timestamp: Date.now(), pqcSessionId: 'pqc-aud',
    zeroTrustVerified: true, complianceScopes: ['HIPAA' as const, 'GDPR' as const, 'FTC-REVIEWS' as const],
  };

  // Clean response must be approved and cryptographically signed
  const cleanText = 'Thank you for your feedback. We cannot discuss private details publicly; please contact our office directly.';
  const verdict = securityAIService.auditAgent.auditContent(cleanText, ctx, { niche: 'medical_practices' });
  assert.equal(verdict.approved, true);
  assert.equal(securityAIService.auditAgent.verifyVerdictSignature(verdict, cleanText), true);
  assert.equal(securityAIService.auditAgent.verifyVerdictSignature(verdict, cleanText + ' altered'), false);

  // HIPAA violation must be rejected by Audit Agent
  const badHipaa = securityAIService.auditAgent.auditContent(
    'As our patient, your medical record and prescription were updated yesterday.',
    ctx,
    { niche: 'medical_practices' },
  );
  assert.equal(badHipaa.approved, false);

  // Codebase Audit: independent Audit Agent scans every production TS/JS file for eval, innerHTML, and secrets
  const files = walkSourceFiles(ROOT_DIR);
  assert.ok(files.length >= 60, `Expected full architecture codebase (>=60 files), found ${files.length}`);
  for (const file of files) {
    const src = fs.readFileSync(file, 'utf8');
    // Skip eslint.config.js rule string literal mentioning innerHTML
    if (path.basename(file) === 'eslint.config.js') continue;
    // Skip securityAI.service.ts regex definition itself
    if (path.basename(file) === 'securityAI.service.ts') continue;
    const codeVerdict = securityAIService.auditAgent.auditCodeArtifact(path.relative(ROOT_DIR, file), src);
    assert.equal(codeVerdict.approved, true, `Audit Agent rejected ${file}: ${codeVerdict.findings.join('; ')}`);
  }
}
