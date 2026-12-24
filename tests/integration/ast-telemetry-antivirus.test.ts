/**
 * CleanImage Integration Test Suite #28:
 * Pillar 5 — AST-Mutator Studio, Autonomous Dynamic Core Native OS Antivirus &
 * Quantum Telemetry Orchestrator (API + OTLP + Telemetry Dashboard Verification)
 */
import assert from 'node:assert/strict';
import { astMutator, tokenizeSource, parseStructuralAst } from '../../security/astMutator.ts';
import { autonomousOsAntivirus } from '../../security/autonomousOsAntivirus.ts';
import { quantumTelemetryOrchestrator } from '../../orchestration/quantumTelemetryOrchestrator.ts';
import { sha3Hex } from '../../cryptographic/hashing/sha3.ts';
import { startCleanImageServer } from '../../server.ts';

export async function runAstTelemetryAntivirusIntegrationTest(): Promise<void> {
  // 1. AST Lexer, Structural Parser & Defensive Self-Hardening (AST-FIX-01..06)
  const vulnerableSnippet = [
    "const id = Math.random().toString(36);",
    "el.innerHTML = userInput;",
    "eval(untrustedPayload);",
    "const digest = createHash('md5');",
    "Object.assign(target, req.body);",
    'db.query(`SELECT * FROM users WHERE name = ${userInput}`);',
  ].join('\n');

  const tokens = tokenizeSource(vulnerableSnippet);
  assert.ok(tokens.length >= 25, 'Tokenizer must emit full JS/TS token stream');
  const parsed = parseStructuralAst(tokens);
  assert.ok(parsed.nodeCount >= 5, 'Structural AST parser must build tree nodes');

  const hardened = astMutator.mutate({
    sourceCode: vulnerableSnippet,
    mode: 'defensive_harden',
    seedLabel: 'suite-28',
  });
  assert.equal(hardened.signatureVerified, true, 'AST mutation receipt must carry verified ML-DSA-65 signature');
  assert.ok(hardened.remediations.length >= 4, `Expected >=4 AST security remediations, got ${hardened.remediations.length}`);
  assert.ok(!hardened.mutatedCode.includes('eval(untrustedPayload)'), 'eval sink must be neutralized');
  assert.ok(hardened.mutatedCode.includes('.textContent ='), 'innerHTML sink must be rewritten to textContent');

  // Polymorphic Moving-Target Defense & Mutation Test modes
  const mtd = astMutator.mutate({
    sourceCode: 'const result = computeValue(42);',
    mode: 'polymorphic_mtd',
    seedLabel: 'mtd-epoch',
  });
  assert.equal(mtd.signatureVerified, true);
  assert.notEqual(mtd.originalSha3, mtd.mutatedSha3);

  const mutTest = astMutator.mutate({
    sourceCode: 'if (score >= 80 && active === true) { return true; }',
    mode: 'mutation_test',
  });
  assert.equal(mutTest.signatureVerified, true);

  // 2. Autonomous Dynamic Core Native OS Antivirus (6 Sub-Engines)
  const eicarSample = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
  const avRes = autonomousOsAntivirus.scanSample({
    sampleName: 'eicar-dropper.com',
    content: eicarSample,
    autoQuarantine: true,
  });
  assert.equal(avRes.verdict, 'quarantined_blocked');
  assert.equal(avRes.quarantined, true);
  assert.ok(avRes.quarantineId, 'Malicious sample must be sealed inside AES-256-GCM Quarantine Vault');
  assert.ok(avRes.enginesEvaluated.length >= 4);

  // Purge quarantined artifact cleanly
  const purge = autonomousOsAntivirus.purgeQuarantineItem(avRes.quarantineId);
  assert.equal(purge.purged, true);

  // Hot-update rule integrity verification (reject tampered digest, accept valid SHA3-256)
  const newRule = {
    id: 'OSAV-TEST-99',
    name: 'Test Reverse Shell Heuristic',
    patternSource: 'bash\\s+-i\\s+>&\\s+/dev/tcp/',
    flags: 'i',
    severity: 'critical' as const,
    category: 'virus_malware' as const,
  };
  const rejected = autonomousOsAntivirus.hotUpdateRule({
    rule: newRule,
    expectedManifestSha3: '0000000000000000000000000000000000000000000000000000000000000000',
  });
  assert.equal(rejected.accepted, false, 'Tampered rule digest must be rejected');

  const accepted = autonomousOsAntivirus.hotUpdateRule({
    rule: newRule,
    expectedManifestSha3: sha3Hex(JSON.stringify(newRule)),
  });
  assert.equal(accepted.accepted, true, 'SHA3-256 verified hot rule update must succeed');

  const sweep = autonomousOsAntivirus.runAutonomousSweep();
  assert.ok(sweep.filesChecked >= 5, 'Core OS FIM sweep must inspect core source files');

  // 3. Quantum Telemetry Orchestrator (ML-DSA-65 Chain + OTLP Export)
  const snap = quantumTelemetryOrchestrator.captureCorrelatedSnapshot({
    triggerAutoRemediationIfElevated: true,
  });
  assert.equal(snap.signatureVerified, true);
  assert.ok(snap.snapshotSha3.length === 64);

  const state = quantumTelemetryOrchestrator.getOrchestratorDashboardState();
  assert.equal(state.chainValid, true);
  assert.ok(state.historyLength >= 1);

  const otlp = quantumTelemetryOrchestrator.exportOtlpMetrics();
  assert.ok(Array.isArray(otlp.resourceMetrics) && otlp.resourceMetrics.length > 0);

  // 4. Live HTTP Server Verification for Pillar 5 Routes & /telemetry.html
  const { server, port } = await startCleanImageServer(0, '127.0.0.1');
  try {
    const base = `http://127.0.0.1:${port}`;
    const [rAst, rAv, rOrch, rOtlp, rPage] = await Promise.all([
      fetch(`${base}/api/ast/mutate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sourceCode: 'eval(x); el.innerHTML = y;', mode: 'defensive_harden' }),
      }),
      fetch(`${base}/api/antivirus/status`),
      fetch(`${base}/api/telemetry/orchestrator`),
      fetch(`${base}/api/telemetry/otlp`),
      fetch(`${base}/telemetry.html`),
    ]);

    assert.equal(rAst.status, 200);
    const astJson = (await rAst.json()) as { signatureVerified: boolean; remediations: unknown[] };
    assert.equal(astJson.signatureVerified, true);
    assert.ok(astJson.remediations.length >= 2);

    assert.equal(rAv.status, 200);
    assert.equal(rOrch.status, 200);
    const orchJson = (await rOrch.json()) as { chainValid: boolean; oshe: { totalModules: number } };
    assert.equal(orchJson.chainValid, true);
    assert.equal(orchJson.oshe.totalModules, 55);

    assert.equal(rOtlp.status, 200);
    assert.equal(rPage.status, 200);
    const html = await rPage.text();
    assert.ok(html.includes('oshe-manifold-canvas'), 'telemetry.html must serve 60FPS Topological Manifold canvas');
    assert.ok(!html.includes('{{CSP_NONCE}}'), 'CSP nonce placeholders must be substituted cleanly');
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}
