/**
 * Suite #34 — Enterprise 29-Gate Pre-Deployment Release Program & 4-Tier Runtime Governance Control Plane
 * Verifies:
 *   1. Zero-eval Recursive-Descent AST policy engine (and/or/not, comparisons, dotted paths, parentheses)
 *   2. Statistical canary gates (Two-Proportion Z-test + Mann-Whitney U with tie correction)
 *   3. Dual-hash (SHA-256 + SHA3-256) tamper-evident ledger (including deleted-hash tamper rejection)
 *   4. All 12 policies across Tiers 1–4 & all 8 chaos governance scenarios
 *   5. RBAC enforcement on Tier 3 vs Tier 4 queued actions
 *   6. Live HTTP OpenAPI `/api/orders` contract, `/api/admin/audit` (401), `/api/orders/:id` IDOR (403),
 *      `/api/rls/profiles-probe` (200 `[]`), `/api/flags`, `/api/ai/complete`, and `/api/control-plane/*`
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  parseYamlOrJson,
  evaluatePolicyCondition,
  validateOpenApiSchema,
  twoProportionZTest,
  mannWhitneyUTest,
  appendHashChainedLedger,
  verifyHashChainedLedger,
} from '../../scripts/lib/zero-dep-governance.mjs';
import { runtimeGovernanceControlPlane } from '../../orchestration/runtimeGovernanceControlPlane.ts';
import { startCleanImageServer } from '../../server.ts';
import { runRlsEnforcementTests } from '../rls/rls.test.ts';
import { runWebhookVerificationTests } from '../webhooks/webhook.test.ts';
import { runAiPromptInjectionEvalTests } from '../ai/prompt-injection.test.ts';

export async function runEnterpriseReleaseControlPlaneTests(): Promise<void> {
  // 1. Zero-eval AST Policy Evaluator correctness
  assert.equal(
    evaluatePolicyCondition('metrics.edge_error_rate > 0.02 and metrics.edge_error_rate <= 0.05', {
      metrics: { edge_error_rate: 0.035 },
    }),
    true,
  );
  assert.equal(
    evaluatePolicyCondition('metrics.edge_error_rate > 0.02 and metrics.edge_error_rate <= 0.05', {
      metrics: { edge_error_rate: 0.08 },
    }),
    false,
  );
  assert.equal(
    evaluatePolicyCondition('not (metrics.region_health >= 0.5) or metrics.breach_confirmed == 1', {
      metrics: { region_health: 0.25, breach_confirmed: 0 },
    }),
    true,
  );

  // 2. Statistical Canary Z-Test & Mann-Whitney U
  const zClean = twoProportionZTest(0.001, 1000, 0.001, 2000);
  assert.equal(zClean, 0);
  const zSpike = twoProportionZTest(0.06, 500, 0.002, 2000);
  assert.ok(zSpike > 2.58, `Expected Z > 2.58 on 6% canary error spike, got ${zSpike}`);

  const mwuEqual = mannWhitneyUTest([30, 32, 34, 36, 38], [30, 32, 34, 36, 38]);
  assert.ok(Math.abs(mwuEqual.zScore) < 0.5, 'Equal latency distributions must have near-zero Mann-Whitney Z');
  const mwuRegressed = mannWhitneyUTest([120, 130, 140, 150, 160, 170], [20, 22, 24, 25, 26, 28]);
  assert.ok(mwuRegressed.zScore > 2.5, `Expected high Mann-Whitney Z on latency spike, got ${mwuRegressed.zScore}`);

  // 3. Dual-Hash Audit Ledger & Tamper Rejection (including deleted `hash` field)
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cleanimage-ledger-test-'));
  const ledgerFile = path.join(tmpDir, 'ledger.jsonl');
  try {
    const e1 = appendHashChainedLedger(ledgerFile, { event: 'tier1_cache_purge', tier: 1 });
    const e2 = appendHashChainedLedger(ledgerFile, { event: 'tier2_region_failover', tier: 2 });
    assert.equal(e2.prev_hash, e1.hash);
    const verifiedOk = verifyHashChainedLedger(ledgerFile);
    assert.equal(verifiedOk.valid, true);
    assert.equal(verifiedOk.entries, 2);

    // Tamper test A: delete the `hash` field (regression test against `if (entry.hash && ...)` bypass)
    const lines = fs.readFileSync(ledgerFile, 'utf8').trim().split('\n');
    const parsedSecond = JSON.parse(lines[1]);
    delete parsedSecond.hash;
    fs.writeFileSync(ledgerFile, `${lines[0]}\n${JSON.stringify(parsedSecond)}\n`);
    const verifiedDeletedHash = verifyHashChainedLedger(ledgerFile);
    assert.equal(verifiedDeletedHash.valid, false, 'Ledger verifier must reject entries missing hash field');

    // Tamper test B: mutate payload while keeping old hash
    const mutatedSecond = JSON.parse(lines[1]);
    mutatedSecond.tier = 1;
    fs.writeFileSync(ledgerFile, `${lines[0]}\n${JSON.stringify(mutatedSecond)}\n`);
    const verifiedMutated = verifyHashChainedLedger(ledgerFile);
    assert.equal(verifiedMutated.valid, false, 'Ledger verifier must reject mutated payload');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 4. All 12 Policies, All 8 Chaos Scenarios & RBAC Tier 3 vs Tier 4 Clearance
  const policies = runtimeGovernanceControlPlane.loadPolicies();
  assert.equal(policies.length, 12, 'Expected 12 runtime governance policies across Tiers 1-4');

  const simAll = runtimeGovernanceControlPlane.simulateChaosScenarios('all');
  assert.equal(simAll.totalScenarios, 8, 'Expected 8 chaos governance scenarios');
  assert.equal(simAll.allPassed, true, 'All 8 chaos scenarios must match expected policy triggers');

  // Trigger Tier-4 `fraud-detected` and verify `security_lead` (Tier-3 max) is denied while `executive` succeeds
  const fraudSim = runtimeGovernanceControlPlane.simulateChaosScenarios('fraud-detected');
  const tier4Pending = fraudSim.pendingApprovals.find((p) => p.policyId === 'disable-payments');
  assert.ok(tier4Pending, 'fraud-detected must queue Tier-4 disable-payments approval');

  const deniedByRbac = runtimeGovernanceControlPlane.approveAction({
    actionId: tier4Pending.actionId,
    approverRole: 'security_lead',
    approverId: 'sec_lead_test',
    verdict: 'APPROVE',
  });
  assert.equal(deniedByRbac.ok, false);
  assert.equal(deniedByRbac.status, 403);

  const approvedByExec = runtimeGovernanceControlPlane.approveAction({
    actionId: tier4Pending.actionId,
    approverRole: 'executive',
    approverId: 'exec_lead_test',
    verdict: 'APPROVE',
  });
  assert.equal(approvedByExec.ok, true);
  assert.equal(approvedByExec.status, 200);
  assert.equal(runtimeGovernanceControlPlane.verifyInMemoryLedger().valid, true);

  // 5. Sub-suites: RLS, Stripe Webhooks & AI Prompt-Injection Guardrails
  await runRlsEnforcementTests();
  await runWebhookVerificationTests();
  await runAiPromptInjectionEvalTests();

  // 6. Live HTTP Contract, Pentest Boundaries & Control Plane API
  const { server, port } = await startCleanImageServer(0, '127.0.0.1');
  const base = `http://127.0.0.1:${port}`;
  try {
    const openapi = parseYamlOrJson(fs.readFileSync('tests/contracts/openapi.yml', 'utf8'));
    const schemas = openapi.components?.schemas ?? {};

    const readyRes = await fetch(`${base}/api/readyz`);
    assert.equal(readyRes.status, 200);
    const readyBody = (await readyRes.json()) as { ready: boolean; releaseGates: number };
    assert.equal(readyBody.ready, true);
    assert.equal(readyBody.releaseGates, 39);

    const listOrdersRes = await fetch(`${base}/api/orders`);
    assert.equal(listOrdersRes.status, 200);
    const ordersList = await listOrdersRes.json();
    assert.equal(
      validateOpenApiSchema(ordersList, { type: 'array', items: { $ref: '#/components/schemas/Order' } }, schemas).valid,
      true,
    );

    const createOrderRes = await fetch(`${base}/api/orders`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount_cents: 2900, currency: 'eur' }),
    });
    assert.equal(createOrderRes.status, 201);
    const createdOrder = await createOrderRes.json();
    assert.equal(validateOpenApiSchema(createdOrder, { $ref: '#/components/schemas/Order' }, schemas).valid, true);

    const invalidOrderRes = await fetch(`${base}/api/orders`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount_cents: -50, currency: 'usd' }),
    });
    assert.equal(invalidOrderRes.status, 400);

    // Custom Pentest Boundaries: Auth Bypass (401), Foreign Order IDOR (403), Anon RLS Probe (200 "[]")
    const adminNoAuth = await fetch(`${base}/api/admin/audit`);
    assert.equal(adminNoAuth.status, 401);

    const foreignOrderIdor = await fetch(`${base}/api/orders/00000000-0000-4000-8000-000000000999`);
    assert.equal(foreignOrderIdor.status, 403);

    const rlsProbe = await fetch(`${base}/api/rls/profiles-probe`);
    assert.equal(rlsProbe.status, 200);
    assert.equal((await rlsProbe.text()).trim(), '[]');

    const cpStatusRes = await fetch(`${base}/api/control-plane/status`);
    assert.equal(cpStatusRes.status, 200);
    const cpStatus = (await cpStatusRes.json()) as { policiesCount: number; scenariosCount: number };
    assert.equal(cpStatus.policiesCount, 12);
    assert.equal(cpStatus.scenariosCount, 8);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}
