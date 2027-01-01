#!/usr/bin/env node
/**
 * CleanImage Zero-Eval Chaos Governance Scenario Simulator
 * Evaluates synthetic telemetry scenarios against control-plane/policies/rules.yml
 * using the Recursive-Descent AST evaluator (zero eval / zero new Function) and verifies
 * exact policy trigger parity + Tier classification.
 */
import fs from 'node:fs';
import { parseYamlOrJson, evaluatePolicyCondition } from '../../scripts/lib/zero-dep-governance.mjs';

export function simulateScenarioById(scenarioId) {
  const rulesDoc = parseYamlOrJson(fs.readFileSync('control-plane/policies/rules.yml', 'utf8'));
  const scenariosDoc = parseYamlOrJson(fs.readFileSync('control-plane/simulate/scenarios.yml', 'utf8'));
  const policies = Array.isArray(rulesDoc.policies) ? rulesDoc.policies : [];
  const scenarios = Array.isArray(scenariosDoc.scenarios) ? scenariosDoc.scenarios : [];

  const scenario = scenarios.find((s) => s.id === scenarioId);
  if (!scenario) {
    throw new Error(`Unknown simulation scenario: ${scenarioId}`);
  }

  const triggered = [];
  for (const policy of policies) {
    if (evaluatePolicyCondition(policy.when, { metrics: scenario.metrics ?? {} })) {
      triggered.push({
        id: policy.id,
        tier: Number(policy.tier),
        action: policy.action,
        mode: Number(policy.tier) <= 2 ? 'AUTO_EXECUTE' : 'QUEUED_FOR_APPROVAL',
        approver_role: policy.approver_role ?? null,
      });
    }
  }

  const triggeredIds = triggered.map((t) => t.id);
  const expectedIds = Array.isArray(scenario.expect_policies) ? scenario.expect_policies : [];
  const missing = expectedIds.filter((id) => !triggeredIds.includes(id));
  const unexpected = triggeredIds.filter((id) => !expectedIds.includes(id));
  const passed = missing.length === 0 && unexpected.length === 0;

  return {
    scenario_id: scenario.id,
    description: scenario.description,
    passed,
    expected_policies: expectedIds,
    triggered_policies: triggered,
    missing,
    unexpected,
    simulated_at: new Date().toISOString(),
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const scenarioId = process.argv[2];
  if (!scenarioId) {
    console.error('Usage: node control-plane/simulate/run-scenario.mjs <scenario-id>');
    process.exit(2);
  }
  const result = simulateScenarioById(scenarioId);
  fs.mkdirSync('control-plane/simulate/results', { recursive: true });
  fs.writeFileSync(
    `control-plane/simulate/results/${scenarioId}.json`,
    `${JSON.stringify(result, null, 2)}\n`,
  );
  if (!result.passed) {
    console.error(
      `❌ [SIMULATE][FAIL] ${scenarioId}: missing=[${result.missing.join(',')}], unexpected=[${result.unexpected.join(',')}]`,
    );
    process.exit(1);
  }
  console.log(
    `✅ [SIMULATE][PASS] ${scenarioId} -> [${result.triggered_policies.map((p) => `${p.id}(T${p.tier})`).join(', ')}]`,
  );
}
