import assert from 'node:assert/strict';
import { quantumAIService } from '../../quantum/quantumAI.service.ts';
import { quantumThreatModeler } from '../../modeling/quantumThreatModel.ts';

export async function runQuantumThreatSimIntegrationTest(): Promise<void> {
  // Bell state |Φ+> = (|00> + |11>)/sqrt(2) must only produce 00 and 11
  const bell = quantumAIService.runBellStateSelfTest(512);
  assert.ok((bell.probabilities['00'] ?? 0) > 0.49);
  assert.ok((bell.probabilities['11'] ?? 0) > 0.49);
  assert.equal(bell.probabilities['01'] ?? 0, 0);
  assert.equal(bell.probabilities['10'] ?? 0, 0);

  // Full quantum threat model & inventory scanner
  const model = quantumThreatModeler.generateFullThreatModel('legacy tls rsa-2048 md5 aes-128', {
    dataShelfLifeYears: 10,
    usesPqcHybrid: true,
    auditAgentEnabled: true,
    negativeReviewVelocity: 2,
    defamationSignals: 1,
    promptInjectionAttempts: 0,
  });
  assert.ok(model.inventoryFindings.length >= 3);
  assert.equal(model.migrationPlan.length, 3);
  assert.equal(model.compositeRisk.grade === 'A+' || model.compositeRisk.grade === 'A' || model.compositeRisk.grade === 'B', true);
}
