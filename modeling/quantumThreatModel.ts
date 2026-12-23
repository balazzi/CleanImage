/**
 * CleanImage Quantum Attack Surface & Threat Model Coordinator
 */
import { analyzeShorImpact } from './shorImpact.ts';
import { analyzeGroverImpact } from './groverImpact.ts';
import { estimateLatticeAttackCost } from './latticeAttackModel.ts';
import { scanCryptoInventory } from './cryptoInventoryScanner.ts';
import { buildPQCMigrationPlan } from './migrationPlanner.ts';
import { getComplianceMappings } from './complianceMapping.ts';
import { computeCompositeRiskScore, type RiskScoringInput } from './riskScoringAI.ts';

export class QuantumThreatModeler {
  public generateFullThreatModel(sourceSample: string, riskInput: RiskScoringInput) {
    const inventoryFindings = scanCryptoInventory(sourceSample);
    return {
      generatedAt: new Date().toISOString(),
      shorAssessments: [
        analyzeShorImpact('RSA', 2048),
        analyzeShorImpact('ECDSA', 256),
        analyzeShorImpact('ML-KEM', 768),
      ],
      groverAssessments: [
        analyzeGroverImpact('AES-128-GCM', 128),
        analyzeGroverImpact('AES-256-GCM', 256),
        analyzeGroverImpact('SHA3-256', 256),
      ],
      latticeHardness: [
        estimateLatticeAttackCost('ML-KEM-768'),
        estimateLatticeAttackCost('ML-KEM-1024'),
        estimateLatticeAttackCost('ML-DSA-65'),
      ],
      inventoryFindings,
      migrationPlan: buildPQCMigrationPlan(inventoryFindings),
      complianceMappings: getComplianceMappings(),
      compositeRisk: computeCompositeRiskScore(riskInput),
    };
  }
}

export const quantumThreatModeler = new QuantumThreatModeler();
