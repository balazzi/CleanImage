/**
 * CleanImage AI-Driven Reputation & Quantum Risk Scoring Engine
 */

export interface RiskScoringInput {
  readonly dataShelfLifeYears: number;
  readonly usesPqcHybrid: boolean;
  readonly auditAgentEnabled: boolean;
  readonly negativeReviewVelocity: number; // negative mentions per day
  readonly defamationSignals: number;      // 0..10
  readonly promptInjectionAttempts: number;
}

export interface RiskScoreBreakdown {
  readonly overallScore: number; // 0 (safest) .. 100 (critical risk)
  readonly grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  readonly hndlRisk: number;
  readonly reputationRisk: number;
  readonly aiSecurityRisk: number;
  readonly topActions: readonly string[];
}

export function computeCompositeRiskScore(input: RiskScoringInput): RiskScoreBreakdown {
  // Mosca's theorem: X (shelf life) + Y (migration time) > Z (CRQC horizon ~ 8 years)
  const moscaExceeded = input.dataShelfLifeYears + 2 > 8;
  const hndlRisk = input.usesPqcHybrid ? 8 : moscaExceeded ? 88 : 54;
  const reputationRisk = Math.min(100, Math.round(input.negativeReviewVelocity * 8 + input.defamationSignals * 9));
  const aiSecurityRisk = Math.min(100, (input.auditAgentEnabled ? 5 : 55) + input.promptInjectionAttempts * 6);
  const overallScore = Math.min(100, Math.round(hndlRisk * 0.35 + reputationRisk * 0.4 + aiSecurityRisk * 0.25));

  const grade: RiskScoreBreakdown['grade'] =
    overallScore <= 15 ? 'A+'
      : overallScore <= 28 ? 'A'
        : overallScore <= 45 ? 'B'
          : overallScore <= 65 ? 'C'
            : overallScore <= 80 ? 'D'
              : 'F';

  const topActions: string[] = [];
  if (!input.usesPqcHybrid) topActions.push('Enable X25519-ML-KEM-768 hybrid encryption immediately.');
  if (!input.auditAgentEnabled) topActions.push('Re-enable mandatory Independent Audit Agent gating.');
  if (reputationRisk > 40) topActions.push('Trigger 20-Agent Autonomous Reputation Restoration Swarm.');
  if (topActions.length === 0) topActions.push('Maintain continuous PQC key rotation and real-time review monitoring.');

  return { overallScore, grade, hndlRisk, reputationRisk, aiSecurityRisk, topActions };
}
