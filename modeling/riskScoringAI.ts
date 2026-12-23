/**
 * CleanImage AI-Driven Reputation, Quantum & Native SSUOE Monte Carlo Risk Scoring Engine
 */
import { ssuoeBridgeService, type SsuoeMonteCarloVarResult } from '../services/ssuoeBridge.service.ts';

export interface RiskScoringInput {
  readonly dataShelfLifeYears: number;
  readonly usesPqcHybrid: boolean;
  readonly auditAgentEnabled: boolean;
  readonly negativeReviewVelocity: number; // negative mentions per day
  readonly defamationSignals: number;      // 0..10
  readonly promptInjectionAttempts: number;
  readonly brandValuationUsd?: number;     // optional notional brand value for Monte Carlo 99% VaR/CVaR
}

export interface RiskScoreBreakdown {
  readonly overallScore: number; // 0 (safest) .. 100 (critical risk)
  readonly grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  readonly hndlRisk: number;
  readonly reputationRisk: number;
  readonly aiSecurityRisk: number;
  readonly financialExposureVar: SsuoeMonteCarloVarResult | null;
  readonly topActions: readonly string[];
}

export function estimateReputationFinancialVaR(
  brandValuationUsd: number,
  reputationRiskScore: number,
  simulations = 1000,
): SsuoeMonteCarloVarResult | null {
  const status = ssuoeBridgeService.getStatus();
  if (!status.cliBinaryAvailable) return null;
  const exposureCents = Math.max(100_000, Math.round(brandValuationUsd * 100));
  // Map 0..100 reputation risk score into 50..1200 bps crisis volatility
  const volatilityBps = Math.max(50, Math.min(1200, Math.round(50 + reputationRiskScore * 11.5)));
  return ssuoeBridgeService.runNativeMonteCarloVar({
    exposureCents,
    volatilityBps,
    simulations,
    seedLabel: `cleanimage-risk-${exposureCents}-${volatilityBps}`,
  });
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
  if (!input.usesPqcHybrid) topActions.push('Enable X25519-ML-KEM-768 / Rust ML-KEM-1024 hybrid encryption immediately.');
  if (!input.auditAgentEnabled) topActions.push('Re-enable mandatory Independent Audit Agent gating.');
  if (reputationRisk > 40) topActions.push('Trigger 20-Agent Autonomous Reputation Restoration Swarm.');
  if (topActions.length === 0) topActions.push('Maintain continuous PQC key rotation and real-time review monitoring.');

  const financialExposureVar =
    input.brandValuationUsd && input.brandValuationUsd > 0
      ? estimateReputationFinancialVaR(input.brandValuationUsd, reputationRisk)
      : null;

  return { overallScore, grade, hndlRisk, reputationRisk, aiSecurityRisk, financialExposureVar, topActions };
}
