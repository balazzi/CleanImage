/**
 * CleanImage Content Safety Classifier (Violence, Hate, Self-Harm, Illegal, Offensive, Defamation)
 */
import { defaultGuardrails } from '../core/guardrails.ts';
import type { SecurityContext, ThreatSeverity } from '../core/types.ts';

export interface ContentSafetyReport {
  readonly safe: boolean;
  readonly severity: ThreatSeverity;
  readonly riskScore: number;
  readonly categoriesFlagged: readonly string[];
  readonly sanitizedContent: string;
}

export function classifyContentSafety(text: string, context: SecurityContext): ContentSafetyReport {
  const evalRes = defaultGuardrails.evaluateInput(text, context);
  const categories = Array.from(new Set(evalRes.violations.map((v) => v.category)));
  const severity: ThreatSeverity =
    evalRes.riskScore >= 90 ? 'critical'
      : evalRes.riskScore >= 75 ? 'high'
        : evalRes.riskScore >= 45 ? 'medium'
          : evalRes.riskScore > 0 ? 'low'
            : 'none';

  return {
    safe: evalRes.allowed,
    severity,
    riskScore: evalRes.riskScore,
    categoriesFlagged: categories,
    sanitizedContent: evalRes.sanitizedText,
  };
}
