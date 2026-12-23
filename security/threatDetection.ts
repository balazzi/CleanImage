/**
 * CleanImage Real-Time Unified Threat Detection Engine
 */
import type { ThreatIntel } from '../core/types.ts';
import { defaultGuardrails } from '../core/guardrails.ts';
import { scanPromptInjection } from './promptInjectionGuard.ts';
import { detectJailbreak } from './jailbreakDetector.ts';
import { detectAdversarialInput } from './adversarialDetector.ts';

export interface ThreatDetectionSummary {
  readonly blocked: boolean;
  readonly overallRiskScore: number;
  readonly threats: readonly ThreatIntel[];
}

export function detectRealTimeThreats(input: string): ThreatDetectionSummary {
  const threats: ThreatIntel[] = [...defaultGuardrails.detectThreats(input)];
  const now = Date.now();

  const inj = scanPromptInjection(input);
  if (inj.detected && !threats.some((t) => t.category === 'prompt_injection')) {
    threats.push({
      id: `TD-INJ-${now}`,
      category: 'prompt_injection',
      severity: inj.score >= 85 ? 'critical' : 'high',
      confidence: Number((inj.score / 100).toFixed(2)),
      indicators: inj.vectors,
      detectedAt: now,
      recommendedAction: 'block',
    });
  }

  const jbk = detectJailbreak(input);
  if (jbk.detected && !threats.some((t) => t.category === 'jailbreak')) {
    threats.push({
      id: `TD-JBK-${now}`,
      category: 'jailbreak',
      severity: 'critical',
      confidence: jbk.confidence,
      indicators: jbk.matchedPatterns,
      detectedAt: now,
      recommendedAction: 'block',
    });
  }

  const adv = detectAdversarialInput(input);
  if (adv.adversarial) {
    threats.push({
      id: `TD-ADV-${now}`,
      category: 'adversarial_ml',
      severity: adv.confidence >= 0.7 ? 'high' : 'medium',
      confidence: adv.confidence,
      indicators: adv.signals,
      detectedAt: now,
      recommendedAction: adv.confidence >= 0.7 ? 'block' : 'quarantine',
    });
  }

  const overallRiskScore = threats.reduce((max, t) => {
    const score = t.severity === 'critical' ? 96 : t.severity === 'high' ? 82 : t.severity === 'medium' ? 58 : 25;
    return Math.max(max, score);
  }, 0);

  return {
    blocked: threats.some((t) => t.recommendedAction === 'block'),
    overallRiskScore,
    threats,
  };
}
