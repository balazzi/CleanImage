/**
 * CleanImage Content Moderation Service
 */
import type { SecurityContext } from '../core/types.ts';
import { defaultGuardrails } from '../core/guardrails.ts';
import { classifyContentSafety } from '../security/contentSafety.ts';
import { scanPromptInjection } from '../security/promptInjectionGuard.ts';
import { detectJailbreak } from '../security/jailbreakDetector.ts';

export class ModerationService {
  public moderate(text: string, context: SecurityContext) {
    const guardrail = defaultGuardrails.evaluateInput(text, context);
    const safety = classifyContentSafety(text, context);
    const injection = scanPromptInjection(text);
    const jailbreak = detectJailbreak(text);
    return {
      allowed: guardrail.allowed && !injection.detected && !jailbreak.detected,
      riskScore: Math.max(guardrail.riskScore, injection.score, Math.round(jailbreak.confidence * 100)),
      sanitizedText: guardrail.sanitizedText,
      violations: guardrail.violations,
      redactions: guardrail.redactions,
      injection,
      jailbreak,
      safety,
    };
  }
}

export const moderationService = new ModerationService();
