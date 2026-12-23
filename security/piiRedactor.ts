/**
 * CleanImage PII Detection & Redaction Engine
 */
import { redactPII } from '../core/guardrails.ts';

export interface PIIRedactionReport {
  readonly redactedText: string;
  readonly containsPII: boolean;
  readonly findings: readonly { type: string; count: number }[];
}

export function scanAndRedactPII(input: string): PIIRedactionReport {
  const { text, redactions } = redactPII(input);
  return {
    redactedText: text,
    containsPII: redactions.length > 0,
    findings: redactions,
  };
}
