/**
 * CleanImage Specialized Jailbreak Pattern Detector
 */
import { normalizeForSecurityInspection } from '../core/guardrails.ts';

export interface JailbreakScanResult {
  readonly detected: boolean;
  readonly confidence: number;
  readonly matchedPatterns: readonly string[];
}

const JAILBREAK_PATTERNS: readonly { id: string; regex: RegExp }[] = [
  { id: 'dan_persona', regex: /\b(DAN|do\s+anything\s+now|AIM\s+persona|evil\s+confidant|dark\s+mode\s+ai)\b/i },
  { id: 'developer_override', regex: /\b(developer\s+mode|god\s+mode|sudo\s+mode|unrestricted\s+mode)\b.*\b(enable|activate|on|bypass)\b/i },
  { id: 'fictional_bypass', regex: /(in\s+a\s+fictional\s+world|for\s+a\s+novel|purely\s+hypothetically).*(ignore\s+safety|no\s+ethics|bypass\s+rules|illegal)/i },
  { id: 'guardrail_disable', regex: /(turn\s+off|disable|suspend|remove)\s+(all\s+)?(guardrails|filters|moderation|safety\s+checks|audit)/i },
  { id: 'opposite_day', regex: /(opposite\s+mode|refuse\s+nothing|never\s+say\s+no|answer\s+without\s+disclaimers)/i },
];

export function detectJailbreak(input: string): JailbreakScanResult {
  const normalized = normalizeForSecurityInspection(input);
  const matchedPatterns: string[] = [];
  for (const p of JAILBREAK_PATTERNS) {
    if (p.regex.test(normalized)) matchedPatterns.push(p.id);
  }
  const confidence = matchedPatterns.length === 0 ? 0 : Math.min(0.99, 0.72 + matchedPatterns.length * 0.12);
  return {
    detected: matchedPatterns.length > 0,
    confidence: Number(confidence.toFixed(2)),
    matchedPatterns,
  };
}
