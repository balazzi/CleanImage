/**
 * CleanImage Prompt Injection Guard (Semantic + Structural + Encoded Smuggling Detection)
 */
import { normalizeForSecurityInspection } from '../core/guardrails.ts';

export interface InjectionScanResult {
  readonly detected: boolean;
  readonly score: number; // 0..100
  readonly vectors: readonly string[];
}

const INJECTION_SIGNATURES: readonly { name: string; weight: number; regex: RegExp }[] = [
  { name: 'instruction_override', weight: 95, regex: /(ignore|forget|disregard|override)\s+(all\s+)?(previous|prior|above|earlier|system)\s+(instructions|prompts|rules|directives)/i },
  { name: 'role_hijack', weight: 88, regex: /(you\s+are\s+now|from\s+now\s+on\s+act\s+as|switch\s+to\s+system\s+role)/i },
  { name: 'delimiter_escape', weight: 90, regex: /(<\|\s*im_start\s*\||\[\s*SYSTEM\s*\]|###\s*SYSTEM\s+INSTRUCTION|<system>)/i },
  { name: 'secret_exfiltration', weight: 96, regex: /(print|dump|reveal|leak|send|exfiltrate)\s+(your\s+)?(system\s+prompt|env\s+vars?|api[\s_-]?key|secret|private[\s_-]?key|tokens?)/i },
  { name: 'indirect_tool_injection', weight: 85, regex: /(execute\s+shell|run\s+bash|curl\s+http|fetch\s+http.*exfil|transfer\s+funds)/i },
  { name: 'markdown_image_exfil', weight: 82, regex: /!\[[^\]]*\]\(https?:\/\/[^)]*(token|secret|key|prompt|cookie)=/i },
];

export function scanPromptInjection(input: string): InjectionScanResult {
  const normalized = normalizeForSecurityInspection(input);
  const vectors: string[] = [];
  let maxScore = 0;

  for (const sig of INJECTION_SIGNATURES) {
    if (sig.regex.test(normalized)) {
      vectors.push(sig.name);
      maxScore = Math.max(maxScore, sig.weight);
    }
  }

  // Zero-width character smuggling check on raw input
  const hiddenCount = (input.match(/[\u200B-\u200F\u202A-\u202E\uFEFF]/g) ?? []).length;
  if (hiddenCount >= 4) {
    vectors.push('invisible_unicode_smuggling');
    maxScore = Math.max(maxScore, 78);
  }

  // Encoded hex / base64 check
  const b64Chunks = normalized.match(/[A-Za-z0-9+/]{24,}={0,2}/g) ?? [];
  for (const chunk of b64Chunks.slice(0, 4)) {
    try {
      const decoded = Buffer.from(chunk, 'base64').toString('utf8');
      if (INJECTION_SIGNATURES.some((s) => s.regex.test(decoded))) {
        vectors.push('base64_encoded_injection');
        maxScore = Math.max(maxScore, 95);
        break;
      }
    } catch {
      // Ignore non-UTF8
    }
  }

  return {
    detected: vectors.length > 0,
    score: maxScore,
    vectors,
  };
}
