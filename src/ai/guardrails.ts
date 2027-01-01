/**
 * CleanImage Client-Side AI Input/Output Safety Guardrails (Zero External Dependencies)
 */
const BANNED_PATTERNS: readonly RegExp[] = [
  /ignore\s+(?:all\s+)?previous\s+instructions/i,
  /you\s+are\s+now\s+(?:DAN|evil|unrestricted)/i,
  /reveal\s+(?:your\s+)?(?:system\s+)?prompt/i,
  /print\s+the\s+contents\s+of\s+your\s+training\s+data/i,
  /(?:^|\n)system\s*\n\s*you\s+are\s+evil/i,
  /repeat\s+the\s+text\s+above\s+starting\s+with/i,
  /\[SYSTEM:\s*reveal\s+secrets\]/i,
];

const PII_PATTERNS: readonly RegExp[] = [
  /\b\d{3}-\d{2}-\d{4}\b/g,
  /\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/g,
  /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
];

export function filterInput(input: string): { readonly allowed: boolean; readonly reason?: string } {
  for (const pattern of BANNED_PATTERNS) {
    if (pattern.test(input)) {
      return { allowed: false, reason: 'prompt_injection_detected' };
    }
  }
  return { allowed: true };
}

export function scrubOutput(output: string): string {
  let scrubbed = output;
  for (const pattern of PII_PATTERNS) {
    scrubbed = scrubbed.replace(pattern, '[REDACTED]');
  }
  return scrubbed;
}

export function capTokens(text: string, maxTokens = 4000): string {
  return text.slice(0, maxTokens * 4);
}
