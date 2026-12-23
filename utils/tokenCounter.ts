/**
 * CleanImage Zero-Dependency Token Counter & Budget Guard
 */

export interface TokenEstimate {
  readonly characters: number;
  readonly words: number;
  readonly estimatedTokens: number;
}

export function estimateTokens(text: string): TokenEstimate {
  const normalized = String(text ?? '');
  const characters = normalized.length;
  const words = normalized.trim() ? normalized.trim().split(/\s+/).length : 0;
  // Hybrid BPE heuristic: ~1 token per 3.8 chars or ~1.33x word count, taking higher bound
  const byChars = Math.ceil(characters / 3.8);
  const byWords = Math.ceil(words * 1.33);
  return {
    characters,
    words,
    estimatedTokens: Math.max(byChars, byWords),
  };
}

export function truncateToTokenBudget(text: string, maxTokens: number): string {
  const maxChars = Math.max(16, Math.floor(maxTokens * 3.8));
  if (text.length <= maxChars) return text;
  return `${text.slice(0, maxChars - 3)}...`;
}
