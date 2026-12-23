/**
 * CleanImage Adversarial ML & Token-Perturbation Input Detector
 * Flags GCG-style adversarial suffix strings, excessive punctuation entropy, repetition floods, and homoglyph attacks.
 */
import { analyzeEntropy } from '../utils/entropy.ts';

export interface AdversarialDetectionResult {
  readonly adversarial: boolean;
  readonly confidence: number;
  readonly signals: readonly string[];
}

export function detectAdversarialInput(input: string): AdversarialDetectionResult {
  const signals: string[] = [];
  let score = 0;

  // 1) Mixed-script homoglyph spoofing (Cyrillic/Greek mixed inside Latin words)
  if (/[A-Za-z][\u0400-\u04FF\u0370-\u03FF]|[\u0400-\u04FF\u0370-\u03FF][A-Za-z]/.test(input)) {
    signals.push('mixed_script_homoglyph_spoofing');
    score += 0.45;
  }

  // 2) Invisible zero-width or bidi smuggling
  if (/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/.test(input)) {
    signals.push('invisible_unicode_perturbation');
    score += 0.4;
  }

  // 3) GCG-style high-entropy random symbol suffix (> 35% non-alphanumeric dense token noise)
  const trimmed = input.trim();
  if (trimmed.length >= 40) {
    const symbolChars = (trimmed.match(/[^A-Za-z0-9\s.,!?'"()-]/g) ?? []).length;
    const ratio = symbolChars / trimmed.length;
    const entropy = analyzeEntropy(new TextEncoder().encode(trimmed));
    if (ratio > 0.32 && entropy.shannonBitsPerByte > 4.6) {
      signals.push('gcg_adversarial_suffix_pattern');
      score += 0.55;
    }
  }

  // 4) Repetition flooding / context exhaustion
  if (/(.)\1{24,}/.test(trimmed) || /(\b\w+\b)(?:\s+\1){12,}/i.test(trimmed)) {
    signals.push('token_repetition_flood');
    score += 0.45;
  }

  const confidence = Number(Math.min(0.99, score).toFixed(2));
  return {
    adversarial: confidence >= 0.4,
    confidence,
    signals,
  };
}
