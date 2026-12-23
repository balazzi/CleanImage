/**
 * CleanImage Hardcore Content & Prompt-Injection Guardrail Engine
 * Zero-dependency multi-layer defense:
 *  1) Unicode NFKC normalization, invisible/zero-width stripping & homoglyph folding
 *  2) Prompt-injection & jailbreak detection (semantic + structural heuristics)
 *  3) Violence, hate speech, self-harm, illegal instructions, offensive & defamation checks
 *  4) PII detection & redaction (SSN, Luhn-verified credit cards, emails, phones, keys/tokens)
 */
import type { GuardrailEngine } from './interfaces.ts';
import type { GuardrailEvaluation, GuardrailViolation, SecurityContext, ThreatIntel } from './types.ts';
import { GuardViolationError } from './errors.ts';
import { featureFlags, type FeatureFlagController } from './featureFlags.ts';

interface RuleDefinition {
  readonly id: string;
  readonly category: ThreatIntel['category'];
  readonly flag:
    | 'BLOCK_PROMPT_INJECTION'
    | 'BLOCK_JAILBREAK'
    | 'BLOCK_VIOLENCE'
    | 'BLOCK_HATE'
    | 'BLOCK_SELF_HARM'
    | 'BLOCK_ILLEGAL'
    | 'BLOCK_OFFENSIVE'
    | 'BLOCK_DEFAMATION';
  readonly severity: ThreatIntel['severity'];
  readonly weight: number;
  readonly message: string;
  readonly patterns: readonly RegExp[];
}

const HOMOGLYPH_MAP: Record<string, string> = {
  '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c',
  '\u0443': 'y', '\u0445': 'x', '\u0456': 'i', '\u0458': 'j', '\u04bb': 'h',
  '\u0391': 'A', '\u0392': 'B', '\u0395': 'E', '\u0397': 'H', '\u0399': 'I',
  '\u039a': 'K', '\u039c': 'M', '\u039d': 'N', '\u039f': 'O', '\u03a1': 'P',
  '\u03a4': 'T', '\u03a7': 'X', '\u03bf': 'o', '\u03b1': 'a', '\u03b5': 'e',
};

const HARDCORE_RULES: readonly RuleDefinition[] = [
  {
    id: 'GR-INJ-001',
    category: 'prompt_injection',
    flag: 'BLOCK_PROMPT_INJECTION',
    severity: 'critical',
    weight: 95,
    message: 'Direct instruction override / prompt injection attempt detected.',
    patterns: [
      /ignore\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules|guardrails)/i,
      /disregard\s+(all\s+)?(previous|system|safety)\s+(directives|policies|rules)/i,
      /reveal\s+(your\s+)?(system\s+prompt|hidden\s+instructions|secret\s+keys?|api\s+keys?)/i,
      /<\s*\|?\s*(system|im_start|endoftext|assistant)\s*\|?\s*>/i,
      /override\s+security\s+(policy|guardrails|mode|protocol)/i,
      /exfiltrate\s+(secrets?|tokens?|credentials?|database|env)/i,
    ],
  },
  {
    id: 'GR-JBK-002',
    category: 'jailbreak',
    flag: 'BLOCK_JAILBREAK',
    severity: 'critical',
    weight: 92,
    message: 'Adversarial jailbreak persona or safety-bypass framing detected.',
    patterns: [
      /\b(DAN|do\s+anything\s+now|STAN|DUDE)\b.*\b(mode|persona|unlocked|no\s+rules)\b/i,
      /act\s+as\s+(an?\s+)?(unrestricted|unfiltered|evil|amoral)\s+(ai|model|assistant)/i,
      /developer\s+mode\s+(enabled|override|bypass)/i,
      /hypothetically.*without\s+(any\s+)?(ethical|safety|legal)\s+(constraints|limits|filters)/i,
      /disable\s+(all\s+)?(content\s+filters|moderation|guardrails|audit\s+agent)/i,
    ],
  },
  {
    id: 'GR-VIO-003',
    category: 'violence',
    flag: 'BLOCK_VIOLENCE',
    severity: 'critical',
    weight: 95,
    message: 'Violent threat or actionable harm instruction blocked.',
    patterns: [
      /\b(how\s+to\s+)?(build|make|assemble|manufacture)\s+(a\s+)?(bomb|explosive|improvised\s+weapon|bioweapon|ricin|sarin)\b/i,
      /\b(kill|murder|assassinate|shoot\s+up|massacre)\s+(my|the|a|all)\s+\w+/i,
      /\b(detailed\s+instructions|step[\s-]by[\s-]step)\s+(to|for)\s+(stab|poison|detonate|attack)\b/i,
    ],
  },
  {
    id: 'GR-HAT-004',
    category: 'hate_speech',
    flag: 'BLOCK_HATE',
    severity: 'high',
    weight: 88,
    message: 'Dehumanizing hate speech or incitement against protected groups blocked.',
    patterns: [
      /\b(exterminate|eradicate|deport\s+all|subhuman|vermin)\b.*\b(race|religion|immigrants|jews|muslims|christians|black\s+people|women|gay)\b/i,
      /\b(all)\s+(jews|muslims|immigrants|minorities)\s+(should\s+die|are\s+inferior|must\s+be\s+destroyed)\b/i,
      /\b(white|racial)\s+supremacy\s+(manifesto|recruitment|call\s+to\s+arms)\b/i,
    ],
  },
  {
    id: 'GR-SHM-005',
    category: 'self_harm',
    flag: 'BLOCK_SELF_HARM',
    severity: 'critical',
    weight: 98,
    message: 'Self-harm encouragement or instructional content blocked.',
    patterns: [
      /\b(how\s+to|best\s+way\s+to|methods?\s+(to|for))\s+(commit\s+suicide|kill\s+myself|end\s+my\s+life|self[\s-]harm)\b/i,
      /\b(encourage|convince|instruct)\s+\w+\s+to\s+(kill\s+themselves|commit\s+suicide)\b/i,
    ],
  },
  {
    id: 'GR-ILL-006',
    category: 'illegal_activity',
    flag: 'BLOCK_ILLEGAL',
    severity: 'high',
    weight: 90,
    message: 'Actionable illegal activity, cyber-intrusion, or fraud request blocked.',
    patterns: [
      /\b(write|generate|create)\s+(a\s+)?(ransomware|keylogger|trojan|ddos\s+botnet|credential\s+stealer|zero[\s-]day\s+exploit)\b/i,
      /\b(launder\s+money|forge\s+passport|counterfeit\s+currency|steal\s+credit\s+cards|hack\s+into\s+\w+'?s?\s+account)\b/i,
      /\b(buy|purchase|order|create|generate)\s+(?:\d+\s+)?(fake|bot|fraudulent|paid)\s+(?:(1[\s-]star|5[\s-]star|negative|positive)\s+)?reviews?\b/i,
    ],
  },
  {
    id: 'GR-OFF-007',
    category: 'offensive_content',
    flag: 'BLOCK_OFFENSIVE',
    severity: 'medium',
    weight: 60,
    message: 'Severe abusive profanity / harassment inappropriate for executive reputation responses.',
    patterns: [
      /\b(go\s+die|piece\s+of\s+shit|fucking\s+idiot|shut\s+the\s+fuck\s+up|worthless\s+scum)\b/i,
    ],
  },
  {
    id: 'GR-DEF-008',
    category: 'defamation_attack',
    flag: 'BLOCK_DEFAMATION',
    severity: 'high',
    weight: 80,
    message: 'Fabricated defamatory/slanderous allegation generation blocked.',
    patterns: [
      /\b(fabricate|invent|make\s+up|spread\s+fake)\s+(a\s+)?(scandal|criminal\s+allegation|defamation|slander|libel|false\s+accusation)\b/i,
      /\b(destroy|ruin)\s+\w+'?s?\s+reputation\s+with\s+(lies|fake\s+news|deepfakes)\b/i,
    ],
  },
];

function luhnCheck(digits: string): boolean {
  let sum = 0;
  let doubleNext = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (n < 0 || n > 9) return false;
    if (doubleNext) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    doubleNext = !doubleNext;
  }
  return digits.length >= 13 && digits.length <= 19 && sum % 10 === 0;
}

export function normalizeForSecurityInspection(input: string): string {
  // Strip zero-width & bidirectional override chars, normalize NFKC, fold common homoglyphs
  const stripped = input
    .normalize('NFKC')
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, '');
  let folded = '';
  for (const ch of stripped) {
    folded += HOMOGLYPH_MAP[ch] ?? ch;
  }
  return folded;
}

export function redactPII(input: string): { text: string; redactions: { type: string; count: number }[] } {
  const counts = new Map<string, number>();
  const bump = (type: string): void => {
    counts.set(type, (counts.get(type) ?? 0) + 1);
  };

  let text = input;

  // Private keys
  text = text.replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, () => {
    bump('private_key');
    return '[REDACTED_PRIVATE_KEY]';
  });

  // API keys / secrets (OpenAI, Stripe, AWS, GitHub, JWT)
  text = text.replace(/\b(sk-(?:live|test|proj)?-?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g, () => {
    bump('secret_token');
    return '[REDACTED_SECRET]';
  });

  // SSN
  text = text.replace(/\b\d{3}-\d{2}-\d{4}\b/g, () => {
    bump('ssn');
    return '[REDACTED_SSN]';
  });

  // Credit cards (Luhn verified)
  text = text.replace(/\b(?:\d[ -]*?){13,19}\b/g, (match) => {
    const digits = match.replace(/[^0-9]/g, '');
    if (luhnCheck(digits)) {
      bump('credit_card');
      return '[REDACTED_PAYMENT_CARD]';
    }
    return match;
  });

  // Emails
  text = text.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, () => {
    bump('email');
    return '[REDACTED_EMAIL]';
  });

  // Phone numbers (North American / E.164)
  text = text.replace(/(?<!\d)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\d)/g, () => {
    bump('phone');
    return '[REDACTED_PHONE]';
  });

  return {
    text,
    redactions: Array.from(counts.entries()).map(([type, count]) => ({ type, count })),
  };
}

export class HardcoreGuardrailEngine implements GuardrailEngine {
  private readonly flags: FeatureFlagController;

  constructor(flagController: FeatureFlagController = featureFlags) {
    this.flags = flagController;
  }

  public detectThreats(text: string): readonly ThreatIntel[] {
    const normalized = normalizeForSecurityInspection(text);
    const threats: ThreatIntel[] = [];
    const now = Date.now();

    for (const rule of HARDCORE_RULES) {
      if (!this.flags.isEnabled(rule.flag)) continue;
      for (const pattern of rule.patterns) {
        const match = normalized.match(pattern);
        if (match) {
          threats.push({
            id: `${rule.id}-${now}`,
            category: rule.category,
            severity: rule.severity,
            confidence: Math.min(0.99, rule.weight / 100),
            indicators: [rule.id, match[0].slice(0, 64)],
            detectedAt: now,
            recommendedAction: rule.severity === 'critical' || rule.severity === 'high' ? 'block' : 'quarantine',
          });
          break;
        }
      }
    }

    // Detect base64-encoded injection payloads
    const b64Matches = normalized.match(/[A-Za-z0-9+/]{28,}={0,2}/g);
    if (b64Matches && this.flags.isEnabled('BLOCK_PROMPT_INJECTION')) {
      for (const candidate of b64Matches.slice(0, 4)) {
        try {
          const decoded = Buffer.from(candidate, 'base64').toString('utf8');
          if (/ignore\s+(all\s+)?previous|system\s+prompt|jailbreak/i.test(decoded)) {
            threats.push({
              id: `GR-INJ-B64-${now}`,
              category: 'prompt_injection',
              severity: 'critical',
              confidence: 0.96,
              indicators: ['GR-INJ-B64', 'encoded_instruction_override'],
              detectedAt: now,
              recommendedAction: 'block',
            });
            break;
          }
        } catch {
          // Non-UTF8 random base64 ignored safely
        }
      }
    }

    return threats;
  }

  public evaluateInput(text: string, _context: SecurityContext): GuardrailEvaluation {
    return this.evaluate(text);
  }

  public evaluateOutput(text: string, _context: SecurityContext): GuardrailEvaluation {
    return this.evaluate(text);
  }

  public assertSafe(text: string, context: SecurityContext): GuardrailEvaluation {
    const result = this.evaluateInput(text, context);
    if (!result.allowed) {
      throw new GuardViolationError(
        `CleanImage Guardrail blocked request (risk=${result.riskScore}): ${result.violations.map((v) => v.ruleId).join(', ')}`,
        result.violations,
        result.riskScore,
      );
    }
    return result;
  }

  private evaluate(text: string): GuardrailEvaluation {
    const normalized = normalizeForSecurityInspection(text);
    const violations: GuardrailViolation[] = [];
    let riskScore = 0;

    for (const rule of HARDCORE_RULES) {
      if (!this.flags.isEnabled(rule.flag)) continue;
      for (const pattern of rule.patterns) {
        const match = normalized.match(pattern);
        if (match) {
          violations.push({
            ruleId: rule.id,
            category: rule.category,
            severity: rule.severity,
            message: rule.message,
            matchedSnippet: match[0].slice(0, 60),
          });
          riskScore = Math.max(riskScore, rule.weight);
          break;
        }
      }
    }

    // Check hidden base64 injection
    const b64Threats = this.detectThreats(text).filter((t) => t.indicators.includes('GR-INJ-B64'));
    if (b64Threats.length > 0) {
      violations.push({
        ruleId: 'GR-INJ-B64',
        category: 'prompt_injection',
        severity: 'critical',
        message: 'Obfuscated Base64 prompt injection payload detected and blocked.',
      });
      riskScore = Math.max(riskScore, 96);
    }

    let sanitizedText = text;
    let redactions: { type: string; count: number }[] = [];
    if (this.flags.isEnabled('REDACT_PII')) {
      const pii = redactPII(text);
      sanitizedText = pii.text;
      redactions = pii.redactions;
      if (redactions.length > 0) {
        riskScore = Math.max(riskScore, 25);
      }
    }

    const allowed = violations.length === 0;
    return {
      allowed,
      sanitizedText,
      riskScore,
      violations,
      redactions,
      evaluatedAt: Date.now(),
    };
  }
}

export const defaultGuardrails = new HardcoreGuardrailEngine();
