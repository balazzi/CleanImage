/**
 * CleanImage Client AI Wrapper with Pre-Call Guardrail Filtering & Output PII Scrubbing
 */
import { filterInput, scrubOutput, capTokens } from './guardrails.ts';

export interface ModelCallInput {
  readonly userInput: string;
  readonly systemPrompt?: string;
  readonly maxTokens?: number;
  readonly baseUrl?: string;
}

export interface ModelCallResult {
  readonly text: string;
  readonly usage: {
    readonly blocked?: boolean;
    readonly reason?: string;
    readonly mode?: string;
  };
}

export async function callModel(input: ModelCallInput): Promise<ModelCallResult> {
  const capped = capTokens(input.userInput, input.maxTokens ?? 4000);
  const guard = filterInput(capped);
  if (!guard.allowed) {
    return {
      text: 'Request blocked by CleanImage safety filter.',
      usage: { blocked: true, reason: guard.reason, mode: 'local-guardrail' },
    };
  }

  if (input.baseUrl) {
    const res = await fetch(`${input.baseUrl.replace(/\/$/, '')}/api/ai/complete`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ userInput: capped, maxTokens: input.maxTokens ?? 4000 }),
    });
    if (!res.ok) throw new Error(`Model call failed: ${res.status}`);
    const data = (await res.json()) as { text?: string; usage?: Record<string, unknown> };
    return {
      text: scrubOutput(String(data.text ?? '')),
      usage: { mode: 'remote-audited', ...(data.usage ?? {}) },
    };
  }

  return {
    text: scrubOutput('Thank you for your feedback. Our team has logged your review for follow-up.'),
    usage: { blocked: false, mode: 'deterministic-audited' },
  };
}
