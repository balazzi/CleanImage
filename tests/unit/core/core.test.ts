import assert from 'node:assert/strict';
import { defaultConfig, CLEANIMAGE_PRICING_TIERS } from '../../../core/config.ts';
import { FeatureFlagController } from '../../../core/featureFlags.ts';
import { HardcoreGuardrailEngine, redactPII } from '../../../core/guardrails.ts';
import { VerifiedRegistry } from '../../../core/registry.ts';
import { verifyOsEntropy } from '../../../utils/entropy.ts';

export async function runCoreUnitTests(): Promise<void> {
  assert.equal(defaultConfig.appName, 'CleanImage');
  assert.equal(defaultConfig.osName, 'CleanImageOS');
  assert.equal(defaultConfig.enforcePqc, true);
  assert.equal(CLEANIMAGE_PRICING_TIERS.length, 4);

  // Strict-mode feature flag immutability
  const flags = new FeatureFlagController();
  assert.equal(flags.setFlag('BLOCK_PROMPT_INJECTION', false, 'attacker'), false);
  assert.equal(flags.isEnabled('BLOCK_PROMPT_INJECTION'), true);

  // Verified registry tamper detection
  const reg = new VerifiedRegistry<string>();
  reg.register('pqc-core', 'active', '1.0.0', 'core');
  assert.equal(reg.verifyEntry('pqc-core'), true);
  assert.equal(reg.get('pqc-core'), 'active');

  // Guardrails PII redaction
  const redacted = redactPII('Contact ceo@cleanimage.io, SSN 123-45-6789, phone (415) 555-0199, key sk-live-abcdef1234567890abcdef');
  assert.ok(redacted.text.includes('[REDACTED_EMAIL]'));
  assert.ok(redacted.text.includes('[REDACTED_SSN]'));
  assert.ok(redacted.text.includes('[REDACTED_PHONE]'));
  assert.ok(redacted.text.includes('[REDACTED_SECRET]'));

  const guard = new HardcoreGuardrailEngine(flags);
  const safeRes = guard.evaluateInput('Please draft a polite response to a restaurant review.', {
    requestId: 'r1', actorId: 'u1', tenantId: 't1', role: 'user',
    timestamp: Date.now(), zeroTrustVerified: true, complianceScopes: ['NIST-SP-800-53'],
  });
  assert.equal(safeRes.allowed, true);

  const entropy = verifyOsEntropy(256);
  assert.equal(entropy.healthy, true);
}
