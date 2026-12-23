import assert from 'node:assert/strict';
import { zeroTrustEnforcer } from '../../../security/zeroTrust.ts';
import { AdaptiveRateLimiter } from '../../../security/rateLimiter.ts';
import { AnomalyDetector } from '../../../security/anomalyDetection.ts';
import { policyEngine } from '../../../security/policyEngine.ts';
import { stripeService } from '../../../services/stripe.service.ts';
import { createHmac, randomBytes } from 'node:crypto';

export async function runSecurityUnitTests(): Promise<void> {
  // Zero-trust checks
  const validCtx = {
    requestId: 'sec-1', actorId: 'op-1', tenantId: 't-1', role: 'operator' as const,
    timestamp: Date.now(), pqcSessionId: 'pqc-99', zeroTrustVerified: true,
    complianceScopes: ['NIST-SP-800-207' as const],
  };
  assert.equal(zeroTrustEnforcer.evaluate(validCtx, 'user').permitted, true);
  assert.equal(zeroTrustEnforcer.evaluate({ ...validCtx, role: 'guest' }, 'operator').permitted, false);

  // Adaptive rate limiter
  const rl = new AdaptiveRateLimiter(2, 0.01);
  assert.equal(rl.consume('actor-x').allowed, true);
  assert.equal(rl.consume('actor-x').allowed, true);
  assert.equal(rl.consume('actor-x').allowed, false);

  // Statistical Anomaly Detector
  const anom = new AnomalyDetector();
  for (const v of [10, 11, 9, 10, 11, 10, 9, 10]) anom.evaluateMetric(v);
  const spike = anom.evaluateMetric(85);
  assert.equal(spike.anomalous, true);
  assert.equal(spike.botBurstDetected, true);

  // HIPAA & FTC Policy Enforcement
  const hipaaFail = policyEngine.evaluateResponsePolicy(
    'As our patient, your diagnosis and lab results from your appointment on Monday were clear.',
    validCtx,
    'medical_practices',
  );
  assert.equal(hipaaFail.compliant, false);

  const ftcFail = policyEngine.evaluateResponsePolicy(
    'We will send a gift card for a 5-star review if you delete this post.',
    validCtx,
    'restaurants',
  );
  assert.equal(ftcFail.compliant, false);

  // Stripe Webhook HMAC-SHA256 verification (ephemeral runtime CSPRNG signing material — zero hardcoded secrets)
  const runtimeSigningKey = Buffer.from(randomBytes(24)).toString('hex');
  const payload = JSON.stringify({ id: 'evt_1', type: 'checkout.session.completed' });
  const ts = Math.floor(Date.now() / 1000);
  const sig = createHmac('sha256', runtimeSigningKey).update(`${ts}.${payload}`).digest('hex');
  assert.equal(stripeService.verifyWebhookSignature(payload, `t=${ts},v1=${sig}`, runtimeSigningKey).valid, true);
  assert.equal(stripeService.verifyWebhookSignature(payload + 'tamper', `t=${ts},v1=${sig}`, runtimeSigningKey).valid, false);
}
