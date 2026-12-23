import assert from 'node:assert/strict';
import { providerFactory } from '../../providers/factory.ts';
import { aiService } from '../../services/ai.service.ts';

export async function runProviderFactoryIntegrationTest(): Promise<void> {
  const best = providerFactory.getBestAvailable(true);
  const attest = await best.attest();
  assert.equal(attest.verified, true);
  assert.ok(attest.digest.length === 64);

  const completion = await aiService.generateSecureCompletion({
    requestId: 'int-pf-1',
    prompt: 'Summarize a professional public relations restoration plan for a small home services business.',
    securityContext: {
      requestId: 'int-pf-1', actorId: 'op-int', tenantId: 'cleanimage', role: 'operator',
      niche: 'home_services', timestamp: Date.now(), pqcSessionId: 'pqc-int',
      zeroTrustVerified: true, complianceScopes: ['NIST-FIPS-203', 'FTC-REVIEWS'],
    },
  });

  assert.equal(completion.pqcProtected, true);
  assert.equal(completion.auditVerdict?.approved, true);
}
