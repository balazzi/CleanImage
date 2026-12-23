/**
 * CleanImage Real-Time Continuous Compliance Engine
 */
import { getComplianceMappings } from '../modeling/complianceMapping.ts';
import { featureFlags } from '../core/featureFlags.ts';
import { defaultConfig } from '../core/config.ts';

export interface ComplianceSnapshot {
  readonly compliant: boolean;
  readonly score: number;
  readonly pqcEnforced: boolean;
  readonly auditAgentEnforced: boolean;
  readonly zeroTrustEnforced: boolean;
  readonly frameworks: ReturnType<typeof getComplianceMappings>;
  readonly checkedAt: string;
}

export function runRealTimeComplianceCheck(): ComplianceSnapshot {
  const pqcEnforced = featureFlags.isEnabled('ENFORCE_PQC') && defaultConfig.enforcePqc;
  const auditAgentEnforced = featureFlags.isEnabled('REQUIRE_AUDIT_AGENT') && defaultConfig.requireAuditSignoff;
  const zeroTrustEnforced = featureFlags.isEnabled('ZERO_TRUST_STRICT') && defaultConfig.zeroTrustStrict;
  const score = (pqcEnforced ? 35 : 0) + (auditAgentEnforced ? 35 : 0) + (zeroTrustEnforced ? 30 : 0);

  return {
    compliant: score === 100,
    score,
    pqcEnforced,
    auditAgentEnforced,
    zeroTrustEnforced,
    frameworks: getComplianceMappings(),
    checkedAt: new Date().toISOString(),
  };
}
