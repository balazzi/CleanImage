/**
 * CleanImage Zero-Trust Architecture Enforcement (NIST SP 800-207)
 * Never trusts implicit network location; verifies identity, session PQC posture, freshness, and least-privilege scope.
 */
import type { SecurityContext } from '../core/types.ts';
import { CleanImageError } from '../core/errors.ts';

export interface ZeroTrustDecision {
  readonly permitted: boolean;
  readonly trustScore: number; // 0..100
  readonly reasons: readonly string[];
  readonly requiredStepUp?: 're_authenticate' | 'pqc_rekey' | 'device_attestation';
}

export class ZeroTrustEnforcer {
  private readonly maxClockSkewMs = 300_000; // 5 minutes

  public evaluate(ctx: SecurityContext, requiredRole: SecurityContext['role'] = 'user'): ZeroTrustDecision {
    const reasons: string[] = [];
    let score = 100;

    if (!ctx.requestId || !ctx.actorId || !ctx.tenantId) {
      reasons.push('Missing mandatory identity claims (requestId, actorId, or tenantId).');
      score -= 60;
    }

    const skew = Math.abs(Date.now() - ctx.timestamp);
    if (skew > this.maxClockSkewMs) {
      reasons.push(`Request timestamp outside zero-trust freshness window (${skew}ms skew).`);
      score -= 35;
    }

    const roleRank: Record<SecurityContext['role'], number> = {
      guest: 0,
      user: 1,
      operator: 2,
      auditor: 3,
      system: 4,
    };
    if (roleRank[ctx.role] < roleRank[requiredRole]) {
      reasons.push(`Insufficient privilege: role=${ctx.role} < required=${requiredRole}.`);
      score -= 50;
    }

    if (!ctx.zeroTrustVerified) {
      reasons.push('Context has not passed device/session verification.');
      score -= 30;
    }

    if (!ctx.pqcSessionId) {
      reasons.push('No active PQC session binding present.');
      score -= 15;
    }

    const trustScore = Math.max(0, score);
    const permitted = trustScore >= 60 && reasons.filter((r) => r.includes('Insufficient') || r.includes('Missing')).length === 0;
    return {
      permitted,
      trustScore,
      reasons,
      requiredStepUp: !ctx.pqcSessionId ? 'pqc_rekey' : !ctx.zeroTrustVerified ? 'device_attestation' : undefined,
    };
  }

  public assertPermitted(ctx: SecurityContext, requiredRole: SecurityContext['role'] = 'user'): ZeroTrustDecision {
    const decision = this.evaluate(ctx, requiredRole);
    if (!decision.permitted) {
      throw new CleanImageError(
        'ZERO_TRUST_DENIED',
        `Zero-Trust policy denied request ${ctx.requestId}: ${decision.reasons.join('; ')}`,
        'high',
      );
    }
    return decision;
  }
}

export const zeroTrustEnforcer = new ZeroTrustEnforcer();
