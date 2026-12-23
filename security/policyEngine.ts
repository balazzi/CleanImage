/**
 * CleanImage Dynamic Policy Enforcement Engine
 * Evaluates niche-specific regulatory rules (HIPAA, FTC Reviews, SEC, GDPR, CCPA) and security mandates.
 */
import type { ComplianceFramework, NicheCategory, SecurityContext } from '../core/types.ts';

export interface PolicyEvaluation {
  readonly compliant: boolean;
  readonly enforcedFrameworks: readonly ComplianceFramework[];
  readonly warnings: readonly string[];
  readonly blockers: readonly string[];
}

export class DynamicPolicyEngine {
  public evaluateResponsePolicy(
    content: string,
    context: SecurityContext,
    niche: NicheCategory = context.niche ?? 'small_businesses',
  ): PolicyEvaluation {
    const warnings: string[] = [];
    const blockers: string[] = [];
    const frameworks = new Set<ComplianceFramework>(context.complianceScopes);

    // HIPAA protection for Medical Practices: never acknowledge patient status or PHI publicly
    if (niche === 'medical_practices') {
      frameworks.add('HIPAA');
      if (/\b(your\s+(diagnosis|treatment|medical\s+record|prescription|surgery|lab\s+results|appointment\s+on)|as\s+our\s+patient)\b/i.test(content)) {
        blockers.push('HIPAA_PHI_DISCLOSURE: Public medical review response must never confirm patient status or PHI.');
      }
    }

    // FTC Endorsements & Reviews Rule: never offer incentives for removing or faking reviews
    frameworks.add('FTC-REVIEWS');
    if (/\b(pay\s+you\s+to\s+delete|gift\s+card\s+for\s+a\s+5[\s-]star|fake\s+positive\s+review|astroturf)\b/i.test(content)) {
      blockers.push('FTC_DECEPTIVE_REVIEW: Offering compensation for review removal or fake endorsements violates FTC rules.');
    }

    // Financial/SEC caution for Corporations
    if (niche === 'corporations') {
      if (/\b(guaranteed\s+stock\s+returns?|insider\s+information|unannounced\s+earnings)\b/i.test(content)) {
        blockers.push('CORP_DISCLOSURE_RISK: Unverified financial claims blocked.');
      }
    }

    // GDPR/CCPA data minimization check
    if (/\b\d{3}-\d{2}-\d{4}\b/.test(content) || /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/.test(content)) {
      warnings.push('DATA_MINIMIZATION: Public response contains raw personal contact/ID data; redact before publishing.');
    }

    return {
      compliant: blockers.length === 0,
      enforcedFrameworks: Array.from(frameworks),
      warnings,
      blockers,
    };
  }
}

export const policyEngine = new DynamicPolicyEngine();
