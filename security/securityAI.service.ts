/**
 * CleanImage Main Security AI Facade & Independent Audit Agent
 * Enforces Zero-Trust -> Rate Limit -> Guardrails -> Threat Detection -> Policy -> Independent Cryptographic Audit Sign-off.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';
import type { AuditAgent } from '../core/interfaces.ts';
import type { AuditVerdict, ComplianceFramework, NicheCategory, SecurityContext } from '../core/types.ts';
import { zeroTrustEnforcer } from './zeroTrust.ts';
import { adaptiveRateLimiter } from './rateLimiter.ts';
import { detectRealTimeThreats } from './threatDetection.ts';
import { classifyContentSafety } from './contentSafety.ts';
import { scanAndRedactPII } from './piiRedactor.ts';
import { policyEngine } from './policyEngine.ts';
import { attestRuntimeComponent } from './attestation.ts';
import { randomBytes, randomUUID } from '../utils/secureRandom.ts';
import { sha3Hex } from '../cryptographic/hashing/sha3.ts';
import { securityMetrics } from '../utils/metrics.ts';
import { AuditFailureError } from '../core/errors.ts';

export class CleanImageAuditAgent implements AuditAgent {
  public readonly agentId = 'CleanImage-Independent-Audit-Agent-v1';
  private readonly signingSecret: Uint8Array;

  constructor(signingSecret?: Uint8Array) {
    this.signingSecret = signingSecret ?? randomBytes(32);
  }

  private signVerdict(auditId: string, approved: boolean, contentHash: string, auditedAt: number): string {
    return createHmac('sha3-256', this.signingSecret)
      .update(`${this.agentId}|${auditId}|${approved}|${contentHash}|${auditedAt}`)
      .digest('hex');
  }

  public auditContent(
    content: string,
    context: SecurityContext,
    metadata?: Record<string, unknown>,
  ): AuditVerdict {
    const auditId = `aud_${randomUUID().slice(0, 12)}`;
    const auditedAt = Date.now();
    const findings: string[] = [];
    const compliancePassed: ComplianceFramework[] = [];
    const complianceFailed: ComplianceFramework[] = [];

    const safety = classifyContentSafety(content, context);
    if (!safety.safe) {
      findings.push(`Safety violation(s): ${safety.categoriesFlagged.join(', ')}`);
      complianceFailed.push('NIST-SP-800-53');
    } else {
      compliancePassed.push('NIST-SP-800-53');
    }

    const threats = detectRealTimeThreats(content);
    if (threats.blocked) {
      findings.push(`Real-time threat detected (risk=${threats.overallRiskScore}).`);
    }

    const niche = (metadata?.niche as NicheCategory | undefined) ?? context.niche ?? 'small_businesses';
    const policy = policyEngine.evaluateResponsePolicy(content, context, niche);
    if (!policy.compliant) {
      findings.push(...policy.blockers);
      if (niche === 'medical_practices') complianceFailed.push('HIPAA');
      complianceFailed.push('FTC-REVIEWS');
    } else {
      compliancePassed.push(...policy.enforcedFrameworks);
    }

    const pii = scanAndRedactPII(content);
    if (pii.containsPII) {
      findings.push(`Raw PII found in output: ${pii.findings.map((f) => f.type).join(', ')}`);
      complianceFailed.push('GDPR', 'CCPA');
    } else {
      compliancePassed.push('GDPR', 'CCPA');
    }

    const approved = findings.length === 0;
    const score = Math.max(0, 100 - findings.length * 30 - (threats.overallRiskScore > 0 ? 20 : 0));
    const contentHash = sha3Hex(content);
    const signatureHex = this.signVerdict(auditId, approved, contentHash, auditedAt);

    securityMetrics.inc(approved ? 'audit_approved_total' : 'audit_rejected_total');

    return {
      auditId,
      approved,
      score,
      findings,
      compliancePassed: Array.from(new Set(compliancePassed)),
      complianceFailed: Array.from(new Set(complianceFailed)),
      signatureHex,
      algorithm: 'HMAC-SHA3-256-AUDIT-SEAL',
      auditedAt,
      auditorAgent: this.agentId,
    };
  }

  public auditCodeArtifact(filePath: string, sourceCode: string): AuditVerdict {
    const auditId = `codeaud_${randomUUID().slice(0, 12)}`;
    const auditedAt = Date.now();
    const findings: string[] = [];

    if (/\beval\s*\(/.test(sourceCode) || /\bnew\s+Function\s*\(/.test(sourceCode)) {
      findings.push(`${filePath}: Dangerous dynamic code execution (eval / new Function) detected.`);
    }
    if (/\.innerHTML\s*=/.test(sourceCode)) {
      findings.push(`${filePath}: Unsafe innerHTML DOM sink detected; use textContent or DOM construction.`);
    }
    if (/(sk_live_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|-----BEGIN RSA PRIVATE KEY-----)/.test(sourceCode)) {
      findings.push(`${filePath}: Hardcoded credential or private key detected.`);
    }

    const approved = findings.length === 0;
    const signatureHex = this.signVerdict(auditId, approved, sha3Hex(sourceCode), auditedAt);
    return {
      auditId,
      approved,
      score: approved ? 100 : Math.max(0, 100 - findings.length * 40),
      findings,
      compliancePassed: approved ? ['NIST-SP-800-53', 'SOC2'] : [],
      complianceFailed: approved ? [] : ['NIST-SP-800-53', 'SOC2'],
      signatureHex,
      algorithm: 'HMAC-SHA3-256-AUDIT-SEAL',
      auditedAt,
      auditorAgent: this.agentId,
    };
  }

  public verifyVerdictSignature(verdict: AuditVerdict, content: string): boolean {
    const expected = Buffer.from(
      this.signVerdict(verdict.auditId, verdict.approved, sha3Hex(content), verdict.auditedAt),
      'hex',
    );
    const actual = Buffer.from(verdict.signatureHex, 'hex');
    return expected.length === actual.length && timingSafeEqual(expected, actual);
  }
}

export class SecurityAIService {
  public readonly auditAgent = new CleanImageAuditAgent();

  public inspectIncoming(input: string, context: SecurityContext) {
    const zt = zeroTrustEnforcer.evaluate(context);
    const rl = adaptiveRateLimiter.consume(context.actorId);
    const threats = detectRealTimeThreats(input);
    const pii = scanAndRedactPII(input);
    securityMetrics.inc('security_inspections_total');
    if (threats.blocked) {
      adaptiveRateLimiter.penalize(context.actorId);
      securityMetrics.inc('security_blocks_total');
    }
    return {
      allowed: zt.permitted && rl.allowed && !threats.blocked,
      zeroTrust: zt,
      rateLimit: rl,
      threats,
      sanitizedInput: pii.redactedText,
      piiFindings: pii.findings,
    };
  }

  public enforceAuditGate(content: string, context: SecurityContext, niche?: NicheCategory): AuditVerdict {
    const verdict = this.auditAgent.auditContent(content, context, niche ? { niche } : undefined);
    if (!verdict.approved) {
      throw new AuditFailureError(
        verdict.auditId,
        `Independent Audit Agent rejected content: ${verdict.findings.join('; ')}`,
        verdict.findings,
      );
    }
    return verdict;
  }

  public attestFortress() {
    return attestRuntimeComponent('CleanImage-Security-Fortress');
  }
}

export const securityAIService = new SecurityAIService();
