/**
 * CleanImage Typed Security Error Hierarchy
 * Never embeds secrets or raw sensitive payloads in error messages.
 */
import type { GuardrailViolation, ThreatSeverity } from './types.ts';

export class CleanImageError extends Error {
  public readonly code: string;
  public readonly severity: ThreatSeverity;
  public readonly timestamp: number;
  public readonly details?: Record<string, unknown>;

  constructor(
    code: string,
    message: string,
    severity: ThreatSeverity = 'medium',
    details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = 'CleanImageError';
    this.code = code;
    this.severity = severity;
    this.timestamp = Date.now();
    this.details = details;
  }
}

export class ProviderError extends CleanImageError {
  public readonly providerName: string;
  public readonly statusCode?: number;

  constructor(providerName: string, message: string, statusCode?: number, details?: Record<string, unknown>) {
    super('PROVIDER_ERROR', `[${providerName}] ${message}`, 'high', details);
    this.name = 'ProviderError';
    this.providerName = providerName;
    this.statusCode = statusCode;
  }
}

export class GuardViolationError extends CleanImageError {
  public readonly violations: readonly GuardrailViolation[];
  public readonly riskScore: number;

  constructor(message: string, violations: readonly GuardrailViolation[], riskScore: number) {
    super('GUARD_VIOLATION', message, riskScore >= 80 ? 'critical' : 'high', {
      violationCount: violations.length,
      categories: violations.map((v) => v.category),
      riskScore,
    });
    this.name = 'GuardViolationError';
    this.violations = violations;
    this.riskScore = riskScore;
  }
}

export class AuditFailureError extends CleanImageError {
  public readonly auditId: string;
  public readonly findings: readonly string[];

  constructor(auditId: string, message: string, findings: readonly string[]) {
    super('AUDIT_FAILURE', message, 'critical', { auditId, findings });
    this.name = 'AuditFailureError';
    this.auditId = auditId;
    this.findings = findings;
  }
}

export class PQCFailureError extends CleanImageError {
  public readonly algorithm: string;
  public readonly operation: string;

  constructor(algorithm: string, operation: string, message: string) {
    super('PQC_FAILURE', `[PQC:${algorithm}:${operation}] ${message}`, 'critical', {
      algorithm,
      operation,
    });
    this.name = 'PQCFailureError';
    this.algorithm = algorithm;
    this.operation = operation;
  }
}

export class QuantumThreatError extends CleanImageError {
  public readonly attackVector: string;

  constructor(attackVector: string, message: string, details?: Record<string, unknown>) {
    super('QUANTUM_THREAT', `[QuantumThreat:${attackVector}] ${message}`, 'critical', details);
    this.name = 'QuantumThreatError';
    this.attackVector = attackVector;
  }
}
