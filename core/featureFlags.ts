/**
 * CleanImage Runtime Security Feature Flags
 * Fail-closed defaults: all critical safety and PQC flags default to true.
 */

export interface SecurityFeatureFlags {
  BLOCK_OFFENSIVE: boolean;
  BLOCK_VIOLENCE: boolean;
  BLOCK_HATE: boolean;
  BLOCK_SELF_HARM: boolean;
  BLOCK_ILLEGAL: boolean;
  BLOCK_DEFAMATION: boolean;
  BLOCK_PROMPT_INJECTION: boolean;
  BLOCK_JAILBREAK: boolean;
  REDACT_PII: boolean;
  ENFORCE_PQC: boolean;
  REQUIRE_HYBRID_TLS: boolean;
  REQUIRE_AUDIT_AGENT: boolean;
  ZERO_TRUST_STRICT: boolean;
  AUTO_REMEDIATION: boolean;
  ENABLE_SWARM_20: boolean;
  ENABLE_QUANTUM_THREAT_MONITOR: boolean;
}

export type FeatureFlagName = keyof SecurityFeatureFlags;

const DEFAULT_FLAGS: Readonly<SecurityFeatureFlags> = Object.freeze({
  BLOCK_OFFENSIVE: true,
  BLOCK_VIOLENCE: true,
  BLOCK_HATE: true,
  BLOCK_SELF_HARM: true,
  BLOCK_ILLEGAL: true,
  BLOCK_DEFAMATION: true,
  BLOCK_PROMPT_INJECTION: true,
  BLOCK_JAILBREAK: true,
  REDACT_PII: true,
  ENFORCE_PQC: true,
  REQUIRE_HYBRID_TLS: true,
  REQUIRE_AUDIT_AGENT: true,
  ZERO_TRUST_STRICT: true,
  AUTO_REMEDIATION: true,
  ENABLE_SWARM_20: true,
  ENABLE_QUANTUM_THREAT_MONITOR: true,
});

// Flags that cannot be weakened when ZERO_TRUST_STRICT is enabled
const IMMUTABLE_IN_STRICT_MODE: ReadonlySet<FeatureFlagName> = new Set([
  'BLOCK_VIOLENCE',
  'BLOCK_HATE',
  'BLOCK_SELF_HARM',
  'BLOCK_ILLEGAL',
  'BLOCK_PROMPT_INJECTION',
  'BLOCK_JAILBREAK',
  'ENFORCE_PQC',
  'REQUIRE_AUDIT_AGENT',
]);

export interface FlagChangeRecord {
  readonly flag: FeatureFlagName;
  readonly previous: boolean;
  readonly next: boolean;
  readonly actor: string;
  readonly changedAt: number;
}

export class FeatureFlagController {
  private flags: SecurityFeatureFlags;
  private readonly history: FlagChangeRecord[] = [];

  constructor(overrides?: Partial<SecurityFeatureFlags>) {
    this.flags = { ...DEFAULT_FLAGS, ...(overrides ?? {}) };
  }

  public isEnabled(flag: FeatureFlagName): boolean {
    return this.flags[flag];
  }

  public getAll(): Readonly<SecurityFeatureFlags> {
    return Object.freeze({ ...this.flags });
  }

  public setFlag(flag: FeatureFlagName, value: boolean, actor = 'system'): boolean {
    if (this.flags.ZERO_TRUST_STRICT && !value && IMMUTABLE_IN_STRICT_MODE.has(flag)) {
      return false;
    }
    const previous = this.flags[flag];
    if (previous === value) return true;
    this.flags[flag] = value;
    if (this.history.length >= 500) {
      this.history.shift();
    }
    this.history.push({ flag, previous, next: value, actor, changedAt: Date.now() });
    return true;
  }

  public getHistory(): readonly FlagChangeRecord[] {
    return [...this.history];
  }

  public resetDefaults(): void {
    this.flags = { ...DEFAULT_FLAGS };
  }
}

export const featureFlags = new FeatureFlagController();
export const FEATURE_FLAGS = DEFAULT_FLAGS;
