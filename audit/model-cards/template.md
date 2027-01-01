# Model Card: CleanImage Reputation & Safety Routing Ensemble

- **Version**: 3.0.0
- **Provider**: CleanImage Multi-Provider Zero-Trust Router (17 PQC-Attested Adapters + Local Guardrail Classifier)
- **Type**: Reputation Sentiment Classifier + Guardrail-Audited Response Generator
- **Purpose**: Draft polite, policy-compliant review responses and detect coordinated defamation bursts
- **Owner**: CleanImage AI & Security Lead (`@balazzi`)

## Intended Use
- **Primary Use Cases**: Brand review response drafting, HIPAA/FTC/GDPR compliance screening, defamation burst triage
- **Out-of-Scope Uses**: Autonomous medical diagnosis, legal advice without human review, deceptive or fabricated review generation

## Safety & Privacy Controls
- **Input Filtering**: Prompt-injection, jailbreak, offensive content, and token-cap filters (`core/guardrails.ts`, `src/ai/guardrails.ts`)
- **Output Filtering**: Mandatory independent `AuditAgent` ML-DSA/HMAC signed sign-off + PII/PHI redaction (`redactPII`, `SecretLeakGuard`)
- **Retention & Logging**: Zero raw PII stored in telemetry; hash-chained SIEM audit trail
