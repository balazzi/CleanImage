# CleanImage Threat Model

## Protected Assets
1. Client brand reputation records, review feeds, and legal evidence chains across 10 niches.
2. Public AI-drafted executive responses (protected against prompt injection, HIPAA PHI leakage, and FTC violations).
3. Cryptographic session keys, PQC keypairs, Stripe webhook secrets, and tenant Vault secrets.

## Primary Threat Vectors & Mitigations
| Threat | Mitigation Module | Verification |
| :--- | :--- | :--- |
| Indirect prompt injection inside hostile reviews | `core/guardrails.ts`, `security/promptInjectionGuard.ts`, Swarm `AG-06` | `tests/red-team/prompt-injection.test.ts` |
| Adversarial jailbreaks & homoglyph spoofing | `security/jailbreakDetector.ts`, `security/adversarialDetector.ts` | `tests/red-team/jailbreak.test.ts`, `adversarial-ml.test.ts` |
| Harvest-Now-Decrypt-Later (CRQC Shor attack) | `pqc/hybrid/x25519_mlkem.ts`, `pqc/kem/mlkem.ts`, `pqc/tls/tls13_pqc.ts` | `tests/unit/pqc/pqc.test.ts` |
| Ciphertext/signature fault injection | Fujisaki-Okamoto implicit rejection & ML-DSA verification | `tests/penetration/fault-injection.test.ts` |
| HIPAA PHI leakage or FTC fake-review schemes | `security/policyEngine.ts`, Independent Audit Agent (`security/securityAI.service.ts`) | `tests/audit/audit.agent.test.ts` |
| DOM XSS / Clickjacking / CSWSH | Strict CSP nonces, zero `innerHTML`, `X-Frame-Options: DENY`, Fetch Metadata, WS Origin checks | `tests/audit/compliance.verification.test.ts` |
| Stateful signature key reuse | Monotonic leaf-index counters in `pqc/signatures/xmss.ts` & `lms.ts` | `tests/unit/pqc/pqc.test.ts` |
