# Threat Model — CleanImageOS v3.0.0

- **Version**: 3.0.0
- **Last Reviewed**: 2026-12-31
- **Owner**: Security Lead (`@balazzi`)
- **Methodology**: STRIDE + LINDDUN + Attack Trees + Quantum Core-SVP Modeling
- **Review Cadence**: Every major feature and at most 30 days prior to any release

## 1. System Overview & Trust Boundaries

| ID | From | To | Enforced Controls |
|---|---|---|---|
| **TB-1** | Browser / Mobile PWA | CleanImageOS Gateway / Edge | TLS 1.3 Hybrid PQC, Per-Request CSP Nonce, COOP/COEP, Fetch Metadata + Origin/Referer CSRF, Adaptive Rate Limiter, OS WAF |
| **TB-2** | Edge Telemetry Sink | Supabase PostgreSQL + R2 WORM | HMAC-SHA256 300s Replay Window, Strict Slug/Hex Validation, ML-DSA-87 Signature Envelope, Row-Level Security (RLS) |
| **TB-3** | CleanImage Billing | Stripe REST API | Deterministic Lookup Keys, TLS 1.3, Zero Raw Card Storage (SAQ-A Checkout) |
| **TB-4** | Stripe Webhooks | Edge / OS Webhook Verifier | Constant-Time HMAC-SHA256 `Stripe-Signature` Verification, 300s Anti-Replay Window, Event ID Idempotency |
| **TB-5** | GitHub Actions CI | Multi-OS Releases & Stores | SLSA v1.0 Provenance, ML-DSA-87 Manifest Seal, Gitleaks + SecretLeakGuard, Environment Approval Gates |
| **TB-6** | Tauri v2 WebView | Rust Native Core | Scoped `src-tauri/capabilities/default.json` Allowlist (No Shell/FS Wildcards), Hardened Runtime |
| **TB-7** | Capacitor Bridge | Android JNI / iOS XCFramework | HTTPS App-Bound Domains, `allowMixedContent: false`, `webContentsDebuggingEnabled: false`, `#![no_std]` `#![forbid(unsafe_code)]` Core |
| **TB-8** | Runtime Telemetry | Governance Control Plane | Zero-Eval AST Policy Engine, Cooldowns, Tier 3/4 Human/Executive RBAC Approval, SHA-256 + SHA3-256 Hash-Chained Ledger |

## 2. STRIDE Analysis Summary

- **Spoofing**: Mitigated via WebAuthn ES256/FIDO2 passkeys, RFC 6238 TOTP, signed capability proofs, and ML-DSA-87 node attestations.
- **Tampering**: Mitigated via append-only Postgres triggers (`BEFORE UPDATE OR DELETE`), R2 WORM storage, and dual-hash integrity monitors.
- **Repudiation**: Mitigated via hash-chained SIEM & Control-Plane JSONL ledgers and ML-DSA forensic exhibits.
- **Information Disclosure**: Mitigated via AES-256-GCM memory vault zeroization, `SecretLeakGuard` egress scrubbing, and Supabase RLS.
- **Denial of Service**: Mitigated via 64 KB body caps, Slowloris socket timeouts, bounded FIFO/LRU caches, and weighted token-bucket rate limiting.
- **Elevation of Privilege**: Mitigated via immutable `ZERO_TRUST_STRICT` feature flags, RBAC clearance matrix, and RLS self-escalation blocks.

## 3. LINDDUN Privacy Controls

- **Linkability & Identifiability**: Sentry and telemetry scrub `Authorization`/`Cookie` headers and hash email identifiers; PII/HIPAA PHI is redacted prior to AI model calls.
- **Data Subject Rights**: Automated GDPR/CCPA export (`/api/account/export`, `dsr-export`) and 30-day grace + hard deletion (`dsr-delete`, `scripts/gdpr-hard-delete.ts`).

## 4. Risk Register (Likelihood 1–5 × Impact 1–5; ≥15 Requires Executive Sign-Off)

| Risk ID | Threat Scenario | L | I | Score | Residual Status |
|---|---|---|---|---|---|
| **R-01** | Harvest-Now-Decrypt-Later quantum attack on brand archives | 3 | 4 | 12 | Mitigated (`X25519-ML-KEM-768` + `ML-KEM-1024`) |
| **R-02** | Cross-tenant data read via missing Supabase RLS policy | 2 | 5 | 10 | Mitigated (RLS test gate + deploy-supabase RLS check) |
| **R-03** | Prompt injection causing defamatory or HIPAA-violating auto-reply | 3 | 4 | 12 | Mitigated (Guardrail Engine + Independent Signed Audit Agent) |
| **R-04** | Secret or API token committed to repository | 2 | 5 | 10 | Mitigated (Pre-commit `SecretLeakGuard` + `gitleaks` + CI gate) |
| **R-05** | Runaway automated remediation thrashing production | 2 | 4 | 8 | Mitigated (Per-policy cooldowns + Tier 3/4 human/exec approval) |
