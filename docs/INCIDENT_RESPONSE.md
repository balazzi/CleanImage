# CleanImage + SSUOE v4.0 — Security Incident Response Playbook

## 1. Severity Classification & Immediate Escalation
- **SEV-1 (Critical):** Suspected credential/key exposure, compromised cold-root ML-DSA-87 key, active prompt-injection guardrail bypass, or undetected compliance bundle tampering.
- **SEV-2 (High):** Coordinated defamation/botnet attack targeting VIP/medical client, sustained API rate-limit saturation, or repeated Stripe webhook signature/replay failures.
- **SEV-3 (Medium):** Single hostile review containing prompt injection or PII (auto-blocked/redacted by Guardrails & `SecretLeakGuard`).

## 2. Playbook A — Suspected Secret or GitHub Token Exposure
1. **Contain Immediately:** Revoke and rotate the affected credential at the upstream provider (GitHub, Stripe, Supabase, OpenAI/Anthropic/Gemini).
2. **Audit Repository & Staged Diffs:** Run `npm run audit` (`SecretLeakGuard` 35+ detectors across full repo) and verify `.githooks/pre-commit` is active (`npm run hooks:install`).
3. **Scrub Runtime Memory & Logs:** Verify `server.ts` `scrubDeepObject()` egress guard and `redactAllLeaks()` redacted any trace from HTTP responses and SIEM entries.
4. **History Remediation (if committed):** Rewrite affected commits with `git filter-repo` or squash/force-push after stakeholder sign-off, and notify secret-scanning dashboards.

## 3. Playbook B — Suspected Cold-Root ML-DSA-87 Key Compromise
1. **Initiate Emergency Epoch Rotation (Air-Gapped):** Run `scripts/ceremony-rotate-cold-root-mldsa87.sh` with `--overlap-months 0` to immediately supersede the compromised epoch and split the new 32-byte root seed into 3-of-5 Shamir GF(256) custodian shares.
2. **Update Pinned Registry & CI Secrets:** Publish the updated `cold-root-epoch-registry.json` and 2,592-byte public key; update GitHub Actions signing secret.
3. **Re-Verify Historical Archives:** Run `scripts/verify-r2-archive-dual-pin.sh --run-tamper-tests` against all archived compliance tarballs and retain JSON auditor receipts.

## 4. Playbook C — Coordinated Reputation Attack / Defamation Swarm
1. **Preserve Cryptographic Evidence:** Run `POST /api/swarm/run` (20-Agent Swarm) so `AG-09` seals SHA3-256 + BLAKE3 evidence digests and emits an ML-DSA-87 attested telemetry envelope via `ssuoeBridgeService`.
2. **Quantify Financial Exposure:** Run `POST /api/modeling/assess` to compute deterministic Rust Monte Carlo 99% VaR / CVaR brand-damage exposure.
3. **Deploy Compliant Response:** Publish only responses signed off by the Independent Audit Agent (`AG-16`) verifying zero HIPAA PHI disclosure and strict FTC truthfulness.
4. **Post-Incident Verification:** Run `npm run preflight` (all 7 stages + 22 TDD/security suites + dual-pin tamper checks) before closing the incident.
