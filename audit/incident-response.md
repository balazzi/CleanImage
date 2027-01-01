# Incident Response Playbook — CleanImageOS

## Severity Matrix

| Level | Definition | Initial Response SLA | Escalation Path |
|---|---|---|---|
| **SEV-1** | Confirmed data breach, PQC key compromise, payment failure, or global outage | 15 minutes | Executive + Security Lead + DPO |
| **SEV-2** | Partial regional outage, authentication/MFA failure, or RLS denial spike | 30 minutes | Engineering Lead + On-Call SRE |
| **SEV-3** | Degraded p95 latency or single-agent swarm degradation | 2 hours | On-Call SRE |
| **SEV-4** | Non-critical UI defect or minor cosmetic issue | Next business day | Engineering Backlog |

## Incident Roles

- **Incident Commander (IC)**: Owns timeline, tier approvals (`control-plane/actions/approve.mjs`), and state transitions.
- **Communications Lead**: Manages customer status updates and regulatory breach notifications (72h GDPR window).
- **Scribe**: Preserves hash-chained ledger snapshots (`control-plane/state/audit-ledger.jsonl`) and forensic exhibits.
- **Subject-Matter Experts (SMEs)**: Rust PQC/EvoCrypt Core Lead, Supabase/RLS DBA, Edge/Cloudflare Engineer.

## Response Lifecycle

`Detect` → `Triage` → `Contain (Tier 1–4 Control Plane)` → `Eradicate` → `Recover` → `Blameless Post-Mortem (within 72h)`

## Post-Mortem Template

- **Incident ID & Date**:
- **Severity & Duration**:
- **Customer & Revenue Impact**:
- **Root Cause (5 Whys)**:
- **Detection Signal & Mean-Time-to-Detect (MTTD)**:
- **Timeline (UTC)**:
- **What Went Well / What Went Wrong**:
- **Preventive Work Orders (`audit/work-orders/WO-###.md`) & Regression Tests**:
- **Signed Forensic Evidence Digest (SHA-256 / ML-DSA-87)**:
