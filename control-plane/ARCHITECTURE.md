# CleanImage 4-Tier Autonomous Runtime Governance Control Plane

The Runtime Governance Control Plane (`control-plane/`) provides closed-loop 5-minute production oversight for CleanImageOS `v3.0.0`. Every automated mitigation or human approval is cryptographically chained in a dual-hash (`SHA-256` + `SHA3-256`) tamper-evident ledger.

## Closed-Loop Architecture

```
Telemetry Ingest (Prometheus, Sentry, Stripe, Cloudflare, Supabase)
        │
        ▼
control-plane/state/snapshot.json
        │
        ▼
Zero-Eval AST Policy Evaluator (policies/rules.yml — 12 Policies across Tiers 1–4)
        │
        ├──► Tier 1 (Auto-Execute + Log): Cache Purge, DDoS Rate Limit, AI FinOps Pause
        ├──► Tier 2 (Auto-Execute + Alert): Canary Rollback, Region Failover, RLS Throttle, Crash Rollback
        ├──► Tier 3 (Queue for security_lead Approval): Full Rollback, Signup Kill-Switch, DB Failover
        └──► Tier 4 (Queue for executive Approval): Payments Freeze, Emergency Account Lockout
                │
                ▼
     Escalation Engine (15m Slack -> 30m PagerDuty -> 60m Executive Critical)
                │
                ▼
     Dual-Hash Audit Ledger (ledger/append.mjs & ledger/verify.mjs)
                │
                ▼
     Weekly Review & Action Effectiveness Analytics (reports/*.mjs)
```

## Operational Entrypoints

- **Ingest Unified Snapshot:** `bash control-plane/ingest/run-all.sh`
- **Evaluate Policies:** `node control-plane/policies/evaluate.mjs`
- **Execute & Queue Actions:** `node control-plane/actions/executor.mjs`
- **Approve Tier 3/4 Action:** `APPROVER_ROLE=security_lead APPROVER_ID=balazzi node control-plane/actions/approve.mjs <action-id>`
- **Verify Ledger Chain:** `node control-plane/ledger/verify.mjs`
- **Run All 8 Chaos Scenarios:** `bash control-plane/simulate/run-all.sh`
