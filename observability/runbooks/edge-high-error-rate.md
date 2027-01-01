# Runbook: Edge High Error Rate (`EdgeHighErrorRate`)

## Symptoms
- Alert `EdgeHighErrorRate` firing (`5xx > 1%` over 5 minutes)
- Elevated error rate in Cloudflare Workers or CleanImageOS `/metrics`

## Immediate Actions
1. Probe `/api/health` and `/api/readyz` across active regions.
2. Inspect recent Worker deployments: `wrangler deployments list --env production`.
3. Check Runtime Governance Control Plane decisions: `control-plane/state/decisions.json`.

## Remediation
- **Recent canary/deploy regression**: Run `bash scripts/canary-rollback.sh` or `wrangler rollback --env production`.
- **Primary region degradation**: Run `bash scripts/dr-drill-region-failover.sh`.
- **Hostile flood / DDoS**: Confirm CleanImageOS WAF + `tighten_rate_limit` Tier 1 policy activation.

## Escalation & Post-Incident
- Unresolved >15 minutes: Page On-Call SRE + Engineering Lead.
- File post-mortem within 24h and update `audit/threat-model.md` if a new vector was observed.
