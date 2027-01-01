# Disaster Recovery Plan — CleanImageOS v3.0.0

## RTO / RPO Targets

| Subsystem | RTO Target | RPO Target | Mechanism |
|---|---|---|---|
| Cloudflare Edge Telemetry Sink | 5 minutes | 0 (R2 WORM + Offline Spool) | Multi-region Worker rollback & client ring-buffer replay |
| Supabase PostgreSQL + RLS | 30 minutes | 5 minutes | Point-in-time recovery (PITR) + read-replica promotion (`scripts/db-failover.sh`) |
| R2 Compliance WORM Archive | 15 minutes | 0 | Dual-pinned SHA-256 + ML-DSA-87 receipts |
| Stripe Billing & Webhooks | 5 minutes | 0 | Automatic Stripe retry window + nightly `scripts/stripe-reconcile.ts` |
| CleanImageOS Core Server | 5 minutes | 0 | Zero-dependency container / Bedrock kernel state checkpoint rollback |

## Recovery Scenarios

1. **Primary Region Degradation**: Automated or manual failover via `scripts/dr-drill-region-failover.sh` (<300s target).
2. **Database Schema Regression**: Reversible `.down.sql` rollback verified via `scripts/rollback-drill.sh` or PITR restore verified via `scripts/dr-drill-db-restore.sh`.
3. **Canary Error / Latency Spike**: Two-proportion Z-test + Mann-Whitney U gate auto-triggers `scripts/canary-rollback.sh`.
4. **Confirmed Credential Compromise**: Tier 4 `scripts/lockout-all.mjs` revokes active sessions and enables maintenance mode.

## Drill Cadence

- **Monthly**: Region failover drill & migration rollback drill
- **Quarterly**: Point-in-time DB restore drill & vendor DPA review
- **Semi-Annual**: Full executive DR + incident response tabletop exercise
