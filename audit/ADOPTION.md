# Adoption Checklist — Enterprise Release & Runtime Governance v3.0.0

## 1. Framework Directories

- [x] `audit/` — Governance policies, checklist, threat model, data map, DR plan, store metadata
- [x] `config/` — `cargo-deny.toml`, `osv-scanner.toml`, `gitleaks.toml`, `semgrep.yml`, `renovate.json`, `pricing.json`, `stripe-products.json`, `modules.json`, `feature-flags.yml`, `environments.json`
- [x] `scripts/` — All 29-gate release verification, DR/rollback drills, statistical canary, compliance & SBOM scripts
- [x] `control-plane/` — Autonomous 4-Tier Runtime Governance Control Plane (ingest, AST policy engine, executor, hash-chained ledger, 8 chaos simulations)
- [x] `observability/`, `load/`, `pentest/`, `fuzz/`, `supabase/`, `src-tauri/`, `tests/`

## 2. Placeholder Verification

- [x] Run `bash scripts/check-placeholders.sh` (`0` unreplaced placeholders)

## 3. GitHub Environment Secrets (For Live Cloud Mode)

- `production`: `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_ANON_KEY`, `SLACK_WEBHOOK`, `SENTRY_AUTH_TOKEN`, `SENTRY_ORG`, `SENTRY_PROJECT`
- `cloudflare-canary` / `cloudflare-prod`: `CF_API_TOKEN`, `CF_ACCOUNT_ID`, `CF_ZONE_ID`, `CF_LB_ID`, `CF_CANARY_POOL`, `CF_PROD_POOL`
- `play-store`: `PLAY_SERVICE_ACCOUNT`
- `app-store`: `ASC_KEY_ID`, `ASC_ISSUER`

## 4. Release & Runtime Execution

```bash
# Execute all 29 pre-deployment gates & verify all 39 evidence artifacts + 8 sign-offs:
bash scripts/release-all.sh 3.0.0

# Validate all 12 Runtime Governance Control Plane policies across 8 chaos scenarios:
bash control-plane/simulate/run-all.sh
```
