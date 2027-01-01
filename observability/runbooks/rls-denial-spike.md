# Runbook: RLS Denial Spike (`RLSDenialSpike`)

## Symptoms
- Alert `RLSDenialSpike` firing (`supabase_rls_denials_total` rate > 10/s for 5 minutes)

## Probable Causes
1. Enumeration or horizontal privilege-escalation attack (IDOR attempt).
2. Client query missing tenant/user session token (`auth.uid()`).
3. Schema migration policy mismatch.

## Immediate Actions
1. Inspect Postgres permission denials and correlate source IPs with CleanImageOS WAF telemetry.
2. If attack: Tier 2 `throttle-on-rls-attack` throttles edge traffic and WAF blocks offending IPs.
3. If migration defect: Roll back latest migration via `node scripts/migrate.mjs down 1`.

## Verification
- Execute `node --experimental-strip-types tests/rls/rls.test.ts` and confirm 100% pass rate.
