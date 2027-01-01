## Summary

## Risk Assessment
- [ ] Touches auth / RBAC / Supabase RLS
- [ ] Touches payments / Stripe webhooks
- [ ] Touches PQC / EvoCrypt / signing / release pipeline
- [ ] Touches marketing claims or store metadata
- [ ] Touches AI routing / guardrails / Runtime Governance Control Plane

## Pre-Merge Verification Checklist
- [ ] Unit, Integration, Audit, Penetration & Red-Team tests added or updated (`npm test`)
- [ ] SBOM & zero-dependency invariant verified (`package.json` `dependencies: {}`)
- [ ] Threat model updated if trust boundary changed (`audit/threat-model.md`)
- [ ] Rollback plan documented and reversible migration verified
- [ ] Zero secrets committed (`bash scripts/audit-hook.sh` + `gitleaks`)
- [ ] Marketing claims verified against shipped behavior (`audit/marketing-claims.yml`)

## Evidence
