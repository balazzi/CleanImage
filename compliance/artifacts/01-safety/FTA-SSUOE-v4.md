# SSUOE v4.0 — Fault Tree Analysis (FTA)
- **Standard:** IEC 61025
- **Baseline Timestamp:** 2026-12-23T17:43:59Z

## Top Event TE-01: Undetected Compliance Ledger Tampering
- **Gate G1 (AND):**
  - E1: Breach of ML-DSA-87 Cold-Root Signing Quorum (Shamir GF(256) threshold compromised)
  - E2: Disablement of Cloudflare R2 WORM Bucket Lock (HTTP 409 ObjectLockedByBucketPolicy bypassed)
  - E3: Failure of Air-Gapped Monthly Offline Auditor Verification (scripts/verify-r2-archive-offline.sh)
- **Minimal Cut Set:** {E1, E2, E3} — Orthogonal cryptographic, immutable storage, and air-gap controls prevent single-point failure.
