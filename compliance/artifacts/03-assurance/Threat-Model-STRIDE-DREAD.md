# SSUOE v4.0 — Threat Model (STRIDE / DREAD)
- **Baseline Timestamp:** 2026-12-23T17:43:59Z

| Threat ID | STRIDE | Target Asset | DREAD Avg | Mitigation |
|---|---|---|---|---|
| TM-01 | Tampering | Monthly R2 Archive | 7.0 | 2,555-day WORM Bucket Lock (HTTP 409) + Offline Cold-Root Pin |
| TM-02 | Spoofing | Universal Telemetry Sink | 7.0 | 300s HMAC replay window + ML-DSA-87 4,627 B signature |
| TM-03 | Elevation | Supabase PostgreSQL | 6.8 | Strict JWT-bound RLS policies + service-role write isolation |
| TM-04 | Repudiation | Cold-Root Key Ceremony | 6.2 | Shamir GF(256) 3-of-5 quorum + offline auditor receipts |
| TM-05 | Info Disclosure | Edge-to-Cloud Transport | 6.4 | NIST FIPS 203 ML-KEM-1024 + TLS 1.3 hybrid encryption |
| TM-06 | Elevation | Public Host Frontend | 6.6 | Deterministic Build Firewall scanning dist-public/ in CI |
