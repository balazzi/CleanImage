# SSUOE v4.0 — Layer of Protection Analysis (LOPA)
- **Standard:** IEC 61511-3
- **Baseline Timestamp:** 2026-12-23T17:43:59Z
- **Target Scenario:** Silent falsification of compliance archive across any integrated host application
- **Initiating Event Frequency (IEF):** 0.1 /yr
- **IPL 1 (Edge HMAC-SHA256 + 300s Replay Guard):** PFD = 1.0e-02
- **IPL 2 (NIST FIPS 204 ML-DSA-87 + SHA-256 Hash Chain):** PFD = 1.0e-03
- **IPL 3 (Cloudflare R2 2,555-Day WORM Lock):** PFD = 1.0e-02
- **IPL 4 (Air-Gapped Offline Verifier + Pinned Cold-Root Key):** PFD = 1.0e-01
- **Mitigated Event Frequency:** 1.0e-09 /yr (Target <= 1.0e-05 /yr — PASS)
