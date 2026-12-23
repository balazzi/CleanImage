# SSUOE v4.0 — Safety Case (Goal Structuring Notation v3)
- **Standard:** GSN v3 / IEC 61508
- **Baseline Timestamp:** 2026-12-23T17:43:59Z
- **G1 (Top Goal):** SSUOE v4.0 operates acceptably safely across all integrated host applications and edge supervisor runtimes.
  - **S1 (Strategy):** Argue over quantitative fault tolerance, memory safety, and orthogonal protection layers.
    - **G1.1:** Dangerous undetected failure probability satisfies SIL 2/3 targets -> **Sn1:** FMEDA-SSUOE-v4.md (SFF 97.30%, PFDavg 4.38e-5).
    - **G1.2:** No single fault compromises compliance integrity -> **Sn2:** FTA-SSUOE-v4.md & LOPA-SSUOE-v4.md (F_M = 1.0e-9 /yr).
    - **G1.3:** C-ABI alignment and unsafe memory faults are structurally impossible -> **Sn3:** #![forbid(unsafe_code)] + AlignedFfiHeader CI gate.
