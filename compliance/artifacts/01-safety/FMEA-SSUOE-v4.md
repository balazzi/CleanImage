# SSUOE v4.0 — Failure Modes and Effects Analysis (FMEA)
- **System:** SSUOE v4.0 Domain-Agnostic Universal Orchestrator Engine
- **Standard:** IEC 60812 / AIAG-VDA
- **Baseline Timestamp:** 2026-12-23T17:43:59Z
- **Status:** BASELINE_VERIFIED

| ID | Subsystem | Failure Mode | Effect | S | O | D | Initial RPN | Engineered Control | Residual RPN |
|---|---|---|---|---|---|---|---|---|---|
| FM-01 | Universal FFI SDK | Unaligned pointer cast across C-ABI | Memory fault / host crash | 9 | 4 | 5 | 180 | repr(C, align(8)) + forbid(unsafe_code) + CI gate | 18 |
| FM-02 | Cloudflare R2 WORM | Archive overwrite or deletion | Regulatory evidence loss | 10 | 3 | 4 | 120 | 2,555-day Bucket Lock + HTTP 409 CI probe | 10 |
| FM-03 | ML-DSA-87 Core | Signature or keypair corruption | Audit verification failure | 10 | 2 | 4 | 80 | FIPS 204 self-verify + 5-vector offline tamper gate | 10 |
| FM-04 | Supabase RLS | Cross-tenant read or historical edit | Disclosure / log falsification | 9 | 3 | 4 | 108 | JWT RLS policies + BEFORE UPDATE/DELETE WORM triggers | 9 |
| FM-05 | Host Edge Link | WAN partition on integrated host | Telemetry drop / broken chain | 7 | 6 | 3 | 126 | Local signed 250-frame ring buffer + monotonic prev_event_hash | 21 |
