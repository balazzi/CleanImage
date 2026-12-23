# SSUOE v4.0 — Verification and Validation (V&V) Traceability Report
- **Standard:** IEEE 1012
- **Baseline Timestamp:** 2026-12-23T17:43:59Z

| Requirement | Design Module | Automated Test | Evidence Artifact | Status |
|---|---|---|---|---|
| FR-001 | crates/ssuoe-core | cargo test --workspace | CI Test Log | VERIFIED |
| FR-002 | crates/ssuoe-ffi-sdk | verify-ffi-alignment-and-paths.mjs | ABI Gate Run Log | VERIFIED |
| CR-001 | crates/pqc-compliance-cli | T1-T5 Tamper Suite | auditor-receipt-YYYY-MM.json | VERIFIED |
| CR-002 | crates/ssuoe-core/src/ml_kem_1024.rs | fips_203_mlkem1024_roundtrip | Cargo Test Output | VERIFIED |
| AR-001 | edge/ssuoe-telemetry-sink + R2 WORM | Post-Upload 409 Probe | Monthly Archive Run Log | VERIFIED_IN_CI |
| NFR-001 | scripts/verify-r2-archive-offline.sh | Air-Gapped Credential-Stripped Run | Auditor JSON Receipt | VERIFIED |
