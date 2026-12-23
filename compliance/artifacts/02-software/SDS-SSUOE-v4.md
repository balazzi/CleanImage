# SSUOE v4.0 — Software Design Specification (SDS)
- **Standard:** IEEE 1016
- **Baseline Timestamp:** 2026-12-23T17:43:59Z
- **Layer 1 (crates/ssuoe-core):** Zero-dependency #![no_std] SHA-256, SHA3/SHAKE, ML-DSA-87, ML-KEM-1024, Shamir GF(256), and SupervisorRingBuffer.
- **Layer 2 (crates/ssuoe-ffi-sdk & packages/ssuoe-client-sdk):** 8-byte aligned AlignedFfiHeader, SsuoeCoreSigner with Drop zeroization, and offline-buffered SsuoeUniversalClient.
- **Layer 3 (edge/ssuoe-telemetry-sink & Supabase RLS):** Domain-agnostic Worker validating HMAC transport + ML-DSA-87 envelope shape, committing to R2 + append-only PostgreSQL tables.
- **Layer 4 (crates/pqc-compliance-cli & CI):** Standalone offline verifier, deterministic CycloneDX 1.5 SBOM, 5-vector tamper gate, WORM commit, and Sovereign Owner Console feed.
