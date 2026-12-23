# SSUOE v4.0 — Software Requirements Specification (SRS)
- **Standard:** ISO/IEC/IEEE 29148
- **Baseline Timestamp:** 2026-12-23T17:43:59Z
- **FR-001:** Core cryptographic and supervisor engine (crates/ssuoe-core) shall compile as zero-dependency #![no_std] Rust with #![forbid(unsafe_code)].
- **FR-002:** Universal FFI SDK (crates/ssuoe-ffi-sdk) shall accept any valid host_app_id and subsystem_id slug without vertical domain coupling.
- **CR-001:** All compliance bundles and host attestations shall be signed with NIST FIPS 204 ML-DSA-87 (PK=2,592 B, Sig=4,627 B).
- **CR-002:** Key encapsulation shall conform to NIST FIPS 203 ML-KEM-1024 (EK=1,568 B, CT=1,568 B) with implicit constant-time rejection.
- **AR-001:** Monthly archives shall persist to WORM-locked Cloudflare R2 prefixes retained for 2,555 days and sync verified receipts to Supabase RLS.
- **NFR-001:** Offline verification shall run with zero network calls and fail closed on any tampered artifact or unpinned public key.
