# CleanImage + SSUOE v4.0 — Post-Quantum Cryptography (PQC) Migration Roadmap

## 1. Standards Alignment
- **NIST FIPS 203 (ML-KEM):** Implemented in both pure-TS (`pqc/kem/mlkem.ts`: ML-KEM-512/768/1024) and zero-dependency `#![no_std]` Rust (`crates/ssuoe-core/src/ml_kem_1024.rs`: Category 5, 1,568B EK/CT, Fujisaki-Okamoto constant-time implicit rejection).
- **NIST FIPS 204 (ML-DSA):** Implemented in pure-TS (`pqc/signatures/mldsa.ts`: ML-DSA-44/65/87) and `#![no_std]` Rust (`crates/ssuoe-core/src/ml_dsa_87.rs`: Category 5, 2,592B PK, 4,627B signature).
- **NIST FIPS 205 (SLH-DSA / SPHINCS+):** Stateless hash-based fallback (`pqc/signatures/slhdsa.ts`) providing algorithm diversity if lattice assumptions ever weaken.
- **Stateful Hash-Based Signatures:** RFC 8391 **XMSS** (`pqc/signatures/xmss.ts`) and RFC 8554 **LMS** (`pqc/signatures/lms.ts`) with monotonic leaf-index state tracking.
- **Conservative & Code-Based KEMs:** **FrodoKEM**, **HQC**, and **Classic McEliece** (`pqc/kem/`) plus **X25519-ML-KEM-768** & **RSA3072-ML-KEM-768** hybrids (`pqc/hybrid/`).
- **Regulatory Mapping:** Verified 100/100 compliant across NIST FIPS 203/204/205, BSI TR-02102, ANSSI PQC, HIPAA, and FTC review compliance (`npm run compliance`).

## 2. Migration Phases & Operational Procedures
1. **Phase 1 — Cryptographic Inventory & Risk Horizon (Complete):** Automated scanning via `modeling/cryptoInventoryScanner.ts` and `npm run pqc:migrate` applying Mosca's Theorem ($X + Y > Z$).
2. **Phase 2 — Hybrid PQC Deployment (Active Default):** All internal transport channels and provider handshakes default to **X25519-ML-KEM-768** + **ML-DSA-65/87** with zero classical regression.
3. **Phase 3 — Native `#![no_std]` Rust Core & Mobile FFI (Active):** `crates/ssuoe-core`, `crates/ssuoe-ffi-sdk` (`libssuoe_ffi_sdk.so`/`.a`, Android JNI & iOS XCFramework), and `crates/pqc-compliance-cli` provide hardware-independent, constant-time Category 5 PQC across server, desktop, Android, and iOS.
4. **Phase 4 — Annual Cold-Root Dual-Pin Key Rotation (Automated):**
   - Execute `scripts/ceremony-cold-root-mldsa87.sh` offline with 3-of-5 Shamir GF(256) quorum splitting.
   - Rotate annually via `scripts/ceremony-rotate-cold-root-mldsa87.sh` with explicit overlap grace windows (`keys/cold-root-epoch-registry.example.json`).
   - Verify historical and active compliance archives offline with `scripts/verify-r2-archive-dual-pin.sh --run-tamper-tests`.
5. **Phase 5 — Runtime Crypto-Agility (`orchestration/cryptoAgility.ts`):** Instant zero-downtime switching between ML-KEM-768, ML-KEM-1024, FrodoKEM, HQC, ML-DSA-65, ML-DSA-87, Falcon, and SLH-DSA upon emerging cryptanalytic advisories.
