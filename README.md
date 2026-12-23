# CleanImage (`CleanImageOS`) + SSUOE v4.0

**Zero-Dependency AI-Quantum Reputation Management, Post-Quantum Cryptographic Fortress, Native Rust `#![no_std]` SSUOE v4.0 Engine, 5-Layer Anti-Leak Guardrails, 20-Agent Autonomous Swarm & Holographic Smartphone OS Interface.**

## Highlights
- **True Zero External Runtime Dependencies**: Root `package.json` has `"dependencies": {}` and `"devDependencies": {}` — executes natively in Node.js 22+ (`--experimental-strip-types`), while `crates/ssuoe-core` (`#![no_std]`, `#![forbid(unsafe_code)]`) and `crates/pqc-compliance-cli` compile with zero third-party Rust crates.
- **SSUOE v4.0 Native Rust `#![no_std]` Engine (`crates/`, `packages/`, `edge/`, `apps/`, `templates/`, `compliance/`)**:
  - **FIPS 204 ML-DSA-87** (2,592-byte public keys, 4,627-byte signatures) & **FIPS 203 ML-KEM-1024** (1,568-byte EK/CT with implicit rejection) in pure zero-dependency `#![no_std]` Rust (`crates/ssuoe-core`).
  - **Constant-Time Shamir GF(2^8) Quorum Sharing**, SHA-256/HMAC-SHA-256, SHA3/SHAKE (FIPS 202), and hash-chained offline ring-buffer telemetry.
  - **Mobile Native C-ABI & Android JNI FFI (`crates/ssuoe-ffi-sdk`, `--features mobile-ffi`)**: Compiled `libssuoe_ffi_sdk.so` / `.a` with 8-byte aligned C-ABI (`include/ssuoe_ffi_sdk.h`, `module.modulemap`), verified Oracle/Android JNI vtable slots, and C11 smoke harness (`crates/ssuoe-ffi-sdk/examples/c_abi_smoke.c`).
  - **Offline Compliance & PQC CLI (`crates/pqc-compliance-cli`)**: `keygen`, `reconstruct`, `export`, `verify`, `kem-exchange` (ML-KEM-1024 + FO rejection), `ring-buffer-prove`, `var-simulate` (Monte Carlo 99% VaR/CVaR), and `attest-envelope`, bridged live into CleanImage via `services/ssuoeBridge.service.ts` (`/api/ssuoe/{status,attest,kem,var,ring-buffer,c-abi,compliance,telemetry}`) and the Quantum Fortress UI.
  - **20 Assurance Artifacts (`compliance/artifacts/ARTIFACT_INDEX.json`)**, CycloneDX 1.5 SBOM, zero-dep `@ssuoe/client-sdk` compiler (`scripts/build-ssuoe-artifacts.mjs`), firewall-isolated `dist-public/` & `dist-owner/` with COOP/COEP `_headers`, Epoch 1 → Epoch 2 dual-pin cold-root rotation ceremonies, 5-vector tamper rejection, and offline ring-buffer sync integration testing.
- **5-Layer Secret, PII, GitHub & Application Leak Guardrails**:
  - **Layer 1 (`security/secretLeakGuard.ts`)**: 35+ detectors covering cloud/AI/payment/VCS/GitHub tokens, PEM private keys, DB URIs, SSN/CC/HIPAA MRN/PII, and high-entropy secret tokens.
  - **Layer 2 (`services/reputation.service.ts`, `core/guardrails.ts`)**: Inbound PII & secret redaction before mention storage or AI provider invocation.
  - **Layer 3 (`server.ts`)**: Recursive HTTP egress response scrubbing (`scrubDeepObject`), scrubbed error handler, and dotfile / secret-extension HTTP 403 shield (`.env`, `.git`, `.pem`, `.key`).
  - **Layer 4 (`.githooks/pre-commit`, `scripts/audit-hook.sh`, `scripts/install-hooks.sh`)**: Staged-file & full-repository pre-commit blocker preventing secrets, keys, or `.env` files from ever entering Git history.
  - **Layer 5 (`.gitguardian.yaml`, `.gitattributes`, `.github/workflows/security-guardrails.yml`, `.github/workflows/ssuoe-abi-and-alignment-gate.yml`)**: Deterministic LF checkout, CI/CD enforcement, and secret-scanning alignment.
- **NIST Post-Quantum Cryptography (`pqc/`)**: Pure-TS Module-LWE **ML-KEM-512/768/1024** (FIPS 203), **FrodoKEM**, **HQC**, **Classic McEliece**, **ML-DSA-44/65/87** (FIPS 204), **Falcon**, stateless hash-based **SLH-DSA / SPHINCS+** (FIPS 205), stateful **XMSS** (RFC 8391) & **LMS** (RFC 8554), and **X25519-ML-KEM-768** / **RSA3072-ML-KEM-768** hybrids.
- **Advanced Cryptography & Quantum Engine (`cryptographic/`, `quantum/`, `modeling/`)**: AES-256-GCM, ChaCha20-Poly1305, HKDF, SHA-3/SHAKE, BLAKE3, GF(256) Shamir, CKKS/TFHE Homomorphic Encryption, Fiat-Shamir ZK proofs, exact $2^n$ statevector quantum simulator, VQC QML, QAOA optimizer, Chen-Nguyen BKZ Core-SVP lattice modeling, Grover MAXDEPTH analysis, native Rust Monte Carlo VaR/CVaR risk scoring, and QRNG.
- **20-Agent Autonomous Reputation & Defense Swarm (`orchestration/swarm20.ts`, `services/reputation.service.ts`)**: 4 squads covering monitoring, defense, restoration campaigns, TDD QA, self-repair, cryptographically signed Independent Audit Agent checks, and live SSUOE ML-DSA-87 telemetry attestation.
- **Hyper-Photorealistic CleanImageOS Interface (`public/`)**: Lock Screen, Home Screen with `CleanImageOS` status bar & Quantum Hologram widget, 10 interactive apps, Dock, Notification & Control Centers, Web Audio Music Player, Stripe Plans, and App Store Policies (`/legal.html`).

- **Multi-Platform Ready (`platform/`, `supabase/`, `services/stripe.service.ts`)**: Android (`AndroidManifest.xml`, `network_security_config.xml`, Capacitor Keystore + JNI `.so`), iOS (`Info.plist`, `PrivacyInfo.xcprivacy`, Secure Enclave + XCFramework), Windows & macOS (Hardened Electron `electron-main.cjs`/`electron-preload.cjs` + `entitlements.mac.plist`), installable PWA (`WebAuthn` + `manifest.webmanifest` + `sw.js`), Stripe multi-`v1` replay-protected webhooks, and Supabase table-validated RLS adapter.

## Quick Start (Requires Node.js >= 22.12 — Zero `npm install` Needed!)

```bash
# Run all 23 TDD, SSUOE Native Rust Bridge, Secret-Leak Audit, HTTP Hardening, Penetration & Red-Team suites
npm test

# Run Secret Leak Guard & Independent Audit Agent pre-commit scan
npm run audit

# Install local Git pre-commit anti-leak hook (.githooks/pre-commit)
npm run hooks:install

# Run SSUOE v4.0 Rust Clippy (-D warnings), KAT/PQC/JNI tests, full build, alignment gate & 7-stage preflight
npm run ssuoe:rust:clippy
npm run ssuoe:rust:test
npm run ssuoe:rust:build
npm run build:ssuoe
npm run ssuoe:alignment
npm run test:offline-sync
npm run preflight

# Launch CleanImageOS server locally (http://127.0.0.1:8787)
npm start

# Run compliance check or one-click verified release build
npm run compliance
npm run build:all
```

## Configuration
Copy `.env.example` to `.env` to optionally enable live AI providers, Stripe Checkout, Supabase PostgREST, HashiCorp Vault, PKCS#11 HSM, or Qiskit/Cirq endpoints. With zero credentials set, CleanImage runs 100% locally in sovereign zero-dependency mode with zero hardcoded secrets.
