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
- **Hyper-Photorealistic CleanImageOS Interface & Store Reviewer Onboarding (`public/`, `docs/APP_STORE_REVIEWER_GUIDE.md`)**: Lock Screen, Home Screen with `CleanImageOS` status bar & Quantum Hologram widget, 10 interactive apps, Dock, Notification & Control Centers, Web Audio Music Player, Stripe Plans with Apple 3.1.2 disclosures, 1-Click Zero-Paywall App Store Reviewer Sandbox (`/?reviewer=1`), Apple 5.1.1(v) In-App Account Deletion & GDPR Export, and App Store Policies (`/legal.html`).

- **One-Click Build · Deploy · Release · Submit — All 11 Targets (`scripts/one-click-release.sh`, `.github/workflows/one-click-build-deploy-release-submit.yml`)**: Windows & macOS (Electron + Tauri v2 `platform/tauri/`), iOS (`Info.plist`, `PrivacyInfo.xcprivacy`, Secure Enclave + XCFramework), Android (`AndroidManifest.xml`, `network_security_config.xml`, Capacitor 6 `platform/capacitor/`, Keystore + JNI `.so`), installable PWA (`WebAuthn` + `manifest.webmanifest` + `sw.js`), Cloudflare Pages Dual-Build & Telemetry Worker (`scripts/release/deploy-cloudflare.sh`), Stripe multi-`v1` replay-protected Webhook Provisioning (`scripts/release/configure-stripe-webhook.mjs`), Supabase RLS Migrations (`scripts/release/deploy-supabase.sh`), and signed GitHub Releases sealed with FIPS 204 ML-DSA-87.

- **Deterministic Multi-Store & Stripe Pricing, AI-Quantum RBAC/MFA & Quantum Physics Math (`core/pricingCatalog.ts`, `security/quantumAuthRbac.ts`, `cryptographic/quantumPhysicsMath.ts`)**: 6 deterministic USD tiers with Apple/Google/Microsoft Store SKUs and auto-create/autofill Stripe Product & Price IDs (`npm run release:stripe:catalog:dry-run`), 7-role/18-permission Quantum RBAC, Bayesian adaptive step-up, FIDO2 Biometrics, RFC 6238 TOTP, origin-bound WebOTP SMS/Email/Voice MFA, Kyber ring NTT/INTT mod 3329, Miller-Rabin/CRT, Crank-Nicolson Hamiltonian unitary evolution, and Ornstein-Uhlenbeck stability proofs.
- **Liquid Compute P2P Mesh, EvoCrypt OTA, Self-Evolving OS, DynamicResourceOptimizer, Cyber Defense / Dark-Web / Core OS WAF & 4K/8K WebGPU/Vulkan (`orchestration/liquidMeshEvoCrypt.ts`, `orchestration/dynamicResourceOptimizer.ts`, `security/cyberDefenseSuite.ts`, `services/growthMarketingSeo.service.ts`, `platform/vulkan/`, `public/quantum-gpu-engine.js`)**: ML-DSA-signed PQC telemetry, auto-scaling consistent-hash compute mesh, tamper-rollback EvoCrypt OTA, UCB1 self-evolving defense, PID closed-loop optimizer, Anti-Virus/Malware/Ransomware/Scam/Fraud/Dark-Web removal, Identity homoglyph shield, live Core Native OS Firewall WAF, Auto SEO-ASO & Marketing, Sovereign Modules Dashboard (`/dashboard.html`) with Auto-Tips-Help, Investors Data Room (`/investors.html`), and 8 interactive SRE Runbooks (`/runbooks.html`).
- **Bedrock Core Native OS v2.0 Microkernel, Reputation Crisis War-Room & Fluent Global Shell (`core/bedrockKernel.ts`, `services/reputationWarRoom.service.ts`, `orchestration/bedrockEcosystemOrchestrator.ts`, `public/bedrock.html`, `public/bedrock-shell.js`)**: 16-daemon microkernel supervisor with Lamport causal clocks, self-healing restarts, O(1) bounded memory hygiene, ML-DSA-65 state checkpoints & atomic rollback; Jaccard shingle + z-score coordinated brigading detector, court-ready ML-DSA-65 forensic defamation evidence vault, HIPAA/FTC-compliant multi-channel SERP displacement playbooks, cross-document view transitions, global `Ctrl+K` / `Cmd+K` `<dialog closedby="any">` Command Palette, and HMAC-signed same-origin RPC transport resilience.

## Quick Start (Requires Node.js >= 22.12 — Zero `npm install` Needed!)

```bash
# Run all 32 TDD, EvoCrypt v3.0 Symplectic/GF(3329)/GF(257)/Hilbert, Bedrock Microkernel/War-Room, SSUOE + OSHE 55-Module Rust, v1.1 Multi-Tenant/Webhooks, AST-Mutator, Core OS Antivirus, Pricing/RBAC/Math, Cyber-WAF, Secret-Leak & Red-Team suites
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

# Launch CleanImageOS server locally (http://127.0.0.1:8787 or /?reviewer=1)
npm start

# Run 11-Target One-Click Build · Deploy · Release · Submit (offline dry-run or live submit)
npm run release:dry-run
npm run release:one-click
```

## Configuration
Copy `.env.example` to `.env` to optionally enable live AI providers, Stripe Checkout, Supabase PostgREST, HashiCorp Vault, PKCS#11 HSM, or Qiskit/Cirq endpoints. With zero credentials set, CleanImage runs 100% locally in sovereign zero-dependency mode with zero hardcoded secrets.

### Phone / LAN access
Run `CLEANIMAGE_HOST=0.0.0.0 npm start`, then open `http://<computer-LAN-IP>:8787` on a phone on the same Wi-Fi. Private-range (RFC1918) Host headers are accepted; set `CLEANIMAGE_PUBLIC_ORIGIN` (https) for public hosting.
