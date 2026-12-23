# CleanImage Architecture (`CleanImageOS` + SSUOE v4.0)

**CleanImage** (`CleanImageOS`) is a strictly **zero-dependency** TypeScript & Node.js 22 enterprise application combined with the **SSUOE v4.0** zero-dependency Rust `#![no_std]` post-quantum engine, uniting AI-Quantum Reputation Management, a 20-Agent Autonomous Defense Swarm, 5-layer Secret/PII/GitHub/App Leak Guardrails, NIST Post-Quantum Cryptography (FIPS 203/204/205), and a hyper-photorealistic holographic Smartphone OS interface.

## Layered Defense-in-Depth Architecture

```
CleanImageOS UI (Lock / Home / Dock / Notification & Control Centers / 10 Apps / PWA)
        │  CSP Nonces · Fetch Metadata · X-Frame-Options: DENY · COOP/CORP · Dotfile 403 Shield
        ▼
Zero-Dependency HTTP API & PQC Gateway (server.ts · protocols/apiGatewayPQC.ts)
        │  Zero-Trust · Adaptive Rate Limiter · Hardcore Guardrails · Recursive Egress Scrubbing
        ▼
5-Layer Secret / PII / GitHub / App Leak Guardrails
  ├─ security/secretLeakGuard.ts     35+ credential/PII/PEM/DB-URI/HIPAA/entropy detectors
  ├─ core/guardrails.ts              Inbound & outbound PII + prompt-injection firewall
  ├─ server.ts                       scrubDeepObject() egress filter + dotfile/key 403 block
  ├─ .githooks/pre-commit            Automated staged-file & repository secret scan
  └─ .github/workflows/              CI Secret Leak Guard + SSUOE ABI & Alignment Gate
        │
        ▼
20-Agent Autonomous Swarm (orchestration/swarm20.ts) & Reputation HQ (services/reputation.service.ts)
  ├─ Squad 1: Intelligence & Monitoring (AG-01 .. AG-05)
  ├─ Squad 2: Defense & Cybersecurity Fortress (AG-06 .. AG-10)
  ├─ Squad 3: Restoration & Authority Response (AG-11 .. AG-15)
  └─ Squad 4: Independent Audit Agent, TDD, Red-Team & Self-Repair (AG-16 .. AG-20)
        │
        ▼
SSUOE v4.0 Native Rust #![no_std] Core & CleanImage Bridge (services/ssuoeBridge.service.ts)
  ├─ crates/ssuoe-core/              #![no_std], #![forbid(unsafe_code)] ML-DSA-87, ML-KEM-1024, Shamir GF(256), SHA-256, SHA-3/SHAKE, Ring Buffer
  ├─ crates/ssuoe-ffi-sdk/           Compiled libssuoe_ffi_sdk.so/.a (8-byte C-ABI + Android JNI vtable) + C11 harness (examples/c_abi_smoke.c)
  ├─ crates/pqc-compliance-cli/      Offline ML-DSA-87 keygen/reconstruct/export/verify + ML-KEM-1024 + RingBuf + Monte Carlo VaR/CVaR + Attest
  ├─ scripts/build-ssuoe-artifacts.mjs  Zero-dep Node 22 compiler -> @ssuoe/client-sdk/dist, CycloneDX 1.5 SBOM, dist-public/, dist-owner/, dist/native/
  ├─ compliance/artifacts/           20 SHA-256-indexed safety, software, assurance & hardware compliance artifacts (LF-enforced via .gitattributes)
  └─ packages/ · edge/ · apps/ · templates/   Universal telemetry client SDK, Cloudflare Worker sink, Dual-Build Console, Tauri & Capacitor plugins
        │
        ▼
TypeScript Cryptographic & Quantum Foundation (Zero External Dependencies)
  ├─ pqc/           ML-KEM (512/768/1024), FrodoKEM, HQC, McEliece, ML-DSA, Falcon, SLH-DSA, XMSS, LMS, X25519+ML-KEM
  ├─ cryptographic/ AES-256-GCM, ChaCha20-Poly1305, HKDF, SHA-3, BLAKE3, Shamir GF(256), CKKS/TFHE HE, Fiat-Shamir ZK
  ├─ quantum/       2^n Statevector Circuit Simulator, VQC QML, QAOA Optimizer, Noise Sim, Shor/Grover/BKZ-CoreSVP Estimator, QRNG
  └─ providers/     17 PQC-wrapped vendor-neutral AI provider adapters + Sovereign Local Engine
```

## Implementation Transparency
- **Native Rust `#![no_std]` Cryptography (`crates/ssuoe-core`, `crates/ssuoe-ffi-sdk`, `crates/pqc-compliance-cli`)**: `ssuoe-core` and `pqc-compliance-cli` compile with zero external crate dependencies (`#![forbid(unsafe_code)]`); C-ABI/JNI FFI exports (`libssuoe_ffi_sdk.so`/`.a`) are strictly feature-gated (`--features mobile-ffi`) and binary-tested via `c_abi_smoke.c`. CleanImage wires live endpoints `/api/ssuoe/{status,attest,kem,var,ring-buffer,c-abi,compliance,telemetry}` and RiskScoringAI financial VaR directly into the native Rust engine.
- **Native Software Cryptography (TypeScript)**: AES-256-GCM, ChaCha20-Poly1305, HKDF, SHA-3/SHAKE, X25519, Ed25519, RSA-3072 (Node.js OpenSSL 3.5), pure-TypeScript BLAKE3, GF(256) Shamir Secret Sharing, Module-LWE ML-KEM, stateless/stateful WOTS+ Merkle SLH-DSA/XMSS/LMS, and 256-bit Fiat-Shamir ZK proofs run natively with zero npm dependencies.
- **Hardware & Cloud Adapters**: PKCS#11 HSM (`pqc/hsm/pkcs11.adapter.ts`), TEE Enclaves (`pqc/hsm/enclave.adapter.ts`), IBM Qiskit (`quantum/adapters/qiskit.adapter.ts`), Google Cirq (`quantum/adapters/cirq.adapter.ts`), HashiCorp Vault (`cryptographic/keyManagement/vault.adapter.ts`), Stripe, and Supabase operate against real external endpoints when configured via `.env`, and fall back transparently to clearly labeled local/emulated modes when offline.
