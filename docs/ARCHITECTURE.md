# CleanImage Architecture

**CleanImage** (`CleanImageOS`) is a strictly **zero-dependency** TypeScript & Node.js 22 enterprise application uniting AI-Quantum Reputation Management, a 20-Agent Autonomous Defense Swarm, NIST Post-Quantum Cryptography (FIPS 203/204/205), and a hyper-photorealistic holographic Smartphone OS interface.

## Layered Defense-in-Depth Architecture

```
CleanImageOS UI (Lock / Home / Dock / Notification & Control Centers / 10 Apps / PWA)
        │  CSP Nonces · Fetch Metadata · X-Frame-Options: DENY · COOP/CORP
        ▼
Zero-Dependency HTTP API & PQC Gateway (server.ts · protocols/apiGatewayPQC.ts)
        │  Zero-Trust Enforcer · Adaptive Rate Limiter · Hardcore Guardrails
        ▼
20-Agent Autonomous Swarm (orchestration/swarm20.ts) & Reputation HQ (services/reputation.service.ts)
  ├─ Squad 1: Intelligence & Monitoring (AG-01 .. AG-05)
  ├─ Squad 2: Defense & Cybersecurity Fortress (AG-06 .. AG-10)
  ├─ Squad 3: Restoration & Authority Response (AG-11 .. AG-15)
  └─ Squad 4: Independent Audit Agent, TDD, Red-Team & Self-Repair (AG-16 .. AG-20)
        │
        ▼
Cryptographic & Quantum Foundation (Zero External Dependencies)
  ├─ pqc/           ML-KEM (512/768/1024), FrodoKEM, HQC, McEliece, ML-DSA, Falcon, SLH-DSA, XMSS, LMS, X25519+ML-KEM
  ├─ cryptographic/ AES-256-GCM, ChaCha20-Poly1305, HKDF, SHA-3, BLAKE3, Shamir GF(256), CKKS/TFHE HE, Fiat-Shamir ZK
  ├─ quantum/       2^n Statevector Circuit Simulator, VQC QML, QAOA Optimizer, Noise Sim, Shor/Grover Estimator, QRNG
  └─ providers/     17 PQC-wrapped vendor-neutral AI provider adapters + Sovereign Local Engine
```

## Implementation Transparency
- **Native Software Cryptography**: AES-256-GCM, ChaCha20-Poly1305, HKDF, SHA-3/SHAKE, X25519, Ed25519, RSA-3072 (Node.js OpenSSL 3.5), pure-TypeScript BLAKE3, GF(256) Shamir Secret Sharing, Module-LWE ML-KEM, stateless/stateful WOTS+ Merkle SLH-DSA/XMSS/LMS, and 256-bit Fiat-Shamir ZK proofs run natively with zero npm dependencies.
- **Hardware & Cloud Adapters**: PKCS#11 HSM (`pqc/hsm/pkcs11.adapter.ts`), TEE Enclaves (`pqc/hsm/enclave.adapter.ts`), IBM Qiskit (`quantum/adapters/qiskit.adapter.ts`), Google Cirq (`quantum/adapters/cirq.adapter.ts`), HashiCorp Vault (`cryptographic/keyManagement/vault.adapter.ts`), Stripe, and Supabase operate against real external endpoints when configured via `.env`, and fall back transparently to clearly labeled local/emulated modes when offline.
