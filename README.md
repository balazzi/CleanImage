# CleanImage (`CleanImageOS`)

**Zero-Dependency AI-Quantum Reputation Management, Post-Quantum Cryptographic Fortress, 20-Agent Autonomous Swarm & Holographic Smartphone OS Interface.**

## Highlights
- **True Zero External Runtime Dependencies**: `"dependencies": {}` — executes natively in Node.js 22+ (`--experimental-strip-types`) using pure TypeScript, Node built-in OpenSSL 3.5 crypto, and vanilla HTML/CSS/JS.
- **NIST Post-Quantum Cryptography (`pqc/`)**: Pure-TS Module-LWE **ML-KEM-512/768/1024** (FIPS 203 with Fujisaki-Okamoto implicit rejection), **FrodoKEM**, **HQC**, **Classic McEliece**, **ML-DSA-44/65/87** (FIPS 204), **Falcon**, stateless hash-based **SLH-DSA / SPHINCS+** (FIPS 205), stateful **XMSS** (RFC 8391) & **LMS** (RFC 8554), and **X25519-ML-KEM-768** / **RSA3072-ML-KEM-768** hybrids.
- **Advanced Cryptography (`cryptographic/`)**: AES-256-GCM, ChaCha20-Poly1305, HKDF, SHA-3/SHAKE, pure-TS **BLAKE3**, **GF(256) Shamir Secret Sharing**, $(t,n)$ threshold signing, pairwise-masked Secure Aggregation, CKKS & TFHE Homomorphic Encryption, and 256-bit Fiat-Shamir Zero-Knowledge proofs.
- **Quantum Simulation & Threat Modeling (`quantum/`, `modeling/`)**: Exact $2^n$ complex statevector quantum circuit simulator with OpenQASM 3.0 export, Variational Quantum Classifier (QML), QAOA campaign optimizer, Shor/Grover CRQC impact estimator, and QRNG entropy conditioning.
- **20-Agent Autonomous Reputation & Defense Swarm (`orchestration/swarm20.ts`, `services/reputation.service.ts`)**: 4 squads covering Google Reviews, Social Media, Web/Press monitoring, Prompt-Injection Firewall, Defamation Legal Classification, HIPAA/FTC/GDPR Compliance, QAOA Restoration Campaigns, TDD Verification, Self-Repair, and a cryptographically signed **Independent Audit Agent**.
- **Hyper-Photorealistic CleanImageOS Interface (`public/`)**: Lock Screen with live clock/date & swipe-up unlock, Home Screen with `CleanImageOS` status bar, Quantum Hologram widget, colorful emoji app grid (Phone, Quantum Shield, Messages, Camera, Reputation HQ, 20-Agent Swarm, Web Audio Music Player, Stripe Plans, Policies, Settings), bottom Dock, Notification Center, Control Center (Wi-Fi, Bluetooth, Airplane Mode, PQC Shield), and mandatory App Store Legal/Privacy page (`/legal.html`).
- **Multi-Platform Ready (`platform/`, `supabase/`, `services/stripe.service.ts`)**: Android (Capacitor + Keystore), iOS (Secure Enclave + `PrivacyInfo.xcprivacy`), Windows & macOS (Hardened Electron), installable PWA (`manifest.webmanifest` + `sw.js`), Stripe zero-dep Checkout & HMAC-SHA256 webhooks, and Supabase PostgreSQL + RLS migrations.

## Quick Start (Requires Node.js >= 22.12 — Zero `npm install` Needed!)

```bash
# Run all 19 TDD, Independent Audit Agent, Penetration & Red-Team suites
npm test

# Launch CleanImageOS server locally (http://127.0.0.1:8787)
npm start

# Run compliance, PQC migration audit, or one-click verified release build
npm run compliance
npm run audit
npm run build:all
```

## Configuration
Copy `.env.example` to `.env` to optionally enable live AI providers, Stripe Checkout, Supabase PostgREST, HashiCorp Vault, PKCS#11 HSM, or Qiskit/Cirq endpoints. With zero credentials set, CleanImage runs 100% locally in sovereign zero-dependency mode with zero hardcoded secrets.
