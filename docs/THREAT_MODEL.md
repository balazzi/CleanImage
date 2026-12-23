# CleanImage + SSUOE v4.0 — Threat Model (STRIDE / DREAD & Quantum Adversary)

## 1. Security Boundaries & Trust Zones
1. **Untrusted Internet / External Reviews & Mentions:** Hostile reviews, prompt injections, jailbreaks, homoglyph spoofing, coordinated defamation campaigns, and PII/PHI embedded in public comments.
2. **HTTP Edge / CleanImageOS Interface:** Zero-trust gateway (`protocols/apiGatewayPQC.ts`), per-request CSP nonces, Fetch Metadata isolation, adaptive rate limiter, dotfile/key 403 shield, and recursive egress scrubbing.
3. **Sovereign Compute & 20-Agent Swarm Core:** Isolated TypeScript zero-dependency runtime + Independent Audit Agent (`security/securityAI.service.ts`) that gates every AI output before release.
4. **Native Rust `#![no_std]` PQC Core (`crates/ssuoe-core`, `crates/ssuoe-ffi-sdk`, `crates/pqc-compliance-cli`):** `#![forbid(unsafe_code)]` cryptographic engine (FIPS 203 ML-KEM-1024, FIPS 204 ML-DSA-87, constant-time Shamir GF(256), SHA-256, SHA-3/SHAKE, bounded hash-chained ring buffer), with FFI/JNI unsafe boundaries strictly isolated under `--features mobile-ffi`.
5. **Offline Cold-Root Ceremony & Archival Boundary:** Air-gapped 3-of-5 Shamir cold-root key generation, Epoch 1 → Epoch 2 dual-pin rotation registry, and 5-vector mechanized tamper-rejection verification.

## 2. STRIDE Mitigation Matrix
| Threat | Attack Vector | Enforced Mitigation |
|---|---|---|
| **Spoofing** | Forged Stripe webhooks, rogue cold-root pubkeys, spoofed review personas | Constant-time HMAC-SHA256 + replay cache; pinned 2,592B ML-DSA-87 pubkey SHA-256 (`T1_PUBKEY_SUBSTITUTION` rejected); WebAuthn FIDO2 passkeys; homoglyph detector (`AG-05`). |
| **Tampering** | Ledger rewrite, compliance archive mutation, prototype pollution, ciphertext malleability | SHA-256/SHA3-256 hash chains; ML-DSA-87 signatures (`T2–T5` rejected); `JSON.parse` prototype-pollution reviver; FIPS 203 Fujisaki-Okamoto constant-time implicit rejection. |
| **Repudiation** | Disputed AI responses or compliance bundle generation | Independent Audit Agent cryptographic verdicts + SSUOE ML-DSA-87 universal attestation envelopes (`ssuoe.v4.universal-attestation/1.0`) + immutable SIEM hash-chained ledger. |
| **Information Disclosure** | Secret leaks in Git/HTTP/logs, HIPAA PHI leakage, Harvest-Now-Decrypt-Later (HNDL) | 5-layer `SecretLeakGuard` (35+ detectors, pre-commit hook, CI gate, `scrubDeepObject`, dotfile 403 shield); HIPAA PHI redaction; X25519-ML-KEM-768 & Rust ML-KEM-1024 hybrid transport; zeroization (`zeroize_slice`). |
| **Denial of Service** | Flood on CPU-heavy PQC/Swarm routes, Slowloris, unbounded limiter maps, giant bodies | Weighted `AdaptiveRateLimiter` (LRU bounded at 10k buckets, HTTP `429`), 64 KB body limit (`413`), `10s/30s/5s` HTTP timeouts, `10s–15s` outbound `AbortSignal.timeout`. |
| **Elevation of Privilege** | Prompt injection/jailbreak, disabling safety flags, Electron renderer RCE, symlink escape | Hardcore Guardrails + `ZERO_TRUST_STRICT` immutable flags; Electron `sandbox: true` + `contextIsolation: true` + `will-navigate` confinement; `fs.realpathSync()` static confinement. |

## 3. Cryptanalytically Relevant Quantum Computer (CRQC) Threat Analysis
- **Shor's Algorithm:** Breaks classical RSA-2048/3072 and X25519/ECDSA once fault-tolerant CRQCs scale; mitigated immediately via **NIST FIPS 203 ML-KEM-768/1024** + **NIST FIPS 204 ML-DSA-65/87** + **NIST FIPS 205 SLH-DSA**.
- **Grover's Algorithm:** Reduces symmetric/hash brute-force security quadratically ($2^n \to 2^{n/2}$); mitigated by enforcing 256-bit symmetric keys (`AES-256-GCM`, `ChaCha20-Poly1305`) and 256-bit digests (`SHA3-256`, `BLAKE3`, `SHA-256`), maintaining $\ge 128$-bit post-quantum security (`modeling/groverImpact.ts`).
- **Lattice BKZ / Core-SVP Attacks:** Modeled via Chen-Nguyen root Hermite factor and classical ($2^{0.292\beta}$) / quantum ($2^{0.265\beta}$) sieving complexity in `modeling/latticeAttackModel.ts`; ML-KEM-1024 ($\beta=874$) and ML-DSA-87 ($\beta=944$) achieve NIST Category 5.
