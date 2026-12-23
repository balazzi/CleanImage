# CleanImage Post-Quantum Cryptography (PQC) Roadmap

1. **Phase 1 — Crypto-Agility & Legacy Eradication**: Continuous inventory scanning (`modeling/cryptoInventoryScanner.ts`), zero MD5/SHA-1/3DES, 256-bit symmetric AEAD baseline (AES-256-GCM & ChaCha20-Poly1305) maintaining $\ge 128$-bit post-quantum security under Grover's algorithm.
2. **Phase 2 — Hybrid Transport Everywhere**: Default `X25519-ML-KEM-768` hybrid key exchange (`pqc/hybrid/x25519_mlkem.ts`) and OpenSSL 3.5+ TLS 1.3 `X25519MLKEM768` preference (`pqc/tls/tls13_pqc.ts`) to neutralize Harvest-Now-Decrypt-Later collection immediately.
3. **Phase 3 — NIST FIPS 204/205 Signatures & Hardware Binding**: `ML-DSA-65`/`ML-DSA-87` for operational signing, stateless `SLH-DSA` (`pqc/signatures/slhdsa.ts`) for root artifacts, and PKCS#11 HSM / TEE enclave migration (`pqc/hsm/`).
