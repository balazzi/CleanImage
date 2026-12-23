#ifndef SSUOE_FFI_SDK_H
#define SSUOE_FFI_SDK_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Verifies 8-byte C-ABI struct alignment and sizing invariants.
 * Returns 0 on success, non-zero on failure.
 */
int32_t ssuoe_verify_abi_alignment(void);

/**
 * Derives the 64-character lowercase SHA-256 hex digest of the ML-DSA-87 public key
 * from a 64-character hex seed. Returns "ERR:..." on failure.
 * Caller MUST free the returned pointer with ssuoe_free_string().
 */
char *ssuoe_derive_pubkey_sha256(const char *seed_hex);

/**
 * Seals a UniversalTelemetryInput JSON payload with NIST FIPS 204 ML-DSA-87 and returns
 * a UniversalAttestationEnvelope JSON string (or "ERR:..." on failure).
 * Caller MUST free the returned pointer with ssuoe_free_string().
 */
char *ssuoe_seal_universal_attestation(
    const char *seed_hex,
    const char *node_id,
    const char *input_json
);

/**
 * Releases any heap-allocated C string returned by this library. NULL is a safe no-op.
 */
void ssuoe_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* SSUOE_FFI_SDK_H */
