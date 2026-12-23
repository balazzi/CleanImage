/*
 * SSUOE v4.0 + CleanImage — Native C11 ABI Verification Harness
 * Links dynamically against target/release/libssuoe_ffi_sdk.so (built with --features mobile-ffi)
 * using crates/ssuoe-ffi-sdk/include/ssuoe_ffi_sdk.h.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ssuoe_ffi_sdk.h"

int main(void) {
    /* 1) Verify 8-byte C-ABI struct alignment & 32-byte layout invariant */
    int32_t abi_rc = ssuoe_verify_abi_alignment();
    if (abi_rc != 0) {
        fprintf(stderr, "[C-ABI-SMOKE][FAIL] ssuoe_verify_abi_alignment returned %d\n", abi_rc);
        return 1;
    }

    /* 2) Derive ML-DSA-87 cold-root public key SHA-256 from deterministic 32-byte seed */
    const char *seed_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    char *pk_sha = ssuoe_derive_pubkey_sha256(seed_hex);
    if (pk_sha == NULL || strncmp(pk_sha, "ERR:", 4) == 0 || strlen(pk_sha) != 64) {
        fprintf(stderr, "[C-ABI-SMOKE][FAIL] ssuoe_derive_pubkey_sha256 failed: %s\n", pk_sha ? pk_sha : "NULL");
        ssuoe_free_string(pk_sha);
        return 2;
    }

    /* 3) Seal UniversalTelemetryInput with NIST FIPS 204 ML-DSA-87 across C-ABI boundary */
    const char *input_json =
        "{\"tenant_id\":\"cleanimage-enterprise\","
        "\"host_app_id\":\"cleanimage-os\","
        "\"subsystem_id\":\"quantum-fortress\","
        "\"timestamp_unix\":1798000000,"
        "\"metrics\":{\"pqc_level\":5,\"active_agents\":20}}";

    char *envelope_json = ssuoe_seal_universal_attestation(seed_hex, "cleanimage-c-abi-node", input_json);
    if (envelope_json == NULL || strncmp(envelope_json, "ERR:", 4) == 0) {
        fprintf(stderr, "[C-ABI-SMOKE][FAIL] ssuoe_seal_universal_attestation failed: %s\n",
                envelope_json ? envelope_json : "NULL");
        ssuoe_free_string(pk_sha);
        ssuoe_free_string(envelope_json);
        return 3;
    }

    if (strstr(envelope_json, "\"mldsa87_sig_hex\"") == NULL ||
        strstr(envelope_json, pk_sha) == NULL ||
        strstr(envelope_json, "\"cleanimage-os\"") == NULL) {
        fprintf(stderr, "[C-ABI-SMOKE][FAIL] Sealed envelope missing required ML-DSA-87 fields\n");
        ssuoe_free_string(pk_sha);
        ssuoe_free_string(envelope_json);
        return 4;
    }

    printf("{\"c_abi_alignment\":true,\"pubkey_sha256\":\"%s\",\"envelope_bytes\":%zu,\"mldsa87_sealed\":true}\n",
           pk_sha, strlen(envelope_json));

    ssuoe_free_string(pk_sha);
    ssuoe_free_string(envelope_json);
    ssuoe_free_string(NULL); /* verify NULL safety */
    return 0;
}
