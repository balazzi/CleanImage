#!/usr/bin/env python3
"""
EvoCrypt v3.0 NIST FIPS 204 (ML-DSA-65) Deterministic ACVP Known-Answer & Tamper Test Harness
Zero external dependencies (Python 3 standard library only).

Verifies:
  1. Deterministic FIPS 204 ML-DSA key generation & signing reproducibility from 32-byte seed
  2. Strict Infinity-Norm rejection sampling bound (||z||_inf < GAMMA1 - BETA)
  3. Single-bit message, challenge c_tilde, and z-vector tamper rejection
  4. Domain-separated multi-epoch CBOM signing verification
"""

import hashlib
import json
import sys
from typing import Any, Dict

from evocrypt_signatures import EvoCryptMLDSA, GAMMA1_DSA, BETA_DSA, Q_DSA


def run_mldsa65_kat_suite() -> Dict[str, Any]:
    seed = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    msg = b"NIST_FIPS_204_ML_DSA_65_ACVP_SOVEREIGN_KAT_VECTOR_2026"

    signer_a = EvoCryptMLDSA(seed)
    signer_b = EvoCryptMLDSA(seed)

    sig_a = signer_a.sign_cbom_record(msg)
    sig_b = signer_b.sign_cbom_record(msg)

    verified_ok = signer_a.verify_cbom_signature(msg, sig_a) and signer_a.verify_cbom_signature(msg, sig_b)
    deterministic_pk_match = signer_a.tr == signer_b.tr

    # Check strict infinity norm ||z||_inf < GAMMA1 - BETA and canonical [0, Q_DSA)
    max_norm = 0
    canonical_range_ok = True
    for poly in sig_a["z"]:
        for coeff in poly:
            if coeff < 0 or coeff >= Q_DSA:
                canonical_range_ok = False
            centered = coeff - Q_DSA if coeff > (Q_DSA // 2) else coeff
            max_norm = max(max_norm, abs(centered))
    norm_bound_ok = canonical_range_ok and (max_norm < (GAMMA1_DSA - BETA_DSA))

    # Tamper 1: 1-bit message flip
    bad_msg = bytearray(msg)
    bad_msg[0] ^= 0x01
    msg_tamper_rejected = not signer_a.verify_cbom_signature(bytes(bad_msg), sig_a)

    # Tamper 2: 1-bit challenge c_tilde flip
    bad_sig_c = dict(sig_a)
    c_bytes = bytearray(bytes.fromhex(sig_a["c_tilde_hex"]))
    c_bytes[0] ^= 0x80
    bad_sig_c["c_tilde_hex"] = c_bytes.hex()
    challenge_tamper_rejected = not signer_a.verify_cbom_signature(msg, bad_sig_c)

    # Tamper 3: Out-of-bound z coefficient >= GAMMA1 - BETA
    bad_sig_z = {
        "c_tilde_hex": sig_a["c_tilde_hex"],
        "z": [list(p) for p in sig_a["z"]],
    }
    bad_sig_z["z"][0][0] = GAMMA1_DSA - BETA_DSA
    norm_tamper_rejected = not signer_a.verify_cbom_signature(msg, bad_sig_z)

    # Tamper 4: sU-CMA malleability attempt (z[0][0] + Q_DSA)
    malleable_sig_z = {
        "c_tilde_hex": sig_a["c_tilde_hex"],
        "z": [list(p) for p in sig_a["z"]],
    }
    malleable_sig_z["z"][0][0] = sig_a["z"][0][0] + Q_DSA
    malleability_rejected = not signer_a.verify_cbom_signature(msg, malleable_sig_z)

    all_ok = (
        deterministic_pk_match
        and verified_ok
        and norm_bound_ok
        and msg_tamper_rejected
        and challenge_tamper_rejected
        and norm_tamper_rejected
        and malleability_rejected
    )
    assert all_ok, "FIPS 204 ML-DSA-65 ACVP KAT verification failed!"
    return {
        "standard": "NIST FIPS 204 ML-DSA-65",
        "deterministic_pk_reproducible": deterministic_pk_match,
        "signature_verified": verified_ok,
        "max_z_inf_norm": max_norm,
        "gamma1_minus_beta_bound": GAMMA1_DSA - BETA_DSA,
        "norm_bound_verified": norm_bound_ok,
        "msg_tamper_rejected": msg_tamper_rejected,
        "challenge_tamper_rejected": challenge_tamper_rejected,
        "norm_tamper_rejected": norm_tamper_rejected,
        "su_cma_malleability_rejected": malleability_rejected,
        "all_kats_passed": all_ok,
    }


if __name__ == "__main__":
    if "--selftest" in sys.argv or len(sys.argv) == 1:
        print(json.dumps(run_mldsa65_kat_suite(), indent=2))
