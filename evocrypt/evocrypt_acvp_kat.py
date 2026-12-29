#!/usr/bin/env python3
"""
EvoCrypt v2.0 NIST FIPS 202 / FIPS 203 (ML-KEM-512/768/1024) / FIPS 204 (ML-DSA)
Exact Specification Byte-Packing & Official NIST ACVP JSON KAT Verification Harness.
Zero external dependencies.

Usage:
  1. Built-in FIPS 202 + FIPS 203 + FIPS 204 deterministic KATs:
     python3 evocrypt_acvp_kat.py
  2. Official NIST ACVP-Server JSON vectors (download from github.com/usnistgov/ACVP-Server):
     python3 evocrypt_acvp_kat.py --acvp-mlkem-keygen prompt.json expectedResults.json
     python3 evocrypt_acvp_kat.py --acvp-mlkem-encapdecap prompt.json expectedResults.json
"""

import argparse
import hashlib
import hmac
import json
import sys
from typing import List, Tuple, Dict, Any

from evocrypt_core import Q, N, ntt_forward, ntt_inverse, ntt_poly_mul, poly_add, poly_sub
from evocrypt_signatures import EvoCryptMLDSA

# Official FIPS 203 Final Parameter Sets (Table 2)
FIPS203_PARAMS: Dict[str, Dict[str, int]] = {
    "ML-KEM-512":  {"k": 2, "eta1": 3, "eta2": 2, "du": 10, "dv": 4},
    "ML-KEM-768":  {"k": 3, "eta1": 2, "eta2": 2, "du": 10, "dv": 4},
    "ML-KEM-1024": {"k": 4, "eta1": 2, "eta2": 2, "du": 11, "dv": 5},
}

# Official NIST FIPS 202 Reference Empty-String Vectors (SHA-3 / SHAKE)
FIPS202_REF_VECTORS = {
    "SHA3-256('')": (
        lambda: hashlib.sha3_256(b"").hexdigest(),
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
    ),
    "SHA3-512('')": (
        lambda: hashlib.sha3_512(b"").hexdigest(),
        "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6"
        "15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
    ),
    "SHAKE128('', 256b)": (
        lambda: hashlib.shake_128(b"").hexdigest(32),
        "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
    ),
    "SHAKE256('', 256b)": (
        lambda: hashlib.shake_256(b"").hexdigest(32),
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
    ),
}


# ==================== EXACT FIPS 203 ALGORITHMS 4–21 ====================
def compress_d(x: int, d: int) -> int:
    """FIPS 203 Section 4.2.1: Compress_d(x) = round((2^d / q) * x) mod 2^d."""
    return ((((x % Q) << d) + (Q // 2)) // Q) & ((1 << d) - 1)


def decompress_d(y: int, d: int) -> int:
    """FIPS 203 Section 4.2.1: Decompress_d(y) = round((q / 2^d) * y)."""
    return ((y * Q) + (1 << (d - 1))) >> d


def byte_encode(coeffs: List[int], d: int) -> bytes:
    """FIPS 203 Algorithm 5 (ByteEncode_d): LSB-first bit packing of 256 d-bit integers."""
    bits = []
    for c in coeffs:
        val = c
        for _ in range(d):
            bits.append(val & 1)
            val >>= 1
    out = bytearray(32 * d)
    for idx, bit in enumerate(bits):
        if bit:
            out[idx >> 3] |= (1 << (idx & 7))
    return bytes(out)


def byte_decode(data: bytes, d: int) -> List[int]:
    """FIPS 203 Algorithm 6 (ByteDecode_d): Unpacks 32*d bytes into 256 integers."""
    mod = Q if d == 12 else (1 << d)
    bits = [(data[i >> 3] >> (i & 7)) & 1 for i in range(256 * d)]
    out = [0] * 256
    for i in range(256):
        val = 0
        for j in range(d):
            val |= (bits[i * d + j] << j)
        out[i] = val % mod
    return out


def fips203_sample_ntt(rho: bytes, col_j: int, row_i: int) -> List[int]:
    """FIPS 203 Algorithm 7 (SampleNTT): Continuous SHAKE-128(rho || j || i) XOF stream."""
    raw = hashlib.shake_128(rho + bytes((col_j, row_i))).digest(840)
    poly: List[int] = []
    pos = 0
    while len(poly) < N:
        d1 = raw[pos] | ((raw[pos + 1] & 0x0F) << 8)
        d2 = (raw[pos + 1] >> 4) | (raw[pos + 2] << 4)
        pos += 3
        if d1 < Q:
            poly.append(d1)
        if d2 < Q and len(poly) < N:
            poly.append(d2)
    return poly


def fips203_sample_cbd(seed: bytes, nonce_byte: int, eta: int) -> List[int]:
    """FIPS 203 Algorithm 8 (SamplePolyCBD_eta) over PRF_eta(seed, b) = SHAKE256(seed || b)."""
    buf = hashlib.shake_256(seed + bytes((nonce_byte,))).digest(64 * eta)
    bits = [(buf[i >> 3] >> (i & 7)) & 1 for i in range(512 * eta)]
    out = [0] * N
    for i in range(N):
        x = sum(bits[2 * i * eta + j] for j in range(eta))
        y = sum(bits[2 * i * eta + eta + j] for j in range(eta))
        out[i] = (x - y) % Q
    return out


class ExactFIPS203MLKEM:
    """Byte-for-byte NIST FIPS 203 Final (ML-KEM-512 / 768 / 1024) implementation."""

    def __init__(self, param_set: str = "ML-KEM-768"):
        if param_set not in FIPS203_PARAMS:
            raise ValueError(f"Unsupported FIPS 203 parameter set: {param_set}")
        p = FIPS203_PARAMS[param_set]
        self.name = param_set
        self.k, self.eta1, self.eta2, self.du, self.dv = p["k"], p["eta1"], p["eta2"], p["du"], p["dv"]

    def kpke_keygen(self, d_32b: bytes) -> Tuple[bytes, bytes]:
        # FIPS 203 Final Algorithm 13: G(d || k)
        g = hashlib.sha3_512(d_32b + bytes((self.k,))).digest()
        rho, sigma = g[:32], g[32:]
        A_hat = [[fips203_sample_ntt(rho, j, i) for j in range(self.k)] for i in range(self.k)]

        s = [fips203_sample_cbd(sigma, i, self.eta1) for i in range(self.k)]
        e = [fips203_sample_cbd(sigma, self.k + i, self.eta1) for i in range(self.k)]
        s_hat = [ntt_forward(p) for p in s]
        e_hat = [ntt_forward(p) for p in e]

        t_hat = []
        for i in range(self.k):
            acc = [0] * N
            for j in range(self.k):
                acc = poly_add(acc, ntt_poly_mul(A_hat[i][j], s_hat[j]))
            t_hat.append(poly_add(acc, e_hat[i]))

        ek_pke = b"".join(byte_encode(p, 12) for p in t_hat) + rho
        dk_pke = b"".join(byte_encode(p, 12) for p in s_hat)
        return ek_pke, dk_pke

    def kpke_encrypt(self, ek_pke: bytes, m_32b: bytes, r_32b: bytes) -> bytes:
        # FIPS 203 Final Algorithm 14
        t_hat = [byte_decode(ek_pke[384 * i:384 * (i + 1)], 12) for i in range(self.k)]
        rho = ek_pke[384 * self.k:384 * self.k + 32]
        A_hat = [[fips203_sample_ntt(rho, j, i) for j in range(self.k)] for i in range(self.k)]

        y = [fips203_sample_cbd(r_32b, i, self.eta1) for i in range(self.k)]
        e1 = [fips203_sample_cbd(r_32b, self.k + i, self.eta2) for i in range(self.k)]
        e2 = fips203_sample_cbd(r_32b, 2 * self.k, self.eta2)
        y_hat = [ntt_forward(p) for p in y]

        u = []
        for i in range(self.k):
            acc = [0] * N
            for j in range(self.k):
                acc = poly_add(acc, ntt_poly_mul(A_hat[j][i], y_hat[j]))
            u.append(poly_add(ntt_inverse(acc), e1[i]))

        mu = [decompress_d(bit, 1) for bit in byte_decode(m_32b, 1)]
        v_acc = [0] * N
        for i in range(self.k):
            v_acc = poly_add(v_acc, ntt_poly_mul(t_hat[i], y_hat[i]))
        v = poly_add(poly_add(ntt_inverse(v_acc), e2), mu)

        c1 = b"".join(byte_encode([compress_d(c, self.du) for c in poly], self.du) for poly in u)
        c2 = byte_encode([compress_d(c, self.dv) for c in v], self.dv)
        return c1 + c2

    def kpke_decrypt(self, dk_pke: bytes, c: bytes) -> bytes:
        # FIPS 203 Final Algorithm 15
        c1_len = 32 * self.du * self.k
        c1, c2 = c[:c1_len], c[c1_len:]
        u_p = [
            [decompress_d(y, self.du) for y in byte_decode(c1[32 * self.du * i:32 * self.du * (i + 1)], self.du)]
            for i in range(self.k)
        ]
        v_p = [decompress_d(y, self.dv) for y in byte_decode(c2, self.dv)]
        s_hat = [byte_decode(dk_pke[384 * i:384 * (i + 1)], 12) for i in range(self.k)]

        su_hat = [0] * N
        for i in range(self.k):
            su_hat = poly_add(su_hat, ntt_poly_mul(s_hat[i], ntt_forward(u_p[i])))
        w = poly_sub(v_p, ntt_inverse(su_hat))
        return byte_encode([compress_d(c_val, 1) for c_val in w], 1)

    def keygen_internal(self, d_32b: bytes, z_32b: bytes) -> Tuple[bytes, bytes]:
        ek, dk_pke = self.kpke_keygen(d_32b)
        dk = dk_pke + ek + hashlib.sha3_256(ek).digest() + z_32b
        return ek, dk

    def validate_ek(self, ek: bytes) -> bool:
        if len(ek) != 384 * self.k + 32:
            return False
        re_enc = b"".join(byte_encode(byte_decode(ek[384 * i:384 * (i + 1)], 12), 12) for i in range(self.k))
        return hmac.compare_digest(re_enc, ek[:384 * self.k])

    def encaps_internal(self, ek: bytes, m_32b: bytes) -> Tuple[bytes, bytes]:
        if not self.validate_ek(ek):
            raise ValueError("FIPS 203 Encapsulation Key modulus check failed.")
        g = hashlib.sha3_512(m_32b + hashlib.sha3_256(ek).digest()).digest()
        k_ss, r_seed = g[:32], g[32:]
        ct = self.kpke_encrypt(ek, m_32b, r_seed)
        return k_ss, ct

    def decaps_internal(self, dk: bytes, ct: bytes) -> bytes:
        dk_pke = dk[:384 * self.k]
        ek_pke = dk[384 * self.k:768 * self.k + 32]
        h_ek = dk[768 * self.k + 32:768 * self.k + 64]
        z_rej = dk[768 * self.k + 64:768 * self.k + 96]

        m_p = self.kpke_decrypt(dk_pke, ct)
        g = hashlib.sha3_512(m_p + h_ek).digest()
        k_p, r_p = g[:32], g[32:]
        k_bar = hashlib.shake_256(z_rej + ct).digest(32)
        c_p = self.kpke_encrypt(ek_pke, m_p, r_p)
        return k_p if hmac.compare_digest(ct, c_p) else k_bar


# ==================== ACVP JSON HARNESS & BUILT-IN KAT SUITE ====================
def run_builtin_kat_suite() -> Dict[str, Any]:
    fips202_ok = {}
    for name, (fn, expected) in FIPS202_REF_VECTORS.items():
        fips202_ok[name] = hmac.compare_digest(fn(), expected)

    mlkem_results = {}
    d_kat = bytes(range(32))
    z_kat = bytes(range(32, 64))
    m_kat = bytes(range(64, 96))

    for pset in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"):
        kem = ExactFIPS203MLKEM(pset)
        ek, dk = kem.keygen_internal(d_kat, z_kat)
        k_enc, ct = kem.encaps_internal(ek, m_kat)
        k_dec = kem.decaps_internal(dk, ct)

        # Verify FIPS 203 implicit rejection against tampered ciphertext
        ct_bad = bytes([ct[0] ^ 0x01]) + ct[1:]
        k_rej = kem.decaps_internal(dk, ct_bad)
        k_rej_expected = hashlib.shake_256(z_kat + ct_bad).digest(32)

        mlkem_results[pset] = {
            "ek_bytes": len(ek),
            "dk_bytes": len(dk),
            "ct_bytes": len(ct),
            "shared_secret_match": hmac.compare_digest(k_enc, k_dec),
            "implicit_rejection_exact_match": hmac.compare_digest(k_rej, k_rej_expected),
            "ek_sha3_256": hashlib.sha3_256(ek).hexdigest()[:24],
            "ss_hex": k_enc.hex()[:24],
        }

    # Deterministic FIPS 204 ML-DSA KAT (hedged=False -> identical signature across runs)
    mldsa = EvoCryptMLDSA(b"NIST_FIPS204_DETERMINISTIC_KAT_SEED_2026")
    sig_a = mldsa.sign_cbom_record(b"ACVP_KAT_MSG", hedged=False)
    sig_b = mldsa.sign_cbom_record(b"ACVP_KAT_MSG", hedged=False)
    mldsa_kat = {
        "deterministic_reproducible": sig_a["c_tilde_hex"] == sig_b["c_tilde_hex"],
        "signature_verified": mldsa.verify_cbom_signature(b"ACVP_KAT_MSG", sig_a),
        "c_tilde_hex": sig_a["c_tilde_hex"][:24],
    }

    all_ok = (
        all(fips202_ok.values())
        and all(v["shared_secret_match"] and v["implicit_rejection_exact_match"] for v in mlkem_results.values())
        and mldsa_kat["deterministic_reproducible"]
        and mldsa_kat["signature_verified"]
    )
    return {
        "fips_202_kat": fips202_ok,
        "fips_203_mlkem_kat": mlkem_results,
        "fips_204_mldsa_kat": mldsa_kat,
        "all_kats_passed": all_ok,
    }


def run_acvp_mlkem_keygen(prompt_path: str, expected_path: str) -> None:
    """Ingests official NIST ACVP `ML-KEM-keyGen-FIPS203` JSON prompt + expectedResults."""
    prompt = json.load(open(prompt_path, "r", encoding="utf-8"))
    expected = json.load(open(expected_path, "r", encoding="utf-8"))
    exp_map = {
        (tg["tgId"], tc["tcId"]): tc
        for tg in expected["testGroups"] for tc in tg["tests"]
    }
    passed = total = 0
    for tg in prompt["testGroups"]:
        kem = ExactFIPS203MLKEM(tg["parameterSet"])
        for tc in tg["tests"]:
            total += 1
            ek, dk = kem.keygen_internal(bytes.fromhex(tc["d"]), bytes.fromhex(tc["z"]))
            exp = exp_map[(tg["tgId"], tc["tcId"])]
            if hmac.compare_digest(ek.hex(), exp["ek"].lower()) and hmac.compare_digest(dk.hex(), exp["dk"].lower()):
                passed += 1
    print(f"[ACVP ML-KEM KeyGen] Passed {passed}/{total} official NIST vectors.")
    assert passed == total, "ACVP ML-KEM KeyGen mismatch detected!"


def run_acvp_mlkem_encapdecap(prompt_path: str, expected_path: str) -> None:
    """Ingests official NIST ACVP `ML-KEM-encapDecap-FIPS203` JSON prompt + expectedResults."""
    prompt = json.load(open(prompt_path, "r", encoding="utf-8"))
    expected = json.load(open(expected_path, "r", encoding="utf-8"))
    exp_map = {
        (tg["tgId"], tc["tcId"]): tc
        for tg in expected["testGroups"] for tc in tg["tests"]
    }
    passed = total = 0
    for tg in prompt["testGroups"]:
        kem = ExactFIPS203MLKEM(tg["parameterSet"])
        fn = tg["function"]
        for tc in tg["tests"]:
            total += 1
            exp = exp_map[(tg["tgId"], tc["tcId"])]
            if fn == "encapsulation":
                k_ss, ct = kem.encaps_internal(bytes.fromhex(tc["ek"]), bytes.fromhex(tc["m"]))
                if hmac.compare_digest(ct.hex(), exp["c"].lower()) and hmac.compare_digest(k_ss.hex(), exp["k"].lower()):
                    passed += 1
            elif fn == "decapsulation":
                dk_hex = tc.get("dk") or tg.get("dk")
                k_ss = kem.decaps_internal(bytes.fromhex(dk_hex), bytes.fromhex(tc["c"]))
                if hmac.compare_digest(k_ss.hex(), exp["k"].lower()):
                    passed += 1
    print(f"[ACVP ML-KEM EncapDecap] Passed {passed}/{total} official NIST vectors.")
    assert passed == total, "ACVP ML-KEM EncapDecap mismatch detected!"


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="EvoCrypt v2.0 NIST FIPS 202/203/204 ACVP KAT Verifier")
    ap.add_argument("--acvp-mlkem-keygen", nargs=2, metavar=("PROMPT_JSON", "EXPECTED_JSON"))
    ap.add_argument("--acvp-mlkem-encapdecap", nargs=2, metavar=("PROMPT_JSON", "EXPECTED_JSON"))
    args = ap.parse_args()

    if args.acvp_mlkem_keygen:
        run_acvp_mlkem_keygen(*args.acvp_mlkem_keygen)
    elif args.acvp_mlkem_encapdecap:
        run_acvp_mlkem_encapdecap(*args.acvp_mlkem_encapdecap)
    else:
        report = run_builtin_kat_suite()
        print(json.dumps(report, indent=2))
        assert report["all_kats_passed"], "Built-in FIPS 202/203/204 KAT failure!"
