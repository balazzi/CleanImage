#!/usr/bin/env python3
"""
EvoCrypt v2.0 Advanced Cryptographic Subsystems:
  - Hardened IND-CCA2 HQC Code-Based KEM (FO Transform, Public-Only Encaps, No Plaintext Leak)
  - Full-Modulus RLWE-BFV Homomorphic Compute Engine (Q=8380417 NTT, T=257, Uniform a_pub)
  - Silicon TEE PCR-Bound Order-d Masked Memory Vault (Fixed Syntax + RAM Zeroization)
  - Singular-Safe GF(257) Anti-Ransomware Erasure Guard
  - Epoch-Wrapped Zero-Trust SQLite Database Shield (Survives Rank Escalation)
"""

import ctypes
import glob
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import platform
import secrets
import sqlite3
import struct
from typing import List, Tuple, Dict, Any

from evocrypt_core import EvoCryptEngine, N
from evocrypt_signatures import (
    Q_DSA as Q_FHE,
    ntt_dsa,
    inv_ntt_dsa,
    ntt_pointwise_dsa,
    poly_add_dsa,
    poly_sub_dsa,
    sample_uniform_dsa_poly,
)

# ======================== 1. IND-CCA2 HQC CODE-BASED KEM ========================
N_HQC = 4099       # Prime ring dimension F_2[X]/(X^4099 - 1)
MSG_BITS = 128
REP_FACTOR = 31    # 128 * 31 = 3968 <= 4099 (corrects up to 15 bit flips per block)
W_SECRET = 15
W_RANDOM = 15
HQC_BYTES = (N_HQC + 7) // 8  # 513 bytes


def _sample_fixed_weight(seed: bytes, domain: bytes, weight: int) -> int:
    poly = 0
    chosen = set()
    ctr = 0
    while len(chosen) < weight:
        raw = hashlib.shake_256(seed + domain + struct.pack("<H", ctr)).digest(256)
        ctr += 1
        for pos in range(0, len(raw) - 3, 4):
            val = struct.unpack_from("<I", raw, pos)[0] % N_HQC
            if val not in chosen:
                chosen.add(val)
                poly |= (1 << val)
                if len(chosen) == weight:
                    break
    return poly


def _sample_uniform_f2(seed: bytes, domain: bytes) -> int:
    raw = hashlib.shake_256(seed + domain).digest(HQC_BYTES)
    return int.from_bytes(raw, "little") & ((1 << N_HQC) - 1)


def _gf2_cyclic_mul(a: int, b: int) -> int:
    res = 0
    mask_n = (1 << N_HQC) - 1
    tmp_b = b
    bit_pos = 0
    while tmp_b:
        if tmp_b & 1:
            shifted = a if bit_pos == 0 else (((a << bit_pos) & mask_n) | (a >> (N_HQC - bit_pos)))
            res ^= shifted
        tmp_b >>= 1
        bit_pos += 1
    return res


def _rep_encode(msg_16b: bytes) -> int:
    m_int = int.from_bytes(msg_16b, "little")
    codeword = 0
    block_mask = (1 << REP_FACTOR) - 1
    for i in range(MSG_BITS):
        if (m_int >> i) & 1:
            codeword |= (block_mask << (i * REP_FACTOR))
    return codeword


def _rep_decode(noisy: int) -> bytes:
    rec = 0
    block_mask = (1 << REP_FACTOR) - 1
    thresh = REP_FACTOR // 2
    for i in range(MSG_BITS):
        chunk = (noisy >> (i * REP_FACTOR)) & block_mask
        if chunk.bit_count() > thresh:
            rec |= (1 << i)
    return rec.to_bytes(16, "little")


class EvoCryptHQCFailoverEngine:
    """IND-CCA2 Fujisaki-Okamoto HQC KEM. Public-only encapsulation; zero plaintext leakage."""

    def __init__(self, master_seed: bytes = b""):
        seed = master_seed if len(master_seed) >= 32 else secrets.token_bytes(32)
        self.x_sec = _sample_fixed_weight(seed, b"HQC_V2_X", W_SECRET)
        self.y_sec = _sample_fixed_weight(seed, b"HQC_V2_Y", W_SECRET)
        self.sigma_reject = hashlib.sha3_256(seed + b"HQC_V2_IMPLICIT_REJECT").digest()
        self.h_pub = _sample_uniform_f2(seed, b"HQC_V2_H")
        self.s_pub = self.x_sec ^ _gf2_cyclic_mul(self.h_pub, self.y_sec)
        self.pk_bytes = self.h_pub.to_bytes(HQC_BYTES, "little") + self.s_pub.to_bytes(HQC_BYTES, "little")
        self.pk_hash = hashlib.sha3_256(self.pk_bytes).digest()

    @staticmethod
    def _pke_enc_det(h_pub: int, s_pub: int, pk_hash: bytes, m_raw: bytes) -> Tuple[int, int, bytes]:
        theta = hashlib.shake_256(m_raw + pk_hash + b"HQC_FO_THETA").digest(32)
        r1 = _sample_fixed_weight(theta, b"R1", W_RANDOM)
        r2 = _sample_fixed_weight(theta, b"R2", W_RANDOM)
        e_err = _sample_fixed_weight(theta, b"ERR", W_RANDOM)
        u_ct = r1 ^ _gf2_cyclic_mul(h_pub, r2)
        v_ct = _rep_encode(m_raw) ^ _gf2_cyclic_mul(s_pub, r2) ^ e_err
        d_tag = hashlib.sha3_256(m_raw + b"HQC_FO_D").digest()
        return u_ct, v_ct, d_tag

    def encapsulate_code_based(self) -> Tuple[Dict[str, Any], bytes]:
        """Uses ONLY public parameters (h_pub, s_pub, pk_hash). Never leaks m_raw."""
        m_raw = secrets.token_bytes(16)
        u_ct, v_ct, d_tag = self._pke_enc_det(self.h_pub, self.s_pub, self.pk_hash, m_raw)
        ct_bytes = u_ct.to_bytes(HQC_BYTES, "little") + v_ct.to_bytes(HQC_BYTES, "little") + d_tag
        shared_key = hashlib.shake_256(m_raw + ct_bytes).digest(32)
        return {"u": u_ct, "v": v_ct, "d_hex": d_tag.hex()}, shared_key

    def decapsulate_code_based(self, ciphertext: Dict[str, Any]) -> bytes:
        """IND-CCA2 FO decapsulation with re-encryption check and implicit rejection."""
        u_ct, v_ct = ciphertext["u"], ciphertext["v"]
        d_tag = bytes.fromhex(ciphertext["d_hex"])
        noisy = v_ct ^ _gf2_cyclic_mul(u_ct, self.y_sec)
        m_prime = _rep_decode(noisy)

        u_re, v_re, d_re = self._pke_enc_det(self.h_pub, self.s_pub, self.pk_hash, m_prime)
        ct_in = u_ct.to_bytes(HQC_BYTES, "little") + v_ct.to_bytes(HQC_BYTES, "little") + d_tag
        ct_re = u_re.to_bytes(HQC_BYTES, "little") + v_re.to_bytes(HQC_BYTES, "little") + d_re

        k_ok = hashlib.shake_256(m_prime + ct_in).digest(32)
        k_rej = hashlib.shake_256(self.sigma_reject + ct_in).digest(32)
        return k_ok if hmac.compare_digest(ct_in, ct_re) else k_rej

    @staticmethod
    def combine_lattice_and_code_keys(k_lwe: bytes, k_hqc: bytes, epoch: int) -> bytes:
        return hashlib.shake_256(
            b"EVOCRYPT_V2_DUAL_COMBINER|" + struct.pack("<Q", epoch) + k_lwe + k_hqc
        ).digest(32)


# ======================== 2. FULL-MODULUS RLWE-BFV FHE ========================
T_PLAIN_FHE = 257
DELTA_FHE = Q_FHE // T_PLAIN_FHE  # 32608 -> massive noise budget (> 16,300)


def _sample_ternary_fhe(seed: bytes, nonce: int) -> List[int]:
    raw = hashlib.shake_256(seed + struct.pack("<I", nonce)).digest(N)
    return [(Q_FHE - 1) if (b % 3) == 2 else (b % 3) for b in raw]


def _fhe_mul(a: List[int], b: List[int]) -> List[int]:
    return inv_ntt_dsa(ntt_pointwise_dsa(ntt_dsa(a), ntt_dsa(b)))


class EvoCryptFHEBlindCompute:
    """NTT-Accelerated Scale-Invariant RLWE-BFV over Q=8380417 with uniform public a_pub."""

    def __init__(self, master_seed: bytes = b""):
        seed = master_seed if len(master_seed) >= 32 else secrets.token_bytes(32)
        self.s_sec = _sample_ternary_fhe(seed, 1)
        # Uniform a_pub over Z_8380417 (fixes small-a LWE break)
        self.a_pub = inv_ntt_dsa(sample_uniform_dsa_poly(seed, 0, 0))
        e_init = _sample_ternary_fhe(seed, 3)
        self.b_pub = poly_add_dsa(_fhe_mul(self.a_pub, self.s_sec), e_init)

    def encrypt_vector(self, plain_coeffs: List[int]) -> Tuple[List[int], List[int]]:
        m_poly = [(plain_coeffs[i] % T_PLAIN_FHE) if i < len(plain_coeffs) else 0 for i in range(N)]
        eph = secrets.token_bytes(32)
        u = _sample_ternary_fhe(eph, 10)
        e1 = _sample_ternary_fhe(eph, 11)
        e2 = _sample_ternary_fhe(eph, 12)
        c0 = poly_add_dsa(poly_add_dsa(_fhe_mul(self.b_pub, u), e1), [(DELTA_FHE * m) % Q_FHE for m in m_poly])
        c1 = poly_sub_dsa(e2, _fhe_mul(self.a_pub, u))
        return c0, c1

    @staticmethod
    def homomorphic_add(ct1: Tuple[List[int], List[int]], ct2: Tuple[List[int], List[int]]) -> Tuple[List[int], List[int]]:
        return poly_add_dsa(ct1[0], ct2[0]), poly_add_dsa(ct1[1], ct2[1])

    @staticmethod
    def homomorphic_scalar_mul(ct: Tuple[List[int], List[int]], scalar: int) -> Tuple[List[int], List[int]]:
        k = scalar % T_PLAIN_FHE
        return [(c * k) % Q_FHE for c in ct[0]], [(c * k) % Q_FHE for c in ct[1]]

    def decrypt_vector(self, ct: Tuple[List[int], List[int]], length: int = 8) -> List[int]:
        noisy = poly_add_dsa(ct[0], _fhe_mul(ct[1], self.s_sec))
        return [((noisy[i] * T_PLAIN_FHE + (Q_FHE // 2)) // Q_FHE) % T_PLAIN_FHE for i in range(length)]


# ======================== 3. SILICON TEE ORDER-d MASKED VAULT ========================
def zeroize_bytearray(buf: bytearray) -> None:
    """Best-effort in-place RAM scrubbing via ctypes.memset."""
    if len(buf) > 0:
        c_buf = (ctypes.c_char * len(buf)).from_buffer(buf)
        ctypes.memset(ctypes.addressof(c_buf), 0, len(buf))


class EvoCryptSiliconTEEVault:
    """
    Hardware-Aware PCR-Sealed Order-d Boolean Masked Memory Vault:
      - Mode 1 (`AMD_SEV_SNP_HARDWARE`): Binds shares to live `/dev/sev-guest` launch measurement.
      - Mode 2 (`TPM_2_0_HARDWARE_PCR`): Binds shares to live `/dev/tpmrm0` SHA-256 PCR0..PCR7.
      - Mode 0 (`OS_KERNEL_SOFTWARE_PCR`): Software fallback (blocked if `require_hardware_tee=True`).
    """

    def __init__(
        self,
        secret_key_32b: bytes,
        masking_order_d: int = 4,
        require_hardware_tee: bool = False,
    ):
        if len(secret_key_32b) != 32:
            raise ValueError("Secret key must be exactly 32 bytes.")
        self.order_d = masking_order_d
        self.require_hardware_tee = require_hardware_tee
        self._hw_lib = self._load_hw_attest_lib()
        self.pcr_digest, self.attestation_mode = self._measure_silicon_pcr()
        self.shares: List[bytearray] = self._split_shares(secret_key_32b)
        self.remask_counter = 0

    @staticmethod
    def _load_hw_attest_lib() -> Any:
        base_dir = Path(__file__).resolve().parent
        rel_patterns = [
            "evocrypt_hw_attest/target/release/libevocrypt_hw_attest.*",
            "evocrypt_hw_attest/target/release/evocrypt_hw_attest.*",
            "libevocrypt_hw_attest.*",
            "evocrypt_hw_attest.*",
        ]
        search_patterns = [str(base_dir / pat) for pat in rel_patterns] + rel_patterns
        libs = [p for pat in search_patterns for p in glob.glob(pat) if p.endswith((".so", ".dylib", ".dll"))]
        if not libs:
            return None
        try:
            lib = ctypes.CDLL(os.path.abspath(libs[0]))
            lib.evocrypt_hw_measure_silicon_ffi.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
            lib.evocrypt_hw_measure_silicon_ffi.restype = ctypes.c_uint32
            if hasattr(lib, "evocrypt_hw_get_sevsnp_raw_report_ffi"):
                lib.evocrypt_hw_get_sevsnp_raw_report_ffi.argtypes = [
                    ctypes.c_char_p, ctypes.c_uint32, ctypes.c_char_p
                ]
                lib.evocrypt_hw_get_sevsnp_raw_report_ffi.restype = ctypes.c_uint32
            return lib
        except OSError:
            return None

    def _measure_silicon_pcr(self) -> Tuple[bytes, str]:
        if self._hw_lib is not None:
            fresh_nonce = secrets.token_bytes(64)
            out_digest = ctypes.create_string_buffer(32)
            mode_rc = self._hw_lib.evocrypt_hw_measure_silicon_ffi(fresh_nonce, out_digest)
            if mode_rc == 1:
                return hashlib.sha3_256(b"AMD_SEV_SNP|" + out_digest.raw).digest(), "AMD_SEV_SNP_HARDWARE"
            if mode_rc == 2:
                return hashlib.sha3_256(b"TPM_2_0_PCR|" + out_digest.raw).digest(), "TPM_2_0_HARDWARE_PCR"

        if self.require_hardware_tee:
            raise RuntimeError("HARDWARE_TEE_REQUIRED: Neither /dev/sev-guest nor /dev/tpmrm0 is available.")

        hw_probes = [platform.machine(), platform.system(), platform.release()]
        for sys_path in ("/sys/class/tpm/tpm0/tpm_version_major", "/sys/kernel/security/tpm0/binary_bios_measurements"):
            if os.path.exists(sys_path):
                hw_probes.append(f"HW_NODE_PRESENT:{sys_path}")
        return hashlib.sha3_256("|".join(hw_probes).encode("utf-8")).digest(), "OS_KERNEL_SOFTWARE_PCR"

    def fetch_raw_sevsnp_report(self, challenge_nonce_64: bytes, vmpl: int = 0) -> Any:
        if self._hw_lib is None or not hasattr(self._hw_lib, "evocrypt_hw_get_sevsnp_raw_report_ffi"):
            return None
        if len(challenge_nonce_64) != 64:
            raise ValueError("Challenge nonce must be exactly 64 bytes.")
        out_rep = ctypes.create_string_buffer(1184)
        rc = self._hw_lib.evocrypt_hw_get_sevsnp_raw_report_ffi(challenge_nonce_64, vmpl, out_rep)
        return out_rep.raw if rc == 0 else None

    def get_attestation_metadata(self) -> Dict[str, Any]:
        return {
            "hw_attestation_mode": self.attestation_mode,
            "hw_pcr_digest_prefix": self.pcr_digest.hex()[:24],
            "masking_order_d": self.order_d,
            "remask_counter": self.remask_counter,
        }

    def _split_shares(self, secret: bytes) -> List[bytearray]:
        sealed = bytearray(s ^ p for s, p in zip(secret, self.pcr_digest))
        shares = [bytearray(secrets.token_bytes(32)) for _ in range(self.order_d)]
        for sh in shares:
            for i in range(32):
                sealed[i] ^= sh[i]
        shares.append(sealed)
        return shares

    def rotate_ephemeral_masks_in_place(self) -> None:
        for i in range(self.order_d):
            delta = bytearray(secrets.token_bytes(32))
            for b_idx in range(32):
                self.shares[i][b_idx] ^= delta[b_idx]
                self.shares[i + 1][b_idx] ^= delta[b_idx]
            zeroize_bytearray(delta)
        self.remask_counter += 1

    def execute_masked_xor_transform(self, input_32b: bytes) -> bytes:
        self.rotate_ephemeral_masks_in_place()
        current_pcr, current_mode = self._measure_silicon_pcr()
        if current_mode != self.attestation_mode or not hmac.compare_digest(current_pcr, self.pcr_digest):
            raise RuntimeError(
                f"SILICON_TEE_ATTESTATION_FAILURE: Drift detected ({self.attestation_mode} -> {current_mode})!"
            )
        acc = bytearray(input_32b)
        for sh in self.shares:
            for i in range(32):
                acc[i] ^= sh[i]
        for i in range(32):
            acc[i] ^= current_pcr[i]
        out = bytes(acc)
        zeroize_bytearray(acc)
        return out

    def wipe(self) -> None:
        for sh in self.shares:
            zeroize_bytearray(sh)


# ======================== 4. SINGULAR-SAFE GF(257) FILE GUARD ========================
F_PRIME = 257


def _gf257_inv(a: int) -> int:
    v = a % F_PRIME
    if v == 0:
        raise ZeroDivisionError("Zero has no multiplicative inverse in GF(257).")
    return pow(v, F_PRIME - 2, F_PRIME)


def _mat_invert_gf257(matrix: List[List[int]]) -> List[List[int]]:
    k = len(matrix)
    aug = [[matrix[r][c] % F_PRIME for c in range(k)] + [1 if r == c else 0 for c in range(k)] for r in range(k)]
    for i in range(k):
        if aug[i][i] == 0:
            for swap_r in range(i + 1, k):
                if aug[swap_r][i] != 0:
                    aug[i], aug[swap_r] = aug[swap_r], aug[i]
                    break
            else:
                raise ValueError("SINGULAR_MATRIX: Submatrix is not invertible over GF(257).")
        inv_piv = _gf257_inv(aug[i][i])
        aug[i] = [(v * inv_piv) % F_PRIME for v in aug[i]]
        for r in range(k):
            if r != i and aug[r][i] != 0:
                f = aug[r][i]
                aug[r] = [(aug[r][c] - f * aug[i][c]) % F_PRIME for c in range(2 * k)]
    return [row[k:] for row in aug]


class EvoCryptRansomwareFileGuard:
    def __init__(self, data_shards_k: int = 4, parity_shards_m: int = 2):
        self.k = data_shards_k
        self.m = parity_shards_m
        self.total_n = self.k + self.m
        self.generator_matrix = [[1 if r == c else 0 for c in range(self.k)] for r in range(self.k)]
        for r in range(self.m):
            self.generator_matrix.append([_gf257_inv((self.k + r + 1) + c + 20) for c in range(self.k)])

    @staticmethod
    def _hash_shard(shard: List[int]) -> str:
        packed = struct.pack(f">{len(shard)}H", *[v % F_PRIME for v in shard])
        return hashlib.sha3_256(packed).hexdigest()

    @staticmethod
    def shannon_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        n = len(data)
        return -sum((c / n) * math.log2(c / n) for c in counts if c > 0)

    def encode_protected_vault(self, payload: bytes) -> Dict[str, Any]:
        orig_len = len(payload)
        pad_len = (self.k - (orig_len % self.k)) % self.k
        padded = payload + b"\x00" * pad_len
        chunk_size = len(padded) // self.k
        data_shards = [list(padded[i * chunk_size:(i + 1) * chunk_size]) for i in range(self.k)]
        all_shards = [
            [sum(self.generator_matrix[r][c] * data_shards[c][pos] for c in range(self.k)) % F_PRIME for pos in range(chunk_size)]
            for r in range(self.total_n)
        ]
        return {
            "orig_len": orig_len,
            "chunk_size": chunk_size,
            "shards": all_shards,
            "shard_hashes": [self._hash_shard(s) for s in all_shards],
            "master_sha3_256": hashlib.sha3_256(payload).hexdigest(),
        }

    def inspect_and_auto_heal_vault(self, vault: Dict[str, Any]) -> Tuple[bytes, Dict[str, Any]]:
        shards, expected = vault["shards"], vault["shard_hashes"]
        chunk_size = vault["chunk_size"]
        surviving, corrupted, alerts = [], [], []
        for idx, sh in enumerate(shards):
            if not hmac.compare_digest(self._hash_shard(sh), expected[idx]):
                corrupted.append(idx)
                ent = self.shannon_entropy(bytes(v & 0xFF for v in sh))
                if ent > 7.4:
                    alerts.append((idx, round(ent, 4)))
            else:
                surviving.append(idx)
        if len(surviving) < self.k:
            raise RuntimeError("UNRECOVERABLE_FAULT: Fewer than k healthy shards.")
        chosen = surviving[:self.k]
        inv_mat = _mat_invert_gf257([self.generator_matrix[r] for r in chosen])
        rec_data = [
            [sum(inv_mat[c][r_i] * shards[sid][pos] for r_i, sid in enumerate(chosen)) % F_PRIME for pos in range(chunk_size)]
            for c in range(self.k)
        ]
        for bad in corrupted:
            rw = self.generator_matrix[bad]
            shards[bad] = [sum(rw[c] * rec_data[c][pos] for c in range(self.k)) % F_PRIME for pos in range(chunk_size)]
        flat = bytes(v for sh in rec_data for v in sh)[:vault["orig_len"]]
        ok = hmac.compare_digest(hashlib.sha3_256(flat).hexdigest(), vault["master_sha3_256"])
        return flat, {
            "ransomware_or_tamper_detected": len(corrupted) > 0,
            "quarantined_and_healed_shards": corrupted,
            "high_entropy_ransomware_alerts": alerts,
            "lossless_gf257_recovery_verified": ok,
        }


# ======================== 5. EPOCH-WRAPPED ZERO-TRUST SQL SHIELD ========================
class EvoCryptDatabaseShield:
    """Uses Silicon TEE Order-d KEK -> Epoch-DEK hierarchy so rank escalations never brick old rows."""

    def __init__(self, db_path: str = ":memory:", engine: EvoCryptEngine = None):
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.engine = engine or EvoCryptEngine(initial_k=4, initial_eta=2)
        self.tee_kek = EvoCryptSiliconTEEVault(self.engine.immutable_root_kek, masking_order_d=4)
        with self.conn:
            self.conn.execute("""
                CREATE TABLE IF NOT EXISTS sovereign_vault_records (
                    record_id TEXT PRIMARY KEY,
                    symplectic_epoch INTEGER NOT NULL,
                    nonce_hex TEXT NOT NULL,
                    wrapped_dek_hex TEXT NOT NULL,
                    ciphertext_hex TEXT NOT NULL,
                    cbom_attestation_hash TEXT NOT NULL,
                    row_mac_sha3_256 TEXT NOT NULL
                )
            """)

    def _wrap_or_unwrap_dek(self, dek_or_wrapped: bytes, salt_context: bytes) -> bytes:
        mask_in = hashlib.sha3_256(salt_context).digest()
        kek_stream = self.tee_kek.execute_masked_xor_transform(mask_in)
        return bytes(a ^ b for a, b in zip(dek_or_wrapped, kek_stream))

    def insert_protected_record(self, record_id: str, sensitive_record: Dict[str, Any]) -> Dict[str, Any]:
        plaintext = json.dumps(sensitive_record, sort_keys=True).encode("utf-8")
        cycle_res, att = self.engine.autonomous_cycle_and_encapsulate(plaintext)
        nonce = secrets.token_bytes(16)
        row_dek = secrets.token_bytes(32)
        aad = f"{record_id}|{cycle_res['epoch']}|{nonce.hex()}|{att.attestation_hash}".encode("utf-8")
        wrapped_dek = self._wrap_or_unwrap_dek(row_dek, aad)

        keystream = hashlib.shake_256(row_dek + nonce).digest(len(plaintext))
        ciphertext = bytes(p ^ k for p, k in zip(plaintext, keystream))
        row_mac = hmac.new(row_dek, aad + wrapped_dek + ciphertext, hashlib.sha3_256).hexdigest()

        with self.conn:
            self.conn.execute(
                """INSERT OR REPLACE INTO sovereign_vault_records
                   (record_id, symplectic_epoch, nonce_hex, wrapped_dek_hex, ciphertext_hex, cbom_attestation_hash, row_mac_sha3_256)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (record_id, cycle_res["epoch"], nonce.hex(), wrapped_dek.hex(), ciphertext.hex(), att.attestation_hash, row_mac),
            )
        return {"record_id": record_id, "epoch": cycle_res["epoch"], "cbom_attestation_hash": att.attestation_hash, "row_mac": row_mac}

    def fetch_and_verify_record(self, record_id: str) -> Dict[str, Any]:
        row = self.conn.execute(
            "SELECT symplectic_epoch, nonce_hex, wrapped_dek_hex, ciphertext_hex, cbom_attestation_hash, row_mac_sha3_256 FROM sovereign_vault_records WHERE record_id = ?",
            (record_id,),
        ).fetchone()
        if not row:
            raise KeyError(f"Record '{record_id}' not found.")
        epoch, nonce_hex, wrapped_hex, ct_hex, cbom_hash, stored_mac = row
        nonce, wrapped_dek, ct = bytes.fromhex(nonce_hex), bytes.fromhex(wrapped_hex), bytes.fromhex(ct_hex)
        aad = f"{record_id}|{epoch}|{nonce_hex}|{cbom_hash}".encode("utf-8")
        row_dek = self._wrap_or_unwrap_dek(wrapped_dek, aad)

        expected_mac = hmac.new(row_dek, aad + wrapped_dek + ct, hashlib.sha3_256).hexdigest()
        if not hmac.compare_digest(stored_mac, expected_mac):
            raise RuntimeError(f"ZERO_TRUST_DB_ALERT: Tampering detected on '{record_id}'!")
        keystream = hashlib.shake_256(row_dek + nonce).digest(len(ct))
        return json.loads(bytes(c ^ k for c, k in zip(ct, keystream)).decode("utf-8"))
