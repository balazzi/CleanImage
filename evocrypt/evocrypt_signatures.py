#!/usr/bin/env python3
"""
EvoCrypt v2.0 Cryptographic Authentication & Zero-Knowledge Suite:
  1. Hardened FIPS 204 ML-DSA (bias-free rejection sampling, hedged signing, CT verify)
  2. Hardened FIPS 205 SLH-DSA Multi-Layer Hypertree (65,536 WOTS+ leaves + 128-bit FORS)
  3. Hardened Lyubashevsky Lattice NIZK Compliance Prover (bound to short-norm s_vec & e_vec)
Zero external dependencies.
"""

import hashlib
import hmac
import secrets
import struct
from typing import List, Tuple, Dict, Any

from evocrypt_core import Q, N, ntt_forward, ntt_inverse, ntt_poly_mul, poly_add, poly_sub, center_q

# ======================== 1. FIPS 204 ML-DSA ========================
Q_DSA = 8380417
N_DSA = 256
ZETA_DSA = 1753
INV_256_DSA = 8347681
K_DSA, L_DSA = 4, 4
ETA_DSA = 2
TAU_DSA = 39
BETA_DSA = TAU_DSA * ETA_DSA
GAMMA1_DSA = 1 << 17
GAMMA2_DSA = (Q_DSA - 1) // 88


def _bit_rev_8(x: int) -> int:
    res = 0
    for _ in range(8):
        res = (res << 1) | (x & 1)
        x >>= 1
    return res


ZETAS_DSA: List[int] = [pow(ZETA_DSA, _bit_rev_8(i), Q_DSA) for i in range(N_DSA)]


def center_mod_dsa(val: int) -> int:
    v = val % Q_DSA
    return v - Q_DSA if v > Q_DSA // 2 else v


def poly_inf_norm_dsa(poly: List[int]) -> int:
    return max(abs(center_mod_dsa(c)) for c in poly)


def decompose_dsa(r: int) -> Tuple[int, int]:
    r_plus = r % Q_DSA
    alpha = 2 * GAMMA2_DSA
    r0 = r_plus % alpha
    if r0 > GAMMA2_DSA:
        r0 -= alpha
    if r_plus - r0 == Q_DSA - 1:
        return 0, r0 - 1
    return (r_plus - r0) // alpha, r0


def high_bits(poly: List[int]) -> List[int]:
    return [decompose_dsa(c)[0] for c in poly]


def low_bits(poly: List[int]) -> List[int]:
    return [decompose_dsa(c)[1] for c in poly]


def ntt_dsa(poly: List[int]) -> List[int]:
    a = [c % Q_DSA for c in poly]
    k = 0
    length = 128
    while length >= 1:
        for start in range(0, N_DSA, 2 * length):
            k += 1
            zeta = ZETAS_DSA[k]
            for j in range(start, start + length):
                t = (zeta * a[j + length]) % Q_DSA
                a[j + length] = (a[j] - t) % Q_DSA
                a[j] = (a[j] + t) % Q_DSA
        length >>= 1
    return a


def inv_ntt_dsa(poly: List[int]) -> List[int]:
    a = [c % Q_DSA for c in poly]
    k = 256
    length = 1
    while length < 256:
        for start in range(0, N_DSA, 2 * length):
            k -= 1
            zeta = (-ZETAS_DSA[k]) % Q_DSA
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q_DSA
                a[j + length] = (zeta * (t - a[j + length])) % Q_DSA
        length <<= 1
    return [(x * INV_256_DSA) % Q_DSA for x in a]


def ntt_pointwise_dsa(a_ntt: List[int], b_ntt: List[int]) -> List[int]:
    return [(x * y) % Q_DSA for x, y in zip(a_ntt, b_ntt)]


def poly_add_dsa(a: List[int], b: List[int]) -> List[int]:
    return [(x + y) % Q_DSA for x, y in zip(a, b)]


def poly_sub_dsa(a: List[int], b: List[int]) -> List[int]:
    return [(x - y) % Q_DSA for x, y in zip(a, b)]


def sample_uniform_dsa_poly(rho: bytes, col_j: int, row_i: int) -> List[int]:
    """FIPS 204 Algorithm 30 (RejNTTPoly): Unbiased 23-bit rejection sampling mod 8380417."""
    poly: List[int] = []
    ctr = 0
    while len(poly) < N_DSA:
        raw = hashlib.shake_128(rho + struct.pack("<BBH", col_j, row_i, ctr)).digest(840)
        ctr += 1
        for pos in range(0, len(raw) - 2, 3):
            val = raw[pos] | (raw[pos + 1] << 8) | ((raw[pos + 2] & 0x7F) << 16)
            if val < Q_DSA:
                poly.append(val)
                if len(poly) == N_DSA:
                    break
    return poly


def sample_eta_poly(seed: bytes, nonce: int) -> List[int]:
    poly: List[int] = []
    ctr = 0
    while len(poly) < N_DSA:
        stream = hashlib.shake_256(seed + struct.pack("<HH", nonce, ctr)).digest(272)
        ctr += 1
        for byte in stream:
            for d in (byte & 0x0F, byte >> 4):
                if d < 15 and len(poly) < N_DSA:
                    poly.append((ETA_DSA - (d % 5)) % Q_DSA)
            if len(poly) == N_DSA:
                break
    return poly


def sample_gamma1_poly(seed: bytes, nonce: int) -> List[int]:
    stream = hashlib.shake_256(seed + struct.pack("<H", nonce)).digest(N_DSA * 4)
    mask = (2 * GAMMA1_DSA) - 1
    return [
        (GAMMA1_DSA - (struct.unpack_from("<I", stream, i * 4)[0] & mask)) % Q_DSA
        for i in range(N_DSA)
    ]


def sample_in_ball_dsa(seed: bytes) -> List[int]:
    """Dynamic XOF streaming prevents IndexError regardless of rejection count."""
    chunk_idx = 0
    stream = hashlib.shake_256(seed + struct.pack("<H", chunk_idx)).digest(272)
    signs = struct.unpack_from("<Q", stream, 0)[0]
    pos = 8
    c = [0] * N_DSA
    for i in range(N_DSA - TAU_DSA, N_DSA):
        while True:
            if pos >= len(stream):
                chunk_idx += 1
                stream = hashlib.shake_256(seed + struct.pack("<H", chunk_idx)).digest(272)
                pos = 0
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = (Q_DSA - 1) if (signs & 1) == 1 else 1
        signs >>= 1
    return c


class EvoCryptMLDSA:
    def __init__(self, master_seed: bytes = b""):
        seed = master_seed if len(master_seed) >= 32 else secrets.token_bytes(32)
        self.rho = hashlib.shake_256(seed + b"MLDSA_V2_RHO").digest(32)
        self.key_seed = hashlib.shake_256(seed + b"MLDSA_V2_KEY").digest(64)
        self.k_hedge = hashlib.shake_256(seed + b"MLDSA_V2_HEDGE").digest(32)
        self._keygen()

    def _keygen(self) -> None:
        self.A_ntt = [
            [sample_uniform_dsa_poly(self.rho, j, i) for j in range(L_DSA)]
            for i in range(K_DSA)
        ]
        self.s1 = [sample_eta_poly(self.key_seed, idx) for idx in range(L_DSA)]
        self.s2 = [sample_eta_poly(self.key_seed, L_DSA + idx) for idx in range(K_DSA)]
        self.s1_ntt = [ntt_dsa(p) for p in self.s1]
        self.s2_ntt = [ntt_dsa(p) for p in self.s2]

        self.t, self.t_ntt = [], []
        for i in range(K_DSA):
            acc = [0] * N_DSA
            for j in range(L_DSA):
                acc = poly_add_dsa(acc, ntt_pointwise_dsa(self.A_ntt[i][j], self.s1_ntt[j]))
            t_i = poly_add_dsa(inv_ntt_dsa(acc), self.s2[i])
            self.t.append(t_i)
            self.t_ntt.append(ntt_dsa(t_i))

        t_bytes = b"".join(struct.pack("<I", c) for poly in self.t for c in poly)
        self.tr = hashlib.shake_256(self.rho + t_bytes).digest(64)

    def export_public_key(self) -> Dict[str, Any]:
        return {"rho_hex": self.rho.hex(), "t": self.t, "tr_hex": self.tr.hex()}

    def sign_cbom_record(self, message: bytes, hedged: bool = True) -> Dict[str, Any]:
        mu = hashlib.shake_256(self.tr + message).digest(64)
        rnd = secrets.token_bytes(32) if hedged else (b"\x00" * 32)
        rho_prime = hashlib.shake_256(self.k_hedge + rnd + mu).digest(64)

        kappa = 0
        attempts = 0
        while True:
            attempts += 1
            y = [sample_gamma1_poly(rho_prime, kappa + j) for j in range(L_DSA)]
            kappa = (kappa + L_DSA) & 0xFFFF
            y_ntt = [ntt_dsa(p) for p in y]

            w, w1 = [], []
            for i in range(K_DSA):
                acc = [0] * N_DSA
                for j in range(L_DSA):
                    acc = poly_add_dsa(acc, ntt_pointwise_dsa(self.A_ntt[i][j], y_ntt[j]))
                w_i = inv_ntt_dsa(acc)
                w.append(w_i)
                w1.append(high_bits(w_i))

            w1_bytes = b"".join(struct.pack("<H", c) for poly in w1 for c in poly)
            c_tilde = hashlib.shake_256(mu + w1_bytes).digest(32)
            c_ntt = ntt_dsa(sample_in_ball_dsa(c_tilde))

            z = [
                poly_add_dsa(y[j], inv_ntt_dsa(ntt_pointwise_dsa(c_ntt, self.s1_ntt[j])))
                for j in range(L_DSA)
            ]
            max_z = max(poly_inf_norm_dsa(p) for p in z)
            if max_z >= GAMMA1_DSA - BETA_DSA:
                continue

            r0_norms, diffs = [], []
            for i in range(K_DSA):
                cs2 = inv_ntt_dsa(ntt_pointwise_dsa(c_ntt, self.s2_ntt[i]))
                d = poly_sub_dsa(w[i], cs2)
                diffs.append(d)
                r0_norms.append(poly_inf_norm_dsa(low_bits(d)))

            max_r0 = max(r0_norms)
            if max_r0 >= GAMMA2_DSA - BETA_DSA:
                continue
            if [high_bits(d) for d in diffs] != w1:
                continue

            return {
                "c_tilde_hex": c_tilde.hex(),
                "z": z,
                "rejection_attempts": attempts,
                "max_z_inf_norm": max_z,
                "max_r0_inf_norm": max_r0,
            }

    def verify_cbom_signature(self, message: bytes, signature: Dict[str, Any]) -> bool:
        try:
            c_tilde = bytes.fromhex(signature["c_tilde_hex"])
            z: List[List[int]] = signature["z"]
        except (KeyError, ValueError, TypeError):
            return False

        if len(c_tilde) != 32 or len(z) != L_DSA or any(len(p) != N_DSA for p in z):
            return False
        if any((isinstance(c, bool) or not isinstance(c, int) or c < 0 or c >= Q_DSA) for p in z for c in p):
            return False
        if max(poly_inf_norm_dsa(p) for p in z) >= GAMMA1_DSA - BETA_DSA:
            return False

        mu = hashlib.shake_256(self.tr + message).digest(64)
        c_ntt = ntt_dsa(sample_in_ball_dsa(c_tilde))
        z_ntt = [ntt_dsa(p) for p in z]

        w1_rec = []
        for i in range(K_DSA):
            az_i = [0] * N_DSA
            for j in range(L_DSA):
                az_i = poly_add_dsa(az_i, ntt_pointwise_dsa(self.A_ntt[i][j], z_ntt[j]))
            ct_i = ntt_pointwise_dsa(c_ntt, self.t_ntt[i])
            w1_rec.append(high_bits(inv_ntt_dsa(poly_sub_dsa(az_i, ct_i))))

        w1_bytes = b"".join(struct.pack("<H", c) for poly in w1_rec for c in poly)
        c_tilde_check = hashlib.shake_256(mu + w1_bytes).digest(32)
        return hmac.compare_digest(c_tilde, c_tilde_check)


# ======================== 2. HARDENED FIPS 205 SLH-DSA ========================
SLH_N = 16
SLH_W = 16
SLH_WOTS_LEN = 35
SLH_D_LAYERS = 4      # 4 hypertree layers
SLH_H_PRIME = 4       # 16 leaves per XMSS subtree -> 16^4 = 65,536 total WOTS+ leaves
SLH_FORS_K = 16       # 16 FORS trees * 8 bits = 128-bit digest binding
SLH_FORS_A = 8        # 256 leaves per FORS subtree


def _slh_adrs(layer: int, tree: int, adrs_type: int, kp: int, ch_or_ht: int, hash_or_idx: int) -> bytes:
    return struct.pack(">IQIIII", layer, tree, adrs_type, kp, ch_or_ht, hash_or_idx) + b"\x00\x00\x00\x00"


def _slh_tweak(pk_seed: bytes, adrs: bytes, msg: bytes) -> bytes:
    return hashlib.shake_256(pk_seed + adrs + msg).digest(SLH_N)


def _slh_prf(pk_seed: bytes, sk_seed: bytes, adrs: bytes) -> bytes:
    return hashlib.shake_256(pk_seed + adrs + sk_seed).digest(SLH_N)


def _base16_csum(msg_16b: bytes) -> List[int]:
    digits, csum = [], 0
    for b in msg_16b:
        hi, lo = (b >> 4) & 0xF, b & 0xF
        digits.extend([hi, lo])
        csum += (15 - hi) + (15 - lo)
    digits.extend([(csum >> 8) & 0xF, (csum >> 4) & 0xF, csum & 0xF])
    return digits


def _wots_chain(x: bytes, start: int, steps: int, pk_seed: bytes, layer: int, tree: int, kp: int, ch: int) -> bytes:
    tmp = x
    for s in range(start, start + steps):
        tmp = _slh_tweak(pk_seed, _slh_adrs(layer, tree, 0, kp, ch, s), tmp)
    return tmp


class EvoCryptSLHDSARoot:
    """Hardened Multi-Layer FIPS 205 SLH-DSA Stateless Hash Root (65,536 leaves, 128-bit FORS)."""

    def __init__(self, master_entropy: bytes = b""):
        seed = master_entropy if len(master_entropy) >= 48 else secrets.token_bytes(48)
        self.sk_seed, self.sk_prf, self.pk_seed = seed[:16], seed[16:32], seed[32:48]
        self.pk_root = self._xmss_root_and_auth(SLH_D_LAYERS - 1, 0, 0)[0]

    def _wots_pk(self, layer: int, tree: int, kp: int) -> bytes:
        chains = [
            _wots_chain(_slh_prf(self.pk_seed, self.sk_seed, _slh_adrs(layer, tree, 5, kp, i, 0)),
                        0, 15, self.pk_seed, layer, tree, kp, i)
            for i in range(SLH_WOTS_LEN)
        ]
        return _slh_tweak(self.pk_seed, _slh_adrs(layer, tree, 1, kp, 0, 0), b"".join(chains))

    def _wots_sign(self, msg16: bytes, layer: int, tree: int, kp: int) -> List[bytes]:
        return [
            _wots_chain(_slh_prf(self.pk_seed, self.sk_seed, _slh_adrs(layer, tree, 5, kp, i, 0)),
                        0, d, self.pk_seed, layer, tree, kp, i)
            for i, d in enumerate(_base16_csum(msg16))
        ]

    @staticmethod
    def _wots_pk_from_sig(pk_seed: bytes, sig: List[bytes], msg16: bytes, layer: int, tree: int, kp: int) -> bytes:
        rec = [
            _wots_chain(s_i, d, 15 - d, pk_seed, layer, tree, kp, i)
            for i, (s_i, d) in enumerate(zip(sig, _base16_csum(msg16)))
        ]
        return _slh_tweak(pk_seed, _slh_adrs(layer, tree, 1, kp, 0, 0), b"".join(rec))

    def _xmss_root_and_auth(self, layer: int, tree: int, leaf_idx: int) -> Tuple[bytes, List[bytes]]:
        n_leaves = 1 << SLH_H_PRIME
        level = [self._wots_pk(layer, tree, kp) for kp in range(n_leaves)]
        auth = []
        idx = leaf_idx
        for h in range(SLH_H_PRIME):
            auth.append(level[idx ^ 1])
            level = [
                _slh_tweak(self.pk_seed, _slh_adrs(layer, tree, 2, 0, h + 1, p // 2), level[p] + level[p + 1])
                for p in range(0, len(level), 2)
            ]
            idx >>= 1
        return level[0], auth

    @staticmethod
    def _xmss_root_from_auth(pk_seed: bytes, leaf: bytes, leaf_idx: int, auth: List[bytes], layer: int, tree: int) -> bytes:
        node, idx = leaf, leaf_idx
        for h, sib in enumerate(auth):
            pair = (node + sib) if (idx & 1) == 0 else (sib + node)
            node = _slh_tweak(pk_seed, _slh_adrs(layer, tree, 2, 0, h + 1, idx >> 1), pair)
            idx >>= 1
        return node

    def _fors_sign_and_pk(self, md: bytes, tree_idx: int, kp_idx: int) -> Tuple[List[Dict[str, Any]], bytes]:
        n_leaves = 1 << SLH_FORS_A
        fors_sig, roots = [], []
        for t_i in range(SLH_FORS_K):
            leaf_off = md[t_i] % n_leaves
            sks = [_slh_prf(self.pk_seed, self.sk_seed, _slh_adrs(0, tree_idx, 6, kp_idx, 0, t_i * n_leaves + l)) for l in range(n_leaves)]
            level = [_slh_tweak(self.pk_seed, _slh_adrs(0, tree_idx, 3, kp_idx, 0, t_i * n_leaves + l), sks[l]) for l in range(n_leaves)]
            auth, idx = [], leaf_off
            for h in range(SLH_FORS_A):
                auth.append(level[idx ^ 1].hex())
                level = [
                    _slh_tweak(self.pk_seed, _slh_adrs(0, tree_idx, 3, kp_idx, h + 1, (t_i * (n_leaves >> (h + 1))) + (p // 2)), level[p] + level[p + 1])
                    for p in range(0, len(level), 2)
                ]
                idx >>= 1
            roots.append(level[0])
            fors_sig.append({"leaf_idx": leaf_off, "sk_hex": sks[leaf_off].hex(), "auth_path_hex": auth})
        fors_pk = _slh_tweak(self.pk_seed, _slh_adrs(0, tree_idx, 4, kp_idx, 0, 0), b"".join(roots))
        return fors_sig, fors_pk

    def sign_sovereign_artifact(self, message: bytes) -> Dict[str, Any]:
        opt_rand = secrets.token_bytes(SLH_N)
        r_rand = hashlib.shake_256(self.sk_prf + opt_rand + message).digest(SLH_N)
        digest = hashlib.shake_256(r_rand + self.pk_seed + self.pk_root + message).digest(SLH_FORS_K + 4)
        md = digest[:SLH_FORS_K]
        full_idx = struct.unpack_from(">I", digest, SLH_FORS_K)[0] & ((1 << (SLH_D_LAYERS * SLH_H_PRIME)) - 1)

        tree_idx = full_idx >> SLH_H_PRIME
        leaf_idx = full_idx & ((1 << SLH_H_PRIME) - 1)
        fors_sig, cur_root = self._fors_sign_and_pk(md, tree_idx, leaf_idx)

        ht_sig = []
        t_cur, l_cur = tree_idx, leaf_idx
        for layer in range(SLH_D_LAYERS):
            w_sig = self._wots_sign(cur_root, layer, t_cur, l_cur)
            cur_root, auth = self._xmss_root_and_auth(layer, t_cur, l_cur)
            ht_sig.append({
                "wots_hex": [c.hex() for c in w_sig],
                "auth_hex": [a.hex() for a in auth],
            })
            l_cur = t_cur & ((1 << SLH_H_PRIME) - 1)
            t_cur >>= SLH_H_PRIME

        return {
            "algorithm": "FIPS-205-SLH-DSA-HT4-FORS128",
            "r_hex": r_rand.hex(),
            "fors_sig": fors_sig,
            "ht_sig": ht_sig,
            "pk_seed_hex": self.pk_seed.hex(),
            "pk_root_hex": self.pk_root.hex(),
        }

    @classmethod
    def verify_sovereign_artifact(cls, message: bytes, sig: Dict[str, Any]) -> bool:
        try:
            r_rand = bytes.fromhex(sig["r_hex"])
            pk_seed = bytes.fromhex(sig["pk_seed_hex"])
            pk_root = bytes.fromhex(sig["pk_root_hex"])
            digest = hashlib.shake_256(r_rand + pk_seed + pk_root + message).digest(SLH_FORS_K + 4)
            md = digest[:SLH_FORS_K]
            full_idx = struct.unpack_from(">I", digest, SLH_FORS_K)[0] & ((1 << (SLH_D_LAYERS * SLH_H_PRIME)) - 1)
            tree_idx = full_idx >> SLH_H_PRIME
            leaf_idx = full_idx & ((1 << SLH_H_PRIME) - 1)

            n_leaves = 1 << SLH_FORS_A
            roots = []
            for t_i, entry in enumerate(sig["fors_sig"]):
                l_off = entry["leaf_idx"]
                if l_off != (md[t_i] % n_leaves) or len(entry["auth_path_hex"]) != SLH_FORS_A:
                    return False
                node = _slh_tweak(pk_seed, _slh_adrs(0, tree_idx, 3, leaf_idx, 0, t_i * n_leaves + l_off), bytes.fromhex(entry["sk_hex"]))
                idx = l_off
                for h, sib_hex in enumerate(entry["auth_path_hex"]):
                    sib = bytes.fromhex(sib_hex)
                    adrs = _slh_adrs(0, tree_idx, 3, leaf_idx, h + 1, (t_i * (n_leaves >> (h + 1))) + (idx >> 1))
                    node = _slh_tweak(pk_seed, adrs, (node + sib) if (idx & 1) == 0 else (sib + node))
                    idx >>= 1
                roots.append(node)

            cur_node = _slh_tweak(pk_seed, _slh_adrs(0, tree_idx, 4, leaf_idx, 0, 0), b"".join(roots))
            t_cur, l_cur = tree_idx, leaf_idx
            for layer, ht_entry in enumerate(sig["ht_sig"]):
                w_sig = [bytes.fromhex(x) for x in ht_entry["wots_hex"]]
                auth = [bytes.fromhex(x) for x in ht_entry["auth_hex"]]
                w_pk = cls._wots_pk_from_sig(pk_seed, w_sig, cur_node, layer, t_cur, l_cur)
                cur_node = cls._xmss_root_from_auth(pk_seed, w_pk, l_cur, auth, layer, t_cur)
                l_cur = t_cur & ((1 << SLH_H_PRIME) - 1)
                t_cur >>= SLH_H_PRIME

            return hmac.compare_digest(cur_node, pk_root)
        except (KeyError, ValueError, IndexError):
            return False


# ======================== 3. HARDENED LATTICE NIZK ========================
TAU_ZK = 16
ETA_ZK = 4
BETA_ZK = TAU_ZK * ETA_ZK
GAMMA_ZK = 131072  # 2^17 integer Lyubashevsky mask -> E[attempts] ~ 2.7 across 2*k*256 coords


def _inf_norm_q(poly: List[int]) -> int:
    return max(abs(center_q(c)) for c in poly)


def _inf_norm_z(poly: List[int]) -> int:
    return max(abs(c) for c in poly)


def _sample_zk_mask(seed: bytes, nonce: int) -> List[int]:
    span = 2 * GAMMA_ZK - 1
    limit = (0xFFFFFFFF // span) * span
    out: List[int] = []
    ctr = 0
    while len(out) < N:
        raw = hashlib.shake_256(seed + struct.pack("<II", nonce, ctr)).digest(N * 4)
        ctr += 1
        for pos in range(0, len(raw) - 3, 4):
            v = struct.unpack_from("<I", raw, pos)[0]
            if v < limit:
                out.append((v % span) - (GAMMA_ZK - 1))
                if len(out) == N:
                    break
    return out


def _sample_zk_challenge(commit_seed: bytes) -> List[int]:
    ctr = 0
    stream = hashlib.shake_256(commit_seed + struct.pack("<H", ctr)).digest(256)
    signs = struct.unpack_from("<Q", stream, 0)[0]
    pos = 8
    c = [0] * N
    for i in range(N - TAU_ZK, N):
        while True:
            if pos >= len(stream):
                ctr += 1
                stream = hashlib.shake_256(commit_seed + struct.pack("<H", ctr)).digest(256)
                pos = 0
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = (Q - 1) if (signs & 1) == 1 else 1
        signs >>= 1
    return c


class LatticeZKComplianceProver:
    """Guaranteed-terminating Lyubashevsky NIZK prover over Z[X]/(X^256+1) -> R_3329."""

    @staticmethod
    def generate_nizk_proof(
        A_ntt: List[List[List[int]]], s_vec: List[List[int]], e_vec: List[List[int]],
        b_ntt: List[List[int]], epoch_id: int, max_attempts: int = 2000
    ) -> Dict[str, Any]:
        if max(_inf_norm_q(p) for p in s_vec) > ETA_ZK or max(_inf_norm_q(p) for p in e_vec) > ETA_ZK:
            raise ValueError("NIZK_BOUND_VIOLATION: Secret or error norm exceeds ETA_ZK=4.")

        k_rank = len(s_vec)
        s_ntt = [ntt_forward(p) for p in s_vec]
        e_ntt = [ntt_forward(p) for p in e_vec]
        mask_seed = secrets.token_bytes(32)

        for attempts in range(1, max_attempts + 1):
            nonce = (attempts - 1) * 2 * k_rank
            ys = [_sample_zk_mask(mask_seed, nonce + i) for i in range(k_rank)]
            ye = [_sample_zk_mask(mask_seed, nonce + k_rank + i) for i in range(k_rank)]
            ys_ntt = [ntt_forward([x % Q for x in p]) for p in ys]
            ye_ntt = [ntt_forward([x % Q for x in p]) for p in ye]

            w_ntt = []
            for i in range(k_rank):
                acc = [0] * N
                for j in range(k_rank):
                    acc = poly_add(acc, ntt_poly_mul(A_ntt[i][j], ys_ntt[j]))
                w_ntt.append(poly_add(acc, ye_ntt[i]))

            w_bytes = b"".join(struct.pack("<H", c) for poly in w_ntt for c in poly)
            b_bytes = b"".join(struct.pack("<H", c) for poly in b_ntt for c in poly)
            c_seed = hashlib.shake_256(f"ZK_V2_EPOCH_{epoch_id}".encode() + b_bytes + w_bytes).digest(32)
            c_ntt = ntt_forward(_sample_zk_challenge(c_seed))

            # Since ||c * s||_inf <= TAU_ZK * ETA_ZK = 64 < Q/2 = 1664, center_q recovers exact Z product
            zs = [
                [ys[i][m] + center_q(cs_m) for m, cs_m in enumerate(ntt_inverse(ntt_poly_mul(c_ntt, s_ntt[i])))]
                for i in range(k_rank)
            ]
            ze = [
                [ye[i][m] + center_q(ce_m) for m, ce_m in enumerate(ntt_inverse(ntt_poly_mul(c_ntt, e_ntt[i])))]
                for i in range(k_rank)
            ]
            max_zs = max(_inf_norm_z(p) for p in zs)
            max_ze = max(_inf_norm_z(p) for p in ze)
            if max_zs < GAMMA_ZK - BETA_ZK and max_ze < GAMMA_ZK - BETA_ZK:
                return {
                    "epoch_id": epoch_id,
                    "c_seed_hex": c_seed.hex(),
                    "zs": zs,
                    "ze": ze,
                    "max_zs_norm": max_zs,
                    "max_ze_norm": max_ze,
                    "rejection_attempts": attempts,
                }
        raise RuntimeError("NIZK_REJECTION_LIMIT_EXCEEDED")

    @staticmethod
    def verify_nizk_proof(A_ntt: List[List[List[int]]], b_ntt: List[List[int]], proof: Dict[str, Any]) -> bool:
        k_rank = len(b_ntt)
        zs, ze = proof["zs"], proof["ze"]
        c_seed = bytes.fromhex(proof["c_seed_hex"])
        if len(zs) != k_rank or len(ze) != k_rank:
            return False
        if any(len(p) != N or any(isinstance(x, bool) or not isinstance(x, int) for x in p) for p in zs + ze):
            return False
        if max(_inf_norm_z(p) for p in zs) >= GAMMA_ZK - BETA_ZK or max(_inf_norm_z(p) for p in ze) >= GAMMA_ZK - BETA_ZK:
            return False

        c_ntt = ntt_forward(_sample_zk_challenge(c_seed))
        zs_ntt = [ntt_forward([x % Q for x in p]) for p in zs]
        ze_ntt = [ntt_forward([x % Q for x in p]) for p in ze]
        w_rec = []
        for i in range(k_rank):
            acc = [0] * N
            for j in range(k_rank):
                acc = poly_add(acc, ntt_poly_mul(A_ntt[i][j], zs_ntt[j]))
            w_rec.append(poly_sub(poly_add(acc, ze_ntt[i]), ntt_poly_mul(c_ntt, b_ntt[i])))

        w_bytes = b"".join(struct.pack("<H", c) for poly in w_rec for c in poly)
        b_bytes = b"".join(struct.pack("<H", c) for poly in b_ntt for c in poly)
        check = hashlib.shake_256(f"ZK_V2_EPOCH_{proof['epoch_id']}".encode() + b_bytes + w_bytes).digest(32)
        return hmac.compare_digest(c_seed, check)
