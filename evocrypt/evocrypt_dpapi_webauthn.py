#!/usr/bin/env python3
"""
EvoCrypt v2.0 Zero-Dependency Windows DPAPI Secret Vault & WebAuthn FIDO2 Release Gate
Implements:
  1. Native Win32 DPAPI (`crypt32.dll`) via `ctypes` with optional domain entropy & RAM scrubbing
  2. Complete NIST P-256 (secp256r1) ES256 ECDSA + RFC 8949 CBOR/COSE EC2 Key Parser
  3. WebAuthn Level 2/3 Assertion Verifier (RP ID hash, UP/UV flags, anti-clone signCount,
     origin pinning, single-use artifact-bound challenge)

Zero external dependencies (Python 3 standard library only).
Run full cryptographic + red-team self-test:
  python3 evocrypt_dpapi_webauthn.py --selftest
"""

import base64
import ctypes
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import time
from dataclasses import dataclass, asdict
from typing import Dict, Any, Tuple, Optional, Set, List

# ==================== 1. NIST P-256 (secp256r1) CURVE CONSTANTS ====================
P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

AUTH_FLAG_UP = 0x01  # User Present (physical hardware touch)
AUTH_FLAG_UV = 0x04  # User Verified (PIN / biometric)


def _zeroize(buf: bytearray) -> None:
    if buf:
        c_buf = (ctypes.c_char * len(buf)).from_buffer(buf)
        ctypes.memset(ctypes.addressof(c_buf), 0, len(buf))


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    pad = "=" * ((4 - (len(text) % 4)) % 4)
    return base64.urlsafe_b64decode(text + pad)


# ==================== 2. NATIVE WINDOWS DPAPI (crypt32.dll) ====================
class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.c_uint32),
        ("pbData", ctypes.c_void_p),
    ]


class WindowsDPAPISecretStore:
    """
    Zero-dependency Windows DPAPI encryption/decryption wrapper using `crypt32.dll`.
    Binds local signing keys to the active Windows user (or machine) DPAPI master key
    plus an EvoCrypt domain-separation entropy blob.
    """

    CRYPTPROTECT_UI_FORBIDDEN = 0x01
    CRYPTPROTECT_LOCAL_MACHINE = 0x04

    def __init__(self, domain_entropy: bytes = b"EVOCRYPT_V2_DPAPI_SOVEREIGN_ENTROPY", machine_scope: bool = False):
        self.domain_entropy = hashlib.sha3_256(domain_entropy).digest()
        self.flags = self.CRYPTPROTECT_UI_FORBIDDEN | (self.CRYPTPROTECT_LOCAL_MACHINE if machine_scope else 0)

    @staticmethod
    def is_available() -> bool:
        return os.name == "nt"

    def protect_bytes(self, plaintext: bytes, description: str = "EvoCrypt-v2-Key") -> bytes:
        if os.name != "nt":
            raise NotImplementedError("Windows DPAPI requires Windows (os.name == 'nt').")
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        in_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
        ent_buf = ctypes.create_string_buffer(self.domain_entropy, len(self.domain_entropy))
        in_blob = _DataBlob(len(plaintext), ctypes.cast(in_buf, ctypes.c_void_p))
        ent_blob = _DataBlob(len(self.domain_entropy), ctypes.cast(ent_buf, ctypes.c_void_p))
        out_blob = _DataBlob()

        ok = crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            ctypes.c_wchar_p(description),
            ctypes.byref(ent_blob),
            None,
            None,
            self.flags,
            ctypes.byref(out_blob),
        )
        ctypes.memset(ctypes.addressof(in_buf), 0, len(plaintext))
        if not ok:
            raise OSError(f"DPAPI CryptProtectData failed (WinError={ctypes.GetLastError()})")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(out_blob.pbData)

    def unprotect_bytes(self, ciphertext: bytes) -> bytearray:
        """Returns a mutable `bytearray` so callers can zeroize RAM immediately after use."""
        if os.name != "nt":
            raise NotImplementedError("Windows DPAPI requires Windows (os.name == 'nt').")
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        in_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
        ent_buf = ctypes.create_string_buffer(self.domain_entropy, len(self.domain_entropy))
        in_blob = _DataBlob(len(ciphertext), ctypes.cast(in_buf, ctypes.c_void_p))
        ent_blob = _DataBlob(len(self.domain_entropy), ctypes.cast(ent_buf, ctypes.c_void_p))
        out_blob = _DataBlob()

        ok = crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(ent_blob),
            None,
            None,
            self.CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            raise OSError(f"DPAPI CryptUnprotectData failed (WinError={ctypes.GetLastError()})")
        try:
            raw = bytearray(ctypes.string_at(out_blob.pbData, out_blob.cbData))
            ctypes.memset(out_blob.pbData, 0, out_blob.cbData)
            return raw
        finally:
            kernel32.LocalFree(out_blob.pbData)


# ==================== 3. ZERO-DEPENDENCY NIST P-256 ES256 & COSE CBOR ====================
def _p256_on_curve(x: int, y: int) -> bool:
    return 0 <= x < P256_P and 0 <= y < P256_P and (y * y - (x * x * x + P256_A * x + P256_B)) % P256_P == 0


def _p256_double(pt: Tuple[int, int, int]) -> Tuple[int, int, int]:
    x1, y1, z1 = pt
    if z1 == 0 or y1 == 0:
        return (0, 1, 0)
    z1_sq = (z1 * z1) % P256_P
    m = (3 * (x1 - z1_sq) * (x1 + z1_sq)) % P256_P
    y1_sq = (y1 * y1) % P256_P
    s = (4 * x1 * y1_sq) % P256_P
    x3 = (m * m - 2 * s) % P256_P
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % P256_P
    z3 = (2 * y1 * z1) % P256_P
    return (x3, y3, z3)


def _p256_add(p1: Tuple[int, int, int], p2: Tuple[int, int, int]) -> Tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1_sq = (z1 * z1) % P256_P
    z2_sq = (z2 * z2) % P256_P
    u1 = (x1 * z2_sq) % P256_P
    u2 = (x2 * z1_sq) % P256_P
    s1 = (y1 * z2_sq * z2) % P256_P
    s2 = (y2 * z1_sq * z1) % P256_P
    if u1 == u2:
        return _p256_double(p1) if s1 == s2 else (0, 1, 0)
    h = (u2 - u1) % P256_P
    r = (s2 - s1) % P256_P
    h2 = (h * h) % P256_P
    h3 = (h2 * h) % P256_P
    u1h2 = (u1 * h2) % P256_P
    x3 = (r * r - h3 - 2 * u1h2) % P256_P
    y3 = (r * (u1h2 - x3) - s1 * h3) % P256_P
    z3 = (h * z1 * z2) % P256_P
    return (x3, y3, z3)


def _p256_mul(k: int, pt: Tuple[int, int]) -> Optional[Tuple[int, int]]:
    k %= P256_N
    if k == 0:
        return None
    acc = (0, 1, 0)
    addend = (pt[0], pt[1], 1)
    while k:
        if k & 1:
            acc = _p256_add(acc, addend)
        addend = _p256_double(addend)
        k >>= 1
    if acc[2] == 0:
        return None
    zi = pow(acc[2], P256_P - 2, P256_P)
    zi2 = (zi * zi) % P256_P
    return ((acc[0] * zi2) % P256_P, (acc[1] * zi2 * zi) % P256_P)


def _parse_der_ecdsa_sig(der: bytes) -> Tuple[int, int]:
    """Strict canonical ASN.1 DER ECDSA signature parser: SEQUENCE { INTEGER r, INTEGER s }."""
    if len(der) < 8 or der[0] != 0x30:
        raise ValueError("DER_ECDSA_INVALID_SEQ")
    seq_len = der[1]
    if seq_len & 0x80 or len(der) != 2 + seq_len:
        raise ValueError("DER_ECDSA_INVALID_LEN")
    pos = 2
    vals = []
    for _ in range(2):
        if pos + 2 > len(der) or der[pos] != 0x02:
            raise ValueError("DER_ECDSA_EXPECTED_INT")
        ilen = der[pos + 1]
        pos += 2
        if ilen == 0 or pos + ilen > len(der):
            raise ValueError("DER_ECDSA_BAD_INT_LEN")
        raw = der[pos:pos + ilen]
        if raw[0] & 0x80 or (ilen > 1 and raw[0] == 0x00 and not (raw[1] & 0x80)):
            raise ValueError("DER_ECDSA_NON_CANONICAL_INT")
        vals.append(int.from_bytes(raw, "big"))
        pos += ilen
    if pos != len(der):
        raise ValueError("DER_ECDSA_TRAILING_BYTES")
    return vals[0], vals[1]


def verify_es256_der(qx: int, qy: int, message: bytes, der_sig: bytes) -> bool:
    if not _p256_on_curve(qx, qy):
        return False
    try:
        r, s = _parse_der_ecdsa_sig(der_sig)
    except ValueError:
        return False
    if not (1 <= r < P256_N and 1 <= s < P256_N):
        return False
    e = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, P256_N - 2, P256_N)
    p1 = _p256_mul((e * w) % P256_N, (P256_GX, P256_GY))
    p2 = _p256_mul((r * w) % P256_N, (qx, qy))
    if p1 is None or p2 is None:
        return False
    jac = _p256_add((p1[0], p1[1], 1), (p2[0], p2[1], 1))
    if jac[2] == 0:
        return False
    zi = pow(jac[2], P256_P - 2, P256_P)
    rx = (jac[0] * zi * zi) % P256_P
    return (rx % P256_N) == r


def _cbor_decode(buf: bytes, offset: int = 0) -> Tuple[Any, int]:
    """Minimal zero-dependency RFC 8949 CBOR decoder for COSE_Key EC2 structures."""
    initial = buf[offset]
    major, ai = initial >> 5, initial & 0x1F
    pos = offset + 1
    if ai < 24:
        val = ai
    elif ai == 24:
        val, pos = buf[pos], pos + 1
    elif ai == 25:
        val, pos = struct.unpack_from(">H", buf, pos)[0], pos + 2
    elif ai == 26:
        val, pos = struct.unpack_from(">I", buf, pos)[0], pos + 4
    else:
        raise ValueError(f"Unsupported CBOR additional info {ai}")

    if major == 0:
        return val, pos
    if major == 1:
        return -1 - val, pos
    if major == 2:
        return buf[pos:pos + val], pos + val
    if major == 3:
        return buf[pos:pos + val].decode("utf-8"), pos + val
    if major == 4:
        items = []
        for _ in range(val):
            item, pos = _cbor_decode(buf, pos)
            items.append(item)
        return items, pos
    if major == 5:
        m = {}
        for _ in range(val):
            k, pos = _cbor_decode(buf, pos)
            v, pos = _cbor_decode(buf, pos)
            m[k] = v
        return m, pos
    raise ValueError(f"Unsupported CBOR major type {major}")


def parse_cose_es256_key(cose_bytes: bytes) -> Tuple[int, int]:
    """Extracts (qx, qy) from an RFC 8152 COSE_Key map ({1:2, 3:-7, -1:1, -2:X, -3:Y})."""
    obj, _ = _cbor_decode(cose_bytes, 0)
    if not isinstance(obj, dict) or obj.get(1) != 2 or obj.get(3) != -7 or obj.get(-1) != 1:
        raise ValueError("COSE_KEY_NOT_ES256_P256")
    x_b, y_b = obj.get(-2), obj.get(-3)
    if not isinstance(x_b, bytes) or not isinstance(y_b, bytes) or len(x_b) != 32 or len(y_b) != 32:
        raise ValueError("COSE_KEY_INVALID_COORDINATES")
    qx, qy = int.from_bytes(x_b, "big"), int.from_bytes(y_b, "big")
    if not _p256_on_curve(qx, qy):
        raise ValueError("COSE_KEY_NOT_ON_P256")
    return qx, qy


# ==================== 4. WEBAUTHN FIDO2 HARDWARE-KEY RELEASE GATE ====================
@dataclass
class RegisteredFido2Credential:
    credential_id_b64u: str
    operator_name: str
    pub_x: int
    pub_y: int
    sign_count: int = 0


class WebAuthnHardwareReleaseGate:
    """
    Requires a live physical FIDO2 / WebAuthn ES256 hardware-key assertion bound to
    the exact SHA3-256 digest of a release bundle, OTA manifest, or signing operation.
    """

    def __init__(self, rp_id: str, allowed_origins: Set[str], require_uv: bool = True, challenge_ttl_sec: int = 120):
        self.rp_id = rp_id
        self.rp_id_hash = hashlib.sha256(rp_id.encode("utf-8")).digest()
        self.allowed_origins = set(allowed_origins)
        self.require_uv = require_uv
        self.challenge_ttl_sec = challenge_ttl_sec
        self.credentials: Dict[str, RegisteredFido2Credential] = {}
        self._pending_challenges: Dict[str, Dict[str, Any]] = {}

    def register_credential_sec1(self, cred_id: bytes, operator_name: str, sec1_uncompressed_65b: bytes) -> str:
        if len(sec1_uncompressed_65b) != 65 or sec1_uncompressed_65b[0] != 0x04:
            raise ValueError("Expected 65-byte uncompressed SEC1 P-256 public key.")
        qx = int.from_bytes(sec1_uncompressed_65b[1:33], "big")
        qy = int.from_bytes(sec1_uncompressed_65b[33:65], "big")
        if not _p256_on_curve(qx, qy):
            raise ValueError("Public key is not on NIST P-256.")
        cid = b64url_encode(cred_id)
        if cid not in self.credentials and len(self.credentials) >= 512:
            oldest_cid = next(iter(self.credentials))
            self.credentials.pop(oldest_cid, None)
        self.credentials[cid] = RegisteredFido2Credential(cid, operator_name, qx, qy, 0)
        return cid

    def register_credential_cose(self, cred_id: bytes, operator_name: str, cose_cbor: bytes) -> str:
        qx, qy = parse_cose_es256_key(cose_cbor)
        cid = b64url_encode(cred_id)
        if cid not in self.credentials and len(self.credentials) >= 512:
            oldest_cid = next(iter(self.credentials))
            self.credentials.pop(oldest_cid, None)
        self.credentials[cid] = RegisteredFido2Credential(cid, operator_name, qx, qy, 0)
        return cid

    def issue_release_challenge(self, operation: str, artifact_sha3_hex: str) -> Dict[str, Any]:
        """Issues a single-use 32-byte WebAuthn challenge cryptographically bound to the artifact."""
        now_ts = time.time()
        expired = [k for k, v in self._pending_challenges.items() if now_ts > v["expires_at"]]
        for k in expired:
            self._pending_challenges.pop(k, None)
        while len(self._pending_challenges) >= 1024:
            oldest_ch = next(iter(self._pending_challenges))
            self._pending_challenges.pop(oldest_ch, None)

        nonce = secrets.token_bytes(32)
        challenge_bytes = hashlib.sha256(
            b"EVOCRYPT_FIDO2_GATE|" + operation.encode("utf-8") + bytes.fromhex(artifact_sha3_hex) + nonce
        ).digest()
        challenge_b64u = b64url_encode(challenge_bytes)
        self._pending_challenges[challenge_b64u] = {
            "operation": operation,
            "artifact_sha3_hex": artifact_sha3_hex.lower(),
            "expires_at": now_ts + self.challenge_ttl_sec,
        }
        return {
            "rpId": self.rp_id,
            "challenge": challenge_b64u,
            "allowCredentials": [{"type": "public-key", "id": cid} for cid in self.credentials],
            "userVerification": "required" if self.require_uv else "preferred",
            "timeout": self.challenge_ttl_sec * 1000,
        }

    def verify_release_assertion(
        self,
        credential_id_b64u: str,
        authenticator_data: bytes,
        client_data_json: bytes,
        signature_der: bytes,
        expected_artifact_sha3_hex: str,
    ) -> Dict[str, Any]:
        if credential_id_b64u not in self.credentials:
            raise ValueError("FIDO2_UNKNOWN_CREDENTIAL")
        cred = self.credentials[credential_id_b64u]

        # 1. Verify clientDataJSON fields, origin, and single-use challenge binding
        try:
            client_data = json.loads(client_data_json.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError(f"FIDO2_MALFORMED_CLIENT_DATA: {exc}") from exc

        if client_data.get("type") != "webauthn.get":
            raise ValueError("FIDO2_INVALID_CEREMONY_TYPE")
        if client_data.get("origin") not in self.allowed_origins:
            raise ValueError(f"FIDO2_ORIGIN_NOT_ALLOWED: {client_data.get('origin')}")

        ch_b64u = str(client_data.get("challenge", ""))
        pending = self._pending_challenges.pop(ch_b64u, None)  # Atomic single-use consumption
        if pending is None:
            raise ValueError("FIDO2_CHALLENGE_UNKNOWN_OR_REPLAYED")
        if time.time() > pending["expires_at"]:
            raise ValueError("FIDO2_CHALLENGE_EXPIRED")
        if not hmac.compare_digest(pending["artifact_sha3_hex"], expected_artifact_sha3_hex.lower()):
            raise ValueError("FIDO2_ARTIFACT_HASH_MISMATCH")

        # 2. Verify authenticatorData (rpIdHash, physical touch UP, UV, anti-clone signCount)
        if len(authenticator_data) < 37:
            raise ValueError("FIDO2_AUTHDATA_TOO_SHORT")
        if not hmac.compare_digest(authenticator_data[:32], self.rp_id_hash):
            raise ValueError("FIDO2_RP_ID_HASH_MISMATCH")

        flags = authenticator_data[32]
        if (flags & AUTH_FLAG_UP) == 0:
            raise ValueError("FIDO2_PHYSICAL_TOUCH_REQUIRED: UP flag is 0.")
        if self.require_uv and (flags & AUTH_FLAG_UV) == 0:
            raise ValueError("FIDO2_USER_VERIFICATION_REQUIRED: UV flag is 0.")

        new_sign_count = struct.unpack_from(">I", authenticator_data, 33)[0]
        if (new_sign_count > 0 or cred.sign_count > 0) and new_sign_count <= cred.sign_count:
            raise ValueError(f"FIDO2_CLONED_KEY_DETECTED: signCount {new_sign_count} <= {cred.sign_count}")

        # 3. Verify ES256 Signature over authenticatorData || SHA-256(clientDataJSON)
        signed_payload = authenticator_data + hashlib.sha256(client_data_json).digest()
        if not verify_es256_der(cred.pub_x, cred.pub_y, signed_payload, signature_der):
            raise ValueError("FIDO2_ES256_SIGNATURE_INVALID")

        cred.sign_count = new_sign_count
        return {
            "authorized": True,
            "operator": cred.operator_name,
            "credential_id": cred.credential_id_b64u,
            "operation": pending["operation"],
            "artifact_sha3_hex": pending["artifact_sha3_hex"],
            "sign_count": new_sign_count,
            "verified_utc": int(time.time()),
        }


# ==================== 5. SELF-TEST (ES256 + COSE + RED-TEAM + WINDOWS DPAPI) ====================
def _der_int_pos(x: int) -> bytes:
    b = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return bytes([0x02, len(b)]) + b


def _sign_es256_der_test(priv_d: int, msg: bytes) -> bytes:
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    while True:
        k = 1 + secrets.randbelow(P256_N - 1)
        pt = _p256_mul(k, (P256_GX, P256_GY))
        if pt is None:
            continue
        r = pt[0] % P256_N
        s = (pow(k, P256_N - 2, P256_N) * (e + r * priv_d)) % P256_N
        if r != 0 and s != 0:
            body = _der_int_pos(r) + _der_int_pos(s)
            return bytes([0x30, len(body)]) + body


def run_selftest() -> Dict[str, Any]:
    # 1. Generate synthetic FIDO2 ES256 hardware key & encode as COSE CBOR
    priv_d = 1 + secrets.randbelow(P256_N - 1)
    qx, qy = _p256_mul(priv_d, (P256_GX, P256_GY))  # type: ignore
    cose_cbor = (
        b"\xa5"                                         # map(5)
        b"\x01\x02"                                     # 1: 2 (EC2)
        b"\x03\x26"                                     # 3: -7 (ES256)
        b"\x20\x01"                                     # -1: 1 (P-256)
        b"\x21\x58\x20" + qx.to_bytes(32, "big") +      # -2: X
        b"\x22\x58\x20" + qy.to_bytes(32, "big")        # -3: Y
    )

    gate = WebAuthnHardwareReleaseGate(rp_id="evocrypt.sovereign", allowed_origins={"https://evocrypt.sovereign"})
    cid = gate.register_credential_cose(b"YUBIKEY_5C_FIPS_001", "Milan-Release-Officer", cose_cbor)
    artifact_hash = hashlib.sha3_256(b"EVOCRYPT_V2_SBOM_SIGNED_RELEASE").hexdigest()

    def make_assertion(challenge: str, flags: int = AUTH_FLAG_UP | AUTH_FLAG_UV, sc: int = 1, origin: str = "https://evocrypt.sovereign"):
        auth_data = hashlib.sha256(b"evocrypt.sovereign").digest() + bytes([flags]) + struct.pack(">I", sc)
        cdj = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": origin}).encode("utf-8")
        sig = _sign_es256_der_test(priv_d, auth_data + hashlib.sha256(cdj).digest())
        return auth_data, cdj, sig

    def expect_fail(substr: str, fn) -> bool:
        try:
            fn()
            return False
        except ValueError as exc:
            return substr in str(exc)

    req1 = gate.issue_release_challenge("SIGN_RELEASE_V2", artifact_hash)
    ad1, cd1, sg1 = make_assertion(req1["challenge"], sc=1)
    receipt = gate.verify_release_assertion(cid, ad1, cd1, sg1, artifact_hash)

    req2 = gate.issue_release_challenge("SIGN_RELEASE_V2", artifact_hash)
    ad_notouch, cd_notouch, sg_notouch = make_assertion(req2["challenge"], flags=AUTH_FLAG_UV, sc=2)

    req3 = gate.issue_release_challenge("SIGN_RELEASE_V2", artifact_hash)
    ad_clone, cd_clone, sg_clone = make_assertion(req3["challenge"], sc=1)  # signCount not incremented

    req4 = gate.issue_release_challenge("SIGN_RELEASE_V2", artifact_hash)
    ad_orig, cd_orig, sg_orig = make_assertion(req4["challenge"], sc=3, origin="https://evil.example")

    req5 = gate.issue_release_challenge("SIGN_RELEASE_V2", artifact_hash)
    ad_bad, cd_bad, sg_bad = make_assertion(req5["challenge"], sc=4)
    sg_bad = sg_bad[:-1] + bytes([sg_bad[-1] ^ 0x01])

    checks = {
        "cose_es256_valid_touch_pass": receipt["authorized"] and receipt["sign_count"] == 1,
        "challenge_replay_rejected": expect_fail("REPLAYED", lambda: gate.verify_release_assertion(cid, ad1, cd1, sg1, artifact_hash)),
        "missing_physical_touch_rejected": expect_fail("PHYSICAL_TOUCH_REQUIRED", lambda: gate.verify_release_assertion(cid, ad_notouch, cd_notouch, sg_notouch, artifact_hash)),
        "cloned_signcount_rejected": expect_fail("CLONED_KEY_DETECTED", lambda: gate.verify_release_assertion(cid, ad_clone, cd_clone, sg_clone, artifact_hash)),
        "origin_spoof_rejected": expect_fail("ORIGIN_NOT_ALLOWED", lambda: gate.verify_release_assertion(cid, ad_orig, cd_orig, sg_orig, artifact_hash)),
        "tampered_es256_sig_rejected": expect_fail("ES256_SIGNATURE_INVALID", lambda: gate.verify_release_assertion(cid, ad_bad, cd_bad, sg_bad, artifact_hash)),
    }

    dpapi_status = "SKIPPED_NON_WINDOWS"
    if WindowsDPAPISecretStore.is_available():
        store = WindowsDPAPISecretStore()
        secret = secrets.token_bytes(32)
        blob = store.protect_bytes(secret)
        unwrapped = store.unprotect_bytes(blob)
        assert hmac.compare_digest(bytes(unwrapped), secret), "Windows DPAPI roundtrip mismatch!"
        _zeroize(unwrapped)
        dpapi_status = "WINDOWS_CRYPT32_DPAPI_VERIFIED"

    assert all(checks.values()), f"WebAuthn FIDO2 self-test failure: {checks}"
    return {"dpapi_status": dpapi_status, "fido2_checks": checks, "receipt": receipt, "all_passed": True}


if __name__ == "__main__":
    if "--selftest" in sys.argv or len(sys.argv) == 1:
        print(json.dumps(run_selftest(), indent=2))
