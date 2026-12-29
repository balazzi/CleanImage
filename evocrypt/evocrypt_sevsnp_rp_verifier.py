#!/usr/bin/env python3
"""
EvoCrypt v2.0 Zero-Dependency AMD SEV-SNP Relying-Party Attestation Verifier
Validates:
  1. AMD PKI Chain: Pinned ARK -> ASK -> VCEK via RSASSA-PSS (SHA-384 / MGF1-SHA384)
  2. VCEK Custom X.509v3 Extensions (1.3.6.1.4.1.3704.1.*): hwID, blSPL, teeSPL, snpSPL, ucodeSPL
  3. 1,184-byte AMD SEV-SNP Attestation Report invariants & TCB anti-rollback floors
  4. 512-byte Little-Endian ECDSA P-384 Signature over SHA-384(report[0x000:0x2A0])

Zero external dependencies (Python 3 standard library only).
Run full cryptographic + red-team self-test:
  python3 evocrypt_sevsnp_rp_verifier.py --selftest
"""

import base64
import datetime
import hashlib
import hmac
import json
import secrets
import struct
import sys
import urllib.request
from dataclasses import dataclass, asdict
from typing import Dict, List, Tuple, Optional, Any, Set

# ==================== 1. NIST P-384 (secp384r1) CURVE CONSTANTS ====================
P384_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF
P384_A = P384_P - 3
P384_B = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
P384_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
P384_GX = 0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7
P384_GY = 0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F

# ==================== 2. AMD SEV-SNP ABI & X.509 OIDs ====================
SEV_SNP_REPORT_LEN = 1184
SEV_SNP_SIGNED_LEN = 0x2A0  # 672 bytes
SEV_SNP_SIG_ALGO_ECDSA_P384_SHA384 = 1
SEV_SNP_POLICY_DEBUG_BIT = 1 << 19
SEV_SNP_POLICY_MIGRATE_MA_BIT = 1 << 18

OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_RSASSA_PSS = "1.2.840.113549.1.1.10"
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
OID_SECP384R1 = "1.3.132.0.34"

OID_AMD_PRODUCT_NAME = "1.3.6.1.4.1.3704.1.2"
OID_AMD_BL_SPL = "1.3.6.1.4.1.3704.1.3.1"
OID_AMD_TEE_SPL = "1.3.6.1.4.1.3704.1.3.2"
OID_AMD_SNP_SPL = "1.3.6.1.4.1.3704.1.3.3"
OID_AMD_UCODE_SPL = "1.3.6.1.4.1.3704.1.3.8"
OID_AMD_HW_ID = "1.3.6.1.4.1.3704.1.4"


# ==================== 3. ZERO-DEPENDENCY NIST P-384 ECDSA ====================
def _p384_is_on_curve(x: int, y: int) -> bool:
    if not (0 <= x < P384_P and 0 <= y < P384_P):
        return False
    return (y * y - (x * x * x + P384_A * x + P384_B)) % P384_P == 0


def _p384_jac_double(pt: Tuple[int, int, int]) -> Tuple[int, int, int]:
    x1, y1, z1 = pt
    if z1 == 0 or y1 == 0:
        return (0, 1, 0)
    z1_sq = (z1 * z1) % P384_P
    # a = -3 shortcut: M = 3*(X1 - Z1^2)*(X1 + Z1^2)
    m = (3 * (x1 - z1_sq) * (x1 + z1_sq)) % P384_P
    y1_sq = (y1 * y1) % P384_P
    s = (4 * x1 * y1_sq) % P384_P
    x3 = (m * m - 2 * s) % P384_P
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % P384_P
    z3 = (2 * y1 * z1) % P384_P
    return (x3, y3, z3)


def _p384_jac_add(p1: Tuple[int, int, int], p2: Tuple[int, int, int]) -> Tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1_sq = (z1 * z1) % P384_P
    z2_sq = (z2 * z2) % P384_P
    u1 = (x1 * z2_sq) % P384_P
    u2 = (x2 * z1_sq) % P384_P
    s1 = (y1 * z2_sq * z2) % P384_P
    s2 = (y2 * z1_sq * z1) % P384_P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _p384_jac_double(p1)
    h = (u2 - u1) % P384_P
    r = (s2 - s1) % P384_P
    h2 = (h * h) % P384_P
    h3 = (h2 * h) % P384_P
    u1h2 = (u1 * h2) % P384_P
    x3 = (r * r - h3 - 2 * u1h2) % P384_P
    y3 = (r * (u1h2 - x3) - s1 * h3) % P384_P
    z3 = (h * z1 * z2) % P384_P
    return (x3, y3, z3)


def _p384_scalar_mul(k: int, affine_pt: Tuple[int, int]) -> Optional[Tuple[int, int]]:
    k %= P384_N
    if k == 0:
        return None
    acc = (0, 1, 0)
    addend = (affine_pt[0], affine_pt[1], 1)
    while k:
        if k & 1:
            acc = _p384_jac_add(acc, addend)
        addend = _p384_jac_double(addend)
        k >>= 1
    if acc[2] == 0:
        return None
    z_inv = pow(acc[2], P384_P - 2, P384_P)
    z_inv2 = (z_inv * z_inv) % P384_P
    z_inv3 = (z_inv2 * z_inv) % P384_P
    return ((acc[0] * z_inv2) % P384_P, (acc[1] * z_inv3) % P384_P)


def _p384_decompress(sec1: bytes) -> Tuple[int, int]:
    if len(sec1) == 97 and sec1[0] == 0x04:
        x = int.from_bytes(sec1[1:49], "big")
        y = int.from_bytes(sec1[49:97], "big")
    elif len(sec1) == 49 and sec1[0] in (0x02, 0x03):
        x = int.from_bytes(sec1[1:49], "big")
        rhs = (pow(x, 3, P384_P) + P384_A * x + P384_B) % P384_P
        # P384_P == 3 (mod 4) -> sqrt(rhs) = rhs^((p+1)/4) mod p
        y = pow(rhs, (P384_P + 1) // 4, P384_P)
        if (y & 1) != (sec1[0] & 1):
            y = P384_P - y
    else:
        raise ValueError("Invalid SEC1 P-384 public key encoding.")
    if not _p384_is_on_curve(x, y):
        raise ValueError("ECDSA P-384 public key point is not on secp384r1.")
    return x, y


def verify_ecdsa_p384_sha384(qx: int, qy: int, message: bytes, r: int, s: int) -> bool:
    """FIPS 186-5 ECDSA P-384 verification over SHA-384(message)."""
    if not _p384_is_on_curve(qx, qy):
        return False
    if not (1 <= r < P384_N and 1 <= s < P384_N):
        return False
    e = int.from_bytes(hashlib.sha384(message).digest(), "big")
    w = pow(s, P384_N - 2, P384_N)
    u1 = (e * w) % P384_N
    u2 = (r * w) % P384_N

    p1 = _p384_scalar_mul(u1, (P384_GX, P384_GY))
    p2 = _p384_scalar_mul(u2, (qx, qy))
    if p1 is None or p2 is None:
        return False
    jac = _p384_jac_add((p1[0], p1[1], 1), (p2[0], p2[1], 1))
    if jac[2] == 0:
        return False
    z_inv = pow(jac[2], P384_P - 2, P384_P)
    rx = (jac[0] * z_inv * z_inv) % P384_P
    return (rx % P384_N) == r


# ==================== 4. ZERO-DEPENDENCY RFC 8017 RSASSA-PSS-SHA384 ====================
def _mgf1_sha384(seed: bytes, mask_len: int) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < mask_len:
        out.extend(hashlib.sha384(seed + struct.pack(">I", ctr)).digest())
        ctr += 1
    return bytes(out[:mask_len])


def verify_rsassa_pss_sha384(n: int, e: int, message: bytes, signature: bytes, salt_len: int = 48) -> bool:
    """RFC 8017 Section 8.1.2 RSASSA-PSS-VERIFY using SHA-384 + MGF1-SHA384."""
    mod_bits = n.bit_length()
    em_bits = mod_bits - 1
    em_len = (em_bits + 7) // 8
    k_bytes = (mod_bits + 7) // 8
    if len(signature) != k_bytes:
        return False

    s_int = int.from_bytes(signature, "big")
    if s_int >= n:
        return False
    m_int = pow(s_int, e, n)
    try:
        em = m_int.to_bytes(em_len, "big")
    except OverflowError:
        return False

    h_len = 48  # SHA-384 digest length
    if em_len < h_len + salt_len + 2 or em[-1] != 0xBC:
        return False

    masked_db = em[:em_len - h_len - 1]
    h_val = em[em_len - h_len - 1:em_len - 1]
    top_unused_bits = 8 * em_len - em_bits
    if top_unused_bits > 0 and (masked_db[0] >> (8 - top_unused_bits)) != 0:
        return False

    db_mask = _mgf1_sha384(h_val, len(masked_db))
    db = bytearray(a ^ b for a, b in zip(masked_db, db_mask))
    if top_unused_bits > 0:
        db[0] &= (0xFF >> top_unused_bits)

    ps_len = em_len - h_len - salt_len - 2
    if any(b != 0 for b in db[:ps_len]) or db[ps_len] != 0x01:
        return False

    salt = bytes(db[ps_len + 1:])
    m_hash = hashlib.sha384(message).digest()
    h_prime = hashlib.sha384((b"\x00" * 8) + m_hash + salt).digest()
    return hmac.compare_digest(h_val, h_prime)


# ==================== 5. ZERO-DEPENDENCY ASN.1 DER / X.509v3 PARSER ====================
def _der_read_tlv(buf: bytes, offset: int) -> Tuple[int, bytes, int, int]:
    """Returns (tag, value_bytes, next_offset, total_tlv_end)."""
    if offset >= len(buf):
        raise ValueError("DER truncated at tag.")
    tag = buf[offset]
    pos = offset + 1
    if pos >= len(buf):
        raise ValueError("DER truncated at length.")
    lb = buf[pos]
    pos += 1
    if lb < 0x80:
        length = lb
    else:
        n_octets = lb & 0x7F
        if n_octets == 0 or pos + n_octets > len(buf):
            raise ValueError("Invalid DER length.")
        length = int.from_bytes(buf[pos:pos + n_octets], "big")
        pos += n_octets
    end = pos + length
    if end > len(buf):
        raise ValueError("DER value exceeds buffer.")
    return tag, buf[pos:end], end, end


def _der_parse_children(val: bytes) -> List[Tuple[int, bytes, bytes]]:
    """Returns list of (tag, value_bytes, full_raw_tlv_bytes) for a constructed TLV."""
    out = []
    pos = 0
    while pos < len(val):
        start = pos
        tag, v, nxt, _ = _der_read_tlv(val, pos)
        out.append((tag, v, val[start:nxt]))
        pos = nxt
    return out


def _der_decode_oid(val: bytes) -> str:
    if not val:
        raise ValueError("Empty OID.")
    arcs = [val[0] // 40, val[0] % 40]
    acc = 0
    for b in val[1:]:
        acc = (acc << 7) | (b & 0x7F)
        if (b & 0x80) == 0:
            arcs.append(acc)
            acc = 0
    return ".".join(str(a) for a in arcs)


def _der_decode_time(tag: int, val: bytes) -> datetime.datetime:
    s = val.decode("ascii")
    if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
        yy = int(s[0:2])
        year = 2000 + yy if yy < 50 else 1900 + yy
        return datetime.datetime(year, int(s[2:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]), int(s[10:12]), tzinfo=datetime.timezone.utc)
    if tag == 0x18:  # GeneralizedTime YYYYMMDDHHMMSSZ
        return datetime.datetime(int(s[0:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]), int(s[10:12]), int(s[12:14]), tzinfo=datetime.timezone.utc)
    raise ValueError(f"Unsupported ASN.1 time tag: {hex(tag)}")


def pem_to_der_list(pem_or_der: bytes) -> List[bytes]:
    """Accepts raw DER bytes or PEM bytes containing 1+ CERTIFICATE blocks."""
    if b"-----BEGIN CERTIFICATE-----" not in pem_or_der:
        return [pem_or_der]
    certs = []
    text = pem_or_der.decode("ascii", errors="ignore")
    for block in text.split("-----BEGIN CERTIFICATE-----")[1:]:
        b64 = block.split("-----END CERTIFICATE-----")[0].strip()
        certs.append(base64.b64decode("".join(b64.split())))
    return certs


@dataclass
class ParsedX509Cert:
    der_bytes: bytes
    sha384_fingerprint: str
    tbs_raw: bytes
    sig_alg_oid: str
    signature_bytes: bytes
    serial_number: int
    issuer_der: bytes
    subject_der: bytes
    not_before: datetime.datetime
    not_after: datetime.datetime
    pub_alg_oid: str
    rsa_pub: Optional[Tuple[int, int]]
    ec_p384_pub: Optional[Tuple[int, int]]
    extensions: Dict[str, bytes]


def parse_x509_der(der: bytes) -> ParsedX509Cert:
    tag, cert_val, end, _ = _der_read_tlv(der, 0)
    if tag != 0x30 or end != len(der):
        raise ValueError("Invalid X.509 Certificate outer SEQUENCE.")
    parts = _der_parse_children(cert_val)
    if len(parts) != 3:
        raise ValueError("X.509 Certificate must contain 3 top-level elements.")

    tbs_tag, tbs_val, tbs_raw = parts[0]
    alg_tag, alg_val, _ = parts[1]
    sig_tag, sig_val, _ = parts[2]
    if tbs_tag != 0x30 or alg_tag != 0x30 or sig_tag != 0x03 or not sig_val or sig_val[0] != 0:
        raise ValueError("Malformed X.509 top-level structures.")

    alg_children = _der_parse_children(alg_val)
    sig_alg_oid = _der_decode_oid(alg_children[0][1])
    sig_bytes = sig_val[1:]

    tbs_fields = _der_parse_children(tbs_val)
    idx = 0
    if tbs_fields[0][0] == 0xA0:  # Explicit v3 version tag
        idx += 1

    serial = int.from_bytes(tbs_fields[idx][1], "big")
    issuer_der = tbs_fields[idx + 2][2]
    validity_children = _der_parse_children(tbs_fields[idx + 3][1])
    not_before = _der_decode_time(validity_children[0][0], validity_children[0][1])
    not_after = _der_decode_time(validity_children[1][0], validity_children[1][1])
    subject_der = tbs_fields[idx + 4][2]

    spki_children = _der_parse_children(tbs_fields[idx + 5][1])
    spki_alg_children = _der_parse_children(spki_children[0][1])
    pub_alg_oid = _der_decode_oid(spki_alg_children[0][1])
    pub_bitstr = spki_children[1][1]
    if not pub_bitstr or pub_bitstr[0] != 0:
        raise ValueError("Invalid SubjectPublicKeyInfo BIT STRING.")
    pub_raw = pub_bitstr[1:]

    rsa_pub = None
    ec_p384_pub = None
    if pub_alg_oid == OID_RSA_ENCRYPTION:
        _, rsa_seq, _, _ = _der_read_tlv(pub_raw, 0)
        rsa_parts = _der_parse_children(rsa_seq)
        rsa_pub = (int.from_bytes(rsa_parts[0][1], "big"), int.from_bytes(rsa_parts[1][1], "big"))
    elif pub_alg_oid == OID_EC_PUBLIC_KEY:
        if len(spki_alg_children) < 2 or _der_decode_oid(spki_alg_children[1][1]) != OID_SECP384R1:
            raise ValueError("VCEK EC key must use NIST P-384 (1.3.132.0.34).")
        ec_p384_pub = _p384_decompress(pub_raw)

    extensions: Dict[str, bytes] = {}
    for f_tag, f_val, _ in tbs_fields[idx + 6:]:
        if f_tag == 0xA3:  # Extensions [3] EXPLICIT
            _, ext_seq, _, _ = _der_read_tlv(f_val, 0)
            for e_tag, e_val, _ in _der_parse_children(ext_seq):
                if e_tag != 0x30:
                    continue
                e_parts = _der_parse_children(e_val)
                ext_oid = _der_decode_oid(e_parts[0][1])
                ext_val_octets = e_parts[-1][1]  # Handles optional BOOLEAN critical field
                extensions[ext_oid] = ext_val_octets

    return ParsedX509Cert(
        der_bytes=der,
        sha384_fingerprint=hashlib.sha384(der).hexdigest(),
        tbs_raw=tbs_raw,
        sig_alg_oid=sig_alg_oid,
        signature_bytes=sig_bytes,
        serial_number=serial,
        issuer_der=issuer_der,
        subject_der=subject_der,
        not_before=not_before,
        not_after=not_after,
        pub_alg_oid=pub_alg_oid,
        rsa_pub=rsa_pub,
        ec_p384_pub=ec_p384_pub,
        extensions=extensions,
    )


def _extract_amd_spl_ext(cert: ParsedX509Cert, oid: str) -> int:
    if oid not in cert.extensions:
        raise ValueError(f"Missing required AMD VCEK extension OID {oid}")
    raw = cert.extensions[oid]
    tag, val, _, _ = _der_read_tlv(raw, 0)
    if tag != 0x02:
        raise ValueError(f"Expected ASN.1 INTEGER for {oid}, got {hex(tag)}")
    return int.from_bytes(val, "big")


def _extract_amd_hwid_ext(cert: ParsedX509Cert) -> bytes:
    if OID_AMD_HW_ID not in cert.extensions:
        raise ValueError(f"Missing required AMD VCEK hwID extension {OID_AMD_HW_ID}")
    raw = cert.extensions[OID_AMD_HW_ID]
    if len(raw) == 64:
        return raw
    # Handle nested DER OCTET STRING wrapper if present
    tag, val, _, _ = _der_read_tlv(raw, 0)
    if tag == 0x04 and len(val) == 64:
        return val
    raise ValueError(f"Invalid AMD VCEK hwID length: {len(raw)}")


# ==================== 6. AMD SEV-SNP REPORT & RELYING-PARTY POLICY ====================
@dataclass
class TcbVersion:
    boot_loader: int
    tee: int
    snp: int
    microcode: int

    @classmethod
    def from_bytes(cls, b8: bytes) -> "TcbVersion":
        # AMD SEV-SNP ABI TCB_VERSION (8 bytes): [bl, tee, rsvd(4), snp, ucode]
        return cls(boot_loader=b8[0], tee=b8[1], snp=b8[6], microcode=b8[7])

    def meets_minimum(self, floor: "TcbVersion") -> bool:
        return (
            self.boot_loader >= floor.boot_loader
            and self.tee >= floor.tee
            and self.snp >= floor.snp
            and self.microcode >= floor.microcode
        )


@dataclass
class AmdSevSnpPolicy:
    min_tcb: TcbVersion
    pinned_ark_sha384: Optional[Set[str]] = None
    approved_measurements_hex: Optional[Set[str]] = None
    revoked_serials: Optional[Set[int]] = None
    forbid_debug: bool = True
    forbid_migrate_ma: bool = True
    max_vmpl: int = 0
    min_rsa_bits: int = 4096
    enforce_cert_validity: bool = True


class AmdSevSnpRelyingPartyVerifier:
    """
    Fail-closed Relying-Party Verifier for AMD SEV-SNP Hardware Attestation.
    Verifies ARK -> ASK -> VCEK (RSASSA-PSS-SHA384) and Report Signature (ECDSA P-384).
    """

    @staticmethod
    def _verify_cert_signed_by(child: ParsedX509Cert, parent: ParsedX509Cert, min_rsa_bits: int) -> None:
        if child.issuer_der != parent.subject_der:
            raise ValueError("PKI_CHAIN_BROKEN: Issuer DN does not match parent Subject DN.")
        if parent.rsa_pub is None:
            raise ValueError("PKI_INVALID_CA_KEY: Parent CA does not carry an RSA public key.")
        n, e = parent.rsa_pub
        if n.bit_length() < min_rsa_bits:
            raise ValueError(f"PKI_WEAK_RSA_KEY: {n.bit_length()} bits below policy floor {min_rsa_bits}.")
        if child.sig_alg_oid != OID_RSASSA_PSS:
            raise ValueError(f"PKI_UNEXPECTED_SIG_ALG: Expected RSASSA-PSS, got {child.sig_alg_oid}.")
        if not verify_rsassa_pss_sha384(n, e, child.tbs_raw, child.signature_bytes, salt_len=48):
            raise ValueError("PKI_RSASSA_PSS_SIGNATURE_INVALID")

    @classmethod
    def verify_attestation_bundle(
        cls,
        report_bytes: bytes,
        expected_nonce_64: bytes,
        ark_pem_or_der: bytes,
        ask_pem_or_der: bytes,
        vcek_pem_or_der: bytes,
        policy: AmdSevSnpPolicy,
        now_utc: Optional[datetime.datetime] = None,
    ) -> Dict[str, Any]:
        if len(report_bytes) != SEV_SNP_REPORT_LEN:
            raise ValueError(f"REPORT_BAD_LENGTH: Expected {SEV_SNP_REPORT_LEN}, got {len(report_bytes)}.")
        if len(expected_nonce_64) != 64:
            raise ValueError("NONCE_BAD_LENGTH: Expected 64-byte challenge nonce.")

        now = now_utc or datetime.datetime.now(datetime.timezone.utc)
        ark = parse_x509_der(pem_to_der_list(ark_pem_or_der)[0])
        ask = parse_x509_der(pem_to_der_list(ask_pem_or_der)[0])
        vcek = parse_x509_der(pem_to_der_list(vcek_pem_or_der)[0])

        # 1. Pin ARK Root Fingerprint
        if policy.pinned_ark_sha384 is not None:
            pinned_lower = {h.lower() for h in policy.pinned_ark_sha384}
            if ark.sha384_fingerprint not in pinned_lower:
                raise ValueError(f"ARK_PIN_MISMATCH: Untrusted ARK fingerprint {ark.sha384_fingerprint}")

        # 2. Enforce Certificate Validity Windows & Optional CRL Revocation Set
        for name, cert in (("ARK", ark), ("ASK", ask), ("VCEK", vcek)):
            if policy.enforce_cert_validity and not (cert.not_before <= now <= cert.not_after):
                raise ValueError(f"CERT_EXPIRED_OR_NOT_YET_VALID: {name}")
            if policy.revoked_serials and cert.serial_number in policy.revoked_serials:
                raise ValueError(f"CERT_REVOKED_IN_CRL: {name} serial={cert.serial_number}")

        # 3. Cryptographically Verify ARK -> ASK -> VCEK (RSASSA-PSS-SHA384)
        cls._verify_cert_signed_by(ark, ark, policy.min_rsa_bits)
        cls._verify_cert_signed_by(ask, ark, policy.min_rsa_bits)
        cls._verify_cert_signed_by(vcek, ask, policy.min_rsa_bits)

        if vcek.ec_p384_pub is None:
            raise ValueError("VCEK_MISSING_ECDSA_P384_KEY")

        # 4. Parse & Validate AMD SEV-SNP Attestation Report Invariants
        version, guest_svn = struct.unpack_from("<II", report_bytes, 0x00)
        guest_policy = struct.unpack_from("<Q", report_bytes, 0x08)[0]
        vmpl, sig_algo = struct.unpack_from("<II", report_bytes, 0x30)
        current_tcb = TcbVersion.from_bytes(report_bytes[0x38:0x40])
        report_data = report_bytes[0x50:0x90]
        measurement = report_bytes[0x90:0xC0]
        reported_tcb = TcbVersion.from_bytes(report_bytes[0x180:0x188])
        chip_id = report_bytes[0x1A0:0x1E0]

        if version < 2:
            raise ValueError(f"REPORT_UNSUPPORTED_VERSION: {version}")
        if sig_algo != SEV_SNP_SIG_ALGO_ECDSA_P384_SHA384:
            raise ValueError(f"REPORT_UNSUPPORTED_SIG_ALGO: {sig_algo}")
        if policy.forbid_debug and (guest_policy & SEV_SNP_POLICY_DEBUG_BIT) != 0:
            raise ValueError("POLICY_DEBUG_FORBIDDEN: Guest debug bit (19) is set.")
        if policy.forbid_migrate_ma and (guest_policy & SEV_SNP_POLICY_MIGRATE_MA_BIT) != 0:
            raise ValueError("POLICY_MIGRATE_MA_FORBIDDEN: Migration agent bit (18) is set.")
        if vmpl > policy.max_vmpl:
            raise ValueError(f"POLICY_VMPL_EXCEEDED: report VMPL {vmpl} > max {policy.max_vmpl}")
        if not hmac.compare_digest(report_data, expected_nonce_64):
            raise ValueError("REPORT_DATA_NONCE_MISMATCH")
        if policy.approved_measurements_hex is not None:
            if measurement.hex() not in {m.lower() for m in policy.approved_measurements_hex}:
                raise ValueError(f"MEASUREMENT_NOT_APPROVED: {measurement.hex()}")

        # 5. Bind VCEK hwID Extension to Report chip_id (Constant-Time)
        vcek_hwid = _extract_amd_hwid_ext(vcek)
        if not hmac.compare_digest(vcek_hwid, chip_id):
            raise ValueError("HWID_CHIP_ID_MISMATCH: VCEK certificate does not belong to reporting silicon.")

        # 6. Bind VCEK TCB Extensions to reported_tcb & Enforce Minimum TCB Anti-Rollback Floor
        vcek_tcb = TcbVersion(
            boot_loader=_extract_amd_spl_ext(vcek, OID_AMD_BL_SPL),
            tee=_extract_amd_spl_ext(vcek, OID_AMD_TEE_SPL),
            snp=_extract_amd_spl_ext(vcek, OID_AMD_SNP_SPL),
            microcode=_extract_amd_spl_ext(vcek, OID_AMD_UCODE_SPL),
        )
        if vcek_tcb != reported_tcb:
            raise ValueError(f"VCEK_TCB_MISMATCH: VCEK={vcek_tcb} != Report={reported_tcb}")
        if not reported_tcb.meets_minimum(policy.min_tcb):
            raise ValueError(f"TCB_DOWNGRADE_REJECTED: Reported {reported_tcb} < Policy Floor {policy.min_tcb}")

        # 7. Verify 512-byte Little-Endian ECDSA P-384 Report Signature over report[0x000:0x2A0]
        sig_block = report_bytes[SEV_SNP_SIGNED_LEN:SEV_SNP_REPORT_LEN]
        r_slot = sig_block[0x00:0x48]  # 72 bytes LE
        s_slot = sig_block[0x48:0x90]  # 72 bytes LE
        if any(b != 0 for b in r_slot[48:]) or any(b != 0 for b in s_slot[48:]):
            raise ValueError("REPORT_SIG_INVALID_PADDING: Non-zero upper bytes in P-384 R/S slot.")

        r_int = int.from_bytes(r_slot[:48], "little")
        s_int = int.from_bytes(s_slot[:48], "little")
        qx, qy = vcek.ec_p384_pub
        if not verify_ecdsa_p384_sha384(qx, qy, report_bytes[:SEV_SNP_SIGNED_LEN], r_int, s_int):
            raise ValueError("REPORT_ECDSA_P384_SIGNATURE_INVALID")

        product_name = ""
        if OID_AMD_PRODUCT_NAME in vcek.extensions:
            _, pval, _, _ = _der_read_tlv(vcek.extensions[OID_AMD_PRODUCT_NAME], 0)
            product_name = pval.decode("ascii", errors="ignore")

        return {
            "verified": True,
            "product_name": product_name,
            "ark_sha384": ark.sha384_fingerprint,
            "guest_svn": guest_svn,
            "vmpl": vmpl,
            "reported_tcb": asdict(reported_tcb),
            "current_tcb": asdict(current_tcb),
            "chip_id_hex": chip_id.hex(),
            "measurement_sha384_hex": measurement.hex(),
        }


def fetch_amd_kds_chain(product_name: str, chip_id: bytes, tcb: TcbVersion, timeout: float = 10.0) -> Tuple[bytes, bytes, bytes]:
    """Zero-dependency AMD KDS fetcher returning (ark_der, ask_der, vcek_der)."""
    base = f"https://kdsintf.amd.com/vcek/v1/{product_name}"
    with urllib.request.urlopen(f"{base}/cert_chain", timeout=timeout) as r:
        chain_ders = pem_to_der_list(r.read())
    if len(chain_ders) < 2:
        raise RuntimeError("AMD KDS cert_chain did not return ASK + ARK certificates.")
    ask_der, ark_der = chain_ders[0], chain_ders[1]

    qs = f"blSPL={tcb.boot_loader:02d}&teeSPL={tcb.tee:02d}&snpSPL={tcb.snp:02d}&ucodeSPL={tcb.microcode:02d}"
    with urllib.request.urlopen(f"{base}/{chip_id.hex()}?{qs}", timeout=timeout) as r:
        vcek_der = pem_to_der_list(r.read())[0]
    return ark_der, ask_der, vcek_der


# ==================== 7. BUILT-IN CRYPTOGRAPHIC & RED-TEAM SELF-TEST ====================
def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(val)) + val


def _der_int(x: int) -> bytes:
    b = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _der_tlv(0x02, b)


def _der_oid(oid_str: str) -> bytes:
    arcs = [int(a) for a in oid_str.split(".")]
    out = bytearray([40 * arcs[0] + arcs[1]])
    for a in arcs[2:]:
        if a == 0:
            out.append(0)
        else:
            chunks = []
            while a:
                chunks.append(a & 0x7F)
                a >>= 7
            for idx, ch in enumerate(reversed(chunks)):
                out.append(ch | (0x80 if idx < len(chunks) - 1 else 0))
    return _der_tlv(0x06, bytes(out))


def _is_probable_prime(n: int) -> bool:
    if n < 2 or n % 2 == 0:
        return n == 2
    d, r = n - 1, 0
    while d % 2 == 0:
        d >>= 1
        r += 1
    for a in (2, 3, 5, 7, 11, 13, 17, 19, 23):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_rsa_test_key(bits: int = 1024) -> Tuple[int, int, int]:
    e = 65537
    half = bits // 2
    top_two = 0b11 << (half - 2)
    while True:
        p = secrets.randbits(half) | top_two | 1
        if _is_probable_prime(p) and (p - 1) % e != 0:
            break
    while True:
        q = secrets.randbits(half) | top_two | 1
        if q != p and _is_probable_prime(q) and (q - 1) % e != 0:
            break
    n = p * q
    d = pow(e, -1, (p - 1) * (q - 1))
    return n, e, d


def _sign_rsassa_pss_sha384(n: int, d: int, msg: bytes, salt_len: int = 48) -> bytes:
    mod_bits = n.bit_length()
    em_bits = mod_bits - 1
    em_len = (em_bits + 7) // 8
    k_bytes = (mod_bits + 7) // 8
    m_hash = hashlib.sha384(msg).digest()
    salt = secrets.token_bytes(salt_len)
    h = hashlib.sha384((b"\x00" * 8) + m_hash + salt).digest()
    db = (b"\x00" * (em_len - 48 - salt_len - 2)) + b"\x01" + salt
    mask = _mgf1_sha384(h, len(db))
    masked_db = bytearray(a ^ b for a, b in zip(db, mask))
    top_unused = 8 * em_len - em_bits
    if top_unused > 0:
        masked_db[0] &= (0xFF >> top_unused)
    em = bytes(masked_db) + h + b"\xBC"
    s = pow(int.from_bytes(em, "big"), d, n)
    return s.to_bytes(k_bytes, "big")


def _sign_ecdsa_p384_sha384(priv_d: int, msg: bytes) -> Tuple[int, int]:
    e = int.from_bytes(hashlib.sha384(msg).digest(), "big")
    while True:
        k = 1 + secrets.randbelow(P384_N - 1)
        pt = _p384_scalar_mul(k, (P384_GX, P384_GY))
        if pt is None:
            continue
        r = pt[0] % P384_N
        if r == 0:
            continue
        s = (pow(k, P384_N - 2, P384_N) * (e + r * priv_d)) % P384_N
        if s != 0:
            return r, s


def _build_synthetic_x509(
    cn_subject: str, cn_issuer: str, serial: int, spki: bytes,
    issuer_n: int, issuer_d: int, extensions: List[Tuple[str, bytes]] = None
) -> bytes:
    dn = lambda cn: _der_tlv(0x30, _der_tlv(0x31, _der_tlv(0x30, _der_oid("2.5.4.3") + _der_tlv(0x0C, cn.encode()))))
    sig_alg = _der_tlv(0x30, _der_oid(OID_RSASSA_PSS))
    validity = _der_tlv(0x30, _der_tlv(0x17, b"250101000000Z") + _der_tlv(0x17, b"350101000000Z"))
    tbs_inner = _der_tlv(0xA0, _der_int(2)) + _der_int(serial) + sig_alg + dn(cn_issuer) + validity + dn(cn_subject) + spki
    if extensions:
        ext_seq = b"".join(_der_tlv(0x30, _der_oid(oid) + _der_tlv(0x04, val)) for oid, val in extensions)
        tbs_inner += _der_tlv(0xA3, _der_tlv(0x30, ext_seq))
    tbs = _der_tlv(0x30, tbs_inner)
    sig = _sign_rsassa_pss_sha384(issuer_n, issuer_d, tbs)
    return _der_tlv(0x30, tbs + sig_alg + _der_tlv(0x03, b"\x00" + sig))


def run_selftest() -> Dict[str, Any]:
    # 1. Mint synthetic ARK -> ASK -> VCEK (ECDSA P-384 + AMD 1.3.6.1.4.1.3704.1.* OIDs)
    ark_n, ark_e, ark_d = _gen_rsa_test_key(1024)
    ask_n, ask_e, ask_d = _gen_rsa_test_key(1024)
    vcek_priv = 1 + secrets.randbelow(P384_N - 1)
    vcek_qx, vcek_qy = _p384_scalar_mul(vcek_priv, (P384_GX, P384_GY))  # type: ignore

    rsa_spki = lambda n, e: _der_tlv(0x30, _der_tlv(0x30, _der_oid(OID_RSA_ENCRYPTION) + _der_tlv(0x05, b"")) + _der_tlv(0x03, b"\x00" + _der_tlv(0x30, _der_int(n) + _der_int(e))))
    ec_pub_sec1 = b"\x04" + vcek_qx.to_bytes(48, "big") + vcek_qy.to_bytes(48, "big")
    vcek_spki = _der_tlv(0x30, _der_tlv(0x30, _der_oid(OID_EC_PUBLIC_KEY) + _der_oid(OID_SECP384R1)) + _der_tlv(0x03, b"\x00" + ec_pub_sec1))

    chip_id = secrets.token_bytes(64)
    nonce_64 = secrets.token_bytes(64)
    launch_meas = hashlib.sha384(b"EVOCRYPT_SOVEREIGN_ENCLAVE_IMAGE_V2").digest()
    tcb = TcbVersion(boot_loader=4, tee=0, snp=22, microcode=213)

    ark_der = _build_synthetic_x509("ARK-Genoa", "ARK-Genoa", 1, rsa_spki(ark_n, ark_e), ark_n, ark_d)
    ask_der = _build_synthetic_x509("SEV-Genoa", "ARK-Genoa", 2, rsa_spki(ask_n, ask_e), ark_n, ark_d)
    vcek_der = _build_synthetic_x509(
        "SEV-VCEK", "SEV-Genoa", 3, vcek_spki, ask_n, ask_d,
        extensions=[
            (OID_AMD_PRODUCT_NAME, _der_tlv(0x16, b"Genoa-B1")),
            (OID_AMD_BL_SPL, _der_int(tcb.boot_loader)),
            (OID_AMD_TEE_SPL, _der_int(tcb.tee)),
            (OID_AMD_SNP_SPL, _der_int(tcb.snp)),
            (OID_AMD_UCODE_SPL, _der_int(tcb.microcode)),
            (OID_AMD_HW_ID, chip_id),
        ],
    )

    # 2. Construct & Sign 1,184-byte AMD SEV-SNP Attestation Report
    def build_report(guest_policy: int = 0x30000, r_nonce: bytes = nonce_64, r_tcb: TcbVersion = tcb, r_chip: bytes = chip_id) -> bytearray:
        rep = bytearray(SEV_SNP_REPORT_LEN)
        struct.pack_into("<II", rep, 0x00, 2, 1)  # version=2, guest_svn=1
        struct.pack_into("<Q", rep, 0x08, guest_policy)
        struct.pack_into("<II", rep, 0x30, 0, SEV_SNP_SIG_ALGO_ECDSA_P384_SHA384)
        tcb_bytes = bytes([r_tcb.boot_loader, r_tcb.tee, 0, 0, 0, 0, r_tcb.snp, r_tcb.microcode])
        rep[0x38:0x40] = tcb_bytes
        rep[0x50:0x90] = r_nonce
        rep[0x90:0xC0] = launch_meas
        rep[0x180:0x188] = tcb_bytes
        rep[0x1A0:0x1E0] = r_chip
        r_sig, s_sig = _sign_ecdsa_p384_sha384(vcek_priv, bytes(rep[:SEV_SNP_SIGNED_LEN]))
        rep[0x2A0:0x2A0 + 48] = r_sig.to_bytes(48, "little")
        rep[0x2E8:0x2E8 + 48] = s_sig.to_bytes(48, "little")
        return rep

    ark_pin = hashlib.sha384(ark_der).hexdigest()
    policy = AmdSevSnpPolicy(
        min_tcb=TcbVersion(boot_loader=4, tee=0, snp=20, microcode=200),
        pinned_ark_sha384={ark_pin},
        approved_measurements_hex={launch_meas.hex()},
        min_rsa_bits=1024,  # 4096 default in production
    )

    good_rep = bytes(build_report())
    verified = AmdSevSnpRelyingPartyVerifier.verify_attestation_bundle(good_rep, nonce_64, ark_der, ask_der, vcek_der, policy)

    # 3. Red-Team Fail-Closed Checks (7 Adversarial Attack Scenarios)
    def expect_fail(expected_err: str, fn) -> bool:
        try:
            fn()
            return False
        except ValueError as exc:
            return expected_err in str(exc)

    tampered = bytearray(good_rep)
    tampered[0x95] ^= 0x01  # Flip 1 bit in launch measurement
    checks = {
        "valid_full_ark_ask_vcek_p384_pass": verified["verified"],
        "tampered_report_rejected": expect_fail("MEASUREMENT_NOT_APPROVED", lambda: AmdSevSnpRelyingPartyVerifier.verify_attestation_bundle(bytes(tampered), nonce_64, ark_der, ask_der, vcek_der, policy)),
        "tampered_sig_rejected": expect_fail("REPORT_ECDSA_P384_SIGNATURE_INVALID", lambda: AmdSevSnpRelyingPartyVerifier.verify_attestation_bundle(good_rep[:0x2A0] + bytes([good_rep[0x2A0] ^ 1]) + good_rep[0x2A1:], nonce_64, ark_der, ask_der, vcek_der, policy)),
        "debug_policy_bit19_rejected": expect_fail("POLICY_DEBUG_FORBIDDEN", lambda: AmdSevSnpRelyingPartyVerifier.verify_attestation_bundle(bytes(build_report(guest_policy=SEV_SNP_POLICY_DEBUG_BIT)), nonce_64, ark_der, ask_der, vcek_der, policy)),
        "nonce_replay_rejected": expect_fail("REPORT_DATA_NONCE_MISMATCH", lambda: AmdSevSnpRelyingPartyVerifier.verify_attestation_bundle(good_rep, secrets.token_bytes(64), ark_der, ask_der, vcek_der, policy)),
        "hwid_mismatch_rejected": expect_fail("HWID_CHIP_ID_MISMATCH", lambda: AmdSevSnpRelyingPartyVerifier.verify_attestation_bundle(bytes(build_report(r_chip=secrets.token_bytes(64))), nonce_64, ark_der, ask_der, vcek_der, policy)),
        "tcb_downgrade_rejected": expect_fail("TCB_DOWNGRADE_REJECTED", lambda: AmdSevSnpRelyingPartyVerifier.verify_attestation_bundle(good_rep, nonce_64, ark_der, ask_der, vcek_der, AmdSevSnpPolicy(min_tcb=TcbVersion(4, 0, 22, 220), pinned_ark_sha384={ark_pin}, min_rsa_bits=1024))),
        "unpinned_ark_rejected": expect_fail("ARK_PIN_MISMATCH", lambda: AmdSevSnpRelyingPartyVerifier.verify_attestation_bundle(good_rep, nonce_64, ark_der, ask_der, vcek_der, AmdSevSnpPolicy(min_tcb=TcbVersion(0, 0, 0, 0), pinned_ark_sha384={"00" * 48}, min_rsa_bits=1024))),
    }
    assert all(checks.values()), f"Relying-Party self-test failure: {checks}"
    return {"verified_summary": verified, "redteam_checks": checks, "all_passed": True}


if __name__ == "__main__":
    if "--selftest" in sys.argv or len(sys.argv) == 1:
        print(json.dumps(run_selftest(), indent=2))
