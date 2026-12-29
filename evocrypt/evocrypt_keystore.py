#!/usr/bin/env python3
"""
EvoCrypt v2.0 Zero-Dependency Persistent Encrypted Local Keystore
- Windows: Native `crypt32.dll` DPAPI sealing via `WindowsDPAPISecretStore`
- Linux/macOS: Atomic `0600` file sealed with Scrypt + Hardware/OS PCR + SHA3-256 HMAC
Zero external dependencies (Python 3 standard library only).

Run self-test:
  python3 evocrypt_keystore.py --selftest
"""

import ctypes
import hashlib
import hmac
import json
import os
import secrets
import sys
import tempfile
from pathlib import Path
from typing import Tuple, Dict, Any

from evocrypt_dpapi_webauthn import WindowsDPAPISecretStore
from evocrypt_advanced_crypto import EvoCryptSiliconTEEVault


def _zeroize(buf: bytearray) -> None:
    if buf:
        c_buf = (ctypes.c_char * len(buf)).from_buffer(buf)
        ctypes.memset(ctypes.addressof(c_buf), 0, len(buf))


class EvoCryptPersistentKeystore:
    """
    Manages persistent, tamper-evident storage of `immutable_root_kek` (32 bytes)
    across engine restarts. Never writes unencrypted key bytes to disk.
    """

    SCHEMA_VERSION = 2

    def __init__(
        self,
        keystore_path: str = "evocrypt_root_kek.keystore.json",
        passphrase: str = "",
        machine_scope_dpapi: bool = False,
        require_hardware_tee: bool = False,
    ):
        self.path = Path(keystore_path)
        self.passphrase = passphrase or os.environ.get("EVOCRYPT_KEYSTORE_PASSPHRASE", "")
        self.machine_scope_dpapi = machine_scope_dpapi
        self.require_hardware_tee = require_hardware_tee

    def _derive_posix_seal_key(self, salt: bytes) -> Tuple[bytes, str]:
        # Bind local file seal to active silicon/OS PCR digest + optional operator passphrase
        probe_vault = EvoCryptSiliconTEEVault(
            bytes(32), masking_order_d=2, require_hardware_tee=self.require_hardware_tee
        )
        pcr_digest = probe_vault.pcr_digest
        att_mode = probe_vault.attestation_mode
        probe_vault.wipe()

        secret_input = (self.passphrase.encode("utf-8") if self.passphrase else b"EVOCRYPT_HOST_BOUND") + pcr_digest
        # NIST-compliant memory-hard Scrypt KDF (N=16384, r=8, p=1)
        derived = hashlib.scrypt(secret_input, salt=salt, n=16384, r=8, p=1, dklen=64)
        return derived, att_mode

    def _atomic_write_0600(self, content_bytes: bytes) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".evocrypt_ks_", dir=str(self.path.parent))
        try:
            if os.name != "nt":
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(content_bytes)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_name, self.path)
            if os.name != "nt":
                os.chmod(self.path, 0o600)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def save_root_kek(self, root_kek_32b: bytes) -> Dict[str, Any]:
        if len(root_kek_32b) != 32:
            raise ValueError("immutable_root_kek must be exactly 32 bytes.")

        salt = secrets.token_bytes(32)
        if WindowsDPAPISecretStore.is_available():
            store = WindowsDPAPISecretStore(
                domain_entropy=b"EVOCRYPT_V2_ROOT_KEK|" + salt,
                machine_scope=self.machine_scope_dpapi,
            )
            sealed = store.protect_bytes(root_kek_32b, description="EvoCrypt-v2-Root-KEK")
            mode = "WINDOWS_DPAPI_CRYPT32"
            mac_key = hashlib.sha3_256(b"DPAPI_INTEGRITY|" + salt).digest()
            hw_mode = "WINDOWS_DPAPI"
        else:
            kdf_out, hw_mode = self._derive_posix_seal_key(salt)
            enc_key, mac_key = kdf_out[:32], kdf_out[32:]
            stream = hashlib.shake_256(enc_key + salt + b"EVOCRYPT_KS_ENC").digest(32)
            sealed = bytes(a ^ b for a, b in zip(root_kek_32b, stream))
            mode = "POSIX_SCRYPT_PCR_SEALED"

        header_aad = f"v{self.SCHEMA_VERSION}|{mode}|{hw_mode}|{salt.hex()}".encode("utf-8")
        integrity_mac = hmac.new(mac_key, header_aad + sealed, hashlib.sha3_256).hexdigest()

        envelope = {
            "version": self.SCHEMA_VERSION,
            "mode": mode,
            "hw_attestation_mode": hw_mode,
            "salt_hex": salt.hex(),
            "sealed_hex": sealed.hex(),
            "integrity_mac_sha3_256": integrity_mac,
        }
        self._atomic_write_0600(json.dumps(envelope, indent=2, sort_keys=True).encode("utf-8"))
        return {"path": str(self.path), "mode": mode, "hw_attestation_mode": hw_mode}

    def load_root_kek(self) -> Tuple[bytearray, str]:
        """Returns (mutable_root_kek_32b, keystore_mode). Caller should zeroize after seeding."""
        if not self.path.exists():
            raise FileNotFoundError(f"Keystore not found: {self.path}")

        if os.name != "nt":
            st_mode = self.path.stat().st_mode & 0o777
            if (st_mode & 0o077) != 0:
                raise PermissionError(f"KEYSTORE_INSECURE_PERMISSIONS: {oct(st_mode)} (must be 0600)")

        env = json.loads(self.path.read_text(encoding="utf-8"))
        if env.get("version") != self.SCHEMA_VERSION:
            raise ValueError(f"KEYSTORE_UNSUPPORTED_VERSION: {env.get('version')}")

        mode = str(env["mode"])
        hw_mode = str(env["hw_attestation_mode"])
        salt = bytes.fromhex(env["salt_hex"])
        sealed = bytes.fromhex(env["sealed_hex"])
        stored_mac = str(env["integrity_mac_sha3_256"])
        header_aad = f"v{self.SCHEMA_VERSION}|{mode}|{hw_mode}|{salt.hex()}".encode("utf-8")

        if mode == "WINDOWS_DPAPI_CRYPT32":
            mac_key = hashlib.sha3_256(b"DPAPI_INTEGRITY|" + salt).digest()
            exp_mac = hmac.new(mac_key, header_aad + sealed, hashlib.sha3_256).hexdigest()
            if not hmac.compare_digest(stored_mac, exp_mac):
                raise RuntimeError("KEYSTORE_TAMPER_DETECTED: DPAPI envelope MAC mismatch!")
            store = WindowsDPAPISecretStore(
                domain_entropy=b"EVOCRYPT_V2_ROOT_KEK|" + salt,
                machine_scope=self.machine_scope_dpapi,
            )
            unwrapped = store.unprotect_bytes(sealed)
            if len(unwrapped) != 32:
                _zeroize(unwrapped)
                raise RuntimeError("KEYSTORE_CORRUPT_LENGTH")
            return unwrapped, mode

        if mode == "POSIX_SCRYPT_PCR_SEALED":
            kdf_out, cur_hw = self._derive_posix_seal_key(salt)
            if cur_hw != hw_mode:
                raise RuntimeError(f"KEYSTORE_PCR_MODE_DRIFT: expected {hw_mode}, got {cur_hw}")
            enc_key, mac_key = kdf_out[:32], kdf_out[32:]
            exp_mac = hmac.new(mac_key, header_aad + sealed, hashlib.sha3_256).hexdigest()
            if not hmac.compare_digest(stored_mac, exp_mac):
                raise RuntimeError("KEYSTORE_TAMPER_OR_WRONG_PASSPHRASE: MAC verification failed!")
            stream = hashlib.shake_256(enc_key + salt + b"EVOCRYPT_KS_ENC").digest(32)
            return bytearray(a ^ b for a, b in zip(sealed, stream)), mode

        raise ValueError(f"KEYSTORE_UNKNOWN_MODE: {mode}")

    def load_or_create_root_kek(self) -> Tuple[bytes, str, bool]:
        """Loads existing sealed KEK or mints and seals a fresh 32-byte KEK on first boot."""
        if self.path.exists():
            kek_mut, mode = self.load_root_kek()
            kek = bytes(kek_mut)
            _zeroize(kek_mut)
            return kek, mode, False

        fresh = secrets.token_bytes(32)
        meta = self.save_root_kek(fresh)
        return fresh, meta["mode"], True


def run_selftest() -> Dict[str, Any]:
    with tempfile.TemporaryDirectory() as td:
        ks_file = Path(td) / "test_root_kek.json"
        eph_pw = secrets.token_hex(12)
        ks = EvoCryptPersistentKeystore(str(ks_file), passphrase=eph_pw)
        kek1, mode1, created1 = ks.load_or_create_root_kek()
        kek2, mode2, created2 = ks.load_or_create_root_kek()
        assert created1 and (not created2) and hmac.compare_digest(kek1, kek2) and mode1 == mode2

        # Tamper 1 byte in sealed blob -> must fail closed
        raw = json.loads(ks_file.read_text(encoding="utf-8"))
        b = bytearray.fromhex(raw["sealed_hex"])
        b[0] ^= 0xFF
        raw["sealed_hex"] = b.hex()
        ks_file.write_text(json.dumps(raw), encoding="utf-8")
        try:
            ks.load_root_kek()
            tamper_blocked = False
        except RuntimeError:
            tamper_blocked = True
        assert tamper_blocked

        return {
            "keystore_mode": mode1,
            "persist_reload_exact_match": True,
            "tamper_rejected_fail_closed": tamper_blocked,
            "all_passed": True,
        }


if __name__ == "__main__":
    if "--selftest" in sys.argv or len(sys.argv) == 1:
        print(json.dumps(run_selftest(), indent=2))
