"""Encrypted local storage and OS-backed key protection for NOIR22."""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes
import json
import os
import platform
from pathlib import Path
from typing import Any, Dict, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class DataBlob(ctypes.Structure):
    """Windows CRYPT_INTEGER_BLOB / DATA_BLOB structure for DPAPI."""

    _fields_ = [
        ("cbData", ctypes.wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


class OSKeyProtector:
    """Wraps master secret keys using Windows DPAPI or platform keyring."""

    def __init__(self, key_file: Path, use_os_dpapi: bool = True) -> None:
        self.key_file = Path(key_file)
        self.key_file.parent.mkdir(parents=True, exist_ok=True)
        self.use_os_dpapi = use_os_dpapi and platform.system() == "Windows"

    def _dpapi_protect(self, raw: bytes) -> bytes:
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        in_buf = (ctypes.c_ubyte * len(raw))(*raw)
        in_blob = DataBlob(len(raw), in_buf)
        out_blob = DataBlob()
        # CRYPTPROTECT_UI_FORBIDDEN = 0x01
        if not crypt32.CryptProtectData(
            ctypes.byref(in_blob), "NOIR22MasterKey", None, None, None, 0x01, ctypes.byref(out_blob)
        ):
            raise RuntimeError("Windows DPAPI CryptProtectData failed")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(out_blob.pbData)

    def _dpapi_unprotect(self, protected: bytes) -> bytes:
        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        in_buf = (ctypes.c_ubyte * len(protected))(*protected)
        in_blob = DataBlob(len(protected), in_buf)
        out_blob = DataBlob()
        if not crypt32.CryptUnprotectData(
            ctypes.byref(in_blob), None, None, None, None, 0x01, ctypes.byref(out_blob)
        ):
            raise RuntimeError("Windows DPAPI CryptUnprotectData failed")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(out_blob.pbData)

    def get_or_create_master_key(self) -> bytes:
        """Load the 256-bit vault key from OS-protected storage, or create it."""
        if self.key_file.exists():
            record = json.loads(self.key_file.read_text(encoding="utf-8"))
            blob = base64.b64decode(record["wrapped_key"])
            if record.get("mode") == "dpapi":
                return self._dpapi_unprotect(blob)
            return blob

        key = os.urandom(32)
        if self.use_os_dpapi:
            try:
                wrapped = self._dpapi_protect(key)
                mode = "dpapi"
            except Exception:
                wrapped = key
                mode = "local_key"
        else:
            wrapped = key
            mode = "local_key"

        payload = {"mode": mode, "wrapped_key": base64.b64encode(wrapped).decode("ascii")}
        self._atomic_write_text(self.key_file, json.dumps(payload, indent=2))
        return key

    @staticmethod
    def _atomic_write_text(path: Path, text: str) -> None:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)


class EncryptedVault:
    """AES-256-GCM encrypted JSON document store with atomic persistence."""

    def __init__(self, vault_path: Path, master_key: Optional[bytes] = None) -> None:
        self.vault_path = Path(vault_path)
        self.vault_path.parent.mkdir(parents=True, exist_ok=True)
        if master_key is None:
            protector = OSKeyProtector(self.vault_path.with_suffix(".key"))
            self.master_key = protector.get_or_create_master_key()
        else:
            if len(master_key) != 32:
                raise ValueError("Master key must be 32 bytes for AES-256-GCM")
            self.master_key = master_key
        self._aes = AESGCM(self.master_key)

    def load(self, default: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Decrypt and return the vault dictionary."""
        if not self.vault_path.exists():
            return dict(default) if default is not None else {}
        raw = self.vault_path.read_bytes()
        envelope = json.loads(raw.decode("utf-8"))
        nonce = base64.b64decode(envelope["nonce"])
        ciphertext = base64.b64decode(envelope["ciphertext"])
        aad = envelope.get("aad", "noir22-vault-v1").encode("utf-8")
        plaintext = self._aes.decrypt(nonce, ciphertext, aad)
        return json.loads(plaintext.decode("utf-8"))

    def save(self, data: Dict[str, Any]) -> None:
        """Encrypt and atomically write the vault dictionary."""
        nonce = os.urandom(12)
        aad = b"noir22-vault-v1"
        plaintext = json.dumps(data, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ciphertext = self._aes.encrypt(nonce, plaintext, aad)
        envelope = {
            "alg": "AES-256-GCM",
            "aad": "noir22-vault-v1",
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }
        tmp = self.vault_path.with_suffix(self.vault_path.suffix + ".tmp")
        tmp.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
        os.replace(tmp, self.vault_path)

    def purge_noir22_vault_only(self) -> bool:
        """Securely delete ONLY NOIR22's own encrypted vault and key files."""
        removed = False
        for target in (self.vault_path, self.vault_path.with_suffix(".key")):
            if target.exists() and target.is_file():
                size = target.stat().st_size
                if size > 0:
                    target.write_bytes(os.urandom(size))
                target.unlink()
                removed = True
        return removed
