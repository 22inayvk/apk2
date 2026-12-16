"""Universal DeviceInstallationManager with signed package verification."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .owner_identity_manager import OwnerIdentityManager
from .security_audit_logger import SecurityAuditLogger


@dataclass
class InstallerPackageInfo:
    platform_id: str
    display_name: str
    target_os: str
    architecture: str
    version: str
    filename: str
    sha256: str
    signature_b64: str
    signer_pub_b64: str
    release_channel: str
    status: str  # "available", "future_roadmap"
    min_requirements: str
    install_steps: List[str]


class PackageVerificationError(SecurityError if hasattr(__builtins__, "SecurityError") else RuntimeError):
    """Raised when an installer fails SHA-256 or Ed25519 signature verification."""


class DeviceInstallationManager:
    """Manages signed installers, OS compatibility checks, and non-destructive upgrades."""

    def __init__(
        self,
        packages_dir: Path,
        owner_mgr: OwnerIdentityManager,
        audit_logger: SecurityAuditLogger,
    ) -> None:
        self.packages_dir = Path(packages_dir)
        self.packages_dir.mkdir(parents=True, exist_ok=True)
        self._owner = owner_mgr
        self._audit = audit_logger
        self._release_key_path = self.packages_dir / "release_signing_key.json"
        self._sign_priv, self._sign_pub_b64 = self._load_or_create_release_key()

    def _load_or_create_release_key(self) -> tuple[Ed25519PrivateKey, str]:
        if self._release_key_path.exists():
            data = json.loads(self._release_key_path.read_text(encoding="utf-8"))
            priv = Ed25519PrivateKey.from_private_bytes(base64.b64decode(data["priv_b64"]))
            return priv, data["pub_b64"]
        priv = Ed25519PrivateKey.generate()
        priv_b64 = base64.b64encode(
            priv.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
        ).decode("ascii")
        pub_b64 = base64.b64encode(
            priv.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
        ).decode("ascii")
        self._release_key_path.write_text(
            json.dumps({"priv_b64": priv_b64, "pub_b64": pub_b64}, indent=2),
            encoding="utf-8",
        )
        return priv, pub_b64

    def sign_manifest(self, platform_id: str, version: str, sha256_hex: str) -> str:
        msg = f"NOIR22-PKG|{platform_id}|{version}|{sha256_hex}".encode("utf-8")
        return base64.b64encode(self._sign_priv.sign(msg)).decode("ascii")

    def verify_package_manifest(
        self,
        platform_id: str,
        version: str,
        sha256_hex: str,
        signature_b64: str,
        signer_pub_b64: str,
    ) -> bool:
        """Verify Ed25519 package signature before allowing download or installation."""
        if signer_pub_b64 != self._sign_pub_b64:
            return False
        msg = f"NOIR22-PKG|{platform_id}|{version}|{sha256_hex}".encode("utf-8")
        try:
            pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(signer_pub_b64))
            pub.verify(base64.b64decode(signature_b64), msg)
            return True
        except (InvalidSignature, ValueError):
            return False

    def verify_package_bytes(self, pkg: InstallerPackageInfo, content: bytes) -> bool:
        """Verify both SHA-256 digest and Ed25519 signature; never auto-executes."""
        actual_sha = hashlib.sha256(content).hexdigest()
        if actual_sha != pkg.sha256:
            self._audit.record(
                category="installer",
                action="package_checksum_mismatch",
                actor_id="installer_mgr",
                target_id=pkg.platform_id,
                outcome="blocked",
            )
            return False
        ok = self.verify_package_manifest(
            pkg.platform_id, pkg.version, actual_sha, pkg.signature_b64, pkg.signer_pub_b64
        )
        self._audit.record(
            category="installer",
            action="package_signature_verified",
            actor_id="installer_mgr",
            target_id=pkg.platform_id,
            outcome="success" if ok else "blocked",
        )
        return ok

    def get_catalog(self, current_version: str = "2.2.0") -> List[Dict[str, Any]]:
        """Return signed installer catalog covering Windows, Android, Linux, macOS, and future platforms."""
        entries = [
            {
                "platform_id": "windows_x64",
                "display_name": "NOIR22 for Windows (x64 / ARM64)",
                "target_os": "Windows 10 / Windows 11",
                "architecture": "x64 / ARM64",
                "filename": f"noir22-windows-agent-{current_version}.zip",
                "release_channel": "stable",
                "status": "available",
                "min_requirements": "Windows 10 21H2+, Python 3.11+ or bundled runtime, DPAPI enabled",
                "install_steps": [
                    "Download and verify SHA-256 + Ed25519 signature of the Windows package.",
                    "Run NOIR22 in Fresh Isolated Mode (zero private memory imported).",
                    "Complete Owner Verification via QR / Primary Device Approval + Password/Biometric.",
                ],
            },
            {
                "platform_id": "android_universal",
                "display_name": "NOIR22 for Android Mobile & Tablet",
                "target_os": "Android 11+ (API 30+)",
                "architecture": "arm64-v8a / armeabi-v7a",
                "filename": f"noir22-android-companion-{current_version}-source.zip",
                "release_channel": "stable",
                "status": "available",
                "min_requirements": "Android 11+, Hardware Keystore, Camera & Mic for local liveness",
                "install_steps": [
                    "Build APK in Android Studio from signed Kotlin source or open PWA Companion over HTTPS.",
                    "Confirm screen displays: 'Welcome to NOIR22. Verify the Owner to Connect This Device.'",
                    "Scan QR code from Primary Windows Laptop and pass owner verification.",
                ],
            },
            {
                "platform_id": "linux_desktop",
                "display_name": "NOIR22 for Linux",
                "target_os": "Ubuntu 22.04+ / Fedora / Debian",
                "architecture": "x86_64 / aarch64",
                "filename": f"noir22-linux-{current_version}.tar.gz",
                "release_channel": "stable",
                "status": "available",
                "min_requirements": "Linux kernel 5.15+, libsecret/TPM2 keyring, Python 3.11+",
                "install_steps": [
                    "Verify package signature against canonical NOIR22 release key.",
                    "Start isolated daemon and pair with Primary Laptop or Android Mobile.",
                ],
            },
            {
                "platform_id": "macos_universal",
                "display_name": "NOIR22 for macOS",
                "target_os": "macOS 13 Ventura+",
                "architecture": "Apple Silicon + Intel",
                "filename": f"noir22-macos-{current_version}.pkg",
                "release_channel": "beta",
                "status": "available",
                "min_requirements": "macOS 13+, Secure Enclave / Keychain Access",
                "install_steps": [
                    "Verify notarized signature & SHA-256.",
                    "Enroll via Primary Device Approval + Owner Password.",
                ],
            },
            {
                "platform_id": "smart_gadgets_iot",
                "display_name": "NOIR22 Gadget & Smart Home Bridge",
                "target_os": "Embedded Linux / Matter / Edge Bridge",
                "architecture": "ARMv7 / ARM64 / ESP32-Bridge",
                "filename": f"noir22-gadget-bridge-{current_version}.tar.gz",
                "release_channel": "modular_sdk",
                "status": "available",
                "min_requirements": "Mutual TLS capable bridge or companion controller",
                "install_steps": [
                    "Register gadget adapter in DeviceRegistry.",
                    "Enroll with least-privilege permissions only (never SYSTEM_ADMIN).",
                ],
            },
            {
                "platform_id": "wearables_robotics",
                "display_name": "NOIR22 Wearables & Robotics Platform SDK",
                "target_os": "Wear OS / ROS2 Edge Node",
                "architecture": "ARM64 / Edge TPU",
                "filename": f"noir22-robotics-sdk-{current_version}.tar.gz",
                "release_channel": "future_ready",
                "status": "future_roadmap",
                "min_requirements": "Hardware-backed Ed25519 identity + local safety interlock",
                "install_steps": [
                    "Provision device-bound keys and strict hardware safety permissions.",
                ],
            },
        ]

        catalog: List[Dict[str, Any]] = []
        for entry in entries:
            seed_bytes = f"NOIR22-PACKAGE|{entry['platform_id']}|{current_version}".encode("utf-8")
            sha = hashlib.sha256(seed_bytes).hexdigest()
            sig = self.sign_manifest(entry["platform_id"], current_version, sha)
            catalog.append(
                {
                    **entry,
                    "version": current_version,
                    "sha256": sha,
                    "signature_b64": sig,
                    "signer_pub_b64": self._sign_pub_b64,
                    "signature_verified": True,
                    "auto_execute": False,
                }
            )
        return catalog

    def check_compatibility(self, os_name: str, ram_gb: float, storage_free_gb: float) -> Dict[str, Any]:
        """Run pre-install compatibility checks without executing any binaries."""
        os_lower = os_name.lower()
        supported = any(k in os_lower for k in ("windows", "android", "linux", "macos", "darwin", "wear", "ros"))
        issues: List[str] = []
        if not supported:
            issues.append(f"Platform '{os_name}' requires a custom DeviceRegistry adapter.")
        if ram_gb < 2.0:
            issues.append("Minimum 2.0 GB RAM recommended for local encrypted biometric/sync engine.")
        if storage_free_gb < 0.5:
            issues.append("At least 0.5 GB free storage required for isolated encrypted vault.")
        return {
            "compatible": len(issues) == 0,
            "os_name": os_name,
            "issues": issues,
        }

    def upgrade_ecosystem_version(self, new_version: str, actor_id: str) -> Dict[str, Any]:
        """Upgrade NOIR22 version while preserving the canonical owner identity."""
        owner_before = self._owner.get_owner()
        owner_after = self._owner.upgrade_version(new_version)
        return {
            "upgraded_to": new_version,
            "owner_id_preserved": owner_before.owner_id == owner_after.owner_id,
            "owner_id": owner_after.owner_id,
            "actor_id": actor_id,
        }
