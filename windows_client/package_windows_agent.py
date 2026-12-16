"""Builds and signs a reproducible Windows NOIR22 agent zip package."""

from __future__ import annotations

import hashlib
import json
import sys
import zipfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from noir22_core.device_installation_manager import DeviceInstallationManager
from noir22_core.owner_identity_manager import OwnerIdentityManager
from noir22_core.security_audit_logger import SecurityAuditLogger


def build_signed_windows_package(version: str = "2.2.0") -> Path:
    packages_dir = ROOT_DIR / "packages"
    packages_dir.mkdir(parents=True, exist_ok=True)
    zip_path = packages_dir / f"noir22-windows-agent-{version}.zip"

    files_to_include = [
        ROOT_DIR / "windows_client" / "noir22_windows_agent.py",
        ROOT_DIR / "noir22_core" / "__init__.py",
        ROOT_DIR / "noir22_core" / "models.py",
        ROOT_DIR / "noir22_core" / "storage.py",
        ROOT_DIR / "noir22_core" / "device_discovery.py",
        ROOT_DIR / "noir22_core" / "secure_communication.py",
    ]

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in files_to_include:
            zf.write(file_path, arcname=str(file_path.relative_to(ROOT_DIR)))

    sha256_hex = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    audit = SecurityAuditLogger(ROOT_DIR / "data" / "pkg_audit.vault")
    owner = OwnerIdentityManager(ROOT_DIR / "data" / "pkg_owner.vault", audit)
    inst = DeviceInstallationManager(packages_dir, owner, audit)
    sig_b64 = inst.sign_manifest("windows_x64", version, sha256_hex)

    manifest = {
        "platform_id": "windows_x64",
        "version": version,
        "filename": zip_path.name,
        "sha256": sha256_hex,
        "signature_b64": sig_b64,
        "signer_pub_b64": inst._sign_pub_b64,
    }
    manifest_path = packages_dir / f"noir22-windows-agent-{version}.manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return zip_path


if __name__ == "__main__":
    out = build_signed_windows_package()
    print(f"Built signed Windows package: {out}")
