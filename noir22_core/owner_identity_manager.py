"""Single canonical Owner Identity and cryptographic authority manager."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from pathlib import Path
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .models import OwnerIdentity, TrustLevel, utc_now_iso
from .security_audit_logger import SecurityAuditLogger
from .storage import EncryptedVault


class OwnerAlreadyExistsError(RuntimeError):
    """Raised when attempting to create a duplicate canonical owner identity."""


class OwnerNotInitializedError(RuntimeError):
    """Raised when canonical owner identity has not been initialized yet."""


class OwnerIdentityManager:
    """Maintains ONE canonical owner identity across all NOIR22 devices."""

    def __init__(
        self,
        vault_path: Path,
        audit_logger: SecurityAuditLogger,
        master_key: Optional[bytes] = None,
    ) -> None:
        self._vault = EncryptedVault(vault_path, master_key=master_key)
        self._audit = audit_logger
        self._state = self._vault.load(default={})

    def has_owner(self) -> bool:
        return "owner" in self._state and "root_private_key_b64" in self._state

    def get_owner(self) -> OwnerIdentity:
        if not self.has_owner():
            raise OwnerNotInitializedError("Canonical NOIR22 owner has not been initialized.")
        return OwnerIdentity(**self._state["owner"])

    def create_canonical_owner(
        self,
        display_name: str,
        recovery_key_fingerprint: Optional[str] = None,
    ) -> OwnerIdentity:
        """Create the single canonical owner identity; refuses duplicate creation."""
        if self.has_owner():
            existing = self.get_owner()
            self._audit.record(
                category="identity",
                action="duplicate_owner_creation_blocked",
                actor_id="system",
                target_id=existing.owner_id,
                outcome="blocked",
                details={"attempted_name": display_name},
            )
            raise OwnerAlreadyExistsError(
                f"Canonical owner {existing.owner_id} already exists; duplicate owner accounts are forbidden."
            )

        priv = Ed25519PrivateKey.generate()
        priv_raw = priv.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_raw = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        owner_id = "noir22-owner-" + hashlib.sha256(pub_raw).hexdigest()[:16]
        owner = OwnerIdentity(
            owner_id=owner_id,
            display_name=display_name,
            root_public_key_b64=base64.b64encode(pub_raw).decode("ascii"),
            recovery_key_fingerprint=recovery_key_fingerprint,
            canonical_locked=True,
        )
        self._state = {
            "owner": owner.to_dict(),
            "root_private_key_b64": base64.b64encode(priv_raw).decode("ascii"),
        }
        self._vault.save(self._state)
        self._audit.record(
            category="identity",
            action="canonical_owner_created",
            actor_id=owner.owner_id,
            target_id=owner.owner_id,
            outcome="success",
            details={"display_name": display_name},
        )
        return owner

    def _load_private_key(self) -> Ed25519PrivateKey:
        if not self.has_owner():
            raise OwnerNotInitializedError("Canonical owner not initialized.")
        raw = base64.b64decode(self._state["root_private_key_b64"])
        return Ed25519PrivateKey.from_private_bytes(raw)

    def sign_payload(self, payload: Dict[str, Any]) -> str:
        """Sign a canonical JSON payload with the owner's root Ed25519 key."""
        priv = self._load_private_key()
        data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = priv.sign(data)
        return base64.b64encode(sig).decode("ascii")

    def verify_payload_signature(self, payload: Dict[str, Any], signature_b64: str) -> bool:
        """Verify an owner signature using the canonical owner root public key."""
        if not self.has_owner():
            return False
        owner = self.get_owner()
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(owner.root_public_key_b64))
        data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        try:
            pub.verify(base64.b64decode(signature_b64), data)
            return True
        except (InvalidSignature, ValueError):
            return False

    def issue_device_certificate(
        self,
        device_id: str,
        sign_pub_b64: str,
        dh_pub_b64: str,
        trust_level: int,
    ) -> Dict[str, str]:
        """Issue an owner-signed cryptographic certificate binding a device to the owner."""
        owner = self.get_owner()
        cert_serial = secrets.token_hex(16)
        issued_at = utc_now_iso()
        claims = {
            "owner_id": owner.owner_id,
            "device_id": device_id,
            "sign_pub_b64": sign_pub_b64,
            "dh_pub_b64": dh_pub_b64,
            "trust_level": int(trust_level),
            "cert_serial": cert_serial,
            "issued_at": issued_at,
        }
        sig_b64 = self.sign_payload(claims)
        self._audit.record(
            category="identity",
            action="device_certificate_issued",
            actor_id=owner.owner_id,
            target_id=device_id,
            outcome="success",
            details={"cert_serial": cert_serial, "trust_level": int(trust_level)},
        )
        return {"cert_serial": cert_serial, "issued_at": issued_at, "signature_b64": sig_b64}

    def verify_device_certificate(
        self,
        device_id: str,
        sign_pub_b64: str,
        dh_pub_b64: str,
        trust_level: int,
        cert_serial: Optional[str],
        issued_at: Optional[str],
        signature_b64: Optional[str],
    ) -> bool:
        """Verify that a device's trust binding was signed by the canonical owner."""
        if not (cert_serial and issued_at and signature_b64 and self.has_owner()):
            return False
        if trust_level < TrustLevel.UNKNOWN or trust_level > TrustLevel.PRIMARY:
            return False
        claims = {
            "owner_id": self.get_owner().owner_id,
            "device_id": device_id,
            "sign_pub_b64": sign_pub_b64,
            "dh_pub_b64": dh_pub_b64,
            "trust_level": int(trust_level),
            "cert_serial": cert_serial,
            "issued_at": issued_at,
        }
        return self.verify_payload_signature(claims, signature_b64)

    def upgrade_version(self, new_version: str) -> OwnerIdentity:
        """Update NOIR22 ecosystem version while preserving canonical owner keys & ID."""
        owner = self.get_owner()
        old_version = owner.version
        owner.version = new_version
        self._state["owner"] = owner.to_dict()
        self._vault.save(self._state)
        self._audit.record(
            category="identity",
            action="owner_ecosystem_upgraded",
            actor_id=owner.owner_id,
            target_id=owner.owner_id,
            outcome="success",
            details={"from_version": old_version, "to_version": new_version},
        )
        return owner

    def update_recovery_fingerprint(self, fingerprint: str) -> None:
        owner = self.get_owner()
        owner.recovery_key_fingerprint = fingerprint
        self._state["owner"] = owner.to_dict()
        self._vault.save(self._state)
