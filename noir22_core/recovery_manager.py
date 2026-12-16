"""Owner recovery key generation, lockout recovery, and primary device migration."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from pathlib import Path
from typing import Dict, Optional

from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .owner_identity_manager import OwnerIdentityManager
from .password_authenticator import PasswordAuthenticator
from .security_audit_logger import SecurityAuditLogger
from .storage import EncryptedVault


class RecoveryManager:
    """Handles canonical owner recovery without overwriting or duplicating owner identity."""

    def __init__(
        self,
        vault_path: Path,
        owner_mgr: OwnerIdentityManager,
        password_auth: PasswordAuthenticator,
        audit_logger: SecurityAuditLogger,
        master_key: Optional[bytes] = None,
    ) -> None:
        self._vault = EncryptedVault(vault_path, master_key=master_key)
        self._owner = owner_mgr
        self._password = password_auth
        self._audit = audit_logger
        self._state = self._vault.load(default={"recovery": None})

    @staticmethod
    def _derive(recovery_key: str, salt: bytes) -> bytes:
        kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
        return kdf.derive(recovery_key.strip().upper().encode("utf-8"))

    def generate_recovery_key(self, actor_id: str = "owner") -> Dict[str, str]:
        """Generate a high-entropy owner recovery key and store only its salted scrypt hash."""
        groups = [secrets.token_hex(2).upper() for _ in range(8)]
        recovery_key = "NOIR22-" + "-".join(groups)
        salt = os.urandom(16)
        digest = self._derive(recovery_key, salt)
        fingerprint = hashlib.sha256(recovery_key.encode("utf-8")).hexdigest()[:16]

        self._state["recovery"] = {
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "hash_b64": base64.b64encode(digest).decode("ascii"),
            "fingerprint": fingerprint,
        }
        self._vault.save(self._state)
        if self._owner.has_owner():
            self._owner.update_recovery_fingerprint(fingerprint)

        self._audit.record(
            category="recovery",
            action="recovery_key_generated",
            actor_id=actor_id,
            outcome="success",
            details={"fingerprint": fingerprint},
        )
        return {"recovery_key": recovery_key, "fingerprint": fingerprint}

    def verify_recovery_key(self, candidate_key: str, actor_id: str = "recovery") -> bool:
        """Verify an owner recovery key without exposing stored credentials."""
        rec = self._state.get("recovery")
        if not rec:
            return False
        salt = base64.b64decode(rec["salt_b64"])
        expected = base64.b64decode(rec["hash_b64"])
        candidate = self._derive(candidate_key, salt)
        valid = hmac.compare_digest(candidate, expected)
        self._audit.record(
            category="recovery",
            action="recovery_key_verification",
            actor_id=actor_id,
            outcome="success" if valid else "denied",
        )
        return valid

    def recover_owner_access(
        self,
        recovery_key: str,
        new_password: Optional[str] = None,
        actor_id: str = "recovery_flow",
    ) -> Dict[str, str]:
        """Recover canonical owner access after lockout or primary device loss."""
        if not self.verify_recovery_key(recovery_key, actor_id=actor_id):
            raise PermissionError("Invalid NOIR22 owner recovery key.")

        owner = self._owner.get_owner()
        self._password.reset_lockout("owner", actor_id=actor_id)
        if new_password:
            self._password.set_password(new_password, "owner")

        self._audit.record(
            category="recovery",
            action="owner_access_recovered",
            actor_id=actor_id,
            target_id=owner.owner_id,
            outcome="success",
            details={"password_rotated": bool(new_password)},
        )
        return {
            "owner_id": owner.owner_id,
            "display_name": owner.display_name,
            "status": "recovered",
        }
