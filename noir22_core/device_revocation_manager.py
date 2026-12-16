"""Lost/stolen device protection, offline-safe revocation, and enforcement."""

from __future__ import annotations

import hashlib
import base64
from pathlib import Path
from typing import Any, Dict, List, Optional

from .device_registry import DeviceRegistry
from .models import ConnectionState, RevocationRecord, RevocationState, TrustLevel, utc_now_iso
from .owner_identity_manager import OwnerIdentityManager
from .security_audit_logger import SecurityAuditLogger
from .storage import EncryptedVault


class RevocationError(PermissionError):
    """Raised when an unauthorized caller tries to revoke or unrevoke a device."""


class DeviceRevocationManager:
    """Manages lost/stolen device lock, credential revocation, and deferred offline enforcement."""

    def __init__(
        self,
        vault_path: Path,
        registry: DeviceRegistry,
        owner_mgr: OwnerIdentityManager,
        audit_logger: SecurityAuditLogger,
        master_key: Optional[bytes] = None,
    ) -> None:
        self._vault = EncryptedVault(vault_path, master_key=master_key)
        self._registry = registry
        self._owner = owner_mgr
        self._audit = audit_logger
        self._state = self._vault.load(default={"revocations": {}, "history": []})

    @staticmethod
    def fingerprint_public_key(public_sign_key_b64: str) -> str:
        return hashlib.sha256(base64.b64decode(public_sign_key_b64)).hexdigest()[:24]

    def revoke_device(
        self,
        device_id: str,
        reason: str,
        owner_signature_b64: str,
        actor_id: str,
        lock_device: bool = True,
        purge_noir22_data: bool = False,
        comms: Optional[Any] = None,
    ) -> RevocationRecord:
        """Revoke a device immediately (online) or queue enforcement (offline)."""
        payload = {"action": "revoke_device", "device_id": device_id, "reason": reason}
        if not self._owner.verify_payload_signature(payload, owner_signature_b64):
            self._audit.record(
                category="revocation",
                action="unauthorized_revocation_blocked",
                actor_id=actor_id,
                target_id=device_id,
                outcome="blocked",
            )
            raise RevocationError("Valid canonical owner signature is required to revoke a device.")

        dev = self._registry.get_device(device_id)
        key_fp = self.fingerprint_public_key(dev.public_sign_key_b64)
        is_online = dev.connection_status in {ConnectionState.ONLINE_LAN, ConnectionState.ONLINE_WAN}

        # Never claim an offline device has already been locked/erased before it reconnects!
        if is_online:
            initial_state = RevocationState.ENFORCED_PURGED if purge_noir22_data else RevocationState.ENFORCED_LOCKED
            enforced_at = utc_now_iso()
        else:
            initial_state = RevocationState.PENDING_ENFORCEMENT
            enforced_at = None

        record = RevocationRecord(
            device_id=device_id,
            key_fingerprint=key_fp,
            cert_serial=dev.cert_serial,
            reason=reason,
            lock_requested=lock_device,
            purge_noir22_data=purge_noir22_data,
            state=initial_state,
            owner_signature_b64=owner_signature_b64,
            enforced_at=enforced_at,
        )

        # Update device record in registry: zero permissions, invalidate cert/trust, mark revoked
        dev.revoked = True
        dev.is_primary = False
        dev.trust_level = TrustLevel.UNKNOWN
        dev.permissions = []
        dev.sync_status = "revoked"
        dev.revocation_state = initial_state
        dev.connection_status = ConnectionState.REVOKED if is_online else ConnectionState.OFFLINE
        dev.security_alerts.append(f"REVOKED: {reason}")
        self._registry.upsert_device(dev, actor_id=actor_id)

        if comms is not None:
            comms.terminate_sessions_for_device(device_id)

        self._state.setdefault("revocations", {})[device_id] = record.to_dict()
        self._state.setdefault("history", []).append(record.to_dict())
        self._vault.save(self._state)

        self._audit.record(
            category="revocation",
            action="device_revoked",
            actor_id=actor_id,
            target_id=device_id,
            outcome="success",
            details={
                "reason": reason,
                "online_at_revocation": is_online,
                "state": initial_state,
                "purge_noir22_data": purge_noir22_data,
            },
        )
        return record

    def is_revoked(self, device_id: str, key_fingerprint: Optional[str] = None) -> bool:
        """Check whether a device_id or key fingerprint is in the revocation list."""
        rev = self._state.get("revocations", {}).get(device_id)
        if rev:
            return True
        if key_fingerprint:
            for item in self._state.get("revocations", {}).values():
                if item.get("key_fingerprint") == key_fingerprint:
                    return True
        return False

    def enforce_on_reconnect(
        self,
        device_id: str,
        presented_key_fingerprint: Optional[str] = None,
        local_vault: Optional[EncryptedVault] = None,
    ) -> Dict[str, Any]:
        """Enforce pending revocation when an offline stolen/revoked device reconnects."""
        if not self.is_revoked(device_id, presented_key_fingerprint):
            return {"revoked": False, "action": "allow"}

        raw = self._state.get("revocations", {}).get(device_id)
        if not raw and presented_key_fingerprint:
            for item in self._state.get("revocations", {}).values():
                if item.get("key_fingerprint") == presented_key_fingerprint:
                    raw = item
                    break

        record = RevocationRecord(**raw)
        purged = False
        if record.purge_noir22_data and local_vault is not None:
            # Purges ONLY NOIR22's isolated vault/key files, never personal/OS files
            purged = local_vault.purge_noir22_vault_only()
            record.state = RevocationState.ENFORCED_PURGED
        else:
            record.state = RevocationState.ENFORCED_LOCKED
        record.enforced_at = utc_now_iso()

        self._state["revocations"][record.device_id] = record.to_dict()
        self._vault.save(self._state)

        dev = self._registry.find_device(record.device_id)
        if dev:
            dev.revocation_state = record.state
            dev.connection_status = ConnectionState.REVOKED
            self._registry.upsert_device(dev, actor_id="revocation_enforcer")

        self._audit.record(
            category="revocation",
            action="revoked_device_reconnect_enforced",
            actor_id="revocation_enforcer",
            target_id=record.device_id,
            outcome="blocked",
            details={"state": record.state, "noir22_vault_purged": purged},
        )
        return {
            "revoked": True,
            "device_id": record.device_id,
            "state": record.state,
            "lock_enforced": True,
            "noir22_vault_purged": purged,
            "message": "Device credentials revoked; connection denied and lock enforced.",
        }

    def list_revocations(self) -> List[RevocationRecord]:
        return [RevocationRecord(**r) for r in self._state.get("history", [])]
