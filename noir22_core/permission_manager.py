"""Least-privilege granular PermissionManager for NOIR22 devices."""

from __future__ import annotations

from typing import Iterable, List

from .device_registry import DeviceRegistry
from .models import (
    ALL_PERMISSIONS,
    DEFAULT_TRUSTED_PERMISSIONS,
    PRIMARY_PERMISSIONS,
    DeviceRecord,
    Permission,
    TrustLevel,
)
from .owner_identity_manager import OwnerIdentityManager
from .security_audit_logger import SecurityAuditLogger


class PermissionDeniedError(PermissionError):
    """Raised when a device lacks the required permission or owner authority."""


class PermissionManager:
    """Manages and enforces least-privilege permissions per enrolled device."""

    VALID_PERMISSIONS = {p.value for p in ALL_PERMISSIONS}

    def __init__(
        self,
        registry: DeviceRegistry,
        owner_mgr: OwnerIdentityManager,
        audit_logger: SecurityAuditLogger,
    ) -> None:
        self._registry = registry
        self._owner = owner_mgr
        self._audit = audit_logger

    def default_permissions_for_trust(self, trust_level: int) -> List[str]:
        if trust_level <= TrustLevel.VERIFIED:
            return []
        if trust_level == TrustLevel.TRUSTED:
            return [p.value for p in DEFAULT_TRUSTED_PERMISSIONS]
        if trust_level == TrustLevel.PRIMARY:
            return [p.value for p in PRIMARY_PERMISSIONS]
        return []

    def grant_or_set_permissions(
        self,
        device_id: str,
        permissions: Iterable[str],
        owner_signature_b64: str,
        actor_id: str,
    ) -> DeviceRecord:
        """Replace a device's permissions using canonical owner authorization."""
        dev = self._registry.get_device(device_id)
        if dev.revoked:
            raise PermissionDeniedError("Cannot modify permissions on a revoked device.")
        if dev.trust_level < TrustLevel.TRUSTED:
            raise PermissionDeniedError("Device must reach at least LEVEL 2 (TRUSTED) before receiving permissions.")

        normalized = sorted({str(p) for p in permissions})
        unknown = [p for p in normalized if p not in self.VALID_PERMISSIONS]
        if unknown:
            raise ValueError(f"Unsupported permissions: {unknown}")

        # Only PRIMARY devices may hold SYSTEM_ADMIN unless explicitly signed as owner delegation
        if Permission.SYSTEM_ADMIN.value in normalized and dev.trust_level < TrustLevel.PRIMARY:
            raise PermissionDeniedError("system_admin privilege requires LEVEL 3 (PRIMARY) device trust.")

        payload = {"action": "set_permissions", "device_id": device_id, "permissions": normalized}
        if not self._owner.verify_payload_signature(payload, owner_signature_b64):
            self._audit.record(
                category="permissions",
                action="unauthorized_permission_change_blocked",
                actor_id=actor_id,
                target_id=device_id,
                outcome="blocked",
                details={"attempted_permissions": normalized},
            )
            raise PermissionDeniedError("Invalid owner signature for permission modification.")

        previous = list(dev.permissions)
        dev.permissions = normalized
        self._registry.upsert_device(dev, actor_id=actor_id)
        self._audit.record(
            category="permissions",
            action="device_permissions_updated",
            actor_id=actor_id,
            target_id=device_id,
            outcome="success",
            details={"previous": previous, "updated": normalized},
        )
        return dev

    def has_permission(self, device_id: str, permission: str) -> bool:
        dev = self._registry.find_device(device_id)
        if not dev or dev.revoked or dev.trust_level < TrustLevel.TRUSTED:
            return False
        return permission in dev.permissions

    def require_permission(self, device_id: str, permission: str) -> None:
        if not self.has_permission(device_id, permission):
            self._audit.record(
                category="permissions",
                action="permission_denied",
                actor_id=device_id,
                target_id=device_id,
                outcome="denied",
                details={"required_permission": permission},
            )
            raise PermissionDeniedError(f"Device {device_id} lacks required permission: {permission}")
