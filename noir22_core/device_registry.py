"""Modular DeviceRegistry supporting extensible platforms and gadgets."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from .models import ConnectionState, DeviceRecord, TrustLevel, utc_now_iso
from .security_audit_logger import SecurityAuditLogger
from .storage import EncryptedVault


class DeviceNotFoundError(KeyError):
    """Raised when querying an unregistered device_id."""


class DeviceRegistry:
    """Persistent registry of enrolled, isolated, primary, and gadget devices."""

    def __init__(
        self,
        vault_path: Path,
        audit_logger: SecurityAuditLogger,
        master_key: Optional[bytes] = None,
    ) -> None:
        self._vault = EncryptedVault(vault_path, master_key=master_key)
        self._audit = audit_logger
        self._state = self._vault.load(default={"devices": {}, "supported_adapters": {}})

    def register_platform_adapter(self, platform_id: str, metadata: Dict[str, Any]) -> None:
        """Register support for new OS, wearable, gadget, or robotics platforms dynamically."""
        self._state.setdefault("supported_adapters", {})[platform_id] = metadata
        self._vault.save(self._state)

    def list_platform_adapters(self) -> Dict[str, Any]:
        return dict(self._state.get("supported_adapters", {}))

    def upsert_device(self, device: DeviceRecord, actor_id: str = "system") -> DeviceRecord:
        """Insert or update a device record."""
        existed = device.device_id in self._state.get("devices", {})
        self._state.setdefault("devices", {})[device.device_id] = device.to_dict()
        self._vault.save(self._state)
        self._audit.record(
            category="registry",
            action="device_updated" if existed else "device_registered",
            actor_id=actor_id,
            target_id=device.device_id,
            outcome="success",
            details={
                "name": device.name,
                "device_type": device.device_type,
                "trust_level": int(device.trust_level),
            },
        )
        return device

    def get_device(self, device_id: str) -> DeviceRecord:
        raw = self._state.get("devices", {}).get(device_id)
        if not raw:
            raise DeviceNotFoundError(f"Unknown device: {device_id}")
        return DeviceRecord(**raw)

    def find_device(self, device_id: str) -> Optional[DeviceRecord]:
        raw = self._state.get("devices", {}).get(device_id)
        return DeviceRecord(**raw) if raw else None

    def list_devices(
        self,
        min_trust_level: Optional[int] = None,
        device_type: Optional[str] = None,
        include_revoked: bool = True,
    ) -> List[DeviceRecord]:
        """List devices filtered optionally by trust level, type, or revocation status."""
        results: List[DeviceRecord] = []
        for raw in self._state.get("devices", {}).values():
            dev = DeviceRecord(**raw)
            if min_trust_level is not None and dev.trust_level < min_trust_level:
                continue
            if device_type is not None and dev.device_type != device_type:
                continue
            if not include_revoked and dev.revoked:
                continue
            results.append(dev)
        results.sort(key=lambda d: (-int(d.trust_level), d.registered_at))
        return results

    def list_primary_devices(self) -> List[DeviceRecord]:
        return [d for d in self.list_devices(include_revoked=False) if d.trust_level == TrustLevel.PRIMARY]

    def update_telemetry(
        self,
        device_id: str,
        connection_status: Optional[str] = None,
        storage_free_gb: Optional[float] = None,
        storage_total_gb: Optional[float] = None,
        cpu_usage_pct: Optional[float] = None,
        ram_usage_pct: Optional[float] = None,
        sync_status: Optional[str] = None,
        noir22_version: Optional[str] = None,
    ) -> DeviceRecord:
        dev = self.get_device(device_id)
        if connection_status is not None and not dev.revoked:
            dev.connection_status = connection_status
        if storage_free_gb is not None:
            dev.storage_free_gb = storage_free_gb
        if storage_total_gb is not None:
            dev.storage_total_gb = storage_total_gb
        if cpu_usage_pct is not None:
            dev.cpu_usage_pct = cpu_usage_pct
        if ram_usage_pct is not None:
            dev.ram_usage_pct = ram_usage_pct
        if sync_status is not None:
            dev.sync_status = sync_status
        if noir22_version is not None:
            dev.noir22_version = noir22_version
        dev.last_active = utc_now_iso()
        self._state["devices"][device_id] = dev.to_dict()
        self._vault.save(self._state)
        return dev

    def remove_device(self, device_id: str, actor_id: str) -> None:
        if device_id not in self._state.get("devices", {}):
            raise DeviceNotFoundError(f"Unknown device: {device_id}")
        self._state["devices"].pop(device_id, None)
        self._vault.save(self._state)
        self._audit.record(
            category="registry",
            action="device_removed",
            actor_id=actor_id,
            target_id=device_id,
            outcome="success",
        )

    def get_ecosystem_summary(self) -> Dict[str, Any]:
        devices = self.list_devices()
        return {
            "total_devices": len(devices),
            "primary_devices": sum(1 for d in devices if d.trust_level == TrustLevel.PRIMARY and not d.revoked),
            "trusted_devices": sum(1 for d in devices if d.trust_level >= TrustLevel.TRUSTED and not d.revoked),
            "verified_only_devices": sum(1 for d in devices if d.trust_level == TrustLevel.VERIFIED and not d.revoked),
            "unknown_isolated_devices": sum(1 for d in devices if d.trust_level == TrustLevel.UNKNOWN),
            "revoked_devices": sum(1 for d in devices if d.revoked),
            "online_devices": sum(
                1 for d in devices if d.connection_status in {ConnectionState.ONLINE_LAN, ConnectionState.ONLINE_WAN}
            ),
            "security_alerts": sum(len(d.security_alerts) for d in devices),
        }
