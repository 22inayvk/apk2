"""Core data models, enums, and protocol schemas for NOIR22."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import IntEnum, StrEnum
from typing import Any, Dict, List, Optional


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


class TrustLevel(IntEnum):
    """Device trust levels enforced by NOIR22."""

    UNKNOWN = 0   # Newly installed device. No private data access.
    VERIFIED = 1  # Owner identity verified, permissions restricted.
    TRUSTED = 2   # Owner approved device and selected permissions.
    PRIMARY = 3   # Owner-designated primary device with elevated admin privileges.


class DeviceCategory(StrEnum):
    """Extensible device categories; additional platforms register dynamically."""

    WINDOWS_LAPTOP = "windows_laptop"
    WINDOWS_PC = "windows_pc"
    ANDROID_MOBILE = "android_mobile"
    ANDROID_TABLET = "android_tablet"
    LINUX_PC = "linux_pc"
    MACOS_PC = "macos_pc"
    SMART_GADGET = "smart_gadget"
    WEARABLE = "wearable"
    ROBOTICS = "robotics"
    CUSTOM_PLUGIN = "custom_plugin"


class Permission(StrEnum):
    """Granular least-privilege device permissions."""

    VOICE_ACCESS = "voice_access"
    CAMERA_ACCESS = "camera_access"
    MEMORY_SYNC = "memory_sync"
    FILE_ACCESS = "file_access"
    RESEARCH_ACCESS = "research_access"
    AUTOMATION_ACCESS = "automation_access"
    REMOTE_CONTROL = "remote_control"
    SYSTEM_ADMIN = "system_admin"


ALL_PERMISSIONS: tuple[Permission, ...] = tuple(Permission)

DEFAULT_TRUSTED_PERMISSIONS: tuple[Permission, ...] = (
    Permission.MEMORY_SYNC,
    Permission.RESEARCH_ACCESS,
)

PRIMARY_PERMISSIONS: tuple[Permission, ...] = ALL_PERMISSIONS


class ConnectionState(StrEnum):
    """Device network connection status."""

    ONLINE_LAN = "online_lan"
    ONLINE_WAN = "online_wan"
    OFFLINE = "offline"
    PAIRING = "pairing"
    LOCKED = "locked"
    REVOKED = "revoked"


class EnrollmentStatus(StrEnum):
    """Lifecycle states for a new device enrollment attempt."""

    FRESH_ISOLATED = "fresh_isolated"
    AWAITING_VERIFICATION = "awaiting_verification"
    AWAITING_PRIMARY_APPROVAL = "awaiting_primary_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    LOCKED_OUT = "locked_out"
    DISCONNECTED = "disconnected"


class RevocationState(StrEnum):
    """Enforcement status of a lost/stolen device revocation."""

    ACTIVE_TRUSTED = "active_trusted"
    PENDING_ENFORCEMENT = "pending_enforcement"
    ENFORCED_LOCKED = "enforced_locked"
    ENFORCED_PURGED = "enforced_purged"


@dataclass
class OwnerIdentity:
    """Canonical single-owner cryptographic identity for the NOIR22 ecosystem."""

    owner_id: str
    display_name: str
    root_public_key_b64: str
    created_at: str = field(default_factory=utc_now_iso)
    version: str = "2.2.0"
    recovery_key_fingerprint: Optional[str] = None
    canonical_locked: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DeviceRecord:
    """Registered device metadata, keys, trust, permissions, and telemetry."""

    device_id: str
    name: str
    device_type: str
    model: str
    os_name: str
    os_version: str
    public_sign_key_b64: str
    public_dh_key_b64: str
    trust_level: int = TrustLevel.UNKNOWN
    owner_verified: bool = False
    is_primary: bool = False
    connection_status: str = ConnectionState.OFFLINE
    last_active: str = field(default_factory=utc_now_iso)
    permissions: List[str] = field(default_factory=list)
    storage_free_gb: float = 0.0
    storage_total_gb: float = 0.0
    cpu_usage_pct: float = 0.0
    ram_usage_pct: float = 0.0
    noir22_version: str = "2.2.0"
    sync_status: str = "isolated"
    security_alerts: List[str] = field(default_factory=list)
    owner_cert_signature_b64: Optional[str] = None
    cert_serial: Optional[str] = None
    endpoint_url: Optional[str] = None
    capabilities: Dict[str, Any] = field(default_factory=dict)
    revoked: bool = False
    revocation_state: str = RevocationState.ACTIVE_TRUSTED
    registered_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class EnrollmentChallenge:
    """Cryptographic enrollment request and multi-factor state for a new device."""

    challenge_id: str
    device_id: str
    device_name: str
    device_type: str
    model: str
    os_name: str
    os_version: str
    device_sign_pub_b64: str
    device_dh_pub_b64: str
    pairing_code: str
    nonce_b64: str
    qr_payload: str
    expires_at: str
    created_at: str = field(default_factory=utc_now_iso)
    status: str = EnrollmentStatus.AWAITING_VERIFICATION
    failed_attempts: int = 0
    max_attempts: int = 3
    factors_passed: List[str] = field(default_factory=list)
    requested_permissions: List[str] = field(default_factory=list)
    approved_by_device_id: Optional[str] = None
    rejection_reason: Optional[str] = None
    cleanup_on_unauthorized: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RevocationRecord:
    """Signed revocation record propagated to all trusted devices and sync relay."""

    device_id: str
    key_fingerprint: str
    cert_serial: Optional[str]
    reason: str
    revoked_at: str = field(default_factory=utc_now_iso)
    lock_requested: bool = True
    purge_noir22_data: bool = False
    state: str = RevocationState.PENDING_ENFORCEMENT
    owner_signature_b64: str = ""
    enforced_at: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AuditEvent:
    """Hash-chained security audit entry."""

    seq: int
    timestamp: str
    category: str
    action: str
    actor_id: str
    target_id: Optional[str]
    outcome: str
    details: Dict[str, Any]
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
