"""Trust-level enforcement and MFA risk policy for NOIR22 devices."""

from __future__ import annotations

from typing import Iterable, List, Set

from .device_registry import DeviceRegistry
from .models import DeviceRecord, TrustLevel
from .owner_identity_manager import OwnerIdentityManager
from .security_audit_logger import SecurityAuditLogger


class TrustPolicyViolation(PermissionError):
    """Raised when an operation attempts to bypass NOIR22 trust boundaries."""


class DeviceTrustManager:
    """Enforces LEVEL 0..3 trust states and prohibits unauthorized admin promotion."""

    BIOMETRIC_ONLY_FACTORS: Set[str] = {"voice", "face"}
    STRONG_FACTORS: Set[str] = {"password", "primary_approval", "recovery_key"}

    def __init__(
        self,
        registry: DeviceRegistry,
        owner_mgr: OwnerIdentityManager,
        audit_logger: SecurityAuditLogger,
    ) -> None:
        self._registry = registry
        self._owner = owner_mgr
        self._audit = audit_logger

    def validate_mfa_for_trust(self, factors_passed: Iterable[str], target_trust: TrustLevel) -> None:
        """Enforce risk-based MFA: biometrics alone NEVER grant TRUSTED/PRIMARY admin."""
        factors = set(factors_passed)
        if target_trust == TrustLevel.UNKNOWN:
            return
        if not factors:
            raise TrustPolicyViolation("At least one verified owner factor is required.")
        if target_trust >= TrustLevel.TRUSTED:
            # Voice or face alone must never grant trusted/admin privileges
            if factors.issubset(self.BIOMETRIC_ONLY_FACTORS):
                raise TrustPolicyViolation(
                    "Voice or face recognition alone cannot grant trusted or administrator privileges."
                )
            if not (factors & self.STRONG_FACTORS):
                raise TrustPolicyViolation(
                    "Trusted/Primary level requires password, recovery key, or primary device approval."
                )
            if target_trust == TrustLevel.PRIMARY and "primary_approval" not in factors and "recovery_key" not in factors:
                if len(factors) < 2:
                    raise TrustPolicyViolation("Primary trust requires multi-factor owner authorization.")

    def set_trust_level(
        self,
        device_id: str,
        new_trust_level: TrustLevel,
        actor_owner_signature_b64: str,
        factors_passed: Iterable[str],
        actor_id: str,
    ) -> DeviceRecord:
        """Change a device's trust level only with valid canonical owner authorization."""
        dev = self._registry.get_device(device_id)
        if dev.revoked:
            raise TrustPolicyViolation("Cannot promote or trust a revoked device.")

        payload = {
            "action": "set_trust_level",
            "device_id": device_id,
            "new_trust_level": int(new_trust_level),
        }
        if not self._owner.verify_payload_signature(payload, actor_owner_signature_b64):
            self._audit.record(
                category="trust",
                action="unauthorized_trust_promotion_blocked",
                actor_id=actor_id,
                target_id=device_id,
                outcome="blocked",
                details={"requested_trust_level": int(new_trust_level)},
            )
            raise TrustPolicyViolation("Missing or invalid canonical owner signature for trust elevation.")

        self.validate_mfa_for_trust(factors_passed, new_trust_level)

        cert = self._owner.issue_device_certificate(
            device_id=dev.device_id,
            sign_pub_b64=dev.public_sign_key_b64,
            dh_pub_b64=dev.public_dh_key_b64,
            trust_level=int(new_trust_level),
        )
        dev.trust_level = int(new_trust_level)
        dev.owner_verified = new_trust_level >= TrustLevel.VERIFIED
        dev.is_primary = new_trust_level == TrustLevel.PRIMARY
        dev.cert_serial = cert["cert_serial"]
        dev.owner_cert_signature_b64 = cert["signature_b64"]
        dev.capabilities["cert_issued_at"] = cert["issued_at"]
        self._registry.upsert_device(dev, actor_id=actor_id)

        self._audit.record(
            category="trust",
            action="trust_level_updated",
            actor_id=actor_id,
            target_id=device_id,
            outcome="success",
            details={"trust_level": int(new_trust_level), "factors": sorted(set(factors_passed))},
        )
        return dev

    def verify_device_standing(self, device_id: str) -> bool:
        """Verify device is not revoked and holds a valid owner-signed certificate."""
        dev = self._registry.find_device(device_id)
        if not dev or dev.revoked or dev.trust_level < TrustLevel.VERIFIED:
            return False
        issued_at = dev.capabilities.get("cert_issued_at")
        return self._owner.verify_device_certificate(
            device_id=dev.device_id,
            sign_pub_b64=dev.public_sign_key_b64,
            dh_pub_b64=dev.public_dh_key_b64,
            trust_level=dev.trust_level,
            cert_serial=dev.cert_serial,
            issued_at=issued_at,
            signature_b64=dev.owner_cert_signature_b64,
        )

    def get_trust_label(self, trust_level: int) -> str:
        labels: List[str] = ["LEVEL 0 — UNKNOWN", "LEVEL 1 — VERIFIED", "LEVEL 2 — TRUSTED", "LEVEL 3 — PRIMARY"]
        if 0 <= trust_level < len(labels):
            return labels[trust_level]
        return "UNKNOWN"
