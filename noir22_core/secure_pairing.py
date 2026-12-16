"""5-step SecurePairing and Device Enrollment engine for NOIR22."""

from __future__ import annotations

import base64
import json
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from .device_registry import DeviceRegistry
from .device_trust_manager import DeviceTrustManager, TrustPolicyViolation
from .face_identity_verifier import FaceIdentityVerifier
from .models import (
    ConnectionState,
    DEFAULT_TRUSTED_PERMISSIONS,
    DeviceRecord,
    EnrollmentChallenge,
    EnrollmentStatus,
    TrustLevel,
    utc_now_iso,
)
from .owner_identity_manager import OwnerIdentityManager
from .password_authenticator import PasswordAuthenticator
from .permission_manager import PermissionManager
from .recovery_manager import RecoveryManager
from .secure_communication import DeviceKeyPair, SecureCommunication
from .security_audit_logger import SecurityAuditLogger
from .storage import EncryptedVault
from .voice_identity_verifier import VoiceIdentityVerifier


WELCOME_ENROLLMENT_PROMPT = "Welcome to NOIR22. Verify the Owner to Connect This Device."


class PairingSecurityError(PermissionError):
    """Raised when enrollment fails security, liveness, MFA, or lockout checks."""


class SecurePairing:
    """Orchestrates fresh isolated installs, multi-factor owner verification, and device binding."""

    def __init__(
        self,
        registry: DeviceRegistry,
        owner_mgr: OwnerIdentityManager,
        trust_mgr: DeviceTrustManager,
        perm_mgr: PermissionManager,
        password_auth: PasswordAuthenticator,
        voice_verifier: VoiceIdentityVerifier,
        face_verifier: FaceIdentityVerifier,
        recovery_mgr: RecoveryManager,
        comms: SecureCommunication,
        audit_logger: SecurityAuditLogger,
        isolated_vault_dir: Path,
    ) -> None:
        self._registry = registry
        self._owner = owner_mgr
        self._trust = trust_mgr
        self._perms = perm_mgr
        self._password = password_auth
        self._voice = voice_verifier
        self._face = face_verifier
        self._recovery = recovery_mgr
        self._comms = comms
        self._audit = audit_logger
        self._isolated_vault_dir = Path(isolated_vault_dir)
        self._isolated_vault_dir.mkdir(parents=True, exist_ok=True)
        self._challenges: Dict[str, EnrollmentChallenge] = {}
        self._device_keys: Dict[str, DeviceKeyPair] = {}
        self._isolated_vaults: Dict[str, EncryptedVault] = {}

    def create_isolated_installation(
        self,
        device_name: str,
        device_type: str,
        model: str,
        os_name: str,
        os_version: str,
        noir22_version: str = "2.2.0",
        cleanup_on_unauthorized: bool = False,
    ) -> Dict[str, Any]:
        """Step 1: Fresh isolated installation with zero access to existing owner ecosystem."""
        device_id = "dev-" + secrets.token_hex(8)
        keys = self._comms.generate_device_keypair()
        self._device_keys[device_id] = keys

        # Isolated local-only sandbox vault; contains no owner memory, biometrics, or credentials
        iso_vault = EncryptedVault(self._isolated_vault_dir / f"{device_id}.vault")
        iso_vault.save({"state": "isolated_untrusted", "memory": [], "credentials": None})
        self._isolated_vaults[device_id] = iso_vault

        device = DeviceRecord(
            device_id=device_id,
            name=device_name,
            device_type=device_type,
            model=model,
            os_name=os_name,
            os_version=os_version,
            public_sign_key_b64=keys.sign_public_b64,
            public_dh_key_b64=keys.dh_public_b64,
            trust_level=TrustLevel.UNKNOWN,
            owner_verified=False,
            is_primary=False,
            connection_status=ConnectionState.PAIRING,
            permissions=[],
            noir22_version=noir22_version,
            sync_status="isolated",
            capabilities={"isolated_cleanup_policy": cleanup_on_unauthorized},
        )
        self._registry.upsert_device(device, actor_id="installer")
        self._audit.record(
            category="pairing",
            action="fresh_isolated_install_created",
            actor_id="installer",
            target_id=device_id,
            outcome="success",
            details={"trust_level": TrustLevel.UNKNOWN, "private_memory_imported": False},
        )
        return {
            "device": device,
            "keys": keys,
            "isolated_vault": iso_vault,
            "private_memory_accessible": False,
        }

    def initiate_enrollment(
        self,
        device_id: str,
        requested_permissions: Optional[Iterable[str]] = None,
        ttl_seconds: int = 300,
        cleanup_on_unauthorized: bool = False,
    ) -> Dict[str, Any]:
        """Step 2: Generate signed pairing challenge, QR payload, and one-time code."""
        dev = self._registry.get_device(device_id)
        if dev.revoked:
            raise PairingSecurityError("Revoked devices cannot initiate enrollment.")

        challenge_id = "pair-" + secrets.token_hex(8)
        nonce_b64 = base64.b64encode(secrets.token_bytes(24)).decode("ascii")
        pairing_code = f"{secrets.randbelow(900000) + 100000:06d}"
        expires_at = (datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)).isoformat()

        qr_obj = {
            "proto": "NOIR22-PAIR-v1",
            "challenge_id": challenge_id,
            "device_id": dev.device_id,
            "device_name": dev.name,
            "device_type": dev.device_type,
            "device_sign_pub_b64": dev.public_sign_key_b64,
            "device_dh_pub_b64": dev.public_dh_key_b64,
            "nonce_b64": nonce_b64,
            "pairing_code": pairing_code,
            "expires_at": expires_at,
        }
        # Sign QR challenge if device keys are locally held
        keys = self._device_keys.get(device_id)
        if keys:
            qr_obj["device_sig_b64"] = self._comms.sign_with_device_key(
                keys.sign_private_b64,
                json.dumps(qr_obj, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            )

        req_perms = sorted(set(requested_permissions)) if requested_permissions else [
            p.value for p in DEFAULT_TRUSTED_PERMISSIONS
        ]
        challenge = EnrollmentChallenge(
            challenge_id=challenge_id,
            device_id=dev.device_id,
            device_name=dev.name,
            device_type=dev.device_type,
            model=dev.model,
            os_name=dev.os_name,
            os_version=dev.os_version,
            device_sign_pub_b64=dev.public_sign_key_b64,
            device_dh_pub_b64=dev.public_dh_key_b64,
            pairing_code=pairing_code,
            nonce_b64=nonce_b64,
            qr_payload=json.dumps(qr_obj, separators=(",", ":")),
            expires_at=expires_at,
            status=EnrollmentStatus.AWAITING_VERIFICATION,
            requested_permissions=req_perms,
            cleanup_on_unauthorized=cleanup_on_unauthorized,
        )
        self._challenges[challenge_id] = challenge
        self._audit.record(
            category="pairing",
            action="enrollment_challenge_created",
            actor_id=device_id,
            target_id=challenge_id,
            outcome="pending",
            details={"device_type": dev.device_type},
        )
        return {
            "prompt": WELCOME_ENROLLMENT_PROMPT,
            "challenge": challenge,
        }

    def get_challenge(self, challenge_id: str) -> EnrollmentChallenge:
        ch = self._challenges.get(challenge_id)
        if not ch:
            raise KeyError(f"Unknown or expired enrollment challenge: {challenge_id}")
        return ch

    def list_challenges(self) -> List[EnrollmentChallenge]:
        return list(self._challenges.values())

    def _check_active_challenge(self, challenge_id: str) -> EnrollmentChallenge:
        ch = self.get_challenge(challenge_id)
        if ch.status in {
            EnrollmentStatus.LOCKED_OUT,
            EnrollmentStatus.REJECTED,
            EnrollmentStatus.DISCONNECTED,
        }:
            raise PairingSecurityError(f"Enrollment cannot proceed; state is {ch.status}.")
        if datetime.now(timezone.utc) > datetime.fromisoformat(ch.expires_at):
            ch.status = EnrollmentStatus.DISCONNECTED
            raise PairingSecurityError("Pairing challenge has expired.")
        return ch

    def _record_failure(self, ch: EnrollmentChallenge, reason: str) -> None:
        ch.failed_attempts += 1
        self._audit.record(
            category="pairing",
            action="enrollment_verification_failed",
            actor_id=ch.device_id,
            target_id=ch.challenge_id,
            outcome="denied",
            details={"attempt": ch.failed_attempts, "reason": reason},
        )
        if ch.failed_attempts >= ch.max_attempts:
            ch.status = EnrollmentStatus.LOCKED_OUT
            ch.pairing_code = ""
            ch.nonce_b64 = ""
            dev = self._registry.find_device(ch.device_id)
            if dev:
                dev.connection_status = ConnectionState.LOCKED
                dev.security_alerts.append("Enrollment locked due to repeated failed owner verification attempts.")
                self._registry.upsert_device(dev, actor_id="pairing_guard")

            # Optional cleanup of ONLY NOIR22's own isolated app vault
            if ch.cleanup_on_unauthorized and ch.device_id in self._isolated_vaults:
                self._isolated_vaults[ch.device_id].purge_noir22_vault_only()

            self._audit.record(
                category="pairing",
                action="enrollment_locked_and_temp_credentials_revoked",
                actor_id="pairing_guard",
                target_id=ch.device_id,
                outcome="locked",
                details={"cleanup_noir22_only": ch.cleanup_on_unauthorized},
            )

    def submit_password_factor(self, challenge_id: str, password: str) -> Dict[str, Any]:
        """Step 3C: Verify owner password/PIN for an active enrollment challenge."""
        ch = self._check_active_challenge(challenge_id)
        res = self._password.verify(password, principal_id="owner", context=f"enroll:{ch.device_id}")
        if not res.authenticated:
            self._record_failure(ch, res.reason)
            return {
                "passed": False,
                "locked_out": ch.status == EnrollmentStatus.LOCKED_OUT or res.locked_out,
                "owner_revealed": False,  # Never reveal owner metadata on failure
                "reason": "Owner verification failed. Existing ecosystem remains inaccessible.",
                "recovery_available": True,
            }
        if "password" not in ch.factors_passed:
            ch.factors_passed.append("password")
        return {"passed": True, "factors_passed": list(ch.factors_passed)}

    def submit_voice_factor(
        self,
        challenge_id: str,
        audio_samples: Sequence[float],
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Step 3A: Verify live voice against local template and fresh challenge nonce."""
        ch = self._check_active_challenge(challenge_id)
        res = self._voice.verify(
            audio_samples=audio_samples,
            challenge_nonce=ch.nonce_b64,
            owner_id="owner",
            metadata=metadata,
        )
        if not res.verified:
            self._record_failure(ch, res.reason)
            return {
                "passed": False,
                "spoof_detected": res.liveness.spoof_detected,
                "owner_revealed": False,
                "reason": res.reason,
            }
        if "voice" not in ch.factors_passed:
            ch.factors_passed.append("voice")
        return {"passed": True, "similarity_score": res.similarity_score, "factors_passed": list(ch.factors_passed)}

    def submit_face_factor(
        self,
        challenge_id: str,
        frames: Sequence[Sequence[float]],
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Step 3B: Verify live camera face frames against local template."""
        ch = self._check_active_challenge(challenge_id)
        res = self._face.verify(frames=frames, owner_id="owner", metadata=metadata)
        if not res.verified:
            self._record_failure(ch, res.reason)
            return {
                "passed": False,
                "spoof_detected": res.liveness.spoof_detected,
                "owner_revealed": False,
                "reason": res.reason,
            }
        if "face" not in ch.factors_passed:
            ch.factors_passed.append("face")
        return {"passed": True, "similarity_score": res.similarity_score, "factors_passed": list(ch.factors_passed)}

    def submit_recovery_key_factor(self, challenge_id: str, recovery_key: str) -> Dict[str, Any]:
        """Fallback factor when biometrics are unavailable or locked out."""
        ch = self.get_challenge(challenge_id)
        if ch.status in {EnrollmentStatus.REJECTED, EnrollmentStatus.DISCONNECTED}:
            raise PairingSecurityError(f"Enrollment cannot recover in state {ch.status}.")
        if not self._recovery.verify_recovery_key(recovery_key, actor_id=ch.device_id):
            self._record_failure(ch, "Invalid recovery key.")
            return {"passed": False, "owner_revealed": False, "reason": "Recovery key verification failed."}
        if ch.status == EnrollmentStatus.LOCKED_OUT:
            ch.status = EnrollmentStatus.AWAITING_VERIFICATION
            ch.failed_attempts = 0
        if "recovery_key" not in ch.factors_passed:
            ch.factors_passed.append("recovery_key")
        return {"passed": True, "factors_passed": list(ch.factors_passed)}

    def approve_from_primary_device(
        self,
        challenge_id: str,
        approving_device_id: str,
        pairing_code: Optional[str] = None,
        approved_permissions: Optional[Iterable[str]] = None,
    ) -> EnrollmentChallenge:
        """Step 3D: Trusted primary device explicitly approves the enrollment request."""
        ch = self._check_active_challenge(challenge_id)
        approver = self._registry.get_device(approving_device_id)
        if approver.revoked or approver.trust_level < TrustLevel.TRUSTED:
            raise PairingSecurityError("Approving device must be an active TRUSTED or PRIMARY device.")
        if pairing_code is not None and pairing_code != ch.pairing_code:
            self._record_failure(ch, "Pairing code mismatch during primary device approval.")
            raise PairingSecurityError("One-time pairing code mismatch.")

        if approved_permissions is not None:
            ch.requested_permissions = sorted(set(approved_permissions))
        ch.approved_by_device_id = approving_device_id
        if "primary_approval" not in ch.factors_passed:
            ch.factors_passed.append("primary_approval")
        ch.status = EnrollmentStatus.APPROVED
        self._audit.record(
            category="pairing",
            action="enrollment_approved_by_trusted_device",
            actor_id=approving_device_id,
            target_id=ch.device_id,
            outcome="success",
            details={"challenge_id": challenge_id},
        )
        return ch

    def reject_enrollment(
        self,
        challenge_id: str,
        rejecting_device_id: str,
        reason: str = "Rejected by owner on trusted primary device.",
    ) -> EnrollmentChallenge:
        """Step 3D/5: Existing trusted device rejects enrollment; access remains denied."""
        ch = self.get_challenge(challenge_id)
        rejector = self._registry.get_device(rejecting_device_id)
        if rejector.revoked or rejector.trust_level < TrustLevel.TRUSTED:
            raise PairingSecurityError("Only an active TRUSTED/PRIMARY device can reject requests.")

        ch.status = EnrollmentStatus.REJECTED
        ch.rejection_reason = reason
        ch.pairing_code = ""
        ch.nonce_b64 = ""
        dev = self._registry.find_device(ch.device_id)
        if dev:
            dev.trust_level = TrustLevel.UNKNOWN
            dev.owner_verified = False
            dev.permissions = []
            dev.sync_status = "rejected"
            dev.connection_status = ConnectionState.LOCKED
            dev.security_alerts.append(reason)
            self._registry.upsert_device(dev, actor_id=rejecting_device_id)

        self._audit.record(
            category="pairing",
            action="enrollment_rejected_by_trusted_device",
            actor_id=rejecting_device_id,
            target_id=ch.device_id,
            outcome="denied",
            details={"reason": reason},
        )
        return ch

    def handle_disconnect(self, challenge_id: str) -> EnrollmentChallenge:
        """Handle abrupt disconnection mid-pairing: invalidate challenge & preserve isolation."""
        ch = self.get_challenge(challenge_id)
        if ch.status == EnrollmentStatus.APPROVED:
            return ch
        ch.status = EnrollmentStatus.DISCONNECTED
        ch.pairing_code = ""
        ch.nonce_b64 = ""
        dev = self._registry.find_device(ch.device_id)
        if dev and not dev.owner_verified:
            dev.trust_level = TrustLevel.UNKNOWN
            dev.permissions = []
            dev.connection_status = ConnectionState.OFFLINE
            dev.sync_status = "isolated"
            self._registry.upsert_device(dev, actor_id="pairing_disconnect_handler")

        self._audit.record(
            category="pairing",
            action="pairing_disconnected_cleanly",
            actor_id=ch.device_id,
            target_id=challenge_id,
            outcome="aborted",
            details={"trust_level": TrustLevel.UNKNOWN},
        )
        return ch

    def finalize_enrollment(
        self,
        challenge_id: str,
        target_trust: TrustLevel = TrustLevel.TRUSTED,
        approved_permissions: Optional[Iterable[str]] = None,
    ) -> Dict[str, Any]:
        """Step 4: Bind verified device to the SINGLE canonical owner with approved permissions."""
        ch = self.get_challenge(challenge_id)
        if ch.status in {
            EnrollmentStatus.REJECTED,
            EnrollmentStatus.LOCKED_OUT,
            EnrollmentStatus.DISCONNECTED,
        }:
            raise PairingSecurityError(f"Cannot finalize enrollment in state {ch.status}.")
        if datetime.now(timezone.utc) > datetime.fromisoformat(ch.expires_at):
            ch.status = EnrollmentStatus.DISCONNECTED
            raise PairingSecurityError("Pairing challenge expired before finalization.")

        # Enforce MFA & anti-biometric-only rule via DeviceTrustManager
        try:
            self._trust.validate_mfa_for_trust(ch.factors_passed, target_trust)
        except TrustPolicyViolation as exc:
            self._audit.record(
                category="pairing",
                action="enrollment_mfa_policy_denied",
                actor_id=ch.device_id,
                target_id=challenge_id,
                outcome="denied",
                details={"factors_passed": ch.factors_passed, "reason": str(exc)},
            )
            raise PairingSecurityError(str(exc)) from exc

        owner = self._owner.get_owner()
        sig_trust = self._owner.sign_payload(
            {
                "action": "set_trust_level",
                "device_id": ch.device_id,
                "new_trust_level": int(target_trust),
            }
        )
        dev = self._trust.set_trust_level(
            device_id=ch.device_id,
            new_trust_level=target_trust,
            actor_owner_signature_b64=sig_trust,
            factors_passed=ch.factors_passed,
            actor_id=ch.approved_by_device_id or owner.owner_id,
        )

        # Grant ONLY owner-approved permissions (never full admin unless PRIMARY)
        perms = sorted(set(approved_permissions if approved_permissions is not None else ch.requested_permissions))
        if target_trust >= TrustLevel.TRUSTED and perms:
            sig_perm = self._owner.sign_payload(
                {"action": "set_permissions", "device_id": dev.device_id, "permissions": perms}
            )
            dev = self._perms.grant_or_set_permissions(
                device_id=dev.device_id,
                permissions=perms,
                owner_signature_b64=sig_perm,
                actor_id=owner.owner_id,
            )

        dev.connection_status = ConnectionState.ONLINE_LAN
        dev.sync_status = "ready"
        dev.last_active = utc_now_iso()
        self._registry.upsert_device(dev, actor_id=owner.owner_id)
        ch.status = EnrollmentStatus.APPROVED

        self._audit.record(
            category="pairing",
            action="device_enrolled_to_canonical_owner",
            actor_id=owner.owner_id,
            target_id=dev.device_id,
            outcome="success",
            details={
                "canonical_owner_id": owner.owner_id,
                "trust_level": int(dev.trust_level),
                "permissions": dev.permissions,
            },
        )
        return {
            "owner_id": owner.owner_id,
            "owner_display_name": owner.display_name,
            "device": dev,
            "keys": self._device_keys.get(dev.device_id),
        }
