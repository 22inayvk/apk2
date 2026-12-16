"""Unified NOIR22 Ecosystem wiring all 16 security and device modules."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import numpy as np

from .device_discovery import DeviceDiscovery
from .device_installation_manager import DeviceInstallationManager
from .device_registry import DeviceRegistry
from .device_revocation_manager import DeviceRevocationManager
from .device_trust_manager import DeviceTrustManager
from .encrypted_sync_engine import EncryptedSyncEngine
from .face_identity_verifier import FaceIdentityVerifier
from .liveness_detection import LivenessDetection
from .models import (
    ConnectionState,
    DeviceCategory,
    DeviceRecord,
    PRIMARY_PERMISSIONS,
    TrustLevel,
)
from .offline_transport import OfflineTransportManager
from .owner_identity_manager import OwnerIdentityManager
from .password_authenticator import PasswordAuthenticator
from .permission_manager import PermissionManager
from .recovery_manager import RecoveryManager
from .secure_communication import DeviceKeyPair, SecureCommunication
from .secure_pairing import SecurePairing
from .security_audit_logger import SecurityAuditLogger
from .voice_identity_verifier import VoiceIdentityVerifier


class Noir22Ecosystem:
    """Facade wiring all 16 NOIR22 device, identity, sync, and security modules."""

    def __init__(self, data_dir: Path, master_key: Optional[bytes] = None) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)

        self.audit = SecurityAuditLogger(self.data_dir / "audit.vault", master_key=master_key)
        self.owner_mgr = OwnerIdentityManager(
            self.data_dir / "owner.vault", self.audit, master_key=master_key
        )
        self.registry = DeviceRegistry(
            self.data_dir / "registry.vault", self.audit, master_key=master_key
        )
        self.trust_mgr = DeviceTrustManager(self.registry, self.owner_mgr, self.audit)
        self.perm_mgr = PermissionManager(self.registry, self.owner_mgr, self.audit)
        self.revocation_mgr = DeviceRevocationManager(
            self.data_dir / "revocations.vault",
            self.registry,
            self.owner_mgr,
            self.audit,
            master_key=master_key,
        )
        self.comms = SecureCommunication(
            self.trust_mgr,
            self.audit,
            is_revoked_fn=self.revocation_mgr.is_revoked,
        )
        self.password_auth = PasswordAuthenticator(
            self.data_dir / "passwords.vault", self.audit, master_key=master_key
        )
        self.liveness = LivenessDetection()
        self.voice_verifier = VoiceIdentityVerifier(
            self.data_dir / "voice_templates.vault",
            self.audit,
            liveness=self.liveness,
            master_key=master_key,
        )
        self.face_verifier = FaceIdentityVerifier(
            self.data_dir / "face_templates.vault",
            self.audit,
            liveness=self.liveness,
            master_key=master_key,
        )
        self.recovery_mgr = RecoveryManager(
            self.data_dir / "recovery.vault",
            self.owner_mgr,
            self.password_auth,
            self.audit,
            master_key=master_key,
        )
        self.pairing = SecurePairing(
            registry=self.registry,
            owner_mgr=self.owner_mgr,
            trust_mgr=self.trust_mgr,
            perm_mgr=self.perm_mgr,
            password_auth=self.password_auth,
            voice_verifier=self.voice_verifier,
            face_verifier=self.face_verifier,
            recovery_mgr=self.recovery_mgr,
            comms=self.comms,
            audit_logger=self.audit,
            isolated_vault_dir=self.data_dir / "isolated_installs",
        )
        self.sync_engine = EncryptedSyncEngine(
            self.data_dir / "sync.vault",
            self.registry,
            self.perm_mgr,
            self.comms,
            self.audit,
            master_key=master_key,
        )
        self.installation_mgr = DeviceInstallationManager(
            self.data_dir / "packages", self.owner_mgr, self.audit
        )
        self.discovery = DeviceDiscovery(local_device_id="primary-windows-laptop")
        self.offline_transport = OfflineTransportManager(self.audit)
        self.primary_device_keys: Dict[str, DeviceKeyPair] = {}

    @staticmethod
    def sample_live_voice_waveform(seed: int = 1, jitter: float = 0.0) -> List[float]:
        """Deterministic helper representing a live owner voice sample for demos/tests."""
        t = np.linspace(0, 1, 256)
        envelope = 0.4 + 0.6 * np.abs(np.sin(2 * np.pi * (2.5 + jitter) * t))
        wave = envelope * (0.7 * np.sin(2 * np.pi * 12 * t + seed * 0.1) + 0.3 * np.cos(2 * np.pi * 27 * t))
        rng = np.random.default_rng(42 + int(jitter * 1000))
        wave = wave + rng.normal(0.0, 0.02, size=wave.shape)
        return [round(float(x), 5) for x in wave]

    @staticmethod
    def sample_live_face_frames(seed: int = 1, shift: float = 0.0) -> List[List[float]]:
        """Deterministic helper representing multi-frame live face capture."""
        base = np.array([0.45, -0.22, 0.61, 0.18, -0.35, 0.52, 0.11, -0.44, 0.29, 0.37, -0.15, 0.48])
        frames = []
        for idx in range(4):
            delta = (idx - 1.5) * 0.015 + shift * 0.002 + (seed - 1) * 0.001
            frame = base + np.linspace(-delta, delta, base.size)
            frames.append([round(float(x), 5) for x in frame])
        return frames

    def bootstrap_initial_ecosystem(
        self,
        owner_name: str = "NOIR22 Owner",
        owner_password: str = "Noir22#PrimaryOwner!",
        voice_samples: Optional[Sequence[float]] = None,
        face_frames: Optional[Sequence[Sequence[float]]] = None,
    ) -> Dict[str, Any]:
        """Initialize the canonical owner and the two original Primary Trusted Devices."""
        if self.owner_mgr.has_owner():
            return {
                "owner": self.owner_mgr.get_owner(),
                "devices": self.registry.list_devices(),
                "recovery_key": None,
            }

        owner = self.owner_mgr.create_canonical_owner(display_name=owner_name)
        self.password_auth.set_password(owner_password, principal_id="owner")
        recovery_bundle = self.recovery_mgr.generate_recovery_key(actor_id=owner.owner_id)

        self.voice_verifier.enroll_template(
            voice_samples or self.sample_live_voice_waveform(), owner_id="owner"
        )
        self.face_verifier.enroll_template(
            face_frames or self.sample_live_face_frames(), owner_id="owner"
        )

        # Register modular platform adapters (expandable without rebuilding)
        for pid, meta in (
            ("windows", {"family": "desktop", "keystore": "Windows DPAPI"}),
            ("android", {"family": "mobile", "keystore": "Android Hardware Keystore"}),
            ("linux", {"family": "desktop", "keystore": "libsecret / TPM2"}),
            ("macos", {"family": "desktop", "keystore": "Secure Enclave / Keychain"}),
            ("smart_gadget", {"family": "iot", "keystore": "Device mTLS Cert"}),
            ("wearable", {"family": "wearable", "keystore": "WearOS Keystore"}),
            ("robotics", {"family": "robotics", "keystore": "ROS2 Hardware Identity"}),
        ):
            self.registry.register_platform_adapter(pid, meta)

        # Local disk metrics for the host Windows Laptop
        disk_total, _, disk_free = shutil.disk_usage(self.data_dir)
        laptop = self._register_primary_device(
            device_id="primary-windows-laptop",
            name="Primary Windows Laptop",
            device_type=DeviceCategory.WINDOWS_LAPTOP.value,
            model="Windows Host Workstation",
            os_name="Windows",
            os_version="10/11 x64",
            connection_status=ConnectionState.ONLINE_LAN.value,
            storage_free_gb=round(disk_free / (1024**3), 1),
            storage_total_gb=round(disk_total / (1024**3), 1),
            cpu_usage_pct=18.4,
            ram_usage_pct=41.2,
            endpoint_url="https://127.0.0.1:8422",
        )
        mobile = self._register_primary_device(
            device_id="primary-android-mobile",
            name="Primary Android Mobile",
            device_type=DeviceCategory.ANDROID_MOBILE.value,
            model="Owner Android Flagship",
            os_name="Android",
            os_version="15 (API 35)",
            connection_status=ConnectionState.ONLINE_WAN.value,
            storage_free_gb=94.5,
            storage_total_gb=256.0,
            cpu_usage_pct=11.0,
            ram_usage_pct=36.8,
            endpoint_url="https://relay.noir22.local/devices/primary-android-mobile",
        )

        # Establish initial mutual session between the two Primary Trusted Devices
        lap_keys = self.primary_device_keys[laptop.device_id]
        mob_keys = self.primary_device_keys[mobile.device_id]
        session = self.comms.establish_mutual_session(
            local_device_id=laptop.device_id,
            local_keys=lap_keys,
            peer_device_id=mobile.device_id,
            peer_keys=mob_keys,
        )
        self.sync_engine.add_memory_item(
            source_device_id=laptop.device_id,
            title="Ecosystem Genesis",
            content="Canonical owner identity bound to Primary Windows Laptop and Primary Android Mobile.",
            tags=["genesis", "identity"],
        )
        self.sync_engine.sync_to_device(session.session_id, mobile.device_id, online=True)

        return {
            "owner": self.owner_mgr.get_owner(),
            "devices": [laptop, mobile],
            "recovery_key": recovery_bundle["recovery_key"],
            "initial_session_id": session.session_id,
        }

    def _register_primary_device(
        self,
        device_id: str,
        name: str,
        device_type: str,
        model: str,
        os_name: str,
        os_version: str,
        connection_status: str,
        storage_free_gb: float,
        storage_total_gb: float,
        cpu_usage_pct: float,
        ram_usage_pct: float,
        endpoint_url: str,
    ) -> DeviceRecord:
        keys = self.comms.generate_device_keypair()
        self.primary_device_keys[device_id] = keys
        self.pairing._device_keys[device_id] = keys  # share key handle for local session checks

        owner = self.owner_mgr.get_owner()
        cert = self.owner_mgr.issue_device_certificate(
            device_id=device_id,
            sign_pub_b64=keys.sign_public_b64,
            dh_pub_b64=keys.dh_public_b64,
            trust_level=int(TrustLevel.PRIMARY),
        )
        device = DeviceRecord(
            device_id=device_id,
            name=name,
            device_type=device_type,
            model=model,
            os_name=os_name,
            os_version=os_version,
            public_sign_key_b64=keys.sign_public_b64,
            public_dh_key_b64=keys.dh_public_b64,
            trust_level=int(TrustLevel.PRIMARY),
            owner_verified=True,
            is_primary=True,
            connection_status=connection_status,
            permissions=[p.value for p in PRIMARY_PERMISSIONS],
            storage_free_gb=storage_free_gb,
            storage_total_gb=storage_total_gb,
            cpu_usage_pct=cpu_usage_pct,
            ram_usage_pct=ram_usage_pct,
            noir22_version="2.2.0",
            sync_status="synchronized",
            owner_cert_signature_b64=cert["signature_b64"],
            cert_serial=cert["cert_serial"],
            endpoint_url=endpoint_url,
            capabilities={"cert_issued_at": cert["issued_at"], "hardware_keystore": True},
        )
        return self.registry.upsert_device(device, actor_id=owner.owner_id)
