"""NOIR22 Universal Device Ecosystem, Secure Pairing & Owner Identity Engine."""

from .device_discovery import DeviceDiscovery, DiscoveredPeer
from .ecosystem import Noir22Ecosystem
from .device_installation_manager import DeviceInstallationManager
from .device_registry import DeviceNotFoundError, DeviceRegistry
from .device_revocation_manager import DeviceRevocationManager, RevocationError
from .device_trust_manager import DeviceTrustManager, TrustPolicyViolation
from .encrypted_sync_engine import EncryptedSyncEngine, SyncInterruptedError
from .face_identity_verifier import FaceIdentityVerifier
from .liveness_detection import LivenessDetection, LivenessReport
from .models import (
    ALL_PERMISSIONS,
    ConnectionState,
    DeviceCategory,
    DeviceRecord,
    EnrollmentChallenge,
    EnrollmentStatus,
    OwnerIdentity,
    Permission,
    RevocationRecord,
    RevocationState,
    TrustLevel,
)
from .offline_transport import AcousticChirpCodec, OfflineTransportError, OfflineTransportManager
from .owner_identity_manager import (
    OwnerAlreadyExistsError,
    OwnerIdentityManager,
    OwnerNotInitializedError,
)
from .password_authenticator import PasswordAuthenticator, PasswordResult
from .permission_manager import PermissionDeniedError, PermissionManager
from .recovery_manager import RecoveryManager
from .secure_communication import CommunicationSecurityError, DeviceKeyPair, SecureCommunication
from .secure_pairing import PairingSecurityError, SecurePairing, WELCOME_ENROLLMENT_PROMPT
from .security_audit_logger import SecurityAuditLogger
from .storage import EncryptedVault, OSKeyProtector
from .voice_identity_verifier import BiometricMatchResult, VoiceIdentityVerifier

__all__ = [
    "ALL_PERMISSIONS",
    "BiometricMatchResult",
    "CommunicationSecurityError",
    "ConnectionState",
    "DeviceCategory",
    "DeviceDiscovery",
    "DeviceInstallationManager",
    "DeviceKeyPair",
    "DeviceNotFoundError",
    "DeviceRecord",
    "DeviceRegistry",
    "DeviceRevocationManager",
    "DeviceTrustManager",
    "DiscoveredPeer",
    "EncryptedSyncEngine",
    "EncryptedVault",
    "EnrollmentChallenge",
    "EnrollmentStatus",
    "FaceIdentityVerifier",
    "LivenessDetection",
    "LivenessReport",
    "OSKeyProtector",
    "OwnerAlreadyExistsError",
    "OwnerIdentity",
    "OwnerIdentityManager",
    "OwnerNotInitializedError",
    "PairingSecurityError",
    "PasswordAuthenticator",
    "PasswordResult",
    "Permission",
    "PermissionDeniedError",
    "PermissionManager",
    "RecoveryManager",
    "RevocationError",
    "RevocationRecord",
    "RevocationState",
    "SecureCommunication",
    "SecurePairing",
    "SecurityAuditLogger",
    "SyncInterruptedError",
    "TrustLevel",
    "TrustPolicyViolation",
    "VoiceIdentityVerifier",
    "WELCOME_ENROLLMENT_PROMPT",
]
