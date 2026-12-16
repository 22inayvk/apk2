# NOIR22 — Universal Device Ecosystem, Secure Pairing & Owner Identity Engine

NOIR22 operates as a unified personal AI ecosystem across the owner's devices under a **single canonical owner identity**, mutual cryptographic device authentication, least-privilege permissions, encrypted synchronization, and offline-safe lost/stolen device revocation.

## Quick Start (Windows)

```powershell
cd C:\Users\HP\.gemini\antigravity\scratch\noir22-device-ecosystem
python -m uvicorn noir22_server.app:app --host 127.0.0.1 --port 8422
```

Open `http://127.0.0.1:8422` in your browser to access the **Device Command Center**.

To inspect the Windows host agent telemetry & DPAPI key store:

```powershell
python windows_client/noir22_windows_agent.py
```

To build the signed Windows package zip & manifest:

```powershell
python windows_client/package_windows_agent.py
```

To run all 18 automated security, failure, and API integration tests:

```powershell
python -m pytest -v tests/test_security_and_failure.py
```

## Core Modules (`noir22_core/`)

1. `DeviceRegistry` (`device_registry.py`)
2. `DeviceDiscovery` (`device_discovery.py`)
3. `SecurePairing` (`secure_pairing.py`)
4. `OwnerIdentityManager` (`owner_identity_manager.py`)
5. `VoiceIdentityVerifier` (`voice_identity_verifier.py`)
6. `FaceIdentityVerifier` (`face_identity_verifier.py`)
7. `PasswordAuthenticator` (`password_authenticator.py`)
8. `LivenessDetection` (`liveness_detection.py`)
9. `DeviceTrustManager` (`device_trust_manager.py`)
10. `PermissionManager` (`permission_manager.py`)
11. `SecureCommunication` (`secure_communication.py`)
12. `EncryptedSyncEngine` (`encrypted_sync_engine.py`)
13. `DeviceRevocationManager` (`device_revocation_manager.py`)
14. `RecoveryManager` (`recovery_manager.py`)
15. `DeviceInstallationManager` (`device_installation_manager.py`)
16. `SecurityAuditLogger` (`security_audit_logger.py`)
