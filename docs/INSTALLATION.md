# NOIR22 Installation & Recovery Guide

## 1. Windows Primary / Secondary Installation

1. Verify Python `3.11+` (tested on Python `3.14.7`) and required packages (`cryptography`, `starlette`, `uvicorn`, `numpy`, `scipy`, `pytest`).
2. Start the Device Command Center:
   ```powershell
   python -m uvicorn noir22_server.app:app --host 127.0.0.1 --port 8422
   ```
3. To install NOIR22 on an additional Windows PC using the signed package:
   - Run `python windows_client/package_windows_agent.py` to produce `packages/noir22-windows-agent-2.2.0.zip` and `packages/noir22-windows-agent-2.2.0.manifest.json`.
   - Verify the SHA-256 digest and Ed25519 manifest signature before extracting.
   - Start `windows_client/noir22_windows_agent.py` in isolated `LEVEL 0 — UNKNOWN` mode.
   - Complete the 5-step **Install NOIR22 on New Device** verification workflow.

## 2. Android Mobile / Tablet Installation

- **Native Android Kotlin Project:** Located in `android_client/` (`MainActivity.kt`, `Noir22CryptoKeystore.kt`, `Noir22PairingClient.kt`, `Noir22SyncEngine.kt`, `Noir22Models.kt`). Open `android_client/` in Android Studio (JDK 17, Android SDK 35, Gradle 8.5+) to compile and install the APK onto Android 11+ devices.
- **LAN Web Companion:** When the server binds to your LAN interface over HTTPS/TLS (`--ssl-certfile` / `--ssl-keyfile`), Android devices on the same network can access the responsive Device Command Center UI directly in Chrome.

## 3. Future Platforms (Linux, macOS, Gadgets, Wearables, Robotics)

Register new platform adapters dynamically in `DeviceRegistry.register_platform_adapter()` and pair over the same `NOIR22-PAIR-v1` challenge protocol without modifying core identity architecture.

## 4. Recovery & Troubleshooting

- **Brute-force password lockout:** Use **Owner Identity Verification → Recover Owner Access** with your `NOIR22-XXXX-...` recovery key (or `RecoveryManager.recover_owner_access()`), which resets lockout counters and optionally rotates the owner password while preserving the canonical `owner_id`.
- **Disconnection during pairing:** Temporary pairing codes and nonces are invalidated immediately; restart enrollment cleanly from **Connect New Device**.
- **Lost/Stolen offline device:** Revoke immediately in **Lost or Stolen Device Protection**. Revocation stays `PENDING_ENFORCEMENT` until the device reconnects, at which point credentials are rejected and lock/NOIR22-only purge is enforced.
