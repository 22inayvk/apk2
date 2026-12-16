# NOIR22 Compatibility Matrix & Known Limitations

## Compatibility Matrix

| Platform | Implementation Delivered | Status on This PC |
|---|---|---|
| Windows 10 / 11 (x64 / ARM64) | Python core engine, Windows DPAPI key protector, `windows_client/noir22_windows_agent.py`, signed `.zip` package builder, Starlette/Uvicorn Device Command Center | **Built, executed & verified** |
| Android 11+ (Mobile & Tablet) | Complete Kotlin/Jetpack Compose source in `android_client/` (`AndroidKeyStore`, OkHttp wire client, Compose UI) + responsive web UI | **Source complete; APK build requires Android SDK & Gradle** |
| Linux & macOS | Modular `DeviceRegistry` adapters, `DeviceInstallationManager` catalog, X25519/Ed25519/AES-256-GCM core | **Protocol & server ready; OS keychain adapters extensible** |
| Smart Gadgets / Wearables / Robotics | Modular `DeviceRegistry` adapters & least-privilege `PermissionManager` | **Adapter framework ready** |

## Known Limitations (Observed in Current Environment)

1. **Android Toolchain Not Installed Locally:** `gradle` and `adb` (Android SDK) are not installed on this Windows host, and `.NET SDK` is not installed. Consequently, the Android Kotlin client (`android_client/`) was authored to specification against Android API 35 / Gradle 8.5.2, while APK compilation/installation onto physical Android hardware was not executed here.
2. **Biometric Sensor Capture in Automated Tests:** Real microphone and camera hardware streams are not present inside headless `pytest` runs; voice and face matching plus liveness/anti-spoofing detection (prerecorded audio replay, static photo, screen moire video replay) are verified using deterministic spectral/multi-frame test fixtures.
3. **Self-Signed / Development Release Keys:** Installer manifest signing (`DeviceInstallationManager`) and local TLS cert generation (`SecureCommunication.generate_self_signed_tls_cert`) use locally generated Ed25519 keys for development verification rather than an external EV/Play Store production signing certificate.
4. **Httpx Not Installed:** `starlette.testclient.TestClient` requires `httpx`/`httpx2` (not installed on this host), so API integration tests exercise the real Starlette ASGI application directly (`_asgi_request`) and live `uvicorn` HTTP endpoints were probed over `http://127.0.0.1:8422`.
