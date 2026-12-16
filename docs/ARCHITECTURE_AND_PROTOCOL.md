# NOIR22 Architecture & Cross-Platform Wire Protocol

## 1. Single Canonical Owner Architecture

- `OwnerIdentityManager` creates **one** canonical `owner_id` (`noir22-owner-<sha256-prefix>`) backed by an Ed25519 root keypair stored inside an AES-256-GCM encrypted vault (`OSKeyProtector` wraps the vault key with Windows DPAPI on Windows).
- Attempting to create a second owner identity raises `OwnerAlreadyExistsError` and records an audit event.
- Every enrolled device receives an owner-signed certificate binding `(owner_id, device_id, sign_pub_b64, dh_pub_b64, trust_level, cert_serial, issued_at)`.

## 2. Trust Levels & Least-Privilege Permissions

| Level | Name | Access |
|---|---|---|
| `0` | `UNKNOWN` | Isolated fresh install. Zero access to owner memory, files, or credentials. |
| `1` | `VERIFIED` | Owner identity verified; restricted status-only standing. |
| `2` | `TRUSTED` | Owner-approved device with explicitly selected least-privilege permissions (`memory_sync`, `research_access`, etc.). Cannot hold `system_admin`. |
| `3` | `PRIMARY` | Owner-designated primary device (`Primary Windows Laptop`, `Primary Android Mobile`) with administrative approval authority. |

Voice or face recognition alone **never** grants `TRUSTED` or `PRIMARY` privileges (`DeviceTrustManager.validate_mfa_for_trust`).

## 3. Shared Windows & Android Pairing / Sync Protocol

- **Discovery (`NOIR22-DISC-v1`):** UDP LAN beacons discover candidate endpoints, always initialized with `implicit_trust_granted = False`.
- **Enrollment (`NOIR22-PAIR-v1`):** JSON QR / one-time 6-digit code + 24-byte nonce + Ed25519 device signature.
- **Session Handshake:** Mutual certificate verification + CRL check + Ed25519 ephemeral challenge signatures + X25519 ECDH + HKDF-SHA256 -> AES-256-GCM transport with monotonic sequence numbers (`seq`), random 96-bit nonces, and SHA-256 plaintext integrity verification.
- **Biometrics & Passwords:** Passwords use `scrypt` (`n=16384, r=8, p=1`); voice and face templates are stored locally in encrypted vaults and never leave the device.
