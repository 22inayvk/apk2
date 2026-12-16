# NOIR22 Security & Failure Test Report

**Execution Environment:** Windows (`Python 3.14.7`, `pytest 9.2.0`, `cryptography 50.0.2`)  
**Test Suite:** `tests/test_security_and_failure.py`  
**Observed Result:** **18 passed in 11.31s** (0 failed, 0 skipped)

## Executed Scenario Matrix

| # | Scenario | Result | Verified Behaviour |
|---|---|---|---|
| 1 | Original owner connects a new PC | **PASSED** | Isolated install (`LEVEL 0`) verified via password + live voice + primary approval, bound to existing canonical `owner_id`, audit chain valid. |
| 2 | Original owner connects a new Android phone | **PASSED** | Enrolled via password + live face + primary mobile approval; duplicate owner creation raises `OwnerAlreadyExistsError`. |
| 3 | Unknown person attempts to enroll a device | **PASSED** | Unknown voice, unknown face, and wrong password all denied (`owner_revealed=False`), locked out at threshold, trust remains `UNKNOWN`. |
| 4 | Wrong password is entered | **PASSED** | Enrollment locks after 3 failures; `PasswordAuthenticator` enforces brute-force lockout (`locked_out=True`, positive `retry_after_seconds`). |
| 5 | Prerecorded voice attempts authentication | **PASSED** | Stale-nonce/speaker-replay flagged as spoof AND identical live waveform replay across fresh challenge blocked by acoustic digest cache. |
| 6 | Photograph or video attempts face authentication | **PASSED** | Static photo (`depth_variance=0.001`, identical frames) and screen video replay (`moire_score=0.88`) rejected with `spoof_detected=True`. |
| 7 | Existing trusted device rejects enrollment request | **PASSED** | Primary laptop rejects request (`REJECTED`); finalization blocked and trust remains `UNKNOWN`. |
| 8 | Device disconnected during pairing | **PASSED** | `handle_disconnect` wipes temporary pairing code/nonce and keeps device isolated at `UNKNOWN`. |
| 9 | Internet disappears during synchronization | **PASSED** | Mid-sync drop raises `SyncInterruptedError`, queues encrypted delta safely, and flushes cleanly upon reconnect. |
| 10 | Stolen device attempts reconnection | **PASSED** | Offline revocation starts as `PENDING_ENFORCEMENT`, mutual auth is rejected on reconnect, and `enforce_on_reconnect` transitions to `ENFORCED_PURGED` for NOIR22's vault only. |
| 11 | Revoked device attempts to use old credentials | **PASSED** | Previously issued auth token rejected (`CommunicationSecurityError`) and private memory read denied (`PermissionDeniedError`). |
| 12 | Owner changes device permissions | **PASSED** | Owner-signed permission updates enforced immediately; non-primary device blocked from receiving `system_admin`. |
| 13 | Owner recovers access through recovery credentials | **PASSED** | Brute-force locked owner account recovered via `NOIR22-XXXX-...` recovery key without altering canonical `owner_id`. |
| 14 | New NOIR22 version installed without changing owner identity | **PASSED** | Upgrading ecosystem to `2.4.0` preserves `owner_id` and Ed25519 root public key. |
| 15 | Unauthorized installation cannot access existing private memory | **PASSED** | Fresh isolated install (`LEVEL 0`) raises `PermissionDeniedError` on `read_private_memory`. |
| 16 | Biometric-only & Wi-Fi isolation guards | **PASSED** | Same-Wi-Fi discovery grants `implicit_trust_granted=False`; voice+face without strong factor cannot grant `TRUSTED`. |
| 17 | Encrypted file transfer & Windows DPAPI agent boundary | **PASSED** | AES-256-GCM file transfer SHA-256 verified; Windows agent telemetry collected and `purge_noir22_vault_only` leaves personal files intact. |
| 18 | Device Command Center Starlette ASGI integration | **PASSED** | `/api/health`, `/api/overview`, `/api/enrollment/*` verified end-to-end returning canonical `owner_id` and valid audit chain. |
