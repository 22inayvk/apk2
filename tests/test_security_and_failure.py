"""Automated security, failure, cryptography, and API integration tests for NOIR22."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import numpy as np
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from noir22_core.ecosystem import Noir22Ecosystem
from noir22_core.encrypted_sync_engine import SyncInterruptedError
from noir22_core.models import ConnectionState, DeviceCategory, EnrollmentStatus, Permission, RevocationState, TrustLevel
from noir22_core.offline_transport import OfflineTransportError
from noir22_core.owner_identity_manager import OwnerAlreadyExistsError
from noir22_core.permission_manager import PermissionDeniedError
from noir22_core.secure_communication import CommunicationSecurityError
from noir22_core.secure_pairing import PairingSecurityError, WELCOME_ENROLLMENT_PROMPT
from noir22_server.app import create_app
from windows_client.noir22_windows_agent import WindowsNoir22Agent, collect_windows_telemetry


OWNER_PW = "Noir22#PrimaryOwner!"


@pytest.fixture()
def eco(tmp_path: Path):
    instance = Noir22Ecosystem(tmp_path / "noir22_data")
    boot = instance.bootstrap_initial_ecosystem(owner_password=OWNER_PW)
    return instance, boot


def test_01_original_owner_connects_new_pc(eco):
    instance, boot = eco
    owner_before = instance.owner_mgr.get_owner()

    install = instance.pairing.create_isolated_installation(
        device_name="Office Windows PC",
        device_type=DeviceCategory.WINDOWS_PC.value,
        model="Dell Precision",
        os_name="Windows",
        os_version="11 Pro",
    )
    dev_id = install["device"].device_id
    init = instance.pairing.initiate_enrollment(dev_id)
    assert init["prompt"] == WELCOME_ENROLLMENT_PROMPT
    ch_id = init["challenge"].challenge_id

    assert instance.pairing.submit_password_factor(ch_id, OWNER_PW)["passed"] is True
    assert instance.pairing.submit_voice_factor(
        ch_id,
        instance.sample_live_voice_waveform(jitter=0.04),
        metadata={"spoken_challenge": init["challenge"].nonce_b64},
    )["passed"] is True
    instance.pairing.approve_from_primary_device(ch_id, "primary-windows-laptop", init["challenge"].pairing_code)

    result = instance.pairing.finalize_enrollment(ch_id)
    assert result["owner_id"] == owner_before.owner_id
    assert result["device"].trust_level == TrustLevel.TRUSTED
    assert result["device"].owner_verified is True
    assert instance.audit.verify_chain() is True


def test_02_original_owner_connects_new_android_phone(eco):
    instance, boot = eco
    owner_id = boot["owner"].owner_id

    install = instance.pairing.create_isolated_installation(
        device_name="Backup Android Phone",
        device_type=DeviceCategory.ANDROID_MOBILE.value,
        model="Pixel 10",
        os_name="Android",
        os_version="16",
    )
    dev_id = install["device"].device_id
    init = instance.pairing.initiate_enrollment(dev_id)
    ch = init["challenge"]

    assert instance.pairing.submit_password_factor(ch.challenge_id, OWNER_PW)["passed"] is True
    assert instance.pairing.submit_face_factor(
        ch.challenge_id,
        instance.sample_live_face_frames(shift=0.25),
        metadata={"depth_variance": 0.12, "blink_detected": True},
    )["passed"] is True
    instance.pairing.approve_from_primary_device(ch.challenge_id, "primary-android-mobile", ch.pairing_code)

    res = instance.pairing.finalize_enrollment(ch.challenge_id)
    assert res["owner_id"] == owner_id
    assert res["device"].device_type == DeviceCategory.ANDROID_MOBILE.value
    assert res["device"].trust_level == TrustLevel.TRUSTED
    # Cannot create a duplicate owner account
    with pytest.raises(OwnerAlreadyExistsError):
        instance.owner_mgr.create_canonical_owner("Duplicate Owner")


def test_03_unknown_person_attempts_to_enroll_device(eco):
    instance, _ = eco
    install = instance.pairing.create_isolated_installation(
        device_name="Stranger Laptop",
        device_type=DeviceCategory.LINUX_PC.value,
        model="Unknown",
        os_name="Ubuntu",
        os_version="24.04",
        cleanup_on_unauthorized=True,
    )
    dev_id = install["device"].device_id
    ch = instance.pairing.initiate_enrollment(dev_id, cleanup_on_unauthorized=True)["challenge"]

    unknown_voice = [0.25 * ((i % 7) - 3) for i in range(256)]
    v_res = instance.pairing.submit_voice_factor(
        ch.challenge_id, unknown_voice, metadata={"spoken_challenge": ch.nonce_b64}
    )
    assert v_res["passed"] is False
    assert v_res["owner_revealed"] is False

    unknown_face = [[(-1 if (i + j) % 2 else 1) * 0.5 + i * 0.02 for j in range(12)] for i in range(4)]
    f_res = instance.pairing.submit_face_factor(
        ch.challenge_id, unknown_face, metadata={"depth_variance": 0.12, "blink_detected": True}
    )
    assert f_res["passed"] is False
    assert f_res["owner_revealed"] is False

    p_res = instance.pairing.submit_password_factor(ch.challenge_id, "StrangerGuess999")
    assert p_res["passed"] is False
    assert p_res["owner_revealed"] is False
    assert instance.pairing.get_challenge(ch.challenge_id).status == EnrollmentStatus.LOCKED_OUT

    with pytest.raises(PairingSecurityError):
        instance.pairing.finalize_enrollment(ch.challenge_id)
    assert instance.registry.get_device(dev_id).trust_level == TrustLevel.UNKNOWN


def test_04_wrong_password_and_bruteforce_lockout(eco):
    instance, _ = eco
    install = instance.pairing.create_isolated_installation(
        device_name="Test PC",
        device_type=DeviceCategory.WINDOWS_PC.value,
        model="PC",
        os_name="Windows",
        os_version="11",
    )
    ch = instance.pairing.initiate_enrollment(install["device"].device_id)["challenge"]

    for _ in range(3):
        res = instance.pairing.submit_password_factor(ch.challenge_id, "WrongPass123")
        assert res["passed"] is False
        assert res["owner_revealed"] is False

    assert instance.pairing.get_challenge(ch.challenge_id).status == EnrollmentStatus.LOCKED_OUT
    # Password authenticator also enforces brute-force lockout after max_failures=5
    for _ in range(2):
        pw_res = instance.password_auth.verify("WrongPass123")
    assert pw_res.locked_out is True
    assert pw_res.retry_after_seconds > 0


def test_05_prerecorded_voice_attempts_authentication(eco):
    instance, _ = eco
    install = instance.pairing.create_isolated_installation(
        device_name="Voice Spoof Device",
        device_type=DeviceCategory.ANDROID_TABLET.value,
        model="Tab",
        os_name="Android",
        os_version="15",
    )
    ch = instance.pairing.initiate_enrollment(install["device"].device_id)["challenge"]

    # Prerecorded speaker replay metadata + stale challenge
    spoof_res = instance.pairing.submit_voice_factor(
        ch.challenge_id,
        instance.sample_live_voice_waveform(),
        metadata={"is_prerecorded": True, "source_type": "speaker_replay", "spoken_challenge": "old_nonce"},
    )
    assert spoof_res["passed"] is False
    assert spoof_res["spoof_detected"] is True

    # Identical waveform replayed across two challenges must also be blocked without metadata flags
    live_wave = instance.sample_live_voice_waveform(jitter=0.07)
    assert instance.pairing.submit_voice_factor(
        ch.challenge_id, live_wave, metadata={"spoken_challenge": ch.nonce_b64}
    )["passed"] is True

    ch2 = instance.pairing.initiate_enrollment(install["device"].device_id)["challenge"]
    replay_res = instance.pairing.submit_voice_factor(
        ch2.challenge_id, live_wave, metadata={"spoken_challenge": ch2.nonce_b64}
    )
    assert replay_res["passed"] is False
    assert replay_res["spoof_detected"] is True


def test_06_photograph_or_video_attempts_face_authentication(eco):
    instance, _ = eco
    install = instance.pairing.create_isolated_installation(
        device_name="Face Spoof Device",
        device_type=DeviceCategory.WINDOWS_LAPTOP.value,
        model="Laptop",
        os_name="Windows",
        os_version="11",
    )
    ch = instance.pairing.initiate_enrollment(install["device"].device_id)["challenge"]

    # Static printed photograph (identical repeated frame, flat 2D depth)
    static_frame = instance.sample_live_face_frames()[0]
    photo_res = instance.pairing.submit_face_factor(
        ch.challenge_id,
        [static_frame, static_frame, static_frame, static_frame],
        metadata={"source_type": "printed_photo", "depth_variance": 0.001, "blink_detected": False},
    )
    assert photo_res["passed"] is False
    assert photo_res["spoof_detected"] is True

    # Screen video replay with moire artifacts
    video_res = instance.pairing.submit_face_factor(
        ch.challenge_id,
        instance.sample_live_face_frames(shift=0.1),
        metadata={"source_type": "screen_replay", "moire_score": 0.88, "depth_variance": 0.005},
    )
    assert video_res["passed"] is False
    assert video_res["spoof_detected"] is True


def test_07_existing_trusted_device_rejects_enrollment(eco):
    instance, _ = eco
    install = instance.pairing.create_isolated_installation(
        device_name="Unapproved Tablet",
        device_type=DeviceCategory.ANDROID_TABLET.value,
        model="Tab S9",
        os_name="Android",
        os_version="15",
    )
    dev_id = install["device"].device_id
    ch = instance.pairing.initiate_enrollment(dev_id)["challenge"]
    instance.pairing.submit_password_factor(ch.challenge_id, OWNER_PW)

    rejected = instance.pairing.reject_enrollment(ch.challenge_id, "primary-windows-laptop", "Unrecognized request")
    assert rejected.status == EnrollmentStatus.REJECTED

    with pytest.raises(PairingSecurityError):
        instance.pairing.finalize_enrollment(ch.challenge_id)
    assert instance.registry.get_device(dev_id).trust_level == TrustLevel.UNKNOWN


def test_08_device_disconnected_during_pairing(eco):
    instance, _ = eco
    install = instance.pairing.create_isolated_installation(
        device_name="Disconnecting PC",
        device_type=DeviceCategory.MACOS_PC.value,
        model="MacBook",
        os_name="macOS",
        os_version="15",
    )
    dev_id = install["device"].device_id
    ch = instance.pairing.initiate_enrollment(dev_id)["challenge"]

    disconnected = instance.pairing.handle_disconnect(ch.challenge_id)
    assert disconnected.status == EnrollmentStatus.DISCONNECTED
    assert disconnected.pairing_code == ""

    with pytest.raises(PairingSecurityError):
        instance.pairing.finalize_enrollment(ch.challenge_id)
    assert instance.registry.get_device(dev_id).trust_level == TrustLevel.UNKNOWN


def test_09_internet_disappears_during_synchronization(eco):
    instance, _ = eco
    lap_keys = instance.primary_device_keys["primary-windows-laptop"]
    mob_keys = instance.primary_device_keys["primary-android-mobile"]
    sess = instance.comms.establish_mutual_session(
        "primary-windows-laptop", lap_keys, "primary-android-mobile", mob_keys
    )
    instance.sync_engine.add_memory_item("primary-windows-laptop", "Critical Note", "Sync resilience check")

    with pytest.raises(SyncInterruptedError):
        instance.sync_engine.sync_to_device(sess.session_id, "primary-android-mobile", online=True, drop_mid_sync=True)

    overview = instance.sync_engine.get_sync_overview()
    assert overview["offline_queue_depth"] >= 1

    # When internet returns, queued items flush cleanly over a fresh authenticated session
    res = instance.sync_engine.sync_to_device(sess.session_id, "primary-android-mobile", online=True, drop_mid_sync=False)
    assert res["synced"] is True
    assert res["flushed_queued_items"] >= 1


def test_10_stolen_device_attempts_reconnection(eco):
    instance, boot = eco
    # Enroll a secondary laptop, then mark it stolen while offline
    install = instance.pairing.create_isolated_installation(
        device_name="Travel Laptop",
        device_type=DeviceCategory.WINDOWS_LAPTOP.value,
        model="ThinkPad",
        os_name="Windows",
        os_version="11",
    )
    dev_id = install["device"].device_id
    ch = instance.pairing.initiate_enrollment(dev_id)["challenge"]
    instance.pairing.submit_password_factor(ch.challenge_id, OWNER_PW)
    instance.pairing.approve_from_primary_device(ch.challenge_id, "primary-windows-laptop", ch.pairing_code)
    enrolled = instance.pairing.finalize_enrollment(ch.challenge_id)
    stolen_keys = enrolled["keys"]

    # Device goes offline before revocation -> state must be PENDING_ENFORCEMENT, not falsely wiped
    instance.registry.update_telemetry(dev_id, connection_status=ConnectionState.OFFLINE.value)
    sig = instance.owner_mgr.sign_payload({"action": "revoke_device", "device_id": dev_id, "reason": "Stolen in transit"})
    rec = instance.revocation_mgr.revoke_device(
        device_id=dev_id,
        reason="Stolen in transit",
        owner_signature_b64=sig,
        actor_id=boot["owner"].owner_id,
        purge_noir22_data=True,
        comms=instance.comms,
    )
    assert rec.state == RevocationState.PENDING_ENFORCEMENT

    # Thief reconnects later -> mutual auth fails AND NOIR22 vault is purged/locked upon reconnect
    with pytest.raises(CommunicationSecurityError):
        instance.comms.establish_mutual_session(
            dev_id, stolen_keys, "primary-windows-laptop", instance.primary_device_keys["primary-windows-laptop"]
        )
    enforcement = instance.revocation_mgr.enforce_on_reconnect(
        dev_id, stolen_keys.key_fingerprint, local_vault=install["isolated_vault"]
    )
    assert enforcement["revoked"] is True
    assert enforcement["state"] == RevocationState.ENFORCED_PURGED
    assert enforcement["noir22_vault_purged"] is True


def test_11_revoked_device_attempts_old_credentials(eco):
    instance, boot = eco
    old_token = instance.comms.issue_auth_token("primary-android-mobile")
    assert instance.comms.verify_auth_token(old_token)["sub"] == "primary-android-mobile"

    sig = instance.owner_mgr.sign_payload(
        {"action": "revoke_device", "device_id": "primary-android-mobile", "reason": "Lost phone"}
    )
    instance.revocation_mgr.revoke_device(
        device_id="primary-android-mobile",
        reason="Lost phone",
        owner_signature_b64=sig,
        actor_id=boot["owner"].owner_id,
        comms=instance.comms,
    )

    with pytest.raises(CommunicationSecurityError):
        instance.comms.verify_auth_token(old_token)
    with pytest.raises(PermissionDeniedError):
        instance.sync_engine.read_private_memory("primary-android-mobile")


def test_12_owner_changes_device_permissions(eco):
    instance, boot = eco
    install = instance.pairing.create_isolated_installation(
        device_name="Smart Gadget Hub",
        device_type=DeviceCategory.SMART_GADGET.value,
        model="Hub v1",
        os_name="Embedded Linux",
        os_version="6.1",
    )
    dev_id = install["device"].device_id
    ch = instance.pairing.initiate_enrollment(dev_id, requested_permissions=[Permission.RESEARCH_ACCESS.value])["challenge"]
    instance.pairing.submit_password_factor(ch.challenge_id, OWNER_PW)
    instance.pairing.approve_from_primary_device(ch.challenge_id, "primary-windows-laptop", ch.pairing_code)
    instance.pairing.finalize_enrollment(ch.challenge_id)

    # Initially has research_access, NOT memory_sync or file_access
    assert instance.perm_mgr.has_permission(dev_id, Permission.RESEARCH_ACCESS.value) is True
    assert instance.perm_mgr.has_permission(dev_id, Permission.MEMORY_SYNC.value) is False

    new_perms = [Permission.MEMORY_SYNC.value, Permission.AUTOMATION_ACCESS.value]
    sig = instance.owner_mgr.sign_payload({"action": "set_permissions", "device_id": dev_id, "permissions": sorted(new_perms)})
    updated = instance.perm_mgr.grant_or_set_permissions(dev_id, new_perms, sig, boot["owner"].owner_id)
    assert updated.permissions == sorted(new_perms)
    assert instance.perm_mgr.has_permission(dev_id, Permission.MEMORY_SYNC.value) is True

    # Non-primary device cannot receive system_admin
    bad_sig = instance.owner_mgr.sign_payload(
        {"action": "set_permissions", "device_id": dev_id, "permissions": [Permission.SYSTEM_ADMIN.value]}
    )
    with pytest.raises(PermissionDeniedError):
        instance.perm_mgr.grant_or_set_permissions(dev_id, [Permission.SYSTEM_ADMIN.value], bad_sig, boot["owner"].owner_id)


def test_13_owner_recovers_access_through_recovery_credentials(eco):
    instance, boot = eco
    recovery_key = boot["recovery_key"]
    owner_id = boot["owner"].owner_id

    # Simulate brute-force lockout of owner password
    for _ in range(5):
        instance.password_auth.verify("BadPassword!")
    assert instance.password_auth.verify(OWNER_PW).locked_out is True

    recovered = instance.recovery_mgr.recover_owner_access(recovery_key, new_password="NewStrongOwnerPassword#22")
    assert recovered["owner_id"] == owner_id
    assert recovered["status"] == "recovered"
    assert instance.password_auth.verify("NewStrongOwnerPassword#22").authenticated is True


def test_14_new_noir22_version_installed_without_changing_owner_identity(eco):
    instance, boot = eco
    original_owner = instance.owner_mgr.get_owner()
    upgrade = instance.installation_mgr.upgrade_ecosystem_version("2.4.0", original_owner.owner_id)
    assert upgrade["owner_id_preserved"] is True
    assert instance.owner_mgr.get_owner().owner_id == original_owner.owner_id
    assert instance.owner_mgr.get_owner().root_public_key_b64 == original_owner.root_public_key_b64
    assert instance.owner_mgr.get_owner().version == "2.4.0"


def test_15_unauthorized_installation_cannot_access_private_memory(eco):
    instance, _ = eco
    install = instance.pairing.create_isolated_installation(
        device_name="Unverified Fresh Install",
        device_type=DeviceCategory.WINDOWS_PC.value,
        model="Clone PC",
        os_name="Windows",
        os_version="11",
    )
    dev_id = install["device"].device_id
    assert install["private_memory_accessible"] is False
    assert instance.registry.get_device(dev_id).trust_level == TrustLevel.UNKNOWN

    with pytest.raises(PermissionDeniedError):
        instance.sync_engine.read_private_memory(dev_id)


def test_16_biometric_alone_never_grants_admin_and_wifi_never_grants_trust(eco):
    instance, _ = eco
    peer = instance.discovery.register_discovered_peer(
        device_id="same-wifi-stranger",
        device_name="Same WiFi Device",
        device_type=DeviceCategory.ANDROID_MOBILE.value,
        endpoint_url="https://192.168.1.99:8422",
        same_wifi_subnet=True,
    )
    assert peer.implicit_trust_granted is False

    install = instance.pairing.create_isolated_installation(
        device_name="Biometric Only Attempt",
        device_type=DeviceCategory.ANDROID_MOBILE.value,
        model="Phone",
        os_name="Android",
        os_version="15",
    )
    ch = instance.pairing.initiate_enrollment(install["device"].device_id)["challenge"]
    instance.pairing.submit_voice_factor(
        ch.challenge_id,
        instance.sample_live_voice_waveform(jitter=0.09),
        metadata={"spoken_challenge": ch.nonce_b64},
    )
    instance.pairing.submit_face_factor(
        ch.challenge_id,
        instance.sample_live_face_frames(shift=0.5),
        metadata={"depth_variance": 0.14, "blink_detected": True},
    )
    # Voice + Face alone MUST NOT grant TRUSTED or PRIMARY admin privileges
    with pytest.raises(PairingSecurityError):
        instance.pairing.finalize_enrollment(ch.challenge_id, target_trust=TrustLevel.TRUSTED)


def test_17_encrypted_file_transfer_and_windows_agent(eco, tmp_path: Path):
    instance, _ = eco
    lap_keys = instance.primary_device_keys["primary-windows-laptop"]
    mob_keys = instance.primary_device_keys["primary-android-mobile"]
    sess = instance.comms.establish_mutual_session(
        "primary-windows-laptop", lap_keys, "primary-android-mobile", mob_keys
    )
    transfer = instance.sync_engine.transfer_encrypted_file(
        sess.session_id,
        "primary-windows-laptop",
        "primary-android-mobile",
        "mission_brief.txt",
        b"NOIR22 encrypted payload",
    )
    assert transfer["integrity_verified"] is True

    # Windows agent telemetry + DPAPI vault creation + non-destructive purge boundary
    personal_file = tmp_path / "personal_photos_do_not_touch.txt"
    personal_file.write_text("user personal document", encoding="utf-8")
    agent = WindowsNoir22Agent(tmp_path / "win_agent")
    status = agent.status()
    assert status["trust_level"] == 0
    assert collect_windows_telemetry(tmp_path)["storage_total_gb"] > 0
    assert agent.vault.purge_noir22_vault_only() is True
    assert personal_file.exists() is True


def _asgi_request(app, method: str, path: str, json_body: dict | None = None) -> tuple[int, dict]:
    """Execute a real ASGI HTTP request against the Starlette app without external httpx."""
    raw_body = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    headers = [(b"host", b"testserver")]
    if json_body is not None:
        headers.append((b"content-type", b"application/json"))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }

    async def _run():
        sent_body = False
        status = 500
        chunks: list[bytes] = []

        async def receive():
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
            elif message["type"] == "http.response.body":
                chunks.append(message.get("body", b""))

        await app(scope, receive, send)
        return status, json.loads(b"".join(chunks).decode("utf-8"))

    return asyncio.run(_run())


def test_18_device_command_center_api_integration(tmp_path: Path):
    app = create_app(data_dir=tmp_path / "api_data")

    s_health, r_health = _asgi_request(app, "GET", "/api/health")
    assert s_health == 200
    assert r_health["status"] == "ok"

    s_overview, data = _asgi_request(app, "GET", "/api/overview")
    assert s_overview == 200
    assert data["summary"]["primary_devices"] == 2
    assert data["audit_chain_valid"] is True

    s_start, r_start = _asgi_request(
        app,
        "POST",
        "/api/enrollment/start",
        {"device_name": "API Test PC", "device_type": "windows_pc"},
    )
    assert s_start == 200
    ch_id = r_start["challenge"]["challenge_id"]
    code = r_start["challenge"]["pairing_code"]

    assert _asgi_request(app, "POST", "/api/enrollment/verify-password", {"challenge_id": ch_id, "password": OWNER_PW})[1]["passed"] is True
    assert _asgi_request(app, "POST", "/api/enrollment/primary-approve", {"challenge_id": ch_id, "pairing_code": code})[1]["approved"] is True
    s_fin, r_fin = _asgi_request(app, "POST", "/api/enrollment/finalize", {"challenge_id": ch_id})
    assert s_fin == 200
    assert r_fin["enrolled"] is True
    assert r_fin["owner_id"] == data["owner"]["owner_id"]


def test_19_airgapped_bidirectional_qr_derives_identical_offline_session_key(eco):
    instance, _ = eco
    lap_keys = instance.primary_device_keys["primary-windows-laptop"]
    mob_keys = instance.primary_device_keys["primary-android-mobile"]

    # Step 1: Laptop displays Offer QR (no Wi-Fi, no Bluetooth, no internet)
    offer = instance.offline_transport.create_airgapped_offer("primary-windows-laptop", lap_keys, "839201")
    # Step 2: Mobile scans Offer QR offline, signs Response QR, computes SAS
    resp = instance.offline_transport.respond_to_airgapped_offer(
        offer["offer_qr_json"], "primary-android-mobile", mob_keys
    )
    # Step 3: Laptop scans Mobile Response QR -> identical AES-256-GCM key derived offline
    done = instance.offline_transport.complete_airgapped_handshake(resp["response_qr_json"])
    assert done["completed"] is True
    assert done["sas_code"] == resp["sas_code"]
    assert done["session_key_b64"] == resp["session_key_b64"]

    # Export & import encrypted offline capsule with zero network
    capsule = instance.offline_transport.export_offline_sync_capsule(
        offer["offer_id"], {"memory": "Air-gapped secret delta", "count": 42}
    )
    decrypted = instance.offline_transport.import_offline_sync_capsule(capsule, resp["session_key_b64"])
    assert decrypted["memory"] == "Air-gapped secret delta"

    # Tampered Response QR must be rejected
    tampered = json.loads(resp["response_qr_json"])
    tampered["sas_code"] = "FFFF-0000"
    with pytest.raises(OfflineTransportError):
        instance.offline_transport.complete_airgapped_handshake(json.dumps(tampered))


def test_20_acoustic_fsk_chirp_encode_and_decode_offline(eco):
    instance, _ = eco
    token = "AIR22:839201"
    samples = instance.offline_transport.acoustic.encode_token_to_samples(token)
    wav_bytes = instance.offline_transport.acoustic.encode_token_to_wav_bytes(token)
    assert wav_bytes[:4] == b"RIFF"

    # Simulate realistic ambient room noise + leading silence before speaker chirp
    rng = np.random.default_rng(7)
    noisy_capture = np.concatenate([
        rng.normal(0.0, 0.01, size=2000),
        samples + rng.normal(0.0, 0.03, size=samples.shape),
        rng.normal(0.0, 0.01, size=1000),
    ])
    decoded = instance.offline_transport.acoustic.decode_samples_to_token(noisy_capture)
    assert decoded == token

    # Pure random noise without valid chirp + CRC16 must fail cleanly
    with pytest.raises(OfflineTransportError):
        instance.offline_transport.acoustic.decode_samples_to_token(rng.normal(0.0, 0.1, size=len(samples)))
