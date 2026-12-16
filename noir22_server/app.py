"""NOIR22 Device Command Center backend API and WebSocket server."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Mount, Route, WebSocketRoute
from starlette.staticfiles import StaticFiles
from starlette.websockets import WebSocket, WebSocketDisconnect

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from noir22_core.ecosystem import Noir22Ecosystem
from noir22_core.encrypted_sync_engine import SyncInterruptedError
from noir22_core.models import ConnectionState, DeviceCategory, Permission, TrustLevel
from noir22_core.offline_transport import OfflineTransportError
from noir22_core.permission_manager import PermissionDeniedError
from noir22_core.secure_communication import CommunicationSecurityError
from noir22_core.secure_pairing import PairingSecurityError


def _generate_qr_svg(payload_text: str) -> str:
    """Generate a deterministic holographic cyan SVG matrix representation for QR pairing."""
    digest = hashlib.sha256(payload_text.encode("utf-8")).digest()
    size = 21
    cells: List[str] = []

    def is_finder(r: int, c: int) -> bool:
        corners = ((0, 0), (0, size - 7), (size - 7, 0))
        for cr, cc in corners:
            if cr <= r < cr + 7 and cc <= c < cc + 7:
                lr, lc = r - cr, c - cc
                return lr in (0, 6) or lc in (0, 6) or (2 <= lr <= 4 and 2 <= lc <= 4)
        return False

    for r in range(size):
        for c in range(size):
            if (r < 7 and c < 7) or (r < 7 and c >= size - 7) or (r >= size - 7 and c < 7):
                on = is_finder(r, c)
            else:
                bit_idx = (r * size + c) % (len(digest) * 8)
                on = bool((digest[bit_idx // 8] >> (bit_idx % 8)) & 1)
            if on:
                cells.append(f'<rect x="{c * 10 + 10}" y="{r * 10 + 10}" width="9" height="9" rx="1.5" fill="#00e5ff"/>')

    vb = size * 10 + 20
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {vb} {vb}" width="210" height="210">'
        f'<rect width="{vb}" height="{vb}" rx="12" fill="#070b12" stroke="#00e5ff" stroke-opacity="0.45"/>'
        + "".join(cells)
        + "</svg>"
    )


def create_app(data_dir: Optional[Path] = None, master_key: Optional[bytes] = None) -> Starlette:
    """Create the configured Starlette application for NOIR22."""
    resolved_data = Path(data_dir) if data_dir else (ROOT_DIR / "data" / "ecosystem")
    eco = Noir22Ecosystem(resolved_data, master_key=master_key)
    eco.bootstrap_initial_ecosystem()

    ws_clients: Set[WebSocket] = set()

    async def broadcast_event(event_type: str, payload: Dict[str, Any]) -> None:
        dead: List[WebSocket] = []
        msg = json.dumps({"type": event_type, "data": payload})
        for ws in list(ws_clients):
            try:
                await ws.send_text(msg)
            except Exception:
                dead.append(ws)
        for ws in dead:
            ws_clients.discard(ws)

    async def index(_request):
        return FileResponse(ROOT_DIR / "noir22_ui" / "index.html")

    async def favicon(_request):
        return FileResponse(ROOT_DIR / "noir22_ui" / "noir22.ico")

    async def system_shutdown(_request):
        cb = getattr(app.state, "on_shutdown_request", None)
        if callable(cb):
            cb()
        return JSONResponse({"shutting_down": True})

    async def health(_request):
        return JSONResponse({"status": "ok", "service": "NOIR22 Device Command Center", "version": eco.owner_mgr.get_owner().version})

    async def get_overview(_request):
        owner = eco.owner_mgr.get_owner()
        devices = [d.to_dict() for d in eco.registry.list_devices()]
        challenges = [c.to_dict() for c in eco.pairing.list_challenges()]
        revocations = [r.to_dict() for r in eco.revocation_mgr.list_revocations()]
        events = [e.to_dict() for e in eco.audit.list_events(limit=60)]
        summary = eco.registry.get_ecosystem_summary()
        return JSONResponse(
            {
                "owner": owner.to_dict(),
                "summary": summary,
                "devices": devices,
                "challenges": challenges,
                "revocations": revocations,
                "active_sessions": eco.comms.list_active_sessions(),
                "sync": eco.sync_engine.get_sync_overview(),
                "discovered_candidates": [vars(p) for p in eco.discovery.list_candidates()],
                "platform_adapters": eco.registry.list_platform_adapters(),
                "audit_chain_valid": eco.audit.verify_chain(),
                "audit_events": events,
            }
        )

    async def list_devices(_request):
        return JSONResponse({"devices": [d.to_dict() for d in eco.registry.list_devices()]})

    async def get_device_detail(request):
        device_id = request.path_params["device_id"]
        try:
            dev = eco.registry.get_device(device_id)
            return JSONResponse({"device": dev.to_dict(), "standing_valid": eco.trust_mgr.verify_device_standing(device_id)})
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=404)

    async def enrollment_start(request):
        body = await request.json()
        res = eco.pairing.create_isolated_installation(
            device_name=body.get("device_name", "New NOIR22 Device"),
            device_type=body.get("device_type", DeviceCategory.WINDOWS_PC.value),
            model=body.get("model", "Workstation"),
            os_name=body.get("os_name", "Windows"),
            os_version=body.get("os_version", "11"),
            noir22_version=body.get("noir22_version", "2.2.0"),
            cleanup_on_unauthorized=bool(body.get("cleanup_on_unauthorized", False)),
        )
        device = res["device"]
        init = eco.pairing.initiate_enrollment(
            device_id=device.device_id,
            requested_permissions=body.get("requested_permissions"),
            cleanup_on_unauthorized=bool(body.get("cleanup_on_unauthorized", False)),
        )
        ch = init["challenge"]
        await broadcast_event("enrollment_started", {"challenge_id": ch.challenge_id, "device_id": device.device_id})
        return JSONResponse(
            {
                "prompt": init["prompt"],
                "device": device.to_dict(),
                "challenge": ch.to_dict(),
                "qr_svg": _generate_qr_svg(ch.qr_payload),
            }
        )

    async def enrollment_verify_password(request):
        body = await request.json()
        try:
            res = eco.pairing.submit_password_factor(body["challenge_id"], body["password"])
            ch = eco.pairing.get_challenge(body["challenge_id"])
            return JSONResponse({**res, "challenge": ch.to_dict()})
        except (PairingSecurityError, KeyError) as exc:
            return JSONResponse({"passed": False, "owner_revealed": False, "error": str(exc)}, status_code=403)

    async def enrollment_verify_voice(request):
        body = await request.json()
        challenge_id = body["challenge_id"]
        ch = eco.pairing.get_challenge(challenge_id)
        mode = body.get("mode", "live_owner")
        if mode == "prerecorded_spoof":
            samples = eco.sample_live_voice_waveform()
            meta = {"is_prerecorded": True, "source_type": "speaker_replay", "spoken_challenge": "stale"}
        elif mode == "unknown_voice":
            samples = [0.2 * ((i % 9) - 4) for i in range(256)]
            meta = {"spoken_challenge": ch.nonce_b64}
        else:
            samples = body.get("audio_samples") or eco.sample_live_voice_waveform(jitter=0.05)
            meta = {"spoken_challenge": ch.nonce_b64, "ambient_check": True}
        try:
            res = eco.pairing.submit_voice_factor(challenge_id, samples, metadata=meta)
            return JSONResponse({**res, "challenge": eco.pairing.get_challenge(challenge_id).to_dict()})
        except PairingSecurityError as exc:
            return JSONResponse({"passed": False, "owner_revealed": False, "error": str(exc)}, status_code=403)

    async def enrollment_verify_face(request):
        body = await request.json()
        challenge_id = body["challenge_id"]
        mode = body.get("mode", "live_owner")
        if mode == "photo_spoof":
            static_frame = eco.sample_live_face_frames()[0]
            frames = [static_frame, static_frame, static_frame, static_frame]
            meta = {"source_type": "printed_photo", "depth_variance": 0.002, "blink_detected": False}
        elif mode == "video_replay_spoof":
            frames = eco.sample_live_face_frames()
            meta = {"source_type": "screen_replay", "moire_score": 0.85, "depth_variance": 0.005}
        elif mode == "unknown_face":
            frames = [[(-1 if (i + j) % 2 else 1) * 0.4 + i * 0.03 for j in range(12)] for i in range(4)]
            meta = {"depth_variance": 0.12, "blink_detected": True}
        else:
            frames = body.get("frames") or eco.sample_live_face_frames(shift=0.3)
            meta = {"depth_variance": 0.14, "blink_detected": True, "head_pose_delta": 0.08}
        try:
            res = eco.pairing.submit_face_factor(challenge_id, frames, metadata=meta)
            return JSONResponse({**res, "challenge": eco.pairing.get_challenge(challenge_id).to_dict()})
        except PairingSecurityError as exc:
            return JSONResponse({"passed": False, "owner_revealed": False, "error": str(exc)}, status_code=403)

    async def enrollment_verify_recovery(request):
        body = await request.json()
        try:
            res = eco.pairing.submit_recovery_key_factor(body["challenge_id"], body["recovery_key"])
            return JSONResponse({**res, "challenge": eco.pairing.get_challenge(body["challenge_id"]).to_dict()})
        except PairingSecurityError as exc:
            return JSONResponse({"passed": False, "owner_revealed": False, "error": str(exc)}, status_code=403)

    async def enrollment_primary_approve(request):
        body = await request.json()
        try:
            ch = eco.pairing.approve_from_primary_device(
                challenge_id=body["challenge_id"],
                approving_device_id=body.get("approving_device_id", "primary-windows-laptop"),
                pairing_code=body.get("pairing_code"),
                approved_permissions=body.get("approved_permissions"),
            )
            await broadcast_event("enrollment_approved", ch.to_dict())
            return JSONResponse({"approved": True, "challenge": ch.to_dict()})
        except PairingSecurityError as exc:
            return JSONResponse({"approved": False, "error": str(exc)}, status_code=403)

    async def enrollment_primary_reject(request):
        body = await request.json()
        try:
            ch = eco.pairing.reject_enrollment(
                challenge_id=body["challenge_id"],
                rejecting_device_id=body.get("rejecting_device_id", "primary-windows-laptop"),
                reason=body.get("reason", "Rejected by owner on primary trusted device."),
            )
            await broadcast_event("enrollment_rejected", ch.to_dict())
            return JSONResponse({"rejected": True, "challenge": ch.to_dict()})
        except PairingSecurityError as exc:
            return JSONResponse({"rejected": False, "error": str(exc)}, status_code=403)

    async def enrollment_finalize(request):
        body = await request.json()
        try:
            target_trust = TrustLevel(int(body.get("target_trust", TrustLevel.TRUSTED)))
            res = eco.pairing.finalize_enrollment(
                challenge_id=body["challenge_id"],
                target_trust=target_trust,
                approved_permissions=body.get("approved_permissions"),
            )
            await broadcast_event("device_enrolled", res["device"].to_dict())
            return JSONResponse(
                {
                    "enrolled": True,
                    "owner_id": res["owner_id"],
                    "owner_display_name": res["owner_display_name"],
                    "device": res["device"].to_dict(),
                }
            )
        except PairingSecurityError as exc:
            return JSONResponse({"enrolled": False, "owner_revealed": False, "error": str(exc)}, status_code=403)

    async def enrollment_disconnect(request):
        body = await request.json()
        ch = eco.pairing.handle_disconnect(body["challenge_id"])
        return JSONResponse({"disconnected": True, "challenge": ch.to_dict()})

    async def update_permissions(request):
        device_id = request.path_params["device_id"]
        body = await request.json()
        perms = sorted(set(body.get("permissions", [])))
        try:
            sig = eco.owner_mgr.sign_payload({"action": "set_permissions", "device_id": device_id, "permissions": perms})
            dev = eco.perm_mgr.grant_or_set_permissions(
                device_id=device_id,
                permissions=perms,
                owner_signature_b64=sig,
                actor_id=body.get("actor_id", eco.owner_mgr.get_owner().owner_id),
            )
            await broadcast_event("permissions_updated", dev.to_dict())
            return JSONResponse({"device": dev.to_dict()})
        except (PermissionDeniedError, ValueError) as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)

    async def revoke_device(request):
        device_id = request.path_params["device_id"]
        body = await request.json()
        reason = body.get("reason", "Lost or stolen device locked by owner.")
        try:
            sig = eco.owner_mgr.sign_payload({"action": "revoke_device", "device_id": device_id, "reason": reason})
            rec = eco.revocation_mgr.revoke_device(
                device_id=device_id,
                reason=reason,
                owner_signature_b64=sig,
                actor_id=eco.owner_mgr.get_owner().owner_id,
                lock_device=bool(body.get("lock_device", True)),
                purge_noir22_data=bool(body.get("purge_noir22_data", False)),
                comms=eco.comms,
            )
            await broadcast_event("device_revoked", rec.to_dict())
            return JSONResponse({"revocation": rec.to_dict()})
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def test_reconnect_revoked(request):
        device_id = request.path_params["device_id"]
        res = eco.revocation_mgr.enforce_on_reconnect(device_id)
        return JSONResponse(res, status_code=403 if res.get("revoked") else 200)

    async def sync_add_memory(request):
        body = await request.json()
        try:
            item = eco.sync_engine.add_memory_item(
                source_device_id=body.get("source_device_id", "primary-windows-laptop"),
                title=body["title"],
                content=body["content"],
                tags=body.get("tags", []),
            )
            return JSONResponse({"item": item})
        except PermissionDeniedError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)

    async def sync_trigger(request):
        body = await request.json()
        target_id = body["target_device_id"]
        online = bool(body.get("online", True))
        drop_mid = bool(body.get("drop_mid_sync", False))
        try:
            session_id = None
            if online:
                src = eco.registry.get_device("primary-windows-laptop")
                dst = eco.registry.get_device(target_id)
                src_keys = eco.primary_device_keys.get(src.device_id) or eco.pairing._device_keys.get(src.device_id)
                dst_keys = eco.primary_device_keys.get(dst.device_id) or eco.pairing._device_keys.get(dst.device_id)
                if src_keys and dst_keys:
                    sess = eco.comms.establish_mutual_session(src.device_id, src_keys, dst.device_id, dst_keys)
                    session_id = sess.session_id
            result = eco.sync_engine.sync_to_device(session_id, target_id, online=online, drop_mid_sync=drop_mid)
            return JSONResponse(result)
        except (SyncInterruptedError, CommunicationSecurityError, PermissionDeniedError) as exc:
            return JSONResponse({"synced": False, "queued": True, "error": str(exc)}, status_code=409)

    async def voice_handoff(request):
        body = await request.json()
        try:
            handoff = eco.sync_engine.handoff_voice_session(
                from_device_id=body.get("from_device_id", "primary-windows-laptop"),
                to_device_id=body.get("to_device_id", "primary-android-mobile"),
                context_summary=body.get("context_summary", "Continued NOIR22 voice session"),
            )
            return JSONResponse({"handoff": handoff})
        except PermissionDeniedError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)

    async def generate_recovery_key(_request):
        bundle = eco.recovery_mgr.generate_recovery_key(actor_id=eco.owner_mgr.get_owner().owner_id)
        return JSONResponse(bundle)

    async def recover_access(request):
        body = await request.json()
        try:
            res = eco.recovery_mgr.recover_owner_access(
                recovery_key=body["recovery_key"],
                new_password=body.get("new_password"),
            )
            return JSONResponse(res)
        except PermissionError as exc:
            return JSONResponse({"error": str(exc)}, status_code=403)

    async def installer_catalog(_request):
        owner = eco.owner_mgr.get_owner()
        return JSONResponse({"catalog": eco.installation_mgr.get_catalog(owner.version), "current_version": owner.version})

    async def installer_compat(request):
        body = await request.json()
        res = eco.installation_mgr.check_compatibility(
            os_name=body.get("os_name", "Windows"),
            ram_gb=float(body.get("ram_gb", 8.0)),
            storage_free_gb=float(body.get("storage_free_gb", 20.0)),
        )
        return JSONResponse(res)

    async def installer_upgrade(request):
        body = await request.json()
        res = eco.installation_mgr.upgrade_ecosystem_version(
            new_version=body["new_version"],
            actor_id=eco.owner_mgr.get_owner().owner_id,
        )
        return JSONResponse(res)

    async def discover_lan_candidate(request):
        body = await request.json()
        peer = eco.discovery.register_discovered_peer(
            device_id=body["device_id"],
            device_name=body["device_name"],
            device_type=body.get("device_type", DeviceCategory.SMART_GADGET.value),
            endpoint_url=body.get("endpoint_url", "https://192.168.1.44:8422"),
            transport=body.get("transport", "lan_direct"),
            same_wifi_subnet=True,
        )
        return JSONResponse({"candidate": vars(peer), "trust_granted": False})

    async def airgap_offer(request):
        body = await request.json()
        device_id = body.get("initiator_device_id", "primary-windows-laptop")
        keys = eco.primary_device_keys.get(device_id) or eco.pairing._device_keys.get(device_id)
        if not keys:
            return JSONResponse({"error": f"Unknown device keys for {device_id}"}, status_code=404)
        pairing_code = body.get("pairing_code", "424242")
        offer = eco.offline_transport.create_airgapped_offer(device_id, keys, pairing_code)
        return JSONResponse(
            {
                **offer,
                "offer_qr_svg": _generate_qr_svg(offer["offer_qr_json"]),
                "radios_used": {"wifi": False, "bluetooth": False, "internet": False},
            }
        )

    async def airgap_respond(request):
        body = await request.json()
        try:
            resp_id = body.get("responder_device_id", "primary-android-mobile")
            keys = eco.primary_device_keys.get(resp_id) or eco.pairing._device_keys.get(resp_id)
            if not keys:
                keys = eco.comms.generate_device_keypair()
            res = eco.offline_transport.respond_to_airgapped_offer(
                offer_qr_json=body["offer_qr_json"],
                responder_device_id=resp_id,
                responder_keys=keys,
            )
            return JSONResponse({**res, "response_qr_svg": _generate_qr_svg(res["response_qr_json"])})
        except OfflineTransportError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def airgap_complete(request):
        body = await request.json()
        try:
            res = eco.offline_transport.complete_airgapped_handshake(body["response_qr_json"])
            await broadcast_event("airgap_paired", {"offer_id": res["offer_id"], "sas_code": res["sas_code"]})
            return JSONResponse(res)
        except OfflineTransportError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def acoustic_chirp_wav(request):
        token = request.query_params.get("token", "NOIR22-OFFLINE-01")
        try:
            wav_bytes = eco.offline_transport.acoustic.encode_token_to_wav_bytes(token[:24])
            return Response(content=wav_bytes, media_type="audio/wav")
        except OfflineTransportError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def acoustic_decode(request):
        body = await request.json()
        try:
            if "token" in body and "samples" not in body:
                # Server-side acoustic loopback test: encode -> decode real FSK waveform
                samples = eco.offline_transport.acoustic.encode_token_to_samples(body["token"][:24])
                decoded = eco.offline_transport.acoustic.decode_samples_to_token(samples)
            else:
                decoded = eco.offline_transport.acoustic.decode_samples_to_token(body["samples"])
            return JSONResponse({"decoded_token": decoded, "crc_verified": True})
        except OfflineTransportError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def offline_capsule_export(request):
        body = await request.json()
        try:
            capsule = eco.offline_transport.export_offline_sync_capsule(
                offer_id=body["offer_id"],
                payload=body.get("payload", {"memory": "NOIR22 zero-radio offline delta"}),
            )
            return JSONResponse({"capsule": capsule})
        except OfflineTransportError as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def offline_capsule_import(request):
        body = await request.json()
        try:
            payload = eco.offline_transport.import_offline_sync_capsule(
                capsule=body["capsule"],
                session_key_b64=body["session_key_b64"],
            )
            return JSONResponse({"decrypted_payload": payload, "integrity_verified": True})
        except Exception as exc:
            return JSONResponse({"error": str(exc)}, status_code=400)

    async def ws_endpoint(websocket: WebSocket):
        await websocket.accept()
        ws_clients.add(websocket)
        try:
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            ws_clients.discard(websocket)

    routes = [
        Route("/", index),
        Route("/favicon.ico", favicon),
        Route("/api/health", health),
        Route("/api/system/shutdown", system_shutdown, methods=["POST"]),
        Route("/api/overview", get_overview),
        Route("/api/devices", list_devices),
        Route("/api/devices/{device_id}", get_device_detail),
        Route("/api/devices/{device_id}/permissions", update_permissions, methods=["POST"]),
        Route("/api/devices/{device_id}/revoke", revoke_device, methods=["POST"]),
        Route("/api/devices/{device_id}/reconnect-check", test_reconnect_revoked, methods=["POST"]),
        Route("/api/enrollment/start", enrollment_start, methods=["POST"]),
        Route("/api/enrollment/verify-password", enrollment_verify_password, methods=["POST"]),
        Route("/api/enrollment/verify-voice", enrollment_verify_voice, methods=["POST"]),
        Route("/api/enrollment/verify-face", enrollment_verify_face, methods=["POST"]),
        Route("/api/enrollment/verify-recovery", enrollment_verify_recovery, methods=["POST"]),
        Route("/api/enrollment/primary-approve", enrollment_primary_approve, methods=["POST"]),
        Route("/api/enrollment/primary-reject", enrollment_primary_reject, methods=["POST"]),
        Route("/api/enrollment/finalize", enrollment_finalize, methods=["POST"]),
        Route("/api/enrollment/disconnect", enrollment_disconnect, methods=["POST"]),
        Route("/api/sync/memory", sync_add_memory, methods=["POST"]),
        Route("/api/sync/trigger", sync_trigger, methods=["POST"]),
        Route("/api/sync/voice-handoff", voice_handoff, methods=["POST"]),
        Route("/api/recovery/generate", generate_recovery_key, methods=["POST"]),
        Route("/api/recovery/recover", recover_access, methods=["POST"]),
        Route("/api/installer/catalog", installer_catalog),
        Route("/api/installer/compatibility", installer_compat, methods=["POST"]),
        Route("/api/installer/upgrade", installer_upgrade, methods=["POST"]),
        Route("/api/discovery/register-candidate", discover_lan_candidate, methods=["POST"]),
        Route("/api/offline/airgap/offer", airgap_offer, methods=["POST"]),
        Route("/api/offline/airgap/respond", airgap_respond, methods=["POST"]),
        Route("/api/offline/airgap/complete", airgap_complete, methods=["POST"]),
        Route("/api/offline/acoustic/chirp.wav", acoustic_chirp_wav),
        Route("/api/offline/acoustic/decode", acoustic_decode, methods=["POST"]),
        Route("/api/offline/capsule/export", offline_capsule_export, methods=["POST"]),
        Route("/api/offline/capsule/import", offline_capsule_import, methods=["POST"]),
        WebSocketRoute("/ws", ws_endpoint),
        Mount("/static", app=StaticFiles(directory=str(ROOT_DIR / "noir22_ui")), name="static"),
    ]

    app = Starlette(debug=False, routes=routes)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.state.ecosystem = eco
    return app


app = create_app()
