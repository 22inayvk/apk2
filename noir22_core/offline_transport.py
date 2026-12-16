"""Zero-Wi-Fi, zero-Bluetooth offline pairing & transport (Optical QR, Acoustic FSK, USB Capsule)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import secrets
import wave
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .models import utc_now_iso
from .secure_communication import DeviceKeyPair, SecureCommunication
from .security_audit_logger import SecurityAuditLogger


class OfflineTransportError(ValueError):
    """Raised when an air-gapped QR, acoustic chirp, or offline capsule fails verification."""


@dataclass
class AirgapSessionState:
    """State of an offline, zero-radio optical/acoustic key exchange."""

    offer_id: str
    initiator_device_id: str
    ephemeral_priv_b64: str
    ephemeral_pub_b64: str
    nonce_b64: str
    pairing_code: str
    created_at: str = field(default_factory=utc_now_iso)
    shared_key_b64: Optional[str] = None
    sas_code: Optional[str] = None
    completed: bool = False


class AcousticChirpCodec:
    """Encodes and decodes short pairing tokens via multi-frequency FSK audio chirps (44.1 kHz)."""

    SAMPLE_RATE = 44100
    BIT_DURATION_SEC = 0.045  # 45 ms per symbol -> reliable over laptop speakers & phone mics
    FREQ_ZERO = 1850.0
    FREQ_ONE = 2650.0
    PREAMBLE_FREQ = 3200.0
    PREAMBLE_SAMPLES = int(SAMPLE_RATE * 0.09)

    @staticmethod
    def _crc16(data: bytes) -> int:
        crc = 0xFFFF
        for b in data:
            crc ^= b << 8
            for _ in range(8):
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else ((crc << 1) & 0xFFFF)
        return crc

    def encode_token_to_samples(self, token_str: str) -> np.ndarray:
        """Encode an ASCII pairing token (<= 24 bytes) + CRC16 into normalized PCM float samples."""
        raw = token_str.encode("ascii")
        if len(raw) > 24:
            raise OfflineTransportError("Acoustic pairing token must be at most 24 ASCII bytes.")
        frame = bytes([len(raw)]) + raw + self._crc16(raw).to_bytes(2, "big")
        bits: List[int] = []
        for byte in frame:
            for shift in range(7, -1, -1):
                bits.append((byte >> shift) & 1)

        parts: List[np.ndarray] = []
        # Preamble tone so receiver can synchronize start-of-frame
        t_pre = np.arange(self.PREAMBLE_SAMPLES) / self.SAMPLE_RATE
        pre_env = np.hanning(self.PREAMBLE_SAMPLES)
        parts.append(0.65 * pre_env * np.sin(2 * np.pi * self.PREAMBLE_FREQ * t_pre))

        n_sym = int(self.SAMPLE_RATE * self.BIT_DURATION_SEC)
        t_sym = np.arange(n_sym) / self.SAMPLE_RATE
        env = np.hanning(n_sym)
        for bit in bits:
            freq = self.FREQ_ONE if bit else self.FREQ_ZERO
            parts.append(0.65 * env * np.sin(2 * np.pi * freq * t_sym))

        return np.concatenate(parts).astype(np.float64)

    def encode_token_to_wav_bytes(self, token_str: str) -> bytes:
        """Render the FSK pairing chirp to a playable 16-bit PCM WAV file."""
        samples = self.encode_token_to_samples(token_str)
        pcm16 = np.clip(samples * 32767.0, -32767, 32767).astype("<i2")
        buf = io.BytesIO()
        with wave.open(buf, "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(2)
            wf.setframerate(self.SAMPLE_RATE)
            wf.writeframes(pcm16.tobytes())
        return buf.getvalue()

    @staticmethod
    def _tone_power(chunk: np.ndarray, freq: float, sample_rate: int) -> float:
        t = np.arange(len(chunk)) / sample_rate
        sin_sum = float(np.dot(chunk, np.sin(2 * np.pi * freq * t)))
        cos_sum = float(np.dot(chunk, np.cos(2 * np.pi * freq * t)))
        return sin_sum * sin_sum + cos_sum * cos_sum

    def decode_samples_to_token(self, samples: Sequence[float]) -> str:
        """Demodulate PCM samples, locate preamble, extract bits, and verify CRC16."""
        arr = np.asarray(samples, dtype=np.float64)
        n_sym = int(self.SAMPLE_RATE * self.BIT_DURATION_SEC)
        if arr.size < self.PREAMBLE_SAMPLES + n_sym * 24:
            raise OfflineTransportError("Acoustic capture too short to contain a pairing chirp.")

        # Locate preamble peak with sliding window
        step = max(64, self.PREAMBLE_SAMPLES // 12)
        best_pos = 0
        best_power = -1.0
        search_limit = max(1, arr.size - self.PREAMBLE_SAMPLES - n_sym * 24)
        for pos in range(0, search_limit, step):
            p = self._tone_power(arr[pos : pos + self.PREAMBLE_SAMPLES], self.PREAMBLE_FREQ, self.SAMPLE_RATE)
            if p > best_power:
                best_power = p
                best_pos = pos

        data_start = best_pos + self.PREAMBLE_SAMPLES
        # Refine slightly around data_start for exact symbol boundary
        if data_start + n_sym * 24 > arr.size:
            raise OfflineTransportError("Incomplete acoustic chirp frame after preamble.")

        def read_byte(bit_offset: int) -> int:
            val = 0
            for i in range(8):
                s = data_start + (bit_offset + i) * n_sym
                chunk = arr[s : s + n_sym]
                if len(chunk) < n_sym:
                    raise OfflineTransportError("Truncated acoustic symbol.")
                p0 = self._tone_power(chunk, self.FREQ_ZERO, self.SAMPLE_RATE)
                p1 = self._tone_power(chunk, self.FREQ_ONE, self.SAMPLE_RATE)
                bit = 1 if p1 > p0 else 0
                val = (val << 1) | bit
            return val

        length = read_byte(0)
        if length == 0 or length > 24:
            raise OfflineTransportError(f"Invalid acoustic payload length: {length}")

        total_bits_needed = (1 + length + 2) * 8
        if data_start + total_bits_needed * n_sym > arr.size + 4:
            raise OfflineTransportError("Acoustic signal ended before full frame + CRC.")

        payload = bytes(read_byte((1 + idx) * 8) for idx in range(length))
        crc_hi = read_byte((1 + length) * 8)
        crc_lo = read_byte((1 + length + 1) * 8)
        rx_crc = (crc_hi << 8) | crc_lo
        if rx_crc != self._crc16(payload):
            raise OfflineTransportError("Acoustic chirp CRC16 integrity check failed.")

        return payload.decode("ascii")


class OfflineTransportManager:
    """Zero-Wi-Fi, zero-Bluetooth pairing (Optical QR, Acoustic Chirp, USB Capsule)."""

    def __init__(self, audit_logger: SecurityAuditLogger) -> None:
        self._audit = audit_logger
        self._offers: Dict[str, AirgapSessionState] = {}
        self.acoustic = AcousticChirpCodec()

    def create_airgapped_offer(
        self,
        initiator_device_id: str,
        initiator_keys: DeviceKeyPair,
        pairing_code: str,
    ) -> Dict[str, Any]:
        """Step 1 (Laptop Screen): Create an air-gapped Offer QR without any radio."""
        offer_id = "air-" + secrets.token_hex(6)
        eph_priv = X25519PrivateKey.generate()
        eph_priv_b64 = base64.b64encode(
            eph_priv.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
        ).decode("ascii")
        eph_pub_b64 = base64.b64encode(
            eph_priv.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
        ).decode("ascii")
        nonce_b64 = base64.b64encode(secrets.token_bytes(16)).decode("ascii")

        offer_body = {
            "proto": "NOIR22-AIRGAP-OFFER-v1",
            "transport": "optical_qr_no_radio",
            "offer_id": offer_id,
            "initiator_device_id": initiator_device_id,
            "initiator_sign_pub_b64": initiator_keys.sign_public_b64,
            "ephemeral_pub_b64": eph_pub_b64,
            "nonce_b64": nonce_b64,
            "pairing_code": pairing_code,
        }
        canonical = json.dumps(offer_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        offer_body["sig_b64"] = SecureCommunication.sign_with_device_key(
            initiator_keys.sign_private_b64, canonical
        )

        self._offers[offer_id] = AirgapSessionState(
            offer_id=offer_id,
            initiator_device_id=initiator_device_id,
            ephemeral_priv_b64=eph_priv_b64,
            ephemeral_pub_b64=eph_pub_b64,
            nonce_b64=nonce_b64,
            pairing_code=pairing_code,
        )
        self._audit.record(
            category="offline_transport",
            action="airgap_offer_created",
            actor_id=initiator_device_id,
            target_id=offer_id,
            outcome="pending",
            details={"wifi_used": False, "bluetooth_used": False, "internet_used": False},
        )
        return {
            "offer_id": offer_id,
            "offer_qr_json": json.dumps(offer_body, separators=(",", ":")),
            "acoustic_token": f"{offer_id}:{pairing_code}",
        }

    def respond_to_airgapped_offer(
        self,
        offer_qr_json: str,
        responder_device_id: str,
        responder_keys: DeviceKeyPair,
    ) -> Dict[str, Any]:
        """Step 2 (Mobile Screen): Verify Offer QR offline, derive key, return Response QR."""
        try:
            offer = json.loads(offer_qr_json)
        except json.JSONDecodeError as exc:
            raise OfflineTransportError("Malformed air-gapped Offer QR JSON.") from exc

        sig_b64 = offer.get("sig_b64", "")
        unsigned = {k: v for k, v in offer.items() if k != "sig_b64"}
        canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if not SecureCommunication.verify_with_device_key(
            offer.get("initiator_sign_pub_b64", ""), canonical, sig_b64
        ):
            raise OfflineTransportError("Offer QR Ed25519 signature verification failed.")

        resp_eph = X25519PrivateKey.generate()
        resp_eph_pub_b64 = base64.b64encode(
            resp_eph.public_key().public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
        ).decode("ascii")

        peer_eph_pub = X25519PublicKey.from_public_bytes(base64.b64decode(offer["ephemeral_pub_b64"]))
        shared_secret = resp_eph.exchange(peer_eph_pub)
        salt = base64.b64decode(offer["nonce_b64"])
        session_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"noir22-airgap-v1|" + offer["offer_id"].encode("utf-8"),
        ).derive(shared_secret)
        sas = hashlib.sha256(session_key + salt).hexdigest()[:8].upper()
        sas_formatted = f"{sas[:4]}-{sas[4:]}"

        resp_body = {
            "proto": "NOIR22-AIRGAP-RESP-v1",
            "offer_id": offer["offer_id"],
            "responder_device_id": responder_device_id,
            "responder_sign_pub_b64": responder_keys.sign_public_b64,
            "responder_eph_pub_b64": resp_eph_pub_b64,
            "sas_code": sas_formatted,
        }
        resp_canonical = json.dumps(resp_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        resp_body["sig_b64"] = SecureCommunication.sign_with_device_key(
            responder_keys.sign_private_b64, resp_canonical
        )

        return {
            "response_qr_json": json.dumps(resp_body, separators=(",", ":")),
            "sas_code": sas_formatted,
            "session_key_b64": base64.b64encode(session_key).decode("ascii"),
        }

    def complete_airgapped_handshake(self, response_qr_json: str) -> Dict[str, Any]:
        """Step 3 (Laptop Webcam): Scan Mobile's Response QR and derive identical session key."""
        try:
            resp = json.loads(response_qr_json)
        except json.JSONDecodeError as exc:
            raise OfflineTransportError("Malformed air-gapped Response QR JSON.") from exc

        offer_id = resp.get("offer_id", "")
        state = self._offers.get(offer_id)
        if not state:
            raise OfflineTransportError(f"Unknown air-gapped offer: {offer_id}")

        sig_b64 = resp.get("sig_b64", "")
        unsigned = {k: v for k, v in resp.items() if k != "sig_b64"}
        canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if not SecureCommunication.verify_with_device_key(
            resp.get("responder_sign_pub_b64", ""), canonical, sig_b64
        ):
            raise OfflineTransportError("Response QR Ed25519 signature verification failed.")

        init_priv = X25519PrivateKey.from_private_bytes(base64.b64decode(state.ephemeral_priv_b64))
        resp_pub = X25519PublicKey.from_public_bytes(base64.b64decode(resp["responder_eph_pub_b64"]))
        shared_secret = init_priv.exchange(resp_pub)
        salt = base64.b64decode(state.nonce_b64)
        session_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"noir22-airgap-v1|" + offer_id.encode("utf-8"),
        ).derive(shared_secret)
        sas = hashlib.sha256(session_key + salt).hexdigest()[:8].upper()
        sas_formatted = f"{sas[:4]}-{sas[4:]}"
        if sas_formatted != resp.get("sas_code"):
            raise OfflineTransportError("Short Authentication String (SAS) mismatch during optical handshake.")

        state.shared_key_b64 = base64.b64encode(session_key).decode("ascii")
        state.sas_code = sas_formatted
        state.completed = True

        self._audit.record(
            category="offline_transport",
            action="airgap_handshake_completed",
            actor_id=state.initiator_device_id,
            target_id=resp.get("responder_device_id"),
            outcome="success",
            details={"sas_code": sas_formatted, "wifi_used": False, "bluetooth_used": False},
        )
        return {
            "completed": True,
            "offer_id": offer_id,
            "responder_device_id": resp.get("responder_device_id"),
            "sas_code": sas_formatted,
            "session_key_b64": state.shared_key_b64,
        }

    def export_offline_sync_capsule(
        self,
        offer_id: str,
        payload: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Encrypt an offline sync capsule (.noir22pack) for USB or optical transfer."""
        state = self._offers.get(offer_id)
        if not state or not state.completed or not state.shared_key_b64:
            raise OfflineTransportError("Air-gapped handshake must complete before exporting an encrypted capsule.")
        key = base64.b64decode(state.shared_key_b64)
        nonce = secrets.token_bytes(12)
        plaintext = json.dumps(payload, sort_keys=True).encode("utf-8")
        ct = AESGCM(key).encrypt(nonce, plaintext, offer_id.encode("utf-8"))
        return {
            "format": "NOIR22-OFFLINE-CAPSULE-v1",
            "offer_id": offer_id,
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
            "sha256_plaintext": hashlib.sha256(plaintext).hexdigest(),
        }

    @staticmethod
    def import_offline_sync_capsule(capsule: Dict[str, Any], session_key_b64: str) -> Dict[str, Any]:
        """Decrypt and integrity-verify an offline sync capsule using the air-gapped key."""
        key = base64.b64decode(session_key_b64)
        offer_id = capsule["offer_id"]
        nonce = base64.b64decode(capsule["nonce_b64"])
        ct = base64.b64decode(capsule["ciphertext_b64"])
        plaintext = AESGCM(key).decrypt(nonce, ct, offer_id.encode("utf-8"))
        if hashlib.sha256(plaintext).hexdigest() != capsule["sha256_plaintext"]:
            raise OfflineTransportError("Offline sync capsule integrity check failed.")
        return json.loads(plaintext.decode("utf-8"))
