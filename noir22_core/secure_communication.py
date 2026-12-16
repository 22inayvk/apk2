"""Authenticated encryption, mutual device auth, and TLS helpers for NOIR22."""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Set, Tuple

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

from .device_trust_manager import DeviceTrustManager
from .security_audit_logger import SecurityAuditLogger


class CommunicationSecurityError(PermissionError):
    """Raised when mutual authentication, session token, or replay checks fail."""


@dataclass
class DeviceKeyPair:
    """Unique cryptographic identity and key-exchange keys bound to one device."""

    sign_private_b64: str
    sign_public_b64: str
    dh_private_b64: str
    dh_public_b64: str

    @property
    def key_fingerprint(self) -> str:
        raw = base64.b64decode(self.sign_public_b64)
        return hashlib.sha256(raw).hexdigest()[:24]


@dataclass
class SecureSession:
    """Mutually authenticated encrypted channel between two enrolled devices."""

    session_id: str
    initiator_device_id: str
    peer_device_id: str
    session_key: bytes
    expires_at: float
    tx_seq: int = 0
    rx_seq: int = 0
    seen_nonces: Set[str] = field(default_factory=set)
    active: bool = True


class SecureCommunication:
    """Provides X25519+Ed25519 mutual auth, AES-256-GCM transport, and expiring tokens."""

    def __init__(
        self,
        trust_manager: DeviceTrustManager,
        audit_logger: SecurityAuditLogger,
        is_revoked_fn: Optional[Callable[[str, Optional[str]], bool]] = None,
    ) -> None:
        self._trust = trust_manager
        self._audit = audit_logger
        self._is_revoked = is_revoked_fn or (lambda _dev, _fp=None: False)
        self._sessions: Dict[str, SecureSession] = {}
        self._revoked_token_ids: Set[str] = set()
        self._token_secret = os.urandom(32)

    @staticmethod
    def generate_device_keypair() -> DeviceKeyPair:
        """Generate fresh Ed25519 signing and X25519 key-agreement keys for a device."""
        sign_priv = Ed25519PrivateKey.generate()
        dh_priv = X25519PrivateKey.generate()
        return DeviceKeyPair(
            sign_private_b64=base64.b64encode(
                sign_priv.private_bytes(
                    serialization.Encoding.Raw,
                    serialization.PrivateFormat.Raw,
                    serialization.NoEncryption(),
                )
            ).decode("ascii"),
            sign_public_b64=base64.b64encode(
                sign_priv.public_key().public_bytes(
                    serialization.Encoding.Raw,
                    serialization.PublicFormat.Raw,
                )
            ).decode("ascii"),
            dh_private_b64=base64.b64encode(
                dh_priv.private_bytes(
                    serialization.Encoding.Raw,
                    serialization.PrivateFormat.Raw,
                    serialization.NoEncryption(),
                )
            ).decode("ascii"),
            dh_public_b64=base64.b64encode(
                dh_priv.public_key().public_bytes(
                    serialization.Encoding.Raw,
                    serialization.PublicFormat.Raw,
                )
            ).decode("ascii"),
        )

    @staticmethod
    def sign_with_device_key(sign_private_b64: str, message: bytes) -> str:
        priv = Ed25519PrivateKey.from_private_bytes(base64.b64decode(sign_private_b64))
        return base64.b64encode(priv.sign(message)).decode("ascii")

    @staticmethod
    def verify_with_device_key(sign_public_b64: str, message: bytes, signature_b64: str) -> bool:
        try:
            pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(sign_public_b64))
            pub.verify(base64.b64decode(signature_b64), message)
            return True
        except (InvalidSignature, ValueError):
            return False

    def establish_mutual_session(
        self,
        local_device_id: str,
        local_keys: DeviceKeyPair,
        peer_device_id: str,
        peer_keys: DeviceKeyPair,
        ttl_seconds: int = 3600,
    ) -> SecureSession:
        """Perform mutual certificate + revocation + challenge-signature + X25519 handshake."""
        for dev_id, keys in ((local_device_id, local_keys), (peer_device_id, peer_keys)):
            if self._is_revoked(dev_id, keys.key_fingerprint):
                self._audit.record(
                    category="comms",
                    action="revoked_device_connection_blocked",
                    actor_id=dev_id,
                    target_id=peer_device_id,
                    outcome="blocked",
                )
                raise CommunicationSecurityError(f"Device {dev_id} is revoked and cannot connect.")
            if not self._trust.verify_device_standing(dev_id):
                self._audit.record(
                    category="comms",
                    action="untrusted_device_connection_blocked",
                    actor_id=dev_id,
                    target_id=peer_device_id,
                    outcome="blocked",
                )
                raise CommunicationSecurityError(f"Device {dev_id} lacks valid owner trust certificate.")

        # Mutual signed challenge over ephemeral transcript
        challenge = secrets.token_bytes(32)
        sig_local = self.sign_with_device_key(local_keys.sign_private_b64, challenge + peer_device_id.encode("utf-8"))
        sig_peer = self.sign_with_device_key(peer_keys.sign_private_b64, challenge + local_device_id.encode("utf-8"))
        if not (
            self.verify_with_device_key(local_keys.sign_public_b64, challenge + peer_device_id.encode("utf-8"), sig_local)
            and self.verify_with_device_key(peer_keys.sign_public_b64, challenge + local_device_id.encode("utf-8"), sig_peer)
        ):
            raise CommunicationSecurityError("Mutual Ed25519 device authentication failed.")

        # X25519 key agreement + HKDF-SHA256
        local_dh_priv = X25519PrivateKey.from_private_bytes(base64.b64decode(local_keys.dh_private_b64))
        peer_dh_pub = X25519PublicKey.from_public_bytes(base64.b64decode(peer_keys.dh_public_b64))
        shared = local_dh_priv.exchange(peer_dh_pub)
        session_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=challenge,
            info=b"noir22-device-session-v1",
        ).derive(shared)

        session_id = "sess-" + secrets.token_hex(12)
        session = SecureSession(
            session_id=session_id,
            initiator_device_id=local_device_id,
            peer_device_id=peer_device_id,
            session_key=session_key,
            expires_at=time.time() + ttl_seconds,
        )
        self._sessions[session_id] = session
        self._audit.record(
            category="comms",
            action="mutual_session_established",
            actor_id=local_device_id,
            target_id=peer_device_id,
            outcome="success",
            details={"session_id": session_id},
        )
        return session

    def encrypt_message(self, session_id: str, plaintext: bytes) -> Dict[str, Any]:
        """Encrypt payload with AES-256-GCM, sequence number, and anti-replay nonce."""
        session = self._require_active_session(session_id)
        session.tx_seq += 1
        nonce = os.urandom(12)
        aad = f"{session.session_id}:{session.tx_seq}".encode("utf-8")
        ct = AESGCM(session.session_key).encrypt(nonce, plaintext, aad)
        return {
            "session_id": session.session_id,
            "seq": session.tx_seq,
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
            "sha256_plaintext": hashlib.sha256(plaintext).hexdigest(),
        }

    def decrypt_message(self, envelope: Dict[str, Any]) -> Tuple[bytes, bool]:
        """Decrypt AES-256-GCM envelope, enforcing sequence order, anti-replay, and integrity."""
        session = self._require_active_session(envelope["session_id"])
        seq = int(envelope["seq"])
        nonce_b64 = envelope["nonce_b64"]
        if seq <= session.rx_seq or nonce_b64 in session.seen_nonces:
            raise CommunicationSecurityError("Replay attack or out-of-order sequence detected.")

        nonce = base64.b64decode(nonce_b64)
        ct = base64.b64decode(envelope["ciphertext_b64"])
        aad = f"{session.session_id}:{seq}".encode("utf-8")
        plaintext = AESGCM(session.session_key).decrypt(nonce, ct, aad)

        expected_hash = envelope.get("sha256_plaintext")
        integrity_ok = expected_hash == hashlib.sha256(plaintext).hexdigest()
        if not integrity_ok:
            raise CommunicationSecurityError("File/payload SHA-256 integrity verification failed.")

        session.rx_seq = seq
        session.seen_nonces.add(nonce_b64)
        return plaintext, True

    def _require_active_session(self, session_id: str) -> SecureSession:
        session = self._sessions.get(session_id)
        if not session or not session.active:
            raise CommunicationSecurityError("Session is inactive or terminated.")
        if time.time() > session.expires_at:
            session.active = False
            raise CommunicationSecurityError("Session expired.")
        if self._is_revoked(session.initiator_device_id, None) or self._is_revoked(session.peer_device_id, None):
            session.active = False
            raise CommunicationSecurityError("Session terminated due to device revocation.")
        return session

    def terminate_sessions_for_device(self, device_id: str) -> int:
        """Immediately terminate all active sessions involving a device."""
        terminated = 0
        for session in self._sessions.values():
            if session.active and device_id in {session.initiator_device_id, session.peer_device_id}:
                session.active = False
                terminated += 1
        return terminated

    def list_active_sessions(self) -> list[Dict[str, Any]]:
        now = time.time()
        return [
            {
                "session_id": s.session_id,
                "initiator_device_id": s.initiator_device_id,
                "peer_device_id": s.peer_device_id,
                "expires_in_sec": max(0, int(s.expires_at - now)),
            }
            for s in self._sessions.values()
            if s.active and s.expires_at > now
        ]

    def issue_auth_token(self, device_id: str, ttl_seconds: int = 900) -> str:
        """Issue an expiring HMAC-signed device session token."""
        if self._is_revoked(device_id, None) or not self._trust.verify_device_standing(device_id):
            raise CommunicationSecurityError("Cannot issue token for untrusted or revoked device.")
        payload = {
            "jti": secrets.token_hex(12),
            "sub": device_id,
            "exp": int(time.time()) + ttl_seconds,
        }
        raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
        sig = hmac.new(self._token_secret, raw.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{raw}.{sig}"

    def verify_auth_token(self, token: str) -> Dict[str, Any]:
        """Verify token signature, expiry, revocation cache, and device standing."""
        try:
            raw, sig = token.split(".", 1)
        except ValueError as exc:
            raise CommunicationSecurityError("Malformed token.") from exc
        expected = hmac.new(self._token_secret, raw.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            raise CommunicationSecurityError("Invalid token signature.")
        payload = json.loads(base64.urlsafe_b64decode(raw.encode("ascii")).decode("utf-8"))
        if payload["jti"] in self._revoked_token_ids:
            raise CommunicationSecurityError("Token has been revoked.")
        if time.time() > float(payload["exp"]):
            raise CommunicationSecurityError("Token expired.")
        if self._is_revoked(payload["sub"], None):
            raise CommunicationSecurityError("Device credentials have been revoked.")
        return payload

    def invalidate_device_tokens(self, tokens: Set[str]) -> None:
        for tok in tokens:
            try:
                raw, _ = tok.split(".", 1)
                payload = json.loads(base64.urlsafe_b64decode(raw.encode("ascii")).decode("utf-8"))
                self._revoked_token_ids.add(payload["jti"])
            except Exception:
                continue

    @staticmethod
    def generate_self_signed_tls_cert(cert_path: Path, key_path: Path, common_name: str = "noir22.local") -> None:
        """Generate a local TLS certificate for HTTPS/WSS transport on LAN."""
        cert_path.parent.mkdir(parents=True, exist_ok=True)
        key = Ed25519PrivateKey.generate()
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=365))
            .sign(key, algorithm=None)
        )
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
