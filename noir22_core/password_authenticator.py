"""Password and PIN authentication with scrypt hashing and brute-force protection."""

from __future__ import annotations

import base64
import hmac
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Tuple

from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .security_audit_logger import SecurityAuditLogger
from .storage import EncryptedVault


@dataclass
class PasswordResult:
    authenticated: bool
    locked_out: bool
    attempts_remaining: int
    retry_after_seconds: int
    reason: str


class PasswordAuthenticator:
    """Authenticates owner password/PIN locally without storing or sending plaintext."""

    def __init__(
        self,
        vault_path: Path,
        audit_logger: SecurityAuditLogger,
        max_failures: int = 5,
        base_lockout_seconds: int = 60,
        master_key: Optional[bytes] = None,
    ) -> None:
        self._vault = EncryptedVault(vault_path, master_key=master_key)
        self._audit = audit_logger
        self.max_failures = max_failures
        self.base_lockout_seconds = base_lockout_seconds
        self._state = self._vault.load(default={"credentials": {}, "attempts": {}})
        # Monotonic/wall-clock helper injectable for testing rate-limits cleanly
        self._clock = time.time

    @staticmethod
    def _derive(password: str, salt: bytes) -> bytes:
        kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
        return kdf.derive(password.encode("utf-8"))

    def has_password(self, principal_id: str = "owner") -> bool:
        return principal_id in self._state.get("credentials", {})

    def set_password(self, password: str, principal_id: str = "owner") -> None:
        """Hash and store an owner password/PIN using scrypt + random 128-bit salt."""
        if len(password) < 6:
            raise ValueError("Owner password/PIN must be at least 6 characters.")
        salt = os.urandom(16)
        digest = self._derive(password, salt)
        self._state.setdefault("credentials", {})[principal_id] = {
            "alg": "scrypt-n16384-r8-p1",
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "hash_b64": base64.b64encode(digest).decode("ascii"),
        }
        self._state.setdefault("attempts", {}).pop(principal_id, None)
        self._vault.save(self._state)
        self._audit.record(
            category="auth",
            action="owner_password_configured",
            actor_id=principal_id,
            target_id=principal_id,
            outcome="success",
        )

    def verify(self, password: str, principal_id: str = "owner", context: str = "login") -> PasswordResult:
        """Verify password/PIN with rate limiting and brute-force lockout."""
        now = float(self._clock())
        attempts = self._state.setdefault("attempts", {}).setdefault(
            principal_id, {"failures": 0, "locked_until": 0.0, "last_attempt": 0.0}
        )

        locked_until = float(attempts.get("locked_until", 0.0))
        if now < locked_until:
            retry_after = max(1, int(locked_until - now))
            self._audit.record(
                category="auth",
                action="password_blocked_lockout",
                actor_id=principal_id,
                outcome="blocked",
                details={"context": context, "retry_after_seconds": retry_after},
            )
            return PasswordResult(
                authenticated=False,
                locked_out=True,
                attempts_remaining=0,
                retry_after_seconds=retry_after,
                reason="Account temporarily locked due to repeated failed password attempts.",
            )

        cred = self._state.get("credentials", {}).get(principal_id)
        if not cred:
            return PasswordResult(
                authenticated=False,
                locked_out=False,
                attempts_remaining=0,
                retry_after_seconds=0,
                reason="Password credential is not configured.",
            )

        salt = base64.b64decode(cred["salt_b64"])
        expected = base64.b64decode(cred["hash_b64"])
        candidate = self._derive(password, salt)

        if hmac.compare_digest(candidate, expected):
            attempts["failures"] = 0
            attempts["locked_until"] = 0.0
            attempts["last_attempt"] = now
            self._vault.save(self._state)
            self._audit.record(
                category="auth",
                action="password_verified",
                actor_id=principal_id,
                outcome="success",
                details={"context": context},
            )
            return PasswordResult(
                authenticated=True,
                locked_out=False,
                attempts_remaining=self.max_failures,
                retry_after_seconds=0,
                reason="Password verified.",
            )

        failures = int(attempts.get("failures", 0)) + 1
        attempts["failures"] = failures
        attempts["last_attempt"] = now
        remaining = max(0, self.max_failures - failures)
        locked_out = failures >= self.max_failures
        retry_after = 0
        if locked_out:
            exponent = min(6, failures - self.max_failures)
            retry_after = self.base_lockout_seconds * (2**exponent)
            attempts["locked_until"] = now + retry_after

        self._vault.save(self._state)
        self._audit.record(
            category="auth",
            action="password_failed",
            actor_id=principal_id,
            outcome="denied",
            details={
                "context": context,
                "failures": failures,
                "locked_out": locked_out,
                "retry_after_seconds": retry_after,
            },
        )
        return PasswordResult(
            authenticated=False,
            locked_out=locked_out,
            attempts_remaining=remaining,
            retry_after_seconds=retry_after,
            reason=(
                "Too many failed password attempts; authentication locked."
                if locked_out
                else f"Invalid password. {remaining} attempt(s) remaining before lockout."
            ),
        )

    def reset_lockout(self, principal_id: str = "owner", actor_id: str = "recovery") -> None:
        """Clear lockout counters after legitimate owner recovery."""
        self._state.setdefault("attempts", {})[principal_id] = {
            "failures": 0,
            "locked_until": 0.0,
            "last_attempt": float(self._clock()),
        }
        self._vault.save(self._state)
        self._audit.record(
            category="auth",
            action="password_lockout_reset",
            actor_id=actor_id,
            target_id=principal_id,
            outcome="success",
        )
