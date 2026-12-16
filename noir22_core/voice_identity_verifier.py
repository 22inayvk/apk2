"""Local voice identity template enrollment and anti-replay verification."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import numpy as np

from .liveness_detection import LivenessDetection, LivenessReport
from .security_audit_logger import SecurityAuditLogger
from .storage import EncryptedVault


@dataclass
class BiometricMatchResult:
    verified: bool
    similarity_score: float
    liveness: LivenessReport
    reason: str


class VoiceIdentityVerifier:
    """Verifies owner voice locally using spectral templates and fresh challenges."""

    def __init__(
        self,
        vault_path: Path,
        audit_logger: SecurityAuditLogger,
        liveness: Optional[LivenessDetection] = None,
        similarity_threshold: float = 0.88,
        master_key: Optional[bytes] = None,
    ) -> None:
        self._vault = EncryptedVault(vault_path, master_key=master_key)
        self._audit = audit_logger
        self._liveness = liveness or LivenessDetection()
        self.similarity_threshold = similarity_threshold
        self._state = self._vault.load(default={"templates": {}})

    @staticmethod
    def extract_voice_embedding(audio_samples: Sequence[float]) -> List[float]:
        """Extract a normalized local spectral/temporal voice feature vector."""
        arr = np.asarray(audio_samples, dtype=np.float64)
        if arr.size < 32:
            raise ValueError("Audio sample sequence too short for voiceprint extraction.")
        arr = arr - np.mean(arr)
        norm = np.linalg.norm(arr)
        if norm > 0:
            arr = arr / norm
        spectrum = np.abs(np.fft.rfft(arr))
        bands = np.array_split(spectrum, 16)
        features = np.array([float(np.mean(b)) for b in bands], dtype=np.float64)
        feat_norm = float(np.linalg.norm(features))
        if feat_norm > 0:
            features = features / feat_norm
        return [round(float(x), 6) for x in features]

    def has_template(self, owner_id: str = "owner") -> bool:
        return owner_id in self._state.get("templates", {})

    def enroll_template(self, audio_samples: Sequence[float], owner_id: str = "owner") -> None:
        """Store owner voice identity template strictly locally in encrypted vault."""
        emb = self.extract_voice_embedding(audio_samples)
        self._state.setdefault("templates", {})[owner_id] = emb
        self._vault.save(self._state)
        self._audit.record(
            category="biometric",
            action="voice_template_enrolled_locally",
            actor_id=owner_id,
            target_id=owner_id,
            outcome="success",
            details={"dimensions": len(emb), "cloud_upload": False},
        )

    def verify(
        self,
        audio_samples: Sequence[float],
        challenge_nonce: str,
        owner_id: str = "owner",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> BiometricMatchResult:
        """Verify voice against local template with anti-replay liveness check."""
        liveness_report = self._liveness.check_voice_liveness(
            audio_samples=audio_samples,
            challenge_nonce=challenge_nonce,
            metadata=metadata,
        )
        if not liveness_report.is_live:
            self._audit.record(
                category="biometric",
                action="voice_spoof_rejected",
                actor_id=owner_id,
                outcome="denied",
                details={"reasons": liveness_report.reasons},
            )
            return BiometricMatchResult(
                verified=False,
                similarity_score=0.0,
                liveness=liveness_report,
                reason="; ".join(liveness_report.reasons),
            )

        stored = self._state.get("templates", {}).get(owner_id)
        if not stored:
            return BiometricMatchResult(
                verified=False,
                similarity_score=0.0,
                liveness=liveness_report,
                reason="No local voice template enrolled.",
            )

        probe = np.asarray(self.extract_voice_embedding(audio_samples), dtype=np.float64)
        ref = np.asarray(stored, dtype=np.float64)
        denom = float(np.linalg.norm(probe) * np.linalg.norm(ref))
        score = float(np.dot(probe, ref) / denom) if denom > 0 else 0.0
        matched = score >= self.similarity_threshold

        self._audit.record(
            category="biometric",
            action="voice_verification",
            actor_id=owner_id,
            outcome="success" if matched else "denied",
            details={"similarity_score": round(score, 4), "threshold": self.similarity_threshold},
        )
        return BiometricMatchResult(
            verified=matched,
            similarity_score=round(score, 4),
            liveness=liveness_report,
            reason="Voice identity verified." if matched else "Voiceprint mismatch.",
        )
