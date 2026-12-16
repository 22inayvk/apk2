"""Local face identity template verification with photo/video liveness detection."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import numpy as np

from .liveness_detection import LivenessDetection
from .security_audit_logger import SecurityAuditLogger
from .storage import EncryptedVault
from .voice_identity_verifier import BiometricMatchResult


class FaceIdentityVerifier:
    """Verifies owner face locally without transmitting raw biometric templates."""

    def __init__(
        self,
        vault_path: Path,
        audit_logger: SecurityAuditLogger,
        liveness: Optional[LivenessDetection] = None,
        similarity_threshold: float = 0.90,
        master_key: Optional[bytes] = None,
    ) -> None:
        self._vault = EncryptedVault(vault_path, master_key=master_key)
        self._audit = audit_logger
        self._liveness = liveness or LivenessDetection()
        self.similarity_threshold = similarity_threshold
        self._state = self._vault.load(default={"templates": {}})

    @staticmethod
    def extract_face_embedding(frames: Sequence[Sequence[float]]) -> List[float]:
        """Compute normalized mean face descriptor across captured frames."""
        arr = np.asarray(frames, dtype=np.float64)
        if arr.ndim != 2 or arr.shape[0] < 1 or arr.shape[1] < 8:
            raise ValueError("Face frames must be a 2D sequence with at least 8 feature dimensions.")
        mean_vec = np.mean(arr, axis=0)
        norm = float(np.linalg.norm(mean_vec))
        if norm > 0:
            mean_vec = mean_vec / norm
        return [round(float(x), 6) for x in mean_vec]

    def has_template(self, owner_id: str = "owner") -> bool:
        return owner_id in self._state.get("templates", {})

    def enroll_template(self, frames: Sequence[Sequence[float]], owner_id: str = "owner") -> None:
        """Enroll local face embedding inside encrypted local storage."""
        emb = self.extract_face_embedding(frames)
        self._state.setdefault("templates", {})[owner_id] = emb
        self._vault.save(self._state)
        self._audit.record(
            category="biometric",
            action="face_template_enrolled_locally",
            actor_id=owner_id,
            target_id=owner_id,
            outcome="success",
            details={"dimensions": len(emb), "cloud_upload": False},
        )

    def verify(
        self,
        frames: Sequence[Sequence[float]],
        owner_id: str = "owner",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> BiometricMatchResult:
        """Verify live face frames against local template; rejects photo/video spoofs."""
        liveness_report = self._liveness.check_face_liveness(frames=frames, metadata=metadata)
        if not liveness_report.is_live:
            self._audit.record(
                category="biometric",
                action="face_spoof_rejected",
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
                reason="No local face template enrolled.",
            )

        probe = np.asarray(self.extract_face_embedding(frames), dtype=np.float64)
        ref = np.asarray(stored, dtype=np.float64)
        if probe.shape != ref.shape:
            return BiometricMatchResult(
                verified=False,
                similarity_score=0.0,
                liveness=liveness_report,
                reason="Face feature dimensionality mismatch.",
            )
        denom = float(np.linalg.norm(probe) * np.linalg.norm(ref))
        score = float(np.dot(probe, ref) / denom) if denom > 0 else 0.0
        matched = score >= self.similarity_threshold

        self._audit.record(
            category="biometric",
            action="face_verification",
            actor_id=owner_id,
            outcome="success" if matched else "denied",
            details={"similarity_score": round(score, 4), "threshold": self.similarity_threshold},
        )
        return BiometricMatchResult(
            verified=matched,
            similarity_score=round(score, 4),
            liveness=liveness_report,
            reason="Face identity verified." if matched else "Face descriptor mismatch.",
        )
