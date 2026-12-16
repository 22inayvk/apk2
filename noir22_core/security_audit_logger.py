"""Tamper-evident hash-chained security audit logger for NOIR22."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from .models import AuditEvent, utc_now_iso
from .storage import EncryptedVault


class SecurityAuditLogger:
    """Records and verifies every sensitive NOIR22 operation in a hash chain."""

    GENESIS_HASH = "0" * 64

    def __init__(self, vault_path: Path, master_key: Optional[bytes] = None) -> None:
        self._vault = EncryptedVault(vault_path, master_key=master_key)
        state = self._vault.load(default={"events": []})
        self._events: List[Dict[str, Any]] = list(state.get("events", []))

    def _compute_entry_hash(
        self,
        seq: int,
        timestamp: str,
        category: str,
        action: str,
        actor_id: str,
        target_id: Optional[str],
        outcome: str,
        details: Dict[str, Any],
        prev_hash: str,
    ) -> str:
        payload = json.dumps(
            {
                "seq": seq,
                "timestamp": timestamp,
                "category": category,
                "action": action,
                "actor_id": actor_id,
                "target_id": target_id,
                "outcome": outcome,
                "details": details,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def record(
        self,
        category: str,
        action: str,
        actor_id: str,
        outcome: str,
        target_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> AuditEvent:
        """Append a signed/hash-chained security event."""
        seq = len(self._events) + 1
        timestamp = utc_now_iso()
        prev_hash = self._events[-1]["entry_hash"] if self._events else self.GENESIS_HASH
        clean_details = dict(details or {})
        entry_hash = self._compute_entry_hash(
            seq, timestamp, category, action, actor_id, target_id, outcome, clean_details, prev_hash
        )
        event = AuditEvent(
            seq=seq,
            timestamp=timestamp,
            category=category,
            action=action,
            actor_id=actor_id,
            target_id=target_id,
            outcome=outcome,
            details=clean_details,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self._events.append(event.to_dict())
        self._vault.save({"events": self._events})
        return event

    def list_events(self, limit: int = 100, category: Optional[str] = None) -> List[AuditEvent]:
        """Return recent audit events, newest first."""
        items = self._events
        if category:
            items = [e for e in items if e.get("category") == category]
        return [AuditEvent(**e) for e in reversed(items[-limit:])]

    def verify_chain(self) -> bool:
        """Verify that no audit entries were tampered with or reordered."""
        expected_prev = self.GENESIS_HASH
        for idx, raw in enumerate(self._events, start=1):
            if raw.get("seq") != idx or raw.get("prev_hash") != expected_prev:
                return False
            recomputed = self._compute_entry_hash(
                raw["seq"],
                raw["timestamp"],
                raw["category"],
                raw["action"],
                raw["actor_id"],
                raw.get("target_id"),
                raw["outcome"],
                raw.get("details", {}),
                raw["prev_hash"],
            )
            if recomputed != raw.get("entry_hash"):
                return False
            expected_prev = raw["entry_hash"]
        return True
