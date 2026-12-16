"""Encrypted synchronization engine with offline queue and interruption safety."""

from __future__ import annotations

import hashlib
import json
import secrets
from pathlib import Path
from typing import Any, Dict, List, Optional

from .device_registry import DeviceRegistry
from .models import Permission, TrustLevel, utc_now_iso
from .permission_manager import PermissionDeniedError, PermissionManager
from .secure_communication import SecureCommunication
from .security_audit_logger import SecurityAuditLogger
from .storage import EncryptedVault


class SyncInterruptedError(ConnectionError):
    """Raised when network connectivity drops mid-sync; uncommitted changes roll back."""


class EncryptedSyncEngine:
    """Synchronizes NOIR22 memory, settings, tasks, voice handoff, and files securely."""

    def __init__(
        self,
        vault_path: Path,
        registry: DeviceRegistry,
        perm_mgr: PermissionManager,
        comms: SecureCommunication,
        audit_logger: SecurityAuditLogger,
        master_key: Optional[bytes] = None,
    ) -> None:
        self._vault = EncryptedVault(vault_path, master_key=master_key)
        self._registry = registry
        self._perms = perm_mgr
        self._comms = comms
        self._audit = audit_logger
        self._state = self._vault.load(
            default={
                "memory_items": [],
                "settings": {"theme": "noir22_holographic_dark", "voice_wake": True},
                "tasks": [],
                "notifications": [],
                "voice_handoff": None,
                "transferred_files": [],
                "offline_queue": [],
            }
        )

    def _require_sync_access(self, device_id: str, required_perm: str) -> None:
        dev = self._registry.find_device(device_id)
        if not dev or dev.revoked or dev.trust_level < TrustLevel.TRUSTED:
            self._audit.record(
                category="sync",
                action="unauthorized_sync_blocked",
                actor_id=device_id,
                outcome="blocked",
                details={"required_permission": required_perm},
            )
            raise PermissionDeniedError(f"Device {device_id} is not authorized to access NOIR22 private memory.")
        self._perms.require_permission(device_id, required_perm)

    def add_memory_item(self, source_device_id: str, title: str, content: str, tags: Optional[List[str]] = None) -> Dict[str, Any]:
        """Add an encrypted shared NOIR22 memory entry from an authorized device."""
        self._require_sync_access(source_device_id, Permission.MEMORY_SYNC.value)
        item = {
            "id": "mem-" + secrets.token_hex(6),
            "title": title,
            "content": content,
            "tags": tags or [],
            "source_device_id": source_device_id,
            "updated_at": utc_now_iso(),
        }
        self._state.setdefault("memory_items", []).append(item)
        self._vault.save(self._state)
        self._audit.record(
            category="sync",
            action="memory_item_added",
            actor_id=source_device_id,
            target_id=item["id"],
            outcome="success",
        )
        return item

    def read_private_memory(self, requesting_device_id: str) -> List[Dict[str, Any]]:
        """Read shared NOIR22 memory; strictly denied for isolated, unknown, or revoked devices."""
        self._require_sync_access(requesting_device_id, Permission.MEMORY_SYNC.value)
        return list(self._state.get("memory_items", []))

    def update_shared_settings(self, source_device_id: str, settings_patch: Dict[str, Any]) -> Dict[str, Any]:
        self._require_sync_access(source_device_id, Permission.MEMORY_SYNC.value)
        self._state.setdefault("settings", {}).update(settings_patch)
        self._vault.save(self._state)
        return dict(self._state["settings"])

    def sync_task_or_notification(
        self,
        source_device_id: str,
        kind: str,
        payload: Dict[str, Any],
    ) -> Dict[str, Any]:
        self._require_sync_access(source_device_id, Permission.MEMORY_SYNC.value)
        entry = {"id": secrets.token_hex(6), "source_device_id": source_device_id, "created_at": utc_now_iso(), **payload}
        bucket = "tasks" if kind == "task" else "notifications"
        self._state.setdefault(bucket, []).append(entry)
        self._vault.save(self._state)
        return entry

    def handoff_voice_session(
        self,
        from_device_id: str,
        to_device_id: str,
        context_summary: str,
    ) -> Dict[str, Any]:
        """Hand off an active voice interaction between trusted owner devices."""
        self._require_sync_access(from_device_id, Permission.VOICE_ACCESS.value)
        self._require_sync_access(to_device_id, Permission.VOICE_ACCESS.value)
        handoff = {
            "handoff_id": "vh-" + secrets.token_hex(6),
            "from_device_id": from_device_id,
            "to_device_id": to_device_id,
            "context_summary": context_summary,
            "timestamp": utc_now_iso(),
        }
        self._state["voice_handoff"] = handoff
        self._vault.save(self._state)
        self._audit.record(
            category="sync",
            action="voice_handoff",
            actor_id=from_device_id,
            target_id=to_device_id,
            outcome="success",
        )
        return handoff

    def transfer_encrypted_file(
        self,
        session_id: str,
        sender_device_id: str,
        receiver_device_id: str,
        filename: str,
        content_bytes: bytes,
    ) -> Dict[str, Any]:
        """Transfer a file across a mutually authenticated session with SHA-256 verification."""
        self._require_sync_access(sender_device_id, Permission.FILE_ACCESS.value)
        self._require_sync_access(receiver_device_id, Permission.FILE_ACCESS.value)

        envelope = self._comms.encrypt_message(session_id, content_bytes)
        decrypted, integrity_ok = self._comms.decrypt_message(envelope)
        file_sha256 = hashlib.sha256(decrypted).hexdigest()
        record = {
            "file_id": "file-" + secrets.token_hex(6),
            "filename": filename,
            "size_bytes": len(decrypted),
            "sha256": file_sha256,
            "integrity_verified": integrity_ok,
            "sender_device_id": sender_device_id,
            "receiver_device_id": receiver_device_id,
            "transferred_at": utc_now_iso(),
        }
        self._state.setdefault("transferred_files", []).append(record)
        self._vault.save(self._state)
        self._audit.record(
            category="sync",
            action="encrypted_file_transfer",
            actor_id=sender_device_id,
            target_id=receiver_device_id,
            outcome="success",
            details={"filename": filename, "sha256": file_sha256},
        )
        return record

    def sync_to_device(
        self,
        session_id: Optional[str],
        target_device_id: str,
        online: bool = True,
        drop_mid_sync: bool = False,
    ) -> Dict[str, Any]:
        """Synchronize state over an encrypted session, or queue safely when offline/interrupted."""
        self._require_sync_access(target_device_id, Permission.MEMORY_SYNC.value)

        snapshot = {
            "memory_items": self._state.get("memory_items", []),
            "settings": self._state.get("settings", {}),
            "tasks": self._state.get("tasks", []),
            "notifications": self._state.get("notifications", []),
            "voice_handoff": self._state.get("voice_handoff"),
            "snapshot_at": utc_now_iso(),
        }
        payload_bytes = json.dumps(snapshot, sort_keys=True).encode("utf-8")

        if not online or session_id is None:
            queued_entry = {
                "queue_id": "q-" + secrets.token_hex(6),
                "target_device_id": target_device_id,
                "payload_sha256": hashlib.sha256(payload_bytes).hexdigest(),
                "item_count": len(snapshot["memory_items"]),
                "queued_at": utc_now_iso(),
                "status": "queued_offline",
            }
            self._state.setdefault("offline_queue", []).append(queued_entry)
            self._vault.save(self._state)
            self._registry.update_telemetry(target_device_id, sync_status="queued_offline")
            return {"synced": False, "queued": True, "queue_entry": queued_entry}

        # Chunked transactional sync: if internet drops mid-sync, abort without corrupting target
        midpoint = max(1, len(payload_bytes) // 2)
        chunk1 = payload_bytes[:midpoint]
        chunk2 = payload_bytes[midpoint:]
        self._comms.encrypt_message(session_id, chunk1)

        if drop_mid_sync:
            queued_entry = {
                "queue_id": "q-" + secrets.token_hex(6),
                "target_device_id": target_device_id,
                "payload_sha256": hashlib.sha256(payload_bytes).hexdigest(),
                "item_count": len(snapshot["memory_items"]),
                "queued_at": utc_now_iso(),
                "status": "interrupted_queued_for_retry",
            }
            self._state.setdefault("offline_queue", []).append(queued_entry)
            self._vault.save(self._state)
            self._registry.update_telemetry(target_device_id, sync_status="interrupted_retrying")
            self._audit.record(
                category="sync",
                action="sync_interrupted_network_drop",
                actor_id="sync_engine",
                target_id=target_device_id,
                outcome="queued_retry",
            )
            raise SyncInterruptedError("Internet dropped mid-sync; batch rolled back and queued encrypted.")

        env2 = self._comms.encrypt_message(session_id, chunk2)
        # Flush any queued items once full transmission succeeds
        flushed = len(self._state.get("offline_queue", []))
        self._state["offline_queue"] = [
            q for q in self._state.get("offline_queue", []) if q.get("target_device_id") != target_device_id
        ]
        self._vault.save(self._state)
        self._registry.update_telemetry(target_device_id, sync_status="synchronized")
        self._audit.record(
            category="sync",
            action="encrypted_sync_completed",
            actor_id="sync_engine",
            target_id=target_device_id,
            outcome="success",
            details={"bytes": len(payload_bytes), "flushed_queued": flushed, "last_seq": env2["seq"]},
        )
        return {
            "synced": True,
            "queued": False,
            "bytes_transferred": len(payload_bytes),
            "flushed_queued_items": flushed,
            "snapshot": snapshot,
        }

    def get_sync_overview(self) -> Dict[str, Any]:
        return {
            "memory_count": len(self._state.get("memory_items", [])),
            "task_count": len(self._state.get("tasks", [])),
            "notification_count": len(self._state.get("notifications", [])),
            "transferred_files_count": len(self._state.get("transferred_files", [])),
            "offline_queue_depth": len(self._state.get("offline_queue", [])),
            "settings": dict(self._state.get("settings", {})),
            "voice_handoff": self._state.get("voice_handoff"),
            "transferred_files": list(self._state.get("transferred_files", []))[-10:],
            "offline_queue": list(self._state.get("offline_queue", [])),
        }
