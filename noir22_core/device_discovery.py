"""Local-network and WAN device discovery without implicit Wi-Fi trust."""

from __future__ import annotations

import json
import socket
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .models import ConnectionState, utc_now_iso


@dataclass
class DiscoveredPeer:
    """Candidate peer discovered on LAN or WAN; never trusted automatically."""

    device_id: str
    device_name: str
    device_type: str
    endpoint_url: str
    transport: str  # "lan_direct" or "wan_relay"
    same_wifi_subnet: bool
    implicit_trust_granted: bool = False  # Always False: Wi-Fi presence never equals trust
    discovered_at: str = field(default_factory=utc_now_iso)
    metadata: Dict[str, Any] = field(default_factory=dict)


class DeviceDiscovery:
    """Discovers nearby LAN peers via UDP broadcast and resolves WAN relay peers."""

    DEFAULT_UDP_PORT = 22422

    def __init__(self, local_device_id: str, udp_port: int = DEFAULT_UDP_PORT) -> None:
        self.local_device_id = local_device_id
        self.udp_port = udp_port
        self._peers: Dict[str, DiscoveredPeer] = {}
        self._running = False
        self._thread: Optional[threading.Thread] = None

    def register_discovered_peer(
        self,
        device_id: str,
        device_name: str,
        device_type: str,
        endpoint_url: str,
        transport: str = "lan_direct",
        same_wifi_subnet: bool = True,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> DiscoveredPeer:
        """Record a discovered peer as an UNTRUSTED candidate pending cryptographic verification."""
        peer = DiscoveredPeer(
            device_id=device_id,
            device_name=device_name,
            device_type=device_type,
            endpoint_url=endpoint_url,
            transport=transport,
            same_wifi_subnet=same_wifi_subnet,
            implicit_trust_granted=False,
            metadata=dict(metadata or {}),
        )
        self._peers[device_id] = peer
        return peer

    def list_candidates(self) -> List[DiscoveredPeer]:
        return list(self._peers.values())

    def resolve_route(self, device_id: str, internet_available: bool = True) -> Dict[str, Any]:
        """Choose direct LAN transport when available, or secure WAN relay across networks."""
        peer = self._peers.get(device_id)
        if not peer:
            return {
                "device_id": device_id,
                "reachable": False,
                "connection_status": ConnectionState.OFFLINE,
                "route": "none",
            }
        if peer.transport == "lan_direct":
            return {
                "device_id": device_id,
                "reachable": True,
                "connection_status": ConnectionState.ONLINE_LAN,
                "route": "direct_lan_mtls",
                "endpoint_url": peer.endpoint_url,
            }
        if internet_available:
            return {
                "device_id": device_id,
                "reachable": True,
                "connection_status": ConnectionState.ONLINE_WAN,
                "route": "encrypted_wan_relay",
                "endpoint_url": peer.endpoint_url,
            }
        return {
            "device_id": device_id,
            "reachable": False,
            "connection_status": ConnectionState.OFFLINE,
            "route": "queued_offline",
        }

    def broadcast_lan_presence(
        self,
        device_name: str,
        device_type: str,
        endpoint_url: str,
    ) -> bool:
        """Send a single non-sensitive UDP LAN discovery beacon (no credentials/biometrics)."""
        payload = json.dumps(
            {
                "proto": "NOIR22-DISC-v1",
                "device_id": self.local_device_id,
                "device_name": device_name,
                "device_type": device_type,
                "endpoint_url": endpoint_url,
            }
        ).encode("utf-8")
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                sock.settimeout(0.5)
                sock.sendto(payload, ("255.255.255.255", self.udp_port))
            return True
        except OSError:
            return False

    def start_listener(self, bind_host: str = "0.0.0.0") -> None:
        """Start background UDP listener for local NOIR22 beacons."""
        if self._running:
            return
        self._running = True

        def _loop() -> None:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.settimeout(0.5)
                sock.bind((bind_host, self.udp_port))
            except OSError:
                self._running = False
                return
            try:
                while self._running:
                    try:
                        data, addr = sock.recvfrom(4096)
                        msg = json.loads(data.decode("utf-8"))
                        if msg.get("proto") == "NOIR22-DISC-v1" and msg.get("device_id") != self.local_device_id:
                            self.register_discovered_peer(
                                device_id=msg["device_id"],
                                device_name=msg.get("device_name", "Unknown Device"),
                                device_type=msg.get("device_type", "unknown"),
                                endpoint_url=msg.get("endpoint_url", f"https://{addr[0]}:8422"),
                                transport="lan_direct",
                                same_wifi_subnet=True,
                                metadata={"source_ip": addr[0]},
                            )
                    except socket.timeout:
                        continue
                    except Exception:
                        continue
            finally:
                sock.close()

        self._thread = threading.Thread(target=_loop, daemon=True, name="noir22-lan-discovery")
        self._thread.start()

    def stop_listener(self) -> None:
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
