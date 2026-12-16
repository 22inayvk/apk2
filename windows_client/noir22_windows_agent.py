"""NOIR22 Windows Host Agent with DPAPI key protection, telemetry, and LAN discovery."""

from __future__ import annotations

import ctypes
import json
import platform
import shutil
import socket
import sys
from pathlib import Path
from typing import Any, Dict

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from noir22_core.device_discovery import DeviceDiscovery
from noir22_core.models import DeviceCategory
from noir22_core.secure_communication import SecureCommunication
from noir22_core.storage import EncryptedVault, OSKeyProtector


class MemoryStatusEx(ctypes.Structure):
    """Win32 MEMORYSTATUSEX for querying real physical RAM usage."""

    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def collect_windows_telemetry(base_path: Path = ROOT_DIR) -> Dict[str, Any]:
    """Collect real Windows OS, storage, and memory telemetry without elevated privileges."""
    disk_total, _, disk_free = shutil.disk_usage(base_path)
    ram_pct = 0.0
    if platform.system() == "Windows":
        mem = MemoryStatusEx()
        mem.dwLength = ctypes.sizeof(MemoryStatusEx)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem)):
            ram_pct = float(mem.dwMemoryLoad)

    return {
        "hostname": socket.gethostname(),
        "device_type": DeviceCategory.WINDOWS_LAPTOP.value,
        "os_name": platform.system(),
        "os_version": f"{platform.release()} (Build {platform.version()})",
        "architecture": platform.machine(),
        "storage_free_gb": round(disk_free / (1024**3), 2),
        "storage_total_gb": round(disk_total / (1024**3), 2),
        "ram_usage_pct": ram_pct,
        "dpapi_available": platform.system() == "Windows",
    }


class WindowsNoir22Agent:
    """Windows device daemon supporting isolated enrollment and DPAPI key storage."""

    def __init__(self, state_dir: Path) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.protector = OSKeyProtector(self.state_dir / "windows_agent.key", use_os_dpapi=True)
        self.master_key = self.protector.get_or_create_master_key()
        self.vault = EncryptedVault(self.state_dir / "windows_agent.vault", master_key=self.master_key)
        self.state = self.vault.load(default={"enrolled": False, "trust_level": 0, "keys": None})
        if not self.state.get("keys"):
            kp = SecureCommunication.generate_device_keypair()
            self.state["keys"] = {
                "sign_private_b64": kp.sign_private_b64,
                "sign_public_b64": kp.sign_public_b64,
                "dh_private_b64": kp.dh_private_b64,
                "dh_public_b64": kp.dh_public_b64,
            }
            self.vault.save(self.state)
        self.discovery = DeviceDiscovery(local_device_id=socket.gethostname())

    def status(self) -> Dict[str, Any]:
        return {
            "telemetry": collect_windows_telemetry(self.state_dir),
            "enrolled": bool(self.state.get("enrolled")),
            "trust_level": int(self.state.get("trust_level", 0)),
            "public_sign_key_b64": self.state["keys"]["sign_public_b64"],
            "public_dh_key_b64": self.state["keys"]["dh_public_b64"],
            "dpapi_key_file": str(self.protector.key_file),
        }


if __name__ == "__main__":
    agent = WindowsNoir22Agent(ROOT_DIR / "data" / "windows_agent")
    print(json.dumps(agent.status(), indent=2))
