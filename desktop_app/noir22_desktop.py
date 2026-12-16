"""NOIR22 Integrated Windows Desktop Application (Single-Process Software Shell)."""

from __future__ import annotations

import argparse
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Optional

import uvicorn

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from noir22_server.app import create_app


def _find_available_port(preferred: int = 8422) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if s.connect_ex(("127.0.0.1", preferred)) != 0:
            return preferred
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _find_webview_shell() -> Optional[Path]:
    candidates = [
        Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
        Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
    ]
    for c in candidates:
        if c.exists():
            return c
    return None


def _wait_for_health(url: str, timeout_sec: float = 12.0) -> bool:
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.2)
    return False


def _launch_native_tk_fallback(eco, on_close) -> None:
    """Pure Python Tkinter dark desktop interface fallback."""
    import tkinter as tk
    from tkinter import ttk

    root = tk.Tk()
    root.title("NOIR22 — Integrated Device Command Center")
    root.geometry("920x580")
    root.configure(bg="#06080c")
    ico = ROOT_DIR / "noir22_ui" / "noir22.ico"
    if ico.exists():
        try:
            root.iconbitmap(default=str(ico))
        except Exception:
            pass

    owner = eco.owner_mgr.get_owner()
    header = tk.Label(
        root,
        text=f"NOIR22 INTEGRATED DESKTOP  |  Owner: {owner.display_name} ({owner.owner_id})",
        bg="#080b11",
        fg="#00e5ff",
        font=("Segoe UI", 11, "bold"),
        pady=12,
    )
    header.pack(fill="x")

    cols = ("Device", "Type", "OS", "Trust", "Connection", "Sync")
    tree = ttk.Treeview(root, columns=cols, show="headings", height=14)
    for col in cols:
        tree.heading(col, text=col)
        tree.column(col, width=145)
    tree.pack(fill="both", expand=True, padx=16, pady=12)

    def refresh_rows():
        for row in tree.get_children():
            tree.delete(row)
        for d in eco.registry.list_devices():
            tree.insert(
                "",
                "end",
                values=(d.name, d.device_type, f"{d.os_name} {d.os_version}", f"L{d.trust_level}", d.connection_status, d.sync_status),
            )

    refresh_rows()

    btn_bar = tk.Frame(root, bg="#06080c")
    btn_bar.pack(fill="x", padx=16, pady=10)
    tk.Button(btn_bar, text="Refresh Devices", command=refresh_rows, bg="#00b8d4", fg="#041018").pack(side="left", padx=6)
    tk.Button(btn_bar, text="Exit NOIR22", command=root.destroy, bg="#3b1622", fg="#ff8fa3").pack(side="right", padx=6)

    root.protocol("WM_DELETE_WINDOW", root.destroy)
    root.mainloop()
    on_close()


def run_desktop_app(force_tk: bool = False) -> None:
    port = _find_available_port(8422)
    app = create_app(data_dir=ROOT_DIR / "data" / "ecosystem")
    shutdown_event = threading.Event()

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)

    def request_shutdown() -> None:
        server.should_exit = True
        shutdown_event.set()

    app.state.on_shutdown_request = request_shutdown

    server_thread = threading.Thread(target=server.run, daemon=True, name="noir22-kernel")
    server_thread.start()

    if not _wait_for_health(f"http://127.0.0.1:{port}/api/health"):
        raise RuntimeError("NOIR22 core engine failed to start.")

    shell_bin = None if force_tk else _find_webview_shell()
    if shell_bin is not None:
        profile_dir = ROOT_DIR / "data" / "desktop_shell_profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        cmd = [
            str(shell_bin),
            f"--app=http://127.0.0.1:{port}",
            f"--user-data-dir={profile_dir}",
            "--window-size=1360,860",
            "--no-first-run",
            "--disable-extensions",
        ]
        proc = subprocess.Popen(cmd)
        try:
            while proc.poll() is None and not shutdown_event.is_set():
                time.sleep(0.3)
        finally:
            if proc.poll() is None:
                proc.terminate()
            request_shutdown()
    else:
        _launch_native_tk_fallback(app.state.ecosystem, request_shutdown)

    server_thread.join(timeout=3.0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Launch NOIR22 as an integrated desktop application.")
    parser.add_argument("--native-tk", action="store_true", help="Launch pure Tkinter native fallback window.")
    args = parser.parse_args()
    run_desktop_app(force_tk=args.native_tk)
