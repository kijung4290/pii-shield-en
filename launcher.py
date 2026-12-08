"""
PII Shield EN · Windows desktop entry point (PyInstaller EXE)
- If the local server (127.0.0.1:8791) is already running, just open a new app window and exit
- Opens in an Edge/Chrome app window (--app=) so it feels like a native Windows program
- Starts the GitHub Releases auto-update check on launch
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser

import uvicorn

from server import app
from updates import UPDATER

HOST = "127.0.0.1"
PORT = int(os.environ.get("PII_SHIELD_PORT", "8791"))
URL = f"http://{HOST}:{PORT}"


def _is_server_alive() -> bool:
    try:
        with urllib.request.urlopen(f"{URL}/api/status", timeout=1.0) as resp:
            return resp.status == 200
    except Exception:
        return False


def _open_app_window(url: str) -> None:
    """Open a clean standalone Edge/Chrome app window (--app=), or fall back to the default browser."""
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        shutil.which("msedge") or "",
        shutil.which("chrome") or "",
    ]
    for exe in candidates:
        if exe and os.path.isfile(exe):
            try:
                subprocess.Popen([exe, f"--app={url}"], close_fds=True)
                return
            except Exception:
                continue
    webbrowser.open(url)


def _acquire_windows_mutex() -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes
        ctypes.windll.kernel32.CreateMutexW(None, False, "PIIShieldENDesktopAppMutex")
    except Exception:
        pass


def main() -> None:
    no_open = os.environ.get("PII_SHIELD_NO_OPEN", "") == "1"
    if _is_server_alive():
        if not no_open:
            _open_app_window(URL)
        return

    _acquire_windows_mutex()
    UPDATER.start_background_polling(interval_sec=600)

    if not no_open:
        def open_when_ready() -> None:
            for _ in range(40):
                if _is_server_alive():
                    _open_app_window(URL)
                    return
                time.sleep(0.15)
            _open_app_window(URL)

        threading.Thread(target=open_when_ready, daemon=True).start()

    # No WebSockets: avoids missing websockets/httptools modules inside the PyInstaller bundle
    uvicorn.run(
        app,
        host=HOST,
        port=PORT,
        loop="asyncio",
        http="h11",
        ws="none",
        log_config=None,
        access_log=False,
    )


if __name__ == "__main__":
    main()
