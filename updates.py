"""
PII Shield EN · live auto-update from GitHub Releases
- Checks the latest release of kijung4290/pii-shield-en every 10 minutes or on demand
- Installed EXE (frozen): downloads PIIShieldEN-Setup-{version}-x64.exe, verifies SHA-256, updates silently and restarts
- Running from source: shows the latest version and a link to the release page
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

VERSION = "1.0.1"
REPOSITORY = os.environ.get("PII_SHIELD_EN_REPO", "kijung4290/pii-shield-en")
API_BASE = f"https://api.github.com/repos/{REPOSITORY}"
SITE_BASE = f"https://github.com/{REPOSITORY}"
MAX_INSTALLER_BYTES = 350 * 1024 * 1024
RELEASE_HOSTS = {
    "github.com",
    "api.github.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
}


class _GitHubOnlyRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urlsplit(newurl)
        if parsed.scheme != "https" or parsed.hostname not in RELEASE_HOSTS or parsed.username or parsed.password:
            raise ValueError("Blocked a redirect to a non-GitHub address for security.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = build_opener(_GitHubOnlyRedirect())


@dataclass(frozen=True)
class ReleaseInfo:
    version: str
    tag: str
    html_url: str
    asset_name: Optional[str]
    download_url: Optional[str]
    size: int
    digest: Optional[str]
    notes: str


def version_tuple(tag: str) -> tuple[int, int, int]:
    match = re.fullmatch(r"v?(\d{1,5})\.(\d{1,5})\.(\d{1,5})", (tag or "").strip())
    if match is None:
        raise ValueError(f"Unsupported version format: {tag}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _gh_request(url: str, accept: str) -> Request:
    headers = {
        "User-Agent": f"PIIShieldEN-Updater/{VERSION}",
        "Accept": accept,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("PII_SHIELD_GH_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return Request(url, headers=headers)


def parse_release_payload(payload: Dict[str, Any], current_version: str = VERSION) -> Optional[ReleaseInfo]:
    tag = str(payload.get("tag_name") or "").strip()
    if not tag or payload.get("draft") or payload.get("prerelease"):
        return None
    if version_tuple(tag) <= version_tuple(current_version):
        return None

    ver = tag.removeprefix("v")
    expected_name = f"PIIShieldEN-Setup-{ver}-x64.exe"
    expected_url = f"{SITE_BASE}/releases/download/{tag}/{expected_name}"
    html_url = str(payload.get("html_url") or f"{SITE_BASE}/releases/tag/{tag}")
    notes = str(payload.get("body") or "").strip()[:1200]

    for asset in payload.get("assets") or []:
        name = asset.get("name")
        dl = asset.get("browser_download_url")
        size = asset.get("size")
        digest = str(asset.get("digest") or "")
        if (
            name == expected_name
            and dl == expected_url
            and isinstance(size, int)
            and 0 < size <= MAX_INSTALLER_BYTES
        ):
            sha256 = digest[7:] if re.fullmatch(r"sha256:[a-f0-9]{64}", digest) else None
            return ReleaseInfo(
                version=ver,
                tag=tag,
                html_url=html_url,
                asset_name=expected_name,
                download_url=dl,
                size=size,
                digest=sha256,
                notes=notes,
            )

    return ReleaseInfo(
        version=ver,
        tag=tag,
        html_url=html_url,
        asset_name=None,
        download_url=None,
        size=0,
        digest=None,
        notes=notes,
    )


def fetch_latest_release(current_version: str = VERSION) -> Optional[ReleaseInfo]:
    try:
        with _OPENER.open(_gh_request(f"{API_BASE}/releases/latest", "application/vnd.github+json"), timeout=12) as resp:
            data = resp.read(1024 * 1024)
        return parse_release_payload(json.loads(data.decode("utf-8")), current_version)
    except HTTPError as exc:
        if exc.code == 404:
            return None
        raise RuntimeError(f"Could not read GitHub releases (HTTP {exc.code})") from exc
    except URLError as exc:
        raise RuntimeError(f"Network error: {exc.reason}") from exc


def download_installer(release: ReleaseInfo, on_progress=None) -> Path:
    if not release.download_url or not release.size:
        raise ValueError("This release does not include a Windows installer (.exe).")

    fd, tmp_name = tempfile.mkstemp(prefix=f"PIIShieldEN-{release.version}-", suffix=".exe")
    path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as dst, _OPENER.open(
            _gh_request(release.download_url, "application/octet-stream"), timeout=60
        ) as src:
            written = 0
            last_pct = -1
            while True:
                chunk = src.read(256 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > release.size:
                    raise ValueError("Downloaded size does not match the release metadata.")
                dst.write(chunk)
                pct = int(written * 100 / release.size)
                if on_progress and pct != last_pct:
                    on_progress(pct)
                    last_pct = pct

        if path.stat().st_size != release.size:
            raise ValueError("Installer size mismatch.")
        if release.digest:
            with path.open("rb") as f:
                actual = hashlib.file_digest(f, "sha256").hexdigest()
            if actual != release.digest:
                raise ValueError("Installer SHA-256 integrity check failed.")
        return path
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def launch_silent_update(installer_path: Path) -> None:
    args = [str(installer_path), "/SILENT", "/NORESTART", "/PIISHIELDUPDATE=1"]
    bundle = getattr(sys, "_MEIPASS", None)
    env = dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1")
    if bundle:
        folder = Path(sys.executable).resolve().parent
        if (folder / "unins000.exe").exists():
            args.append(f"/DIR={folder}")
        path_parts = env.get("PATH", "").split(os.pathsep)
        env["PATH"] = os.pathsep.join(
            p for p in path_parts if p and not Path(p).is_relative_to(bundle)
        )
        try:
            ctypes.windll.kernel32.SetDllDirectoryW(None)
        except Exception:
            pass
    try:
        subprocess.Popen(args, env=env, close_fds=True)
    finally:
        if bundle:
            try:
                ctypes.windll.kernel32.SetDllDirectoryW(ctypes.c_wchar_p(bundle))
            except Exception:
                pass


class UpdateManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.state: Dict[str, Any] = {
            "current_version": VERSION,
            "repository": REPOSITORY,
            "repo_url": SITE_BASE,
            "is_installed_exe": bool(getattr(sys, "frozen", False)),
            "checking": False,
            "downloading": False,
            "progress": 0,
            "update_available": False,
            "latest_version": None,
            "release_url": None,
            "notes": "",
            "last_checked": None,
            "error": None,
            "status_text": "Not checked yet",
        }
        self._latest_release: Optional[ReleaseInfo] = None
        self._bg_started = False

    def start_background_polling(self, interval_sec: int = 600) -> None:
        if self._bg_started:
            return
        self._bg_started = True

        def loop() -> None:
            time.sleep(3.0)
            while True:
                try:
                    self.check_now(silent=True)
                except Exception:
                    pass
                time.sleep(interval_sec)

        threading.Thread(target=loop, daemon=True, name="pii-shield-en-updater").start()

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self.state)

    def check_now(self, silent: bool = False) -> Dict[str, Any]:
        with self._lock:
            if self.state["checking"] or self.state["downloading"]:
                return dict(self.state)
            self.state["checking"] = True
            self.state["error"] = None
            self.state["status_text"] = "Checking GitHub for updates…"

        try:
            rel = fetch_latest_release(VERSION)
            with self._lock:
                self._latest_release = rel
                self.state["checking"] = False
                self.state["last_checked"] = time.strftime("%Y-%m-%d %H:%M:%S")
                if rel is not None:
                    self.state["update_available"] = True
                    self.state["latest_version"] = rel.version
                    self.state["release_url"] = rel.html_url
                    self.state["notes"] = rel.notes
                    self.state["can_auto_install"] = bool(rel.download_url)
                    self.state["status_text"] = f"Version v{rel.version} is available"
                else:
                    self.state["update_available"] = False
                    self.state["latest_version"] = VERSION
                    self.state["can_auto_install"] = False
                    self.state["status_text"] = f"Up to date (v{VERSION})"
        except Exception as exc:
            with self._lock:
                self.state["checking"] = False
                self.state["last_checked"] = time.strftime("%Y-%m-%d %H:%M:%S")
                self.state["error"] = None if silent else str(exc)
                self.state["status_text"] = f"v{VERSION} (waiting for a GitHub release)"
        return self.snapshot()

    def start_install(self) -> Dict[str, Any]:
        with self._lock:
            rel = self._latest_release
            if not rel or not rel.download_url:
                raise ValueError("No new release to install. Check for updates first.")
            if self.state["downloading"]:
                return dict(self.state)
            self.state["downloading"] = True
            self.state["progress"] = 0
            self.state["error"] = None
            self.state["status_text"] = f"Downloading v{rel.version} installer…"

        def worker() -> None:
            try:
                def on_prog(pct: int) -> None:
                    with self._lock:
                        self.state["progress"] = pct
                        self.state["status_text"] = f"Downloading v{rel.version}… {pct}%"

                installer = download_installer(rel, on_progress=on_prog)
                with self._lock:
                    self.state["progress"] = 100
                    self.state["status_text"] = f"Installing v{rel.version}… the app will restart shortly."
                launch_silent_update(installer)
                # Give the UI a moment to receive the response, then exit so the installer can overwrite files
                time.sleep(1.5)
                os._exit(0)
            except Exception as exc:
                with self._lock:
                    self.state["downloading"] = False
                    self.state["error"] = str(exc)
                    self.state["status_text"] = f"Update failed: {exc}"

        threading.Thread(target=worker, daemon=True, name="pii-shield-en-installer").start()
        return self.snapshot()


UPDATER = UpdateManager()
