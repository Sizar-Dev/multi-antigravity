#!/usr/bin/env python3
"""
Windows platform adapter for Multi-Antigravity (zero external dependencies).

Required Notice: Copyright (c) 2026 Sizar-Dev (https://github.com/Sizar-Dev)
Licensed under the PolyForm Noncommercial License 1.0.0.

Isolates all Windows-specific APIs so macOS/Linux adapters can plug in later:
  - SHGetKnownFolderPath (OneDrive-aware Desktop, real LOCALAPPDATA, etc.)
  - GetVolumeInformationW (NTFS/exFAT/FAT32/reparse support) & path guards
  - Fast PE VS_FIXEDFILEINFO reader (GetFileVersionInfoW) with PowerShell fallback
  - CredEnumerateW metadata-only reader (TargetName & LastWritten; NEVER secrets)
  - Win32 CreateToolhelp32Snapshot process discovery + throttled CIM fallback
    (zero wmic.exe), helper/updater/unknown-elevated classification & PPID tree
  - Admin-free junctions (mklink /J), reparse-point checks & top-down safe delete
  - Named Win32 Mutex, user-SID-restricted Named Pipe & single-instance helpers
  - pythonw.exe stdio log redirection, excepthook -> MessageBoxW, stub detection
  - Edge/Chrome App Paths discovery & discrete ShellExecuteW("runas") repair helper
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wintypes
import datetime as dt
import io
import json
import logging
import logging.handlers
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

if os.name == "nt":
    import winreg
else:  # pragma: no cover - non-Windows import compatibility
    winreg = None  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# Process & Win32 Constants
# ---------------------------------------------------------------------------

CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200

FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
FILE_SUPPORTS_REPARSE_POINTS = 0x00000080

TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
STILL_ACTIVE = 259
ERROR_ACCESS_DENIED = 5
ERROR_ALREADY_EXISTS = 183
ERROR_NOT_FOUND = 1168
ERROR_PIPE_CONNECTED = 535
ERROR_NO_DATA = 232
ERROR_BROKEN_PIPE = 109
ERROR_PIPE_BUSY = 231

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
PIPE_ACCESS_DUPLEX = 0x00000003
PIPE_TYPE_MESSAGE = 0x00000004
PIPE_READMODE_MESSAGE = 0x00000002
PIPE_WAIT = 0x00000000
PIPE_REJECT_REMOTE_CLIENTS = 0x00000008

TOKEN_QUERY = 0x0008
TOKEN_USER_CLASS = 1
SDDL_REVISION_1 = 1

MB_OK = 0x00000000
MB_ICONERROR = 0x00000010
MB_ICONWARNING = 0x00000030
MB_ICONINFORMATION = 0x00000040

# Standard Windows Known Folder GUIDs
FOLDERID_Profile = "{5E6C858F-0E22-4760-9AFE-EA3317B67173}"
FOLDERID_RoamingAppData = "{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}"
FOLDERID_LocalAppData = "{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}"
FOLDERID_Desktop = "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}"
FOLDERID_Programs = "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}"

# Regex helpers for process command-line attribution
USER_DATA_DIR_RE = re.compile(
    r"--user-data-dir=(?:\"([^\"]+)\"|([^\s]+))|--user-data-dir\s+(?:\"([^\"]+)\"|([^\s]+))",
    re.IGNORECASE,
)
GEMINI_DIR_RE = re.compile(
    r"--gemini[_-]dir=(?:\"([^\"]+)\"|([^\s]+))|--gemini[_-]dir\s+(?:\"([^\"]+)\"|([^\s]+))",
    re.IGNORECASE,
)

# Target process executables for Antigravity detection
AG_WINDOW_EXE_NAMES = frozenset({"antigravity.exe", "antigravity ide.exe"})
AG_HELPER_EXE_NAMES = frozenset({"language_server.exe", "agy.exe"})
AG_UPDATER_EXE_KEYWORDS = ("antigravity-updater", "antigravityupdater")

# Throttled CIM cache for process command-line lookups
_CIM_CACHE_LOCK = threading.Lock()
_CIM_CACHE_TS: float = 0.0
_CIM_CACHE_PIDS: frozenset[int] = frozenset()
_CIM_CACHE_ROWS: list[dict[str, Any]] = []
DEFAULT_CIM_CACHE_TTL_S = 2.5

# Default recommended path budget for Windows MAX_PATH (260) safety
DEFAULT_MAX_RECOMMENDED_PATH_LEN = 120

RESET_CLEANUP_MODES = (
    "settings_cache",
    "settings_cache_keep_paths",
    "full_reset",
    "full_reset_keep_paths",
)

_RESERVED_WIN_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


# ---------------------------------------------------------------------------
# Path Helpers & Windows Shell Known Folders
# ---------------------------------------------------------------------------


def norm_path(p: str | Path) -> str:
    """Return a canonical normalized path string suitable for case-insensitive comparison."""
    return os.path.normcase(os.path.normpath(os.path.abspath(str(p))))


def sanitize_filename(name: str, fallback: str = "Profile", max_len: int = 80) -> str:
    """Make a Windows-safe filename while keeping Unicode (Arabic, French, etc.) intact."""
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', " ", (name or "").strip())
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" .")
    if not cleaned:
        return fallback
    stem = cleaned.split(".", 1)[0].upper()
    if cleaned.upper() in _RESERVED_WIN_NAMES or stem in _RESERVED_WIN_NAMES:
        cleaned = f"{cleaned}_profile"
    return cleaned[:max_len].strip(" .") or fallback


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    @classmethod
    def from_uuid_str(cls, guid_str: str) -> "_GUID":
        u = uuid.UUID(guid_str)
        data4 = (ctypes.c_ubyte * 8).from_buffer_copy(u.bytes[8:16])
        return cls(u.time_low, u.time_mid, u.time_hi_version, data4)


def sh_get_known_folder(folder_id_guid: str) -> Path | None:
    """Resolve a Windows Known Folder using SHGetKnownFolderPath (modern Shell API)."""
    if os.name != "nt":
        return None
    try:
        guid = _GUID.from_uuid_str(folder_id_guid)
        out_ptr = ctypes.c_wchar_p()
        shell32 = ctypes.windll.shell32
        ole32 = ctypes.windll.ole32
        shell32.SHGetKnownFolderPath.argtypes = [
            ctypes.POINTER(_GUID),
            wintypes.DWORD,
            wintypes.HANDLE,
            ctypes.POINTER(ctypes.c_wchar_p),
        ]
        shell32.SHGetKnownFolderPath.restype = ctypes.c_long
        ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
        ole32.CoTaskMemFree.restype = None

        # KF_FLAG_DEFAULT = 0
        hr = shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(out_ptr))
        try:
            if hr == 0 and out_ptr.value:
                return Path(out_ptr.value)
        finally:
            if out_ptr:
                ole32.CoTaskMemFree(out_ptr)
    except Exception:
        return None
    return None


def get_real_userprofile() -> Path:
    """Resolve the real Windows user profile folder even if USERPROFILE is redirected."""
    p = sh_get_known_folder(FOLDERID_Profile)
    if p and p.exists():
        return p
    return Path(os.environ.get("USERPROFILE") or str(Path.home()))


def get_real_appdata() -> Path:
    """Resolve the real Windows Roaming AppData folder."""
    p = sh_get_known_folder(FOLDERID_RoamingAppData)
    if p and p.exists():
        return p
    return Path(os.environ.get("APPDATA") or str(get_real_userprofile() / "AppData" / "Roaming"))


def get_real_local_appdata() -> Path:
    """Resolve the real Windows LOCALAPPDATA so Chrome/Edge OAuth sees real accounts."""
    p = sh_get_known_folder(FOLDERID_LocalAppData)
    if p and p.exists():
        return p
    return Path(os.environ.get("LOCALAPPDATA") or str(get_real_userprofile() / "AppData" / "Local"))


def get_desktop_dir() -> Path:
    """OneDrive-aware Desktop path via SHGetKnownFolderPath."""
    p = sh_get_known_folder(FOLDERID_Desktop)
    if p and p.exists():
        return p
    up = get_real_userprofile()
    for cand in (up / "OneDrive" / "Desktop", up / "Desktop"):
        if cand.exists():
            return cand
    return up / "Desktop"


def get_start_menu_programs_dir() -> Path:
    """Resolve the current user's Start Menu Programs folder."""
    p = sh_get_known_folder(FOLDERID_Programs)
    if p and p.exists():
        return p
    return get_real_appdata() / "Microsoft" / "Windows" / "Start Menu" / "Programs"


def is_onedrive_path(path: str | Path) -> bool:
    """Detect whether a path resides inside a OneDrive-synced directory."""
    try:
        np = norm_path(path)
    except Exception:
        np = os.path.normcase(str(path))
    for env_key in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
        val = os.environ.get(env_key, "").strip()
        if val:
            ev = norm_path(val)
            if np == ev or np.startswith(ev.rstrip("\\/") + os.sep):
                return True
    parts = [seg.lower() for seg in Path(np).parts]
    return any(seg == "onedrive" or seg.startswith("onedrive - ") for seg in parts)


# ---------------------------------------------------------------------------
# Volume / Filesystem / Storage Safety Guards
# ---------------------------------------------------------------------------


def is_unc_or_device_path(path: str | Path) -> bool:
    """Return True for UNC shares (\\\\server\\share) or Windows device paths (\\\\?\\, \\\\.\\)."""
    s = str(path or "").strip()
    if not s:
        return False
    norm_slash = s.replace("/", "\\")
    return norm_slash.startswith("\\\\")


def _extract_drive_root(path: str | Path) -> str:
    """Return 'C:\\' style root for a local drive path, or '' for UNC/invalid paths."""
    raw = str(path or "").strip()
    if is_unc_or_device_path(raw):
        return ""
    drive, _ = os.path.splitdrive(os.path.abspath(raw))
    if len(drive) == 2 and drive[1] == ":":
        return f"{drive}\\"
    return ""


def is_drive_root(path: str | Path) -> bool:
    """Return True when path resolves to a bare drive root like C:\\ or D:\\."""
    if is_unc_or_device_path(path):
        return False
    try:
        resolved = os.path.normcase(os.path.normpath(os.path.abspath(str(path))))
        drive, tail = os.path.splitdrive(resolved)
        return bool(drive) and tail in ("", "\\", "/")
    except Exception:
        return False


def is_system_protected_dir(path: str | Path) -> bool:
    """Return True if path is inside Windows, Program Files, ProgramData, or recycle/system dirs."""
    if is_unc_or_device_path(path):
        return False
    np = norm_path(path)
    roots: list[Path] = []
    for env_key in ("SystemRoot", "WINDIR", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMDATA"):
        val = os.environ.get(env_key, "").strip()
        if val:
            roots.append(Path(val))
    drive_root = _extract_drive_root(path)
    if drive_root:
        roots.extend(
            [
                Path(drive_root) / "$Recycle.Bin",
                Path(drive_root) / "System Volume Information",
            ]
        )
    for r in roots:
        nr = norm_path(r).rstrip("\\/")
        if np == nr or np.startswith(nr + os.sep):
            return True
    return False


def is_long_paths_enabled() -> bool:
    """Check whether Windows Win32 LongPathsEnabled registry policy is turned on."""
    if os.name != "nt" or winreg is None:
        return True
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\FileSystem",
        ) as key:
            val, _ = winreg.QueryValueEx(key, "LongPathsEnabled")
            return bool(int(val) == 1)
    except OSError:
        return False


def get_volume_info(path: str | Path) -> dict[str, Any]:
    """Query filesystem name and reparse-point support via GetVolumeInformationW."""
    raw = str(path or "").strip()
    if is_unc_or_device_path(raw):
        return {
            "drive_root": "",
            "volume_name": "",
            "fs_name": "UNC",
            "fs_flags": 0,
            "is_ntfs": False,
            "supports_reparse_points": False,
            "error": "UNC/network paths are not supported for isolated profile storage.",
        }
    drive_root = _extract_drive_root(raw)
    if not drive_root:
        return {
            "drive_root": "",
            "volume_name": "",
            "fs_name": "",
            "fs_flags": 0,
            "is_ntfs": False,
            "supports_reparse_points": False,
            "error": "Could not determine local drive root.",
        }
    if os.name != "nt":  # pragma: no cover
        return {
            "drive_root": drive_root,
            "volume_name": "",
            "fs_name": "POSIX",
            "fs_flags": 0,
            "is_ntfs": False,
            "supports_reparse_points": True,
            "error": "",
        }

    vol_name = ctypes.create_unicode_buffer(261)
    fs_name = ctypes.create_unicode_buffer(261)
    serial = wintypes.DWORD(0)
    max_comp = wintypes.DWORD(0)
    fs_flags = wintypes.DWORD(0)

    k32 = ctypes.windll.kernel32
    k32.GetVolumeInformationW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPWSTR,
        wintypes.DWORD,
    ]
    k32.GetVolumeInformationW.restype = wintypes.BOOL

    ok = k32.GetVolumeInformationW(
        drive_root,
        vol_name,
        len(vol_name),
        ctypes.byref(serial),
        ctypes.byref(max_comp),
        ctypes.byref(fs_flags),
        fs_name,
        len(fs_name),
    )
    if not ok:
        err = ctypes.GetLastError()
        return {
            "drive_root": drive_root,
            "volume_name": "",
            "fs_name": "",
            "fs_flags": 0,
            "is_ntfs": False,
            "supports_reparse_points": False,
            "error": f"GetVolumeInformationW failed (Win32 error {err}).",
        }
    fs_str = fs_name.value or ""
    flags_val = int(fs_flags.value)
    supports_reparse = bool(flags_val & FILE_SUPPORTS_REPARSE_POINTS)
    return {
        "drive_root": drive_root,
        "volume_name": vol_name.value or "",
        "fs_name": fs_str,
        "fs_flags": flags_val,
        "is_ntfs": fs_str.upper() == "NTFS",
        "supports_reparse_points": supports_reparse,
        "error": "",
    }


def check_storage_path_safety(
    path: str | Path,
    forbidden_roots: list[str | Path] | None = None,
    max_recommended_len: int = DEFAULT_MAX_RECOMMENDED_PATH_LEN,
) -> dict[str, Any]:
    """
    Validate a candidate profile/backup storage root against Windows hazards:
    UNC/device paths, drive roots, OS system dirs, forbidden roots (e.g. ~/.gemini),
    exFAT/FAT32 (disabling junctions), OneDrive sync contention, and MAX_PATH budget.
    """
    raw = str(path or "").strip()
    errors: list[str] = []
    warnings: list[str] = []

    if not raw or "\x00" in raw:
        return {
            "ok": False,
            "errors": ["Path is empty or contains invalid characters."],
            "warnings": [],
            "volume": {},
            "long_paths_enabled": is_long_paths_enabled(),
            "path_len": 0,
            "is_onedrive": False,
            "supports_junctions": False,
        }

    if is_unc_or_device_path(raw):
        return {
            "ok": False,
            "errors": ["Network (UNC) or device paths are not supported for profile storage."],
            "warnings": [],
            "volume": get_volume_info(raw),
            "long_paths_enabled": is_long_paths_enabled(),
            "path_len": len(raw),
            "is_onedrive": False,
            "supports_junctions": False,
        }

    abs_str = os.path.abspath(raw)
    np = norm_path(abs_str)
    path_len = len(abs_str)
    long_paths = is_long_paths_enabled()
    onedrive = is_onedrive_path(abs_str)
    vol = get_volume_info(abs_str)

    if is_reparse_point(Path(raw)) or has_reparse_point_or_ancestor(raw):
        errors.append("Path or one of its existing parent folders is a symlink or junction (reparse point).")

    if is_drive_root(abs_str):
        errors.append("Cannot use a bare drive root (e.g. C:\\ or D:\\). Pick a subfolder.")

    if is_system_protected_dir(abs_str):
        errors.append("Cannot store profiles inside a Windows system or Program Files folder.")

    for fb in forbidden_roots or []:
        if not fb:
            continue
        nfb = norm_path(fb).rstrip("\\/")
        if np == nfb or np.startswith(nfb + os.sep):
            errors.append(f"Path cannot be inside protected directory: {fb}")

    if vol.get("error"):
        warnings.append(str(vol["error"]))
    elif not vol.get("supports_reparse_points", False):
        fs_label = vol.get("fs_name") or "non-NTFS"
        warnings.append(
            f"Drive filesystem is {fs_label}: shared-extensions junctions are unavailable; use Full Isolated mode."
        )

    if onedrive:
        warnings.append(
            "Path is inside OneDrive. Live SQLite databases can hit sync locks; consider a local non-synced folder."
        )

    if path_len > max_recommended_len and not long_paths:
        warnings.append(
            f"Path length ({path_len} chars) exceeds {max_recommended_len} chars with LongPathsEnabled off; deep Antigravity files may hit MAX_PATH (260)."
        )
    elif path_len > max_recommended_len:
        warnings.append(
            f"Path length ({path_len} chars) is quite long; shorter paths improve compatibility."
        )

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "volume": vol,
        "long_paths_enabled": long_paths,
        "path_len": path_len,
        "is_onedrive": onedrive,
        "supports_junctions": bool(vol.get("supports_reparse_points", False)),
    }


# ---------------------------------------------------------------------------
# PowerShell Helper (UTF-16LE EncodedCommand + stdin JSON payload)
# ---------------------------------------------------------------------------


def run_powershell_encoded(
    script: str,
    stdin_payload: Any | None = None,
    timeout: int = 15,
) -> subprocess.CompletedProcess[str]:
    """
    Execute a PowerShell script encoded as UTF-16LE.
    Always pass dynamic paths/Unicode/user strings via `stdin_payload` (serialized JSON)
    so no user data is ever interpolated into PowerShell script source code.
    """
    enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    stdin_text = json.dumps(stdin_payload, ensure_ascii=False) if stdin_payload is not None else None
    return subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc],
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0,
    )


# ---------------------------------------------------------------------------
# Fast PE File Version Reader (GetFileVersionInfoW + PowerShell fallback)
# ---------------------------------------------------------------------------


class _VS_FIXEDFILEINFO(ctypes.Structure):
    _fields_ = [
        ("dwSignature", wintypes.DWORD),
        ("dwStrucVersion", wintypes.DWORD),
        ("dwFileVersionMS", wintypes.DWORD),
        ("dwFileVersionLS", wintypes.DWORD),
        ("dwProductVersionMS", wintypes.DWORD),
        ("dwProductVersionLS", wintypes.DWORD),
        ("dwFileFlagsMask", wintypes.DWORD),
        ("dwFileFlags", wintypes.DWORD),
        ("dwFileOS", wintypes.DWORD),
        ("dwFileType", wintypes.DWORD),
        ("dwFileSubtype", wintypes.DWORD),
        ("dwFileDateMS", wintypes.DWORD),
        ("dwFileDateLS", wintypes.DWORD),
    ]


def _format_pe_ver(ms: int, ls: int) -> str:
    major = (ms >> 16) & 0xFFFF
    minor = ms & 0xFFFF
    build = (ls >> 16) & 0xFFFF
    rev = ls & 0xFFFF
    if rev == 0:
        return f"{major}.{minor}.{build}"
    return f"{major}.{minor}.{build}.{rev}"


def get_pe_version_info(exe_path: Path, allow_ps_fallback: bool = True) -> dict[str, str]:
    """Read PE VS_FIXEDFILEINFO quickly via ctypes version.dll (PowerShell fallback if needed)."""
    result = {"file_version": "", "product_version": "", "source": "none"}
    if not exe_path.is_file() or os.name != "nt":
        return result

    try:
        version_dll = ctypes.windll.version
        version_dll.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
        version_dll.GetFileVersionInfoSizeW.restype = wintypes.DWORD
        version_dll.GetFileVersionInfoW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
        ]
        version_dll.GetFileVersionInfoW.restype = wintypes.BOOL
        version_dll.VerQueryValueW.argtypes = [
            ctypes.c_void_p,
            wintypes.LPCWSTR,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_uint),
        ]
        version_dll.VerQueryValueW.restype = wintypes.BOOL

        dummy = wintypes.DWORD(0)
        exe_str = str(exe_path)
        size = version_dll.GetFileVersionInfoSizeW(exe_str, ctypes.byref(dummy))
        if size > 0:
            buf = ctypes.create_string_buffer(size)
            if version_dll.GetFileVersionInfoW(exe_str, 0, size, buf):
                val_ptr = ctypes.c_void_p()
                val_len = ctypes.c_uint(0)
                if version_dll.VerQueryValueW(buf, "\\", ctypes.byref(val_ptr), ctypes.byref(val_len)):
                    if val_ptr.value and val_len.value >= ctypes.sizeof(_VS_FIXEDFILEINFO):
                        info = ctypes.cast(val_ptr, ctypes.POINTER(_VS_FIXEDFILEINFO)).contents
                        if info.dwSignature == 0xFEEF04BD:
                            fv = _format_pe_ver(info.dwFileVersionMS, info.dwFileVersionLS)
                            pv = _format_pe_ver(info.dwProductVersionMS, info.dwProductVersionLS)
                            return {
                                "file_version": fv,
                                "product_version": pv,
                                "source": "win32",
                            }
    except Exception:
        pass

    if allow_ps_fallback:
        ps = (
            "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; "
            "$p = ([Console]::In.ReadToEnd() | ConvertFrom-Json).exePath; "
            "$vi = (Get-Item -LiteralPath $p).VersionInfo; "
            "[PSCustomObject]@{ file_version = [string]$vi.FileVersion; product_version = [string]$vi.ProductVersion } "
            "| ConvertTo-Json -Compress"
        )
        try:
            r = run_powershell_encoded(ps, stdin_payload={"exePath": str(exe_path)}, timeout=8)
            raw = (r.stdout or "").strip()
            if raw:
                data = json.loads(raw)
                fv = str(data.get("file_version") or "").strip()
                pv = str(data.get("product_version") or "").strip()
                if fv or pv:
                    return {"file_version": fv, "product_version": pv, "source": "powershell"}
        except Exception:
            pass
    return result


def get_file_version_windows(exe_path: Path) -> str:
    """Return a clean Windows executable FileVersion string or 'unknown'."""
    info = get_pe_version_info(exe_path, allow_ps_fallback=True)
    return info["file_version"] or info["product_version"] or "unknown"


# ---------------------------------------------------------------------------
# Windows Credential Manager Metadata (CredEnumerateW — NO SECRETS READ!)
# ---------------------------------------------------------------------------


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


class _CREDENTIALW(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", _FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.c_void_p),  # NEVER dereferenced, read, or logged!
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.c_void_p),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


def _filetime_to_iso_utc(ft: _FILETIME) -> str:
    val = (int(ft.dwHighDateTime) << 32) | int(ft.dwLowDateTime)
    if val <= 0:
        return ""
    try:
        # Windows FILETIME epoch: 1601-01-01 (100ns ticks)
        unix_s = (val - 116444736000000000) / 10_000_000.0
        return dt.datetime.fromtimestamp(unix_s, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        return ""


def list_credential_targets_metadata(
    filter_keywords: tuple[str, ...] = ("gemini", "antigravity"),
) -> list[dict[str, Any]]:
    """
    Enumerate Windows Credential Manager entries via CredEnumerateW and return
    metadata ONLY (target, type, persist, last_written_utc).
    CredentialBlob and UserName are NEVER read, copied, logged, or returned.
    """
    if os.name != "nt":
        return []

    advapi32 = ctypes.windll.advapi32
    advapi32.CredEnumerateW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(ctypes.POINTER(ctypes.POINTER(_CREDENTIALW))),
    ]
    advapi32.CredEnumerateW.restype = wintypes.BOOL
    advapi32.CredFree.argtypes = [ctypes.c_void_p]
    advapi32.CredFree.restype = None

    count = wintypes.DWORD(0)
    creds_ptr = ctypes.POINTER(ctypes.POINTER(_CREDENTIALW))()
    ok = advapi32.CredEnumerateW(None, 0, ctypes.byref(count), ctypes.byref(creds_ptr))
    if not ok:
        err = ctypes.GetLastError()
        if err == ERROR_NOT_FOUND:
            return []
        return []

    results: list[dict[str, Any]] = []
    lower_kw = tuple(k.lower() for k in filter_keywords)
    try:
        for i in range(int(count.value)):
            c_ptr = creds_ptr[i]
            if not c_ptr:
                continue
            cred = c_ptr.contents
            target = cred.TargetName or ""
            low = target.lower()
            if lower_kw and not any(k in low for k in lower_kw):
                continue
            results.append(
                {
                    "target": target,
                    "type": int(cred.Type),
                    "persist": int(cred.Persist),
                    "last_written_utc": _filetime_to_iso_utc(cred.LastWritten),
                }
            )
    finally:
        advapi32.CredFree(creds_ptr)

    results.sort(key=lambda x: x["target"].lower())
    return results


def list_credential_target_names(
    filter_keywords: tuple[str, ...] = ("gemini:antigravity", "antigravity-unified"),
) -> list[str]:
    """Convenience wrapper returning sorted unique target names only (NO secrets)."""
    items = list_credential_targets_metadata(filter_keywords=filter_keywords)
    return sorted({str(x["target"]) for x in items})


# ---------------------------------------------------------------------------
# Process Discovery (Toolhelp32 + Throttled CIM Fallback — ZERO wmic.exe!)
# ---------------------------------------------------------------------------


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


def snapshot_processes_toolhelp() -> list[dict[str, Any]]:
    """Fast native Win32 CreateToolhelp32Snapshot process list (pid, ppid, name)."""
    if os.name != "nt":
        return []
    k32 = ctypes.windll.kernel32
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    k32.Process32FirstW.restype = wintypes.BOOL
    k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    k32.Process32NextW.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE_VALUE or not snap:
        return []
    rows: list[dict[str, Any]] = []
    try:
        pe = _PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        if k32.Process32FirstW(snap, ctypes.byref(pe)):
            while True:
                rows.append(
                    {
                        "pid": int(pe.th32ProcessID),
                        "ppid": int(pe.th32ParentProcessID),
                        "name": str(pe.szExeFile),
                    }
                )
                if not k32.Process32NextW(snap, ctypes.byref(pe)):
                    break
    finally:
        k32.CloseHandle(snap)
    return rows


def query_process_image_path_win32(pid: int) -> tuple[str, bool]:
    """
    Query ExecutablePath for a PID via PROCESS_QUERY_LIMITED_INFORMATION.
    Returns (path, access_denied).
    """
    if os.name != "nt" or pid <= 0:
        return "", False
    k32 = ctypes.windll.kernel32
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not h:
        err = ctypes.GetLastError()
        return "", (err == ERROR_ACCESS_DENIED)
    try:
        size = wintypes.DWORD(32768)
        buf = ctypes.create_unicode_buffer(size.value)
        if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return str(buf.value), False
        return "", False
    finally:
        k32.CloseHandle(h)


def is_process_alive(pid: int) -> bool:
    """Return True if the Windows process PID currently exists and has not exited."""
    if os.name != "nt" or pid <= 0:
        return False
    k32 = ctypes.windll.kernel32
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k32.GetExitCodeProcess.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not h:
        return ctypes.GetLastError() == ERROR_ACCESS_DENIED
    try:
        code = wintypes.DWORD(0)
        if k32.GetExitCodeProcess(h, ctypes.byref(code)):
            return code.value == STILL_ACTIVE
        return True
    finally:
        k32.CloseHandle(h)


def _query_cim_details_throttled(
    pids: list[int],
    cache_ttl_s: float = DEFAULT_CIM_CACHE_TTL_S,
    force_refresh: bool = False,
) -> dict[int, dict[str, Any]]:
    """Throttled CIM lookup for CommandLine/ExecutablePath (zero wmic.exe)."""
    global _CIM_CACHE_TS, _CIM_CACHE_PIDS, _CIM_CACHE_ROWS
    if os.name != "nt" or not pids:
        return {}
    pid_set = frozenset(int(p) for p in pids if p > 0)
    now = time.monotonic()
    with _CIM_CACHE_LOCK:
        if (
            not force_refresh
            and pid_set == _CIM_CACHE_PIDS
            and (now - _CIM_CACHE_TS) < cache_ttl_s
        ):
            return {int(r["ProcessId"]): r for r in _CIM_CACHE_ROWS if r.get("ProcessId")}

    ps = (
        "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; "
        "$ids = @(([Console]::In.ReadToEnd() | ConvertFrom-Json).pids); "
        "if ($ids.Count -eq 0) { '[]'; exit 0 } "
        "$filter = ($ids | ForEach-Object { \"ProcessId = $_\" }) -join ' OR '; "
        "$p = Get-CimInstance Win32_Process -Filter $filter -ErrorAction SilentlyContinue "
        "| Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine; "
        "if ($p) { @($p) | ConvertTo-Json -Compress -Depth 2 } else { '[]' }"
    )
    rows: list[dict[str, Any]] = []
    try:
        r = run_powershell_encoded(ps, stdin_payload={"pids": sorted(pid_set)}, timeout=10)
        raw = (r.stdout or "").strip()
        if raw:
            parsed = json.loads(raw)
            rows = [parsed] if isinstance(parsed, dict) else list(parsed)
    except Exception:
        rows = []

    with _CIM_CACHE_LOCK:
        _CIM_CACHE_TS = time.monotonic()
        _CIM_CACHE_PIDS = pid_set
        _CIM_CACHE_ROWS = rows
    return {int(r["ProcessId"]): r for r in rows if r.get("ProcessId")}


def _extract_flag_path(regex: re.Pattern[str], cmdline: str) -> str:
    m = regex.search(cmdline or "")
    if not m:
        return ""
    return next((g for g in m.groups() if g), "")


def classify_running_processes(
    rows: list[dict[str, Any]],
    profile_data_dirs_norm: set[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Classify Antigravity / IDE / language_server / agy / updater processes:
      - Distinguishes real window processes from Chromium (--type=) and sidecar_sdk (--import=) helpers.
      - Propagates parent process attribution via ParentProcessId so child language_server /
        helper processes inherit their parent window's --user-data-dir when none is explicit.
      - Marks unreadable elevated processes (no CommandLine / access denied) as 'unknown-elevated'
        so callers MUST block destructive operations rather than assuming the target is closed.
    """
    known_profiles = profile_data_dirs_norm or set()
    parsed: list[dict[str, Any]] = []
    by_pid: dict[int, dict[str, Any]] = {}

    for item in rows:
        pid = int(item.get("ProcessId") or item.get("pid") or 0)
        ppid = int(item.get("ParentProcessId") or item.get("ppid") or 0)
        name = str(item.get("Name") or item.get("name") or "")
        exe = str(item.get("ExecutablePath") or item.get("exe") or "")
        cmd_raw = item.get("CommandLine") if "CommandLine" in item else item.get("cmdline")
        access_denied = bool(item.get("access_denied", False))
        cmdline_available = (cmd_raw is not None) and (str(cmd_raw) != "")
        cmd = str(cmd_raw or "")

        low_name = name.lower()
        low_exe = exe.lower()
        low_cmd = cmd.lower()

        is_updater = (
            any(k in low_name for k in AG_UPDATER_EXE_KEYWORDS)
            or any(k in low_exe for k in AG_UPDATER_EXE_KEYWORDS)
            or any(k in low_cmd for k in AG_UPDATER_EXE_KEYWORDS)
        )
        is_window_exe = low_name in AG_WINDOW_EXE_NAMES
        is_language_server = low_name == "language_server.exe"
        is_agy_cli = low_name == "agy.exe"
        is_helper = (
            ("--type=" in low_cmd)
            or ("--import=" in low_cmd)
            or ("sidecar_sdk" in low_cmd)
            or is_language_server
        )
        is_unknown_elevated = bool(
            (access_denied or not cmdline_available)
            and (is_window_exe or is_language_server or is_agy_cli)
            and not is_updater
        )

        udd = _extract_flag_path(USER_DATA_DIR_RE, cmd)
        gem_dir = _extract_flag_path(GEMINI_DIR_RE, cmd)
        udd_norm = norm_path(udd) if udd else ""
        gem_norm = norm_path(gem_dir) if gem_dir else ""

        rec = {
            "pid": pid,
            "ppid": ppid,
            "name": name,
            "exe": exe,
            "cmdline_available": cmdline_available,
            "is_unknown_elevated": is_unknown_elevated,
            "is_helper": is_helper,
            "is_updater": is_updater,
            "is_window_exe": is_window_exe,
            "is_language_server": is_language_server,
            "is_agy_cli": is_agy_cli,
            "user_data_dir": udd,
            "user_data_dir_norm": udd_norm,
            "gemini_dir": gem_dir,
            "gemini_dir_norm": gem_norm,
            "attribution": "unknown",
        }
        parsed.append(rec)
        if pid > 0:
            by_pid[pid] = rec

    # Pass 2: attribute via explicit flags, then inherit from parent chain (cycle-safe)
    for rec in parsed:
        if rec["is_updater"]:
            rec["attribution"] = "updater"
            continue
        if rec["is_unknown_elevated"]:
            rec["attribution"] = "unknown-elevated"
            continue
        if rec["user_data_dir_norm"]:
            rec["attribution"] = "profile"
            continue
        if rec["gemini_dir_norm"]:
            matched_profile = any(
                rec["gemini_dir_norm"].startswith(p.rstrip("\\/") + os.sep) or rec["gemini_dir_norm"] == p
                for p in known_profiles
            )
            rec["attribution"] = "profile" if matched_profile else "main"
            continue

        # Walk up PPID chain looking for an owning Antigravity window process
        seen: set[int] = {rec["pid"]}
        cur_ppid = rec["ppid"]
        inherited_udd = ""
        inherited_udd_norm = ""
        inherited_attr = ""
        while cur_ppid and cur_ppid in by_pid and cur_ppid not in seen:
            seen.add(cur_ppid)
            parent = by_pid[cur_ppid]
            if parent["is_unknown_elevated"]:
                inherited_attr = "unknown-elevated"
                break
            if parent["user_data_dir_norm"]:
                inherited_udd = parent["user_data_dir"]
                inherited_udd_norm = parent["user_data_dir_norm"]
                inherited_attr = "profile"
                break
            if parent["is_window_exe"] and not parent["is_helper"] and parent["cmdline_available"]:
                inherited_attr = "main"
                break
            cur_ppid = parent["ppid"]

        if inherited_attr:
            rec["attribution"] = inherited_attr
            if inherited_udd_norm:
                rec["user_data_dir"] = inherited_udd
                rec["user_data_dir_norm"] = inherited_udd_norm
        elif rec["is_window_exe"] and not rec["is_helper"] and rec["cmdline_available"]:
            rec["attribution"] = "main"
        elif rec["is_agy_cli"]:
            rec["attribution"] = "main"
        else:
            rec["attribution"] = "unknown"

    return parsed


def list_running_antigravity_processes(
    include_helpers: bool = True,
    force_refresh: bool = False,
    profile_data_dirs_norm: set[str] | None = None,
) -> list[dict[str, Any]]:
    """
    Fast Win32 Toolhelp32 scan + throttled CIM detail enrichment ONLY when Antigravity-related
    processes are actually running. Never invokes wmic.exe.
    """
    if os.name != "nt":
        return []
    snap = snapshot_processes_toolhelp()
    relevant = []
    for p in snap:
        low = p["name"].lower()
        if (
            low in AG_WINDOW_EXE_NAMES
            or (include_helpers and low in AG_HELPER_EXE_NAMES)
            or any(k in low for k in AG_UPDATER_EXE_KEYWORDS)
        ):
            relevant.append(p)
    if not relevant:
        return []

    pids = [p["pid"] for p in relevant]
    cim_map = _query_cim_details_throttled(pids, force_refresh=force_refresh)
    merged: list[dict[str, Any]] = []
    for p in relevant:
        pid = p["pid"]
        cim = cim_map.get(pid, {})
        exe = str(cim.get("ExecutablePath") or "")
        access_denied = False
        if not exe:
            exe, access_denied = query_process_image_path_win32(pid)
        row: dict[str, Any] = {
            "ProcessId": pid,
            "ParentProcessId": int(cim.get("ParentProcessId") or p["ppid"]),
            "Name": str(cim.get("Name") or p["name"]),
            "ExecutablePath": exe,
            "CommandLine": cim.get("CommandLine") if "CommandLine" in cim else None,
            "access_denied": access_denied,
        }
        merged.append(row)
    return classify_running_processes(merged, profile_data_dirs_norm=profile_data_dirs_norm)


def is_updater_running(processes: list[dict[str, Any]] | None = None) -> bool:
    """Return True if an Antigravity updater process appears to be running."""
    procs = processes if processes is not None else list_running_antigravity_processes()
    return any(bool(p.get("is_updater")) for p in procs)


def list_ui_profile_browser_processes(ui_profile_dir: Path) -> list[int]:
    """
    Return PIDs of ONLY msedge.exe / chrome.exe whose normalized --user-data-dir=
    matches the exact normalized `ui_profile_dir` (plus their direct PPID descendants
    such as crashpad_handler). Never matches normal Chrome/Edge windows.
    """
    if os.name != "nt" or not str(ui_profile_dir or "").strip():
        return []
    target_norm = norm_path(ui_profile_dir)
    if not target_norm:
        return []

    snap = snapshot_processes_toolhelp()
    browser_rows = [
        p
        for p in snap
        if str(p.get("name") or "").lower() in ("msedge.exe", "chrome.exe")
    ]
    if not browser_rows:
        return []

    browser_pids = [int(p["pid"]) for p in browser_rows if int(p.get("pid") or 0) > 0]
    cim_map = _query_cim_details_throttled(browser_pids)

    matched_pids: set[int] = set()
    for p in browser_rows:
        pid = int(p.get("pid") or 0)
        if pid <= 0:
            continue
        cim = cim_map.get(pid) or {}
        cmd = str(cim.get("CommandLine") or "")
        if not cmd:
            continue
        udd = _extract_flag_path(USER_DATA_DIR_RE, cmd)
        if not udd:
            continue
        if norm_path(udd) == target_norm:
            matched_pids.add(pid)

    if matched_pids:
        direct_children = {
            int(p["pid"])
            for p in snap
            if int(p.get("ppid") or 0) in matched_pids and int(p.get("pid") or 0) > 0
        }
        matched_pids.update(direct_children)

    return sorted(matched_pids)


# ---------------------------------------------------------------------------
# Junctions, Reparse-Point Safety & Top-Down Delete
# ---------------------------------------------------------------------------


def is_reparse_point(path: Path) -> bool:
    """Detect Windows symlinks and directory junctions without following them."""
    try:
        if path.is_symlink():
            return True
        if hasattr(os.path, "isjunction") and os.path.isjunction(path):
            return True
        if os.name == "nt":
            st = os.lstat(path)
            return bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return False
    return False


def has_reparse_point_or_ancestor(path: str | Path) -> bool:
    """Return True if path or any existing ancestor (checked before .resolve()) is a reparse point."""
    raw = str(path or "").strip()
    if not raw or "\x00" in raw:
        return False
    p = Path(raw)
    if not p.is_absolute():
        p = Path(os.getcwd()) / p
    parts = p.parts
    if parts:
        prefix = Path(parts[0])
        if is_reparse_point(prefix):
            return True
        for seg in parts[1:]:
            if seg == ".":
                continue
            prefix = prefix / seg
            if is_reparse_point(prefix):
                return True
    cur = Path(os.path.abspath(raw))
    while True:
        if is_reparse_point(cur):
            return True
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return False


def remove_reparse_point(path: Path) -> None:
    """Remove a symlink or junction itself without touching its target contents."""
    try:
        os.rmdir(path)
    except OSError:
        os.unlink(path)


def create_junction(link_path: Path, target_path: Path) -> tuple[bool, str]:
    """Create a Windows directory junction (does NOT require Admin or Developer Mode)."""
    if os.name != "nt":
        try:
            link_path.symlink_to(target_path, target_is_directory=True)
            return True, "symlink created"
        except OSError as exc:
            return False, str(exc)

    vol = get_volume_info(link_path.parent)
    if not vol.get("supports_reparse_points", False):
        fs_label = vol.get("fs_name") or "unknown"
        return False, f"Volume filesystem ({fs_label}) does not support junctions."

    link_path.parent.mkdir(parents=True, exist_ok=True)
    if link_path.exists() or is_reparse_point(link_path):
        if is_reparse_point(link_path):
            try:
                remove_reparse_point(link_path)
            except OSError as exc:
                return False, f"Existing link could not be replaced: {exc}"
        else:
            return False, f"Destination already exists and is not a link: {link_path}"

    # Keep /d without /s so cmd.exe does not strip the first/last quotes around paths with spaces.
    cmd = ["cmd.exe", "/d", "/c", "mklink", "/J", str(link_path), str(target_path)]
    r = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=CREATE_NO_WINDOW,
    )
    if r.returncode == 0 and is_reparse_point(link_path):
        return True, "junction created"
    return False, (r.stderr or r.stdout or f"mklink exit {r.returncode}").strip()


def safe_remove_dir(path: Path) -> None:
    """
    Remove a directory tree iteratively top-down.
    NEVER descends into Windows junctions or symlinks — unlinks them via os.rmdir() first!
    """
    if not path.exists() and not is_reparse_point(path):
        return
    if is_reparse_point(path):
        remove_reparse_point(path)
        return

    stack: list[Path] = [path]
    dirs_to_remove: list[Path] = []
    while stack:
        cur = stack.pop()
        if is_reparse_point(cur):
            remove_reparse_point(cur)
            continue
        dirs_to_remove.append(cur)
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    ep = Path(entry.path)
                    if is_reparse_point(ep):
                        remove_reparse_point(ep)
                    elif entry.is_dir(follow_symlinks=False):
                        stack.append(ep)
                    else:
                        try:
                            ep.chmod(0o666)
                        except OSError:
                            pass
                        ep.unlink(missing_ok=True)
        except OSError:
            raise

    for d in reversed(dirs_to_remove):
        try:
            d.chmod(0o777)
        except OSError:
            pass
        d.rmdir()


def get_dir_size_bytes(
    path: Path,
    skip_reparse: bool = True,
    cancel_check: Callable[[], bool] | None = None,
) -> int:
    """Compute directory byte size iteratively, skipping junctions/symlinks by default."""
    if not path.exists() or (skip_reparse and is_reparse_point(path)):
        return 0
    total = 0
    stack: list[Path] = [path]
    while stack:
        if cancel_check and cancel_check():
            return total
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    if cancel_check and cancel_check():
                        return total
                    try:
                        ep = Path(entry.path)
                        if skip_reparse and is_reparse_point(ep):
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(ep)
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total


# ---------------------------------------------------------------------------
# User SID, Win32 Named Mutex & SID-Restricted Named Pipe
# ---------------------------------------------------------------------------


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class _TOKEN_USER(ctypes.Structure):
    _fields_ = [("User", _SID_AND_ATTRIBUTES)]


def get_current_user_sid() -> str:
    """Resolve the current Windows user SID string (e.g. 'S-1-5-21-...') via pure ctypes."""
    if os.name != "nt":
        return str(os.getuid()) if hasattr(os, "getuid") else "user"
    k32 = ctypes.windll.kernel32
    advapi32 = ctypes.windll.advapi32

    k32.GetCurrentProcess.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(k32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
        return ""
    try:
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(token, TOKEN_USER_CLASS, None, 0, ctypes.byref(needed))
        if needed.value == 0:
            return ""
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(token, TOKEN_USER_CLASS, buf, needed.value, ctypes.byref(needed)):
            return ""
        tu = ctypes.cast(buf, ctypes.POINTER(_TOKEN_USER)).contents
        sid_ptr = ctypes.c_wchar_p()
        if not advapi32.ConvertSidToStringSidW(tu.User.Sid, ctypes.byref(sid_ptr)):
            return ""
        try:
            return str(sid_ptr.value or "")
        finally:
            if sid_ptr:
                k32.LocalFree(sid_ptr)
    finally:
        k32.CloseHandle(token)


class NamedMutex:
    """Windows Named Mutex wrapper for single-instance and per-profile launch serialization."""

    def __init__(self, name: str) -> None:
        self.name = name
        self._handle: int | None = None
        self.acquired: bool = False
        self.already_exists: bool = False

    def acquire(self) -> bool:
        if os.name != "nt":
            self.acquired = True
            return True
        k32 = ctypes.windll.kernel32
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        k32.CreateMutexW.restype = wintypes.HANDLE
        k32.SetLastError(0)
        h = k32.CreateMutexW(None, False, self.name)
        if not h:
            self.acquired = False
            return False
        err = ctypes.GetLastError()
        self.already_exists = err == ERROR_ALREADY_EXISTS
        if self.already_exists:
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle(h)
            self._handle = None
            self.acquired = False
            return False
        self._handle = h
        self.acquired = True
        return True

    def release(self) -> None:
        if os.name != "nt" or not self._handle:
            return
        k32 = ctypes.windll.kernel32
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle(self._handle)
        self._handle = None
        self.acquired = False

    def __enter__(self) -> "NamedMutex":
        self.acquire()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


def wait_for_mutex_release(name: str, timeout_s: float = 5.0) -> bool:
    """Wait up to timeout_s for an existing named mutex to be released."""
    deadline = time.monotonic() + max(0.0, float(timeout_s))
    while True:
        probe = NamedMutex(name)
        if probe.acquire():
            probe.release()
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.15)


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wintypes.BOOL),
    ]


def _make_user_sid_security_attributes(sid: str) -> tuple[_SECURITY_ATTRIBUTES | None, ctypes.c_void_p]:
    """Create a SECURITY_ATTRIBUTES granting Generic All strictly to the current user SID."""
    if os.name != "nt" or not sid:
        return None, ctypes.c_void_p()
    advapi32 = ctypes.windll.advapi32
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

    sddl = f"D:P(A;;GA;;;{sid})"
    sd = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, SDDL_REVISION_1, ctypes.byref(sd), None
    ):
        return None, ctypes.c_void_p()
    sa = _SECURITY_ATTRIBUTES()
    sa.nLength = ctypes.sizeof(_SECURITY_ATTRIBUTES)
    sa.lpSecurityDescriptor = sd
    sa.bInheritHandle = False
    return sa, sd


def send_pipe_message(pipe_name: str, payload: dict[str, Any], timeout_ms: int = 2000) -> dict[str, Any] | None:
    """Send a JSON message to a local Named Pipe server and read its JSON response."""
    if os.name != "nt":
        return None
    full_name = pipe_name if pipe_name.startswith("\\\\.\\pipe\\") else f"\\\\.\\pipe\\{pipe_name}"
    k32 = ctypes.windll.kernel32
    k32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
    k32.WaitNamedPipeW.restype = wintypes.BOOL
    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.WriteFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    k32.WriteFile.restype = wintypes.BOOL
    k32.ReadFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    k32.ReadFile.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]

    deadline = time.monotonic() + max(0.2, timeout_ms / 1000.0)
    h = INVALID_HANDLE_VALUE
    while time.monotonic() < deadline:
        h = k32.CreateFileW(
            full_name,
            GENERIC_READ | GENERIC_WRITE,
            0,
            None,
            OPEN_EXISTING,
            0,
            None,
        )
        if h != INVALID_HANDLE_VALUE and h:
            break
        err = ctypes.GetLastError()
        if err == ERROR_PIPE_BUSY:
            k32.WaitNamedPipeW(full_name, 200)
        else:
            time.sleep(0.05)

    if h == INVALID_HANDLE_VALUE or not h:
        return None
    try:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        written = wintypes.DWORD(0)
        if not k32.WriteFile(h, raw, len(raw), ctypes.byref(written), None):
            return None
        buf = ctypes.create_string_buffer(65536)
        read_n = wintypes.DWORD(0)
        if not k32.ReadFile(h, buf, len(buf), ctypes.byref(read_n), None):
            return None
        return json.loads(buf.raw[: int(read_n.value)].decode("utf-8"))
    except Exception:
        return None
    finally:
        k32.CloseHandle(h)


class SingleInstancePipeServer:
    """User-SID-restricted Named Pipe server for passing single-instance activation requests."""

    def __init__(self, pipe_name: str, handler: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
        self.pipe_name = pipe_name if pipe_name.startswith("\\\\.\\pipe\\") else f"\\\\.\\pipe\\{pipe_name}"
        self._handler = handler
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_error: str = ""

    def start(self) -> bool:
        if os.name != "nt":
            return False
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve, name="ma-pipe-server", daemon=True)
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            # Poke the pipe locally to unblock ConnectNamedPipe promptly
            send_pipe_message(self.pipe_name, {"action": "_stop"}, timeout_ms=400)
            self._thread.join(timeout=1.5)

    def _serve(self) -> None:
        k32 = ctypes.windll.kernel32
        k32.CreateNamedPipeW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
        ]
        k32.CreateNamedPipeW.restype = wintypes.HANDLE
        k32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        k32.ConnectNamedPipe.restype = wintypes.BOOL
        k32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
        k32.ReadFile.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.c_void_p,
        ]
        k32.ReadFile.restype = wintypes.BOOL
        k32.WriteFile.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.c_void_p,
        ]
        k32.WriteFile.restype = wintypes.BOOL
        k32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.LocalFree.argtypes = [ctypes.c_void_p]

        sid = get_current_user_sid()
        sa, sd = _make_user_sid_security_attributes(sid)
        if sa is None or not sd:
            self.last_error = "Failed to build user-SID security descriptor for named pipe."
            return
        try:
            while not self._stop.is_set():
                pipe_mode = PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS
                h = k32.CreateNamedPipeW(
                    self.pipe_name,
                    PIPE_ACCESS_DUPLEX,
                    pipe_mode,
                    1,
                    65536,
                    65536,
                    500,
                    ctypes.byref(sa),
                )
                if h == INVALID_HANDLE_VALUE or not h:
                    self.last_error = f"CreateNamedPipeW failed ({ctypes.GetLastError()})"
                    time.sleep(0.2)
                    continue
                try:
                    connected = k32.ConnectNamedPipe(h, None)
                    if not connected and ctypes.GetLastError() != ERROR_PIPE_CONNECTED:
                        continue
                    buf = ctypes.create_string_buffer(65536)
                    read_n = wintypes.DWORD(0)
                    ok = k32.ReadFile(h, buf, len(buf), ctypes.byref(read_n), None)
                    if not ok or read_n.value == 0:
                        continue
                    try:
                        req = json.loads(buf.raw[: int(read_n.value)].decode("utf-8"))
                    except Exception:
                        req = {}
                    if req.get("action") == "_stop" and self._stop.is_set():
                        resp = {"ok": True, "stopping": True}
                    else:
                        try:
                            resp = self._handler(req)
                        except Exception as exc:
                            resp = {"ok": False, "error": str(exc)}
                    out = json.dumps(resp, ensure_ascii=False).encode("utf-8")
                    written = wintypes.DWORD(0)
                    k32.WriteFile(h, out, len(out), ctypes.byref(written), None)
                    k32.FlushFileBuffers(h)
                finally:
                    k32.DisconnectNamedPipe(h)
                    k32.CloseHandle(h)
        finally:
            if sd:
                k32.LocalFree(sd)


# ---------------------------------------------------------------------------
# pythonw.exe Safety, Logging, MessageBoxW & Real Python Resolver
# ---------------------------------------------------------------------------


def is_windows_apps_stub(path: str | Path) -> bool:
    """Detect Microsoft Store WindowsApps zero-byte execution alias stubs."""
    s = str(path or "").strip()
    if not s:
        return True
    low = s.replace("/", "\\").lower()
    if "\\microsoft\\windowsapps\\" in low:
        return True
    p = Path(s)
    try:
        if not p.is_file():
            return True
        if p.stat().st_size == 0:
            return True
    except OSError:
        return True
    return False


def _iter_registry_python_dirs() -> list[Path]:
    """Read installed Python directories from HKCU/HKLM PythonCore registry keys."""
    if os.name != "nt" or winreg is None:
        return []
    found: list[Path] = []
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for root_key in (r"SOFTWARE\Python\PythonCore", r"SOFTWARE\WOW6432Node\Python\PythonCore"):
            try:
                with winreg.OpenKey(hive, root_key) as base:
                    idx = 0
                    while True:
                        try:
                            sub = winreg.EnumKey(base, idx)
                            idx += 1
                        except OSError:
                            break
                        try:
                            with winreg.OpenKey(base, f"{sub}\\InstallPath") as ip:
                                val, _ = winreg.QueryValueEx(ip, "")
                                if val:
                                    found.append(Path(str(val)))
                        except OSError:
                            continue
            except OSError:
                continue
    return found


def find_real_pythonw() -> tuple[str, list[str]]:
    """
    Find a real GUI-less pythonw.exe (or pyw -3) for Windows .lnk shortcuts,
    explicitly rejecting Microsoft Store WindowsApps stubs.
    """
    exe = Path(sys.executable)
    candidates: list[tuple[str, list[str]]] = []
    if exe.name.lower() == "pythonw.exe":
        candidates.append((str(exe), []))
    candidates.append((str(exe.with_name("pythonw.exe")), []))
    for d in _iter_registry_python_dirs():
        candidates.append((str(d / "pythonw.exe"), []))
    for which_name, extra in (("pyw", ["-3"]), ("pythonw", [])):
        found = shutil.which(which_name)
        if found:
            candidates.append((found, extra))

    for cand, pre_args in candidates:
        if not is_windows_apps_stub(cand):
            return cand, pre_args
    return str(exe), []


def show_message_box(title: str, message: str, flags: int = MB_OK | MB_ICONERROR) -> None:
    """Display a native Windows MessageBoxW alert safely."""
    if os.name != "nt":
        return
    try:
        user32 = ctypes.windll.user32
        user32.MessageBoxW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT]
        user32.MessageBoxW.restype = ctypes.c_int
        user32.MessageBoxW(None, str(message), str(title), int(flags))
    except Exception:
        pass


class _LoggerStream(io.TextIOBase):
    """Minimal write-only stream that routes stdout/stderr into Python logging."""

    def __init__(self, logger: logging.Logger, level: int) -> None:
        self._logger = logger
        self._level = level

    def write(self, s: str) -> int:
        if s:
            txt = s.rstrip("\r\n")
            if txt:
                self._logger.log(self._level, txt)
        return len(s)

    def flush(self) -> None:
        return None


def install_pythonw_safety(
    log_dir: Path,
    app_title: str = "Multi-Antigravity",
    log_name: str = "multi-antigravity.log",
    show_crash_dialog: bool = True,
) -> Path:
    """
    Configure rotating UTF-8 logging, redirect missing pythonw stdout/stderr streams,
    and install sys.excepthook + threading.excepthook so silent crashes surface clearly.
    """
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / log_name
    logger = logging.getLogger("multi_antigravity")
    logger.setLevel(logging.INFO)

    if not any(isinstance(h, logging.handlers.RotatingFileHandler) for h in logger.handlers):
        try:
            handler = logging.handlers.RotatingFileHandler(
                str(log_path),
                maxBytes=2 * 1024 * 1024,
                backupCount=3,
                encoding="utf-8",
            )
            handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
            logger.addHandler(handler)
        except OSError:
            pass

    if sys.stdout is None:
        sys.stdout = _LoggerStream(logger, logging.INFO)  # type: ignore[assignment]
    if sys.stderr is None:
        sys.stderr = _LoggerStream(logger, logging.ERROR)  # type: ignore[assignment]

    def _handle_exc(exc_type: Any, exc_value: Any, exc_tb: Any) -> None:
        import traceback

        tb_text = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        logger.error("Unhandled exception:\n%s", tb_text)
        if show_crash_dialog:
            show_message_box(
                app_title,
                f"An unexpected error occurred:\n\n{exc_value}\n\nLog file:\n{log_path}",
                MB_OK | MB_ICONERROR,
            )

    def _handle_thread_exc(args: threading.ExceptHookArgs) -> None:
        import traceback

        tb_text = "".join(traceback.format_exception(args.exc_type, args.exc_value, args.exc_traceback))
        logger.error("Unhandled thread exception (%s):\n%s", getattr(args.thread, "name", "?"), tb_text)

    sys.excepthook = _handle_exc
    threading.excepthook = _handle_thread_exc
    return log_path


# ---------------------------------------------------------------------------
# Administrator Helper (Discrete --admin-repair ONLY — Never Elevate App/UI!)
# ---------------------------------------------------------------------------


def is_admin() -> bool:
    """Return True if the current process has elevated Windows Administrator privileges."""
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def launch_elevated_admin_repair(
    python_exe: str | Path,
    cli_script: str | Path,
    app_dir: Path,
    target_user_sid: str | None = None,
) -> tuple[bool, str]:
    """
    Launch ONLY the short-lived discrete `ag_cli.py --admin-repair` helper via UAC.
    NEVER elevates ag_server.py, Edge/Chrome --app=, or Antigravity.exe.
    """
    if os.name != "nt":
        return False, "Admin repair is only supported on Windows."
    sid = target_user_sid or get_current_user_sid()
    if not sid:
        return False, "Could not resolve current user SID."
    params = subprocess.list2cmdline(
        [
            str(Path(cli_script).resolve()),
            "--admin-repair",
            "--app-dir",
            str(app_dir.resolve()),
            "--target-user-sid",
            sid,
        ]
    )
    shell32 = ctypes.windll.shell32
    shell32.ShellExecuteW.argtypes = [
        wintypes.HWND,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.c_int,
    ]
    shell32.ShellExecuteW.restype = wintypes.HINSTANCE
    rc = shell32.ShellExecuteW(None, "runas", str(python_exe), params, str(app_dir.resolve()), 1)
    if int(rc or 0) > 32:
        return True, "Elevated repair helper launched."
    return False, f"UAC elevation cancelled or failed (code {int(rc or 0)})."


def run_admin_repair_dacls(
    app_dir: Path,
    target_user_sid: str,
    extra_dirs: list[Path] | None = None,
) -> tuple[bool, str]:
    """
    Grant full recursive ownership/access on app data directory (and optional verified subdirs)
    back to the standard user SID without descending into junctions or touching system dirs.
    """
    if os.name != "nt":
        return False, "Admin repair is only supported on Windows."
    if not re.fullmatch(r"S-1-\d+(?:-\d+)+", target_user_sid or ""):
        return False, "Invalid target user SID format."

    targets = [app_dir / "data"]
    if extra_dirs:
        targets.extend(extra_dirs)

    repaired: list[str] = []
    errors: list[str] = []
    for raw_t in targets:
        if is_reparse_point(raw_t) or has_reparse_point_or_ancestor(raw_t):
            errors.append(f"Refused unsafe target (reparse point): {raw_t}")
            continue
        t = raw_t.resolve()
        safety = check_storage_path_safety(t)
        if not safety["ok"] or is_reparse_point(t):
            errors.append(f"Refused unsafe target: {t}")
            continue
        t.mkdir(parents=True, exist_ok=True)
        cmd = [
            "icacls.exe",
            str(t),
            "/grant",
            f"*{target_user_sid}:(OI)(CI)F",
            "/T",
            "/C",
            "/L",
            "/Q",
        ]
        r = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
        )
        if r.returncode == 0:
            repaired.append(str(t))
        else:
            errors.append((r.stderr or r.stdout or f"icacls exit {r.returncode}").strip())
    if errors:
        return False, "; ".join(errors)
    return True, f"Permissions repaired for: {', '.join(repaired)}"


# ---------------------------------------------------------------------------
# Edge / Chrome Discovery (for chromeless --app= window)
# ---------------------------------------------------------------------------


def _query_app_path_registry(exe_name: str) -> Path | None:
    if os.name != "nt" or winreg is None:
        return None
    sub_key = rf"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe_name}"
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for view in (0, getattr(winreg, "KEY_WOW64_32KEY", 0), getattr(winreg, "KEY_WOW64_64KEY", 0)):
            try:
                with winreg.OpenKey(hive, sub_key, 0, winreg.KEY_READ | view) as key:
                    val, _ = winreg.QueryValueEx(key, "")
                    if val:
                        p = Path(str(val).strip('"'))
                        if p.is_file():
                            return p
            except OSError:
                continue
    return None


def detect_app_browsers() -> dict[str, Any]:
    """Locate Microsoft Edge and Google Chrome for launching the chromeless --app= UI."""
    local_app = get_real_local_appdata()
    prog = Path(os.environ.get("PROGRAMFILES") or r"C:\Program Files")
    prog_x86 = Path(os.environ.get("PROGRAMFILES(X86)") or r"C:\Program Files (x86)")

    edge_exe = _query_app_path_registry("msedge.exe")
    if edge_exe is None:
        for cand in (
            prog_x86 / "Microsoft" / "Edge" / "Application" / "msedge.exe",
            prog / "Microsoft" / "Edge" / "Application" / "msedge.exe",
            local_app / "Microsoft" / "Edge" / "Application" / "msedge.exe",
        ):
            if cand.is_file():
                edge_exe = cand
                break

    chrome_exe = _query_app_path_registry("chrome.exe")
    if chrome_exe is None:
        for cand in (
            prog / "Google" / "Chrome" / "Application" / "chrome.exe",
            prog_x86 / "Google" / "Chrome" / "Application" / "chrome.exe",
            local_app / "Google" / "Chrome" / "Application" / "chrome.exe",
        ):
            if cand.is_file():
                chrome_exe = cand
                break

    preferred_exe = str(edge_exe or chrome_exe or "")
    preferred_name = "edge" if edge_exe else ("chrome" if chrome_exe else "")
    chrome_user_data = local_app / "Google" / "Chrome" / "User Data"

    return {
        "edge_exe": str(edge_exe) if edge_exe else "",
        "chrome_exe": str(chrome_exe) if chrome_exe else "",
        "preferred_app_exe": preferred_exe,
        "preferred_name": preferred_name,
        "chrome_user_data_exists": chrome_user_data.is_dir(),
    }


def read_shortcuts_metadata(lnk_paths: list[Path]) -> dict[str, tuple[str, str]]:
    """
    Batch-read Windows .lnk TargetPath and Arguments in a single read-only
    PowerShell UTF-16LE -EncodedCommand call (stdin JSON, zero shell injection).
    Returns {norm_path(lnk_path): (target_path, arguments)}.
    """
    if os.name != "nt" or not lnk_paths:
        return {}
    clean_paths = [str(p) for p in lnk_paths if p]
    if not clean_paths:
        return {}

    ps = (
        "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; "
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$paths = @(([Console]::In.ReadToEnd() | ConvertFrom-Json).paths); "
        "$ws = New-Object -ComObject WScript.Shell; "
        "$out = @(); "
        "foreach ($p in $paths) { "
        "  try { "
        "    if (Test-Path -LiteralPath $p -PathType Leaf) { "
        "      $sc = $ws.CreateShortcut([string]$p); "
        "      $out += [PSCustomObject]@{ "
        "        path = [string]$p; "
        "        target = [string]$sc.TargetPath; "
        "        args = [string]$sc.Arguments "
        "      } "
        "    } "
        "  } catch {} "
        "}; "
        "if ($out.Count -gt 0) { @($out) | ConvertTo-Json -Compress -Depth 2 } else { '[]' }"
    )
    try:
        r = run_powershell_encoded(ps, stdin_payload={"paths": clean_paths}, timeout=15)
        raw = (r.stdout or "").strip()
        if not raw:
            return {}
        rows = json.loads(raw)
        if isinstance(rows, dict):
            rows = [rows]
    except Exception:
        return {}

    result: dict[str, tuple[str, str]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        p_str = str(row.get("path") or "").strip()
        if not p_str:
            continue
        result[norm_path(p_str)] = (
            str(row.get("target") or ""),
            str(row.get("args") or ""),
        )
    return result


def launch_detached_reset_cleanup(
    python_exe: Path,
    cli_script: Path,
    mode: str,
    wait_pid: int,
) -> None:
    """Spawn detached ag_cli.py --cleanup-reset helper passing zero filesystem paths in argv."""
    if mode not in RESET_CLEANUP_MODES:
        raise ValueError(f"Unsupported reset cleanup mode: {mode!r}")
    py_path = Path(python_exe)
    script_path = Path(cli_script)
    pid_val = int(wait_pid)
    if pid_val < 0:
        raise ValueError(f"wait_pid must be >= 0, got {pid_val}")

    argv = [
        str(py_path),
        str(script_path),
        "--cleanup-reset",
        mode,
        "--wait-pid",
        str(pid_val),
    ]
    if os.name == "nt":
        if py_path.name.lower() == "pythonw.exe":
            flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        else:
            flags = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
    else:
        flags = 0
    cwd = os.environ.get("TEMP") or str(Path.home())
    subprocess.Popen(
        argv,
        shell=False,
        close_fds=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        cwd=cwd,
        creationflags=flags,
    )


def pick_folder_dialog(initial_dir: str = "", title: str = "Select Folder") -> str:
    """Open a native Windows folder picker via PowerShell (stdin JSON, zero escaping bugs)."""
    if os.name != "nt":
        return ""
    ps = (
        "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; "
        "$cfg = [Console]::In.ReadToEnd() | ConvertFrom-Json; "
        "Add-Type -AssemblyName System.Windows.Forms; "
        "$dlg = New-Object System.Windows.Forms.FolderBrowserDialog; "
        "$dlg.Description = [string]$cfg.title; "
        "$dlg.ShowNewFolderButton = $true; "
        "if ($cfg.initialDir -and (Test-Path -LiteralPath $cfg.initialDir)) { $dlg.SelectedPath = [string]$cfg.initialDir }; "
        "$top = New-Object System.Windows.Forms.Form; $top.TopMost = $true; "
        "$res = $dlg.ShowDialog($top); "
        "$top.Dispose(); "
        "if ($res -eq [System.Windows.Forms.DialogResult]::OK) { $dlg.SelectedPath }"
    )
    try:
        r = run_powershell_encoded(
            ps,
            stdin_payload={"initialDir": initial_dir, "title": title},
            timeout=120,
        )
        return (r.stdout or "").strip()
    except Exception:
        return ""
