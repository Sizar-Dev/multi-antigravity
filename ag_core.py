#!/usr/bin/env python3
"""
Core engine for Multi-Antigravity (Windows, zero external dependencies).
Verified baseline: Google Antigravity v2.43.1 (December 2026, Windows).

Required Notice: Copyright (c) 2026 Sizar-Dev (https://github.com/Sizar-Dev)
Licensed under the PolyForm Noncommercial License 1.0.0.

Key guarantees:
  - Reuses ag_platform_win.py for all Win32 / Shell / process / junction /
    PowerShell / PE-version / credential-metadata / mutex / admin-repair ops.
  - Immutable profile IDs (^p-[0-9a-f]{8}$); Unicode/Arabic/French display names
    and rename-safe .lnk shortcuts passing --launch-id <id> via stdin-JSON PS.
  - Atomic registry.json (schema_version: 2) locked with msvcrt.locking, temp
    file strictly inside registry_path.parent (no cross-volume WinError 17),
    atomic registry.json.bak, and auto-recovery from .bak + orphan p-* dirs.
  - Child-only env isolation preserving real OS LOCALAPPDATA, launch mutex
    Local\\MultiAntigravity_Launch_<id>, optional clear_ssh_in_terminal merge,
    and strict normalized --user-data-dir= process matching.
  - Junction-safe storage migration (move/copy/connect/fresh) gated against
    running profiles, unknown-elevated processes, active updaters, and tasks.
  - Compatibility Guard using 4 MiB overlapping chunk scans cached by
    (norm_path, st_size, st_mtime_ns, st_ctime_ns) with EN/FR/AR summaries.
  - Privacy first: NEVER reads, logs, copies, or exports OAuth tokens, cookies,
    or Windows Credential Manager blobs.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterator

if os.name == "nt":
    import msvcrt
else:  # pragma: no cover - non-Windows import compatibility
    import fcntl

import ag_platform_win as win

# ---------------------------------------------------------------------------
# Brand, Version & Schema Constants
# ---------------------------------------------------------------------------

APP_NAME = "Multi-Antigravity"
APP_VERSION = "1.0.0"
VERIFIED_AG_VERSION = "2.43.1"
AUTHOR_NAME = "Sizar-Dev"
AUTHOR_URL = "https://github.com/Sizar-Dev"
REPO_URL = "https://github.com/Sizar-Dev/multi-antigravity"
LICENSE_NAME = "PolyForm Noncommercial License 1.0.0"
LICENSE_URL = "https://polyformproject.org/licenses/noncommercial/1.0.0"

SETTINGS_SCHEMA = 1
REGISTRY_SCHEMA = 2
PORTABLE_STORAGE_DIR_NAME = "data"
DESKTOP_STORAGE_DIR_NAME = "Multi-Antigravity-Data"
SHORTCUT_FOLDER_NAME = "Antigravity Profiles"
DEFAULT_SSH_CONNECTION = "127.0.0.1 50000 127.0.0.1 22"

SUPPORTED_LANGUAGES = ("en", "fr", "ar")
SUPPORTED_THEMES = ("dark", "light", "system")
SUPPORTED_STORAGE_MODES = ("portable", "desktop", "custom")
SUPPORTED_WINDOW_MODES = ("app", "tab")
STORAGE_SWITCH_STRATEGIES = ("move", "copy", "connect", "fresh")

# Curated 8 accessible accent swatches (matching DESIGN.md)
PROFILE_ACCENT_COLORS: tuple[dict[str, str], ...] = (
    {"id": "sky", "hex": "#0a84ff", "label": "Sky"},
    {"id": "indigo", "hex": "#5e5ce6", "label": "Indigo"},
    {"id": "cyan", "hex": "#32ade6", "label": "Cyan"},
    {"id": "green", "hex": "#30d158", "label": "Green"},
    {"id": "amber", "hex": "#ffd60a", "label": "Amber"},
    {"id": "orange", "hex": "#ff9f0a", "label": "Orange"},
    {"id": "rose", "hex": "#ff375f", "label": "Rose"},
    {"id": "graphite", "hex": "#8e8e93", "label": "Graphite"},
)
PROFILE_COLOR_HEXES = frozenset(c["hex"] for c in PROFILE_ACCENT_COLORS)
DEFAULT_PROFILE_COLOR = "#0a84ff"

# Curated 14 inline-SVG icon IDs (no emoji fallback!)
PROFILE_ICON_IDS: tuple[str, ...] = (
    "briefcase",
    "home",
    "code",
    "globe",
    "layers",
    "shield",
    "star",
    "terminal",
    "user",
    "users",
    "folder",
    "compass",
    "cpu",
    "bookmark",
)
DEFAULT_PROFILE_ICON = "user"

ISOLATION_MODES: dict[str, str] = {
    "strict": "Standard Isolation (SSH_CONNECTION + AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1)",
    "ssh-only": "Compatibility Mode A (SSH_CONNECTION)",
    "force-file-only": "Compatibility Mode B (AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1)",
}

PROFILE_MODES: dict[str, str] = {
    "full": "Full Isolated (own extensions & settings)",
    "shared-ext": "Shared Extensions (junction to main, NTFS only, no Admin needed)",
}

TARGET_MODES: dict[str, str] = {
    "auto": "Auto (prefer Antigravity.exe, fallback IDE)",
    "app": "Antigravity App (Antigravity.exe)",
    "ide": "Antigravity IDE (Antigravity IDE.exe)",
}

# Read-only marker strings verified inside language_server.exe for v2.43.1
CORE_LS_MARKERS: tuple[str, ...] = (
    "shouldBypassKeyring",
    "SSH_CONNECTION",
)
SECONDARY_LS_MARKERS: tuple[str, ...] = (
    "sshDetector",
    "AGY_CLI_FORCE_FILE_TOKEN_STORAGE",
    "antigravity-oauth-token-unified",
)
EXPECTED_LS_MARKERS: tuple[str, ...] = (
    "shouldBypassKeyring",
    "sshDetector",
    "SSH_CONNECTION",
    "AGY_CLI_FORCE_FILE_TOKEN_STORAGE",
    "antigravity-oauth-token-unified",
)
MARKER_SCAN_CHUNK_BYTES = 4 * 1024 * 1024  # 4 MiB overlapping chunk scan

_LS_MARKER_CACHE_LOCK = threading.Lock()
_LS_MARKER_CACHE: dict[tuple[str, int, int, int], dict[str, bool]] = {}

# Auth/session filenames used ONLY for metadata checks (existence/size/mtime)
# and filename-based stripping during clean clones. Contents are NEVER read.
LOCAL_TOKEN_FILENAMES = (
    "antigravity-oauth-token-unified",
    "antigravity-oauth-token",
    "jetski-standalone-oauth-token-unified",
    "jetski-standalone-oauth-token",
    "oauth_creds.json",
)
AUTH_STRIP_GEMINI_FILES_LOWER = frozenset(
    fn.lower()
    for fn in LOCAL_TOKEN_FILENAMES
    + (
        "google_accounts.json",
        "antigravity-unified-session",
        "credential-user-scope",
    )
)
AUTH_STRIP_GEMINI_PREFIXES_LOWER = (
    "keyring-marker-",
    "antigravity-oauth-token",
    "jetski-standalone-oauth-token",
)
AUTH_STRIP_APPDATA_FILES_LOWER = frozenset({"credential-user-scope"})
AUTH_STRIP_NETWORK_PREFIXES_LOWER = (
    "cookies",
    "trust tokens",
    "device bound sessions",
    "transportsecurity",
    "network persistent state",
)
CLONE_SKIP_CACHE_DIRS_LOWER = frozenset(
    {
        "cache",
        "code cache",
        "gpucache",
        "gpupersistentcache",
        "grshadercache",
        "shadercache",
        "dawngraphitecache",
        "dawnwebgpucache",
        "crashes",
        "blob_storage",
        "antigravity-updater",
    }
)

# Regexes
ID_RE = re.compile(r"^p-[0-9a-f]{8}$")
LEFTOVER_KEY_RE = re.compile(r"^(?:managed|legacy):[0-9a-f]{64}$")
MAX_HIDDEN_LEFTOVER_KEYS = 200
LAUNCH_ID_RE = re.compile(r'--launch-id(?:\s+|=)(?:"([^"]+)"|([^\s"]+))', re.IGNORECASE)
PY_SCRIPT_ARG_RE = re.compile(
    r'"([^"\r\n]+\.pyw?)"|(?<!\S)([^\s"\r\n]+\.pyw?)(?=\s|$)',
    re.IGNORECASE,
)

# Per-path in-process lock registry paired with cross-process msvcrt.locking
_PATH_LOCKS_GUARD = threading.Lock()
_PATH_LOCKS: dict[str, threading.Lock] = {}

_HUB_AUTH_NOTE_EN = (
    "Note: AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1 targets the CLI/language_server path; "
    "Desktop AntigravityHubAuthProvider may still inspect keyring state independently. "
    "Standard Isolation ('strict') combines SSH_CONNECTION with the file-storage flag."
)
_HUB_AUTH_NOTE_FR = (
    "Note : AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1 cible le chemin CLI/language_server ; "
    "le composant bureau AntigravityHubAuthProvider peut encore consulter le trousseau séparément. "
    "L'isolation standard (« strict ») combine SSH_CONNECTION et ce drapeau de stockage fichier."
)
_HUB_AUTH_NOTE_AR = (
    "ملاحظة: المتغير AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1 يوجّه مسار CLI وlanguage_server؛ "
    "بينما قد يتعامل AntigravityHubAuthProvider في تطبيق سطح المكتب مع مخزن المفاتيح بشكل مستقل. "
    "لذلك يجمع وضع العزل الكامل (strict) بين SSH_CONNECTION وهذا المتغير معاً."
)

# ---------------------------------------------------------------------------
# General Helpers
# ---------------------------------------------------------------------------


def now_iso() -> str:
    """Return local wall-clock timestamp formatted as 'YYYY-MM-DD HH:MM:SS'."""
    return dt.datetime.now().replace(microsecond=0).isoformat(sep=" ")


def now_utc_iso() -> str:
    """Return UTC timestamp formatted as 'YYYY-MM-DDTHH:MM:SSZ'."""
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_utc_compact() -> str:
    """Return filename-safe UTC timestamp formatted as 'YYYYMMDDTHHMMSSZ'."""
    return dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def generate_profile_id(existing_ids: set[str] | None = None) -> str:
    """Generate a unique immutable profile ID matching ^p-[0-9a-f]{8}$."""
    existing = existing_ids or set()
    for _ in range(256):
        pid = f"p-{secrets.token_hex(4)}"
        if pid not in existing:
            return pid
    raise RuntimeError("Could not generate a unique profile ID.")


def is_valid_profile_id(profile_id: str) -> bool:
    """Return True iff profile_id strictly matches ^p-[0-9a-f]{8}$."""
    return bool(ID_RE.fullmatch((profile_id or "").strip()))


def human_size(num_bytes: int) -> str:
    """Format byte counts concisely for human-readable UI display."""
    val = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{int(val)} B" if unit == "B" else f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{num_bytes} B"


def get_default_app_dir() -> Path:
    """Return the Multi-Antigravity application directory."""
    return Path(__file__).resolve().parent


def compute_app_hash(app_dir: Path) -> str:
    """Compute a stable 16-hex identifier for the given application directory."""
    return hashlib.sha256(win.norm_path(app_dir).encode("utf-8")).hexdigest()[:16]


def leftover_item_key(kind: str, path: str | Path) -> str:
    """Return a privacy-safe SHA-256 fingerprint for a leftover managed or legacy folder."""
    if kind not in ("managed", "legacy"):
        raise ValueError(f"Unsupported leftover kind: {kind!r}")
    digest = hashlib.sha256(win.norm_path(path).encode("utf-8")).hexdigest()
    return f"{kind}:{digest}"


def _normalize_hidden_leftover_keys(raw: Any) -> list[str]:
    """Validate and deduplicate stored leftover acknowledgement hashes."""
    if not isinstance(raw, list):
        return []
    seen: set[str] = set()
    for item in raw:
        if isinstance(item, str):
            val = item.strip().lower()
            if LEFTOVER_KEY_RE.fullmatch(val):
                seen.add(val)
                if len(seen) >= MAX_HIDDEN_LEFTOVER_KEYS:
                    break
    return sorted(seen)


def _validate_custom_app_exe(raw_exe: Any) -> str:
    """
    Validate custom_app_exe: allow "" or a local, existing, non-UNC, non-reparse
    executable whose basename starts with 'antigravity' (case-insensitive) and ends with '.exe'.
    """
    if not isinstance(raw_exe, str):
        raise ValueError("custom_app_exe must be a string.")
    val = raw_exe.strip()
    if not val:
        return ""
    if "\x00" in val:
        raise ValueError("custom_app_exe contains invalid characters.")
    if win.is_unc_or_device_path(val):
        raise ValueError("custom_app_exe cannot be a UNC/network or device path.")
    raw_p = Path(val)
    if win.is_reparse_point(raw_p) or win.has_reparse_point_or_ancestor(raw_p):
        raise ValueError("custom_app_exe cannot be a symlink/junction or sit under a reparse point.")
    resolved = raw_p.resolve()
    if win.is_unc_or_device_path(resolved):
        raise ValueError("custom_app_exe cannot resolve to a UNC/network or device path.")
    if not resolved.is_file():
        raise ValueError(f"custom_app_exe does not exist or is not a file: {val}")
    base = resolved.name.lower()
    if not (base.startswith("antigravity") and base.endswith(".exe")):
        raise ValueError(
            "custom_app_exe basename must start with 'antigravity' and end with '.exe'."
        )
    return str(resolved)


def _text_contains_exact_path(text: str, target_dir: Path) -> bool:
    """
    Check whether a shortcut TargetPath or Arguments string references `target_dir`
    with strict path boundaries so 'profile1' never matches 'profile10'.
    """
    if not text:
        return False
    target_norm = win.norm_path(target_dir).rstrip("\\/")
    if not target_norm:
        return False
    haystack = os.path.normcase(text.replace("/", "\\"))
    escaped = re.escape(target_norm)
    pattern = re.compile(rf'(?:^|[\s"\'=]){escaped}(?=$|[\s"\'\\;,])', re.IGNORECASE)
    return bool(pattern.search(haystack))


ALLOWED_RESET_TARGET_NAMES = frozenset(
    {"settings.json", "settings.json.lock", "ui-profile", "logs"}
)


def run_reset_cleanup_targets(
    app_dir: Path,
    bootstrap_dir: Path,
    local_appdata_dir: Path,
    mode: str,
    wait_pid: int,
    notify: bool = True,
    check_ui_procs: bool = True,
    timeout_s: float = 25.0,
) -> dict[str, Any]:
    """
    Pure post-exit reset cleanup routine operating ONLY on hardcoded target names
    ('settings.json', 'settings.json.lock', 'ui-profile', 'logs') with pre-resolve
    reparse checks. Never touches profiles/, registry.json*, backups/, or .gemini.
    """
    if mode not in win.RESET_CLEANUP_MODES:
        raise ValueError(f"Unsupported reset cleanup mode: {mode!r}")

    keep_paths = mode.endswith("_keep_paths")
    is_full = mode.startswith("full_reset")
    app_hash = compute_app_hash(app_dir)
    mutex = win.NamedMutex(f"Local\\MultiAntigravity_ResetCleanup_{app_hash}")
    if not mutex.acquire():
        return {
            "ok": False,
            "code": "already_running",
            "mode": mode,
            "keep_paths": keep_paths,
            "removed": [],
            "skipped": [],
            "locked": [],
            "errors": ["Another reset cleanup is already running."],
            "remaining_ui_pids": [],
        }

    removed: list[str] = []
    skipped: list[dict[str, str]] = []
    locked: list[str] = []
    errors: list[str] = []
    remaining_ui_pids: list[int] = []

    try:
        overall_deadline = time.monotonic() + max(0.5, float(timeout_s))

        if int(wait_pid) > 0:
            pid_deadline = min(overall_deadline, time.monotonic() + 15.0)
            while win.is_process_alive(int(wait_pid)):
                if time.monotonic() >= pid_deadline:
                    msg = f"Server process PID {int(wait_pid)} did not exit in time; cleanup aborted safely."
                    errors.append(msg)
                    locked.append(f"pid:{int(wait_pid)}")
                    if notify:
                        win.show_message_box(
                            f"{APP_NAME} — Reset Deferred",
                            f"{msg}\n\nClose {APP_NAME} completely and retry, or remove "
                            r"%LOCALAPPDATA%\Multi-Antigravity\ui-profile manually.",
                            win.MB_OK | win.MB_ICONWARNING,
                        )
                    return {
                        "ok": False,
                        "mode": mode,
                        "keep_paths": keep_paths,
                        "removed": removed,
                        "skipped": skipped,
                        "locked": locked,
                        "errors": errors,
                        "remaining_ui_pids": remaining_ui_pids,
                    }
                time.sleep(0.2)

        raw_app = Path(app_dir)
        raw_boot = Path(bootstrap_dir)
        raw_local = Path(local_appdata_dir)
        for base_label, raw_base in (
            ("app_dir", raw_app),
            ("bootstrap_dir", raw_boot),
            ("local_appdata_dir", raw_local),
        ):
            if win.is_reparse_point(raw_base) or win.has_reparse_point_or_ancestor(raw_base):
                msg = f"Refused cleanup because {base_label} is or sits under a reparse point: {raw_base}"
                errors.append(msg)
                skipped.append({"path": str(raw_base), "reason": "reparse_point"})
                if notify:
                    win.show_message_box(
                        f"{APP_NAME} — Reset Aborted",
                        f"{msg}\n\nNo files were deleted.",
                        win.MB_OK | win.MB_ICONWARNING,
                    )
                return {
                    "ok": False,
                    "mode": mode,
                    "keep_paths": keep_paths,
                    "removed": removed,
                    "skipped": skipped,
                    "locked": locked,
                    "errors": errors,
                    "remaining_ui_pids": remaining_ui_pids,
                }

        targets: list[tuple[str, Path, str, Path]] = []
        if not keep_paths:
            targets.append(("settings.json", raw_boot / "settings.json", "file", raw_boot))
            targets.append(("settings.json.lock", raw_boot / "settings.json.lock", "file", raw_boot))
        ui_profile_target = raw_local / "ui-profile"
        targets.append(("ui-profile", ui_profile_target, "dir", raw_local))
        if is_full:
            targets.append(("server_logs", raw_local / "logs", "dir", raw_local))
            targets.append(("manager_logs", raw_boot / "logs", "dir", raw_boot))

        if check_ui_procs and ui_profile_target.exists() and not win.is_reparse_point(ui_profile_target):
            while True:
                remaining_ui_pids = win.list_ui_profile_browser_processes(ui_profile_target)
                if not remaining_ui_pids or time.monotonic() >= overall_deadline:
                    break
                time.sleep(0.25)

        for label, raw_target, kind, raw_base in targets:
            if raw_target.name not in ALLOWED_RESET_TARGET_NAMES:
                skipped.append({"path": str(raw_target), "reason": "disallowed_name"})
                errors.append(f"Refused unexpected reset target name: {raw_target}")
                continue
            if win.norm_path(raw_target.parent) != win.norm_path(raw_base):
                skipped.append({"path": str(raw_target), "reason": "parent_mismatch"})
                errors.append(f"Refused target outside expected parent: {raw_target}")
                continue
            if win.is_reparse_point(raw_target) or win.has_reparse_point_or_ancestor(raw_target):
                skipped.append({"path": str(raw_target), "reason": "reparse_point"})
                continue
            if not raw_target.exists():
                skipped.append({"path": str(raw_target), "reason": "missing"})
                continue

            resolved_base = raw_base.resolve()
            resolved_target = raw_target.resolve()
            if resolved_target.parent != resolved_base or resolved_target.name != raw_target.name:
                skipped.append({"path": str(raw_target), "reason": "resolve_mismatch"})
                errors.append(f"Refused target whose resolved location shifted: {raw_target}")
                continue

            if label == "ui-profile" and remaining_ui_pids:
                locked.append(str(raw_target))
                errors.append(
                    f"UI browser window still using %LOCALAPPDATA%\\{APP_NAME}\\ui-profile "
                    f"(PID: {', '.join(str(p) for p in remaining_ui_pids)})."
                )
                continue

            delay = 0.15
            while True:
                if win.is_reparse_point(raw_target):
                    skipped.append({"path": str(raw_target), "reason": "reparse_point"})
                    break
                try:
                    if kind == "file":
                        raw_target.unlink(missing_ok=True)
                    else:
                        win.safe_remove_dir(raw_target)
                    if not raw_target.exists() and not win.is_reparse_point(raw_target):
                        removed.append(str(raw_target))
                        break
                    raise OSError(f"Target still exists after removal: {raw_target}")
                except OSError as exc:
                    if time.monotonic() >= overall_deadline:
                        locked.append(str(raw_target))
                        errors.append(f"Still locked ({raw_target}): {exc}")
                        break
                    time.sleep(min(delay, max(0.05, overall_deadline - time.monotonic())))
                    delay = min(1.0, delay * 1.5)

        ok = len(locked) == 0 and len(errors) == 0
        if notify:
            if ok:
                win.show_message_box(
                    APP_NAME,
                    "Reset complete. Your profiles, registry, and backups were kept safe.\n\n"
                    f"You can reopen {APP_NAME} now.",
                    win.MB_OK | win.MB_ICONINFORMATION,
                )
            else:
                detail = "\n".join(f"- {e}" for e in errors[:6])
                win.show_message_box(
                    f"{APP_NAME} — Reset Partially Complete",
                    "Some files were still in use and could not be removed:\n"
                    f"{detail}\n\n"
                    f"Close the {APP_NAME} window and remove "
                    rf"%LOCALAPPDATA%\{APP_NAME}\ui-profile manually if needed.",
                    win.MB_OK | win.MB_ICONWARNING,
                )
        return {
            "ok": ok,
            "mode": mode,
            "keep_paths": keep_paths,
            "removed": removed,
            "skipped": skipped,
            "locked": locked,
            "errors": errors,
            "remaining_ui_pids": remaining_ui_pids,
        }
    finally:
        mutex.release()


def _get_thread_lock(lock_key: str) -> threading.Lock:
    with _PATH_LOCKS_GUARD:
        lk = _PATH_LOCKS.get(lock_key)
        if lk is None:
            lk = threading.Lock()
            _PATH_LOCKS[lock_key] = lk
        return lk


@contextlib.contextmanager
def file_lock(
    lock_path: Path,
    timeout_s: float = 5.0,
    retry_initial_s: float = 0.01,
    retry_max_s: float = 0.15,
) -> Iterator[None]:
    """
    Acquire an exclusive cross-process file lock using msvcrt.locking on Windows
    (fcntl.flock on POSIX) with retry backoff, plus an in-process thread lock.
    The lock file is never unlinked while in use to prevent split-brain races.
    """
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    thread_lk = _get_thread_lock(win.norm_path(lock_path))
    deadline = time.monotonic() + max(0.2, timeout_s)
    delay = retry_initial_s

    if not thread_lk.acquire(timeout=max(0.2, timeout_s)):
        raise TimeoutError(f"Timed out waiting for in-process lock: {lock_path}")

    fh = None
    locked = False
    try:
        fh = open(lock_path, "a+b")
        fh.seek(0, os.SEEK_END)
        if fh.tell() == 0:
            fh.write(b"0")
            fh.flush()

        while True:
            try:
                fh.seek(0)
                if os.name == "nt":
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:  # pragma: no cover
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except OSError as exc:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Timed out acquiring file lock on {lock_path}: {exc}") from exc
                time.sleep(delay)
                delay = min(retry_max_s, delay * 1.6)
        yield
    finally:
        if fh is not None:
            try:
                if locked:
                    fh.seek(0)
                    if os.name == "nt":
                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                    else:  # pragma: no cover
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                fh.close()
            except OSError:
                pass
        thread_lk.release()


def read_json_safe(path: Path, default: Any = None) -> Any:
    """Read UTF-8 JSON file returning `default` on missing or corrupt content."""
    try:
        if not path.is_file():
            return default
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _is_valid_registry_payload(data: Any) -> bool:
    return isinstance(data, dict) and isinstance(data.get("profiles"), list)


def atomic_write_json(
    path: Path,
    data: dict[str, Any],
    *,
    make_backup: bool = False,
    use_lock: bool = False,
    lock_timeout_s: float = 5.0,
) -> None:
    """
    Atomically write JSON via a temp file strictly inside `path.parent`
    (preventing cross-volume WinError 17). When `make_backup=True`, copies an
    existing valid JSON file to `<name>.bak` atomically before replacing.
    """
    path.parent.mkdir(parents=True, exist_ok=True)

    def _do_write() -> None:
        if make_backup and path.is_file():
            existing_valid = read_json_safe(path, None)
            if _is_valid_registry_payload(existing_valid) or (
                not path.name.lower().endswith("registry.json") and isinstance(existing_valid, dict)
            ):
                bak_path = path.with_name(f"{path.name}.bak")
                bak_fd, bak_tmp = tempfile.mkstemp(
                    prefix=f".{bak_path.name}.",
                    suffix=".tmp",
                    dir=str(path.parent),
                )
                try:
                    raw_existing = path.read_bytes()
                    with os.fdopen(bak_fd, "wb") as bf:
                        bf.write(raw_existing)
                        bf.flush()
                        os.fsync(bf.fileno())
                    os.replace(bak_tmp, bak_path)
                except Exception:
                    try:
                        os.unlink(bak_tmp)
                    except OSError:
                        pass
                    raise

        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{path.name}.",
            suffix=".tmp",
            dir=str(path.parent),
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_name, path)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    if use_lock:
        with file_lock(path.with_name(f"{path.name}.lock"), timeout_s=lock_timeout_s):
            _do_write()
    else:
        _do_write()


# ---------------------------------------------------------------------------
# Argument Parsing Helpers (Rename-Safe Shortcuts)
# ---------------------------------------------------------------------------


def extract_launch_id(args: str) -> str:
    """Extract and validate an immutable --launch-id value from shortcut arguments."""
    m = LAUNCH_ID_RE.search(args or "")
    if not m:
        return ""
    raw = next((g for g in m.groups() if g), "").strip()
    return raw if is_valid_profile_id(raw) else ""


def extract_python_script_from_args(args: str) -> str:
    """
    Regex-extract ONLY the .py/.pyw script path from shortcut Arguments.
    Never call norm_path() on the full args string (breaks flags & quotes).
    """
    if not args:
        return ""
    # Prefer any match appearing before --launch-id so extra flags never shadow it
    m_lid = LAUNCH_ID_RE.search(args)
    search_space = args[: m_lid.start()] if m_lid else args
    m = PY_SCRIPT_ARG_RE.search(search_space)
    if not m and m_lid:
        m = PY_SCRIPT_ARG_RE.search(args)
    if not m:
        return ""
    return next((g for g in m.groups() if g), "").strip()


# ---------------------------------------------------------------------------
# Antigravity Installation & Auth Metadata Inspection (NO SECRETS READ)
# ---------------------------------------------------------------------------


def _count_ext_entries(ext_dir: Path) -> int:
    if not ext_dir.is_dir() or win.is_reparse_point(ext_dir):
        return 0
    try:
        return sum(1 for p in ext_dir.iterdir() if p.is_dir() and not p.name.startswith("."))
    except OSError:
        return 0


def count_conversations_ro(db_path: Path) -> int | None:
    """Safely read row count of conversation_summaries using read-only SQLite URI."""
    if not db_path.is_file():
        return None
    try:
        uri = f"{db_path.resolve().as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=1.5)
        try:
            cur = conn.execute("SELECT COUNT(*) FROM conversation_summaries")
            row = cur.fetchone()
            return int(row[0]) if row else 0
        finally:
            conn.close()
    except Exception:
        return None


def detect_antigravity_installs() -> dict[str, Any]:
    """Locate Antigravity App, Antigravity IDE, agy CLI, and browsers dynamically."""
    local_app = win.get_real_local_appdata()
    prog_files = Path(os.environ.get("PROGRAMFILES") or r"C:\Program Files")
    prog_files_x86 = Path(os.environ.get("PROGRAMFILES(X86)") or r"C:\Program Files (x86)")

    app_candidates = [
        local_app / "Programs" / "Antigravity" / "Antigravity.exe",
        prog_files / "Antigravity" / "Antigravity.exe",
        prog_files_x86 / "Antigravity" / "Antigravity.exe",
    ]
    ide_candidates = [
        local_app / "Programs" / "Antigravity IDE" / "Antigravity IDE.exe",
        prog_files / "Antigravity IDE" / "Antigravity IDE.exe",
        prog_files_x86 / "Antigravity IDE" / "Antigravity IDE.exe",
    ]

    app_exe = next((p for p in app_candidates if p.is_file()), None)
    if app_exe is None:
        w = shutil.which("antigravity.exe") or shutil.which("antigravity")
        if w and Path(w).suffix.lower() == ".exe":
            app_exe = Path(w)

    ide_exe = next((p for p in ide_candidates if p.is_file()), None)
    if ide_exe is None:
        w = shutil.which("antigravity-ide.exe")
        if w:
            ide_exe = Path(w)

    agy_cli = shutil.which("agy")
    browsers = win.detect_app_browsers()
    app_ver_info = win.get_pe_version_info(app_exe) if app_exe else {"file_version": "", "product_version": "", "source": "none"}
    ide_ver_info = win.get_pe_version_info(ide_exe) if ide_exe else {"file_version": "", "product_version": "", "source": "none"}

    return {
        "app_exe": str(app_exe) if app_exe else "",
        "app_version": app_ver_info["file_version"] or app_ver_info["product_version"] or "",
        "app_version_source": app_ver_info["source"],
        "ide_exe": str(ide_exe) if ide_exe else "",
        "ide_version": ide_ver_info["file_version"] or ide_ver_info["product_version"] or "",
        "ide_version_source": ide_ver_info["source"],
        "agy_cli": agy_cli or "",
        "edge_exe": browsers["edge_exe"],
        "chrome_exe": browsers["chrome_exe"],
        "chrome_user_data_exists": browsers["chrome_user_data_exists"],
        "real_userprofile": str(win.get_real_userprofile()),
        "real_appdata": str(win.get_real_appdata()),
        "real_local_appdata": str(local_app),
        "desktop_dir": str(win.get_desktop_dir()),
        "start_menu_dir": str(win.get_start_menu_programs_dir()),
    }


def check_main_antigravity_info() -> dict[str, Any]:
    """Inspect primary Antigravity paths and Credential Manager target metadata (NO secrets)."""
    up = win.get_real_userprofile()
    ad = win.get_real_appdata()
    gem = up / ".gemini"
    ag = gem / "antigravity"
    roam = ad / "Antigravity"
    cred_meta = win.list_credential_targets_metadata()
    cred_targets = sorted({str(item["target"]) for item in cred_meta if item.get("target")})
    db_path = ag / "conversation_summaries.db"
    ext_dir = up / ".antigravity" / "extensions"
    ide_ext_dir = up / ".antigravity-ide" / "extensions"
    legacy_dir = up / "AntigravityProfiles"
    return {
        "gemini_dir": str(gem),
        "antigravity_dir": str(ag),
        "roaming_dir": str(roam),
        "extensions_dir": str(ext_dir),
        "extensions_count": _count_ext_entries(ext_dir),
        "ide_extensions_dir": str(ide_ext_dir),
        "ide_extensions_count": _count_ext_entries(ide_ext_dir),
        "has_db": db_path.is_file(),
        "conversation_count": count_conversations_ro(db_path),
        "has_unified_session_flag": (gem / "antigravity-unified-session").exists(),
        "has_credential_scope": (roam / "credential-user-scope").is_file(),
        "credential_targets": cred_targets,
        "credential_metadata": cred_meta,
        "uses_unified_keyring": any("antigravity-unified" in t.lower() for t in cred_targets),
        "legacy_profiles_dir": str(legacy_dir),
        "legacy_profiles_exists": legacy_dir.is_dir(),
    }


def inspect_profile_auth_state(profile_dir: Path) -> dict[str, Any]:
    """Inspect ONLY filenames, sizes, and timestamps of auth markers (NO contents read)."""
    gem = profile_dir / ".gemini"
    roam = profile_dir / "AppData" / "Roaming" / "Antigravity"
    token_files: list[dict[str, Any]] = []
    if gem.is_dir():
        for fn in LOCAL_TOKEN_FILENAMES:
            fp = gem / fn
            if fp.is_file():
                try:
                    st = fp.stat()
                    token_files.append(
                        {
                            "name": fn,
                            "size": st.st_size,
                            "mtime": dt.datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"),
                        }
                    )
                except OSError:
                    continue

    keyring_markers: list[str] = []
    if gem.is_dir():
        try:
            for p in gem.iterdir():
                if p.name.startswith("keyring-marker-"):
                    keyring_markers.append(p.name)
        except OSError:
            pass

    unified_flag = gem / "antigravity-unified-session"
    has_unified_flag = unified_flag.exists()
    unified_flag_mtime = ""
    if has_unified_flag:
        try:
            unified_flag_mtime = dt.datetime.fromtimestamp(unified_flag.stat().st_mtime).strftime(
                "%Y-%m-%d %H:%M"
            )
        except OSError:
            pass

    has_cred_scope = (roam / "credential-user-scope").is_file()

    if token_files:
        status = "isolated-token"
        label = "Isolated file token"
    elif has_unified_flag:
        status = "needs-resignin"
        label = "Legacy keyring flag (sign in once)"
    else:
        status = "ready"
        label = "Ready (sign in on first launch)"

    return {
        "status": status,
        "label": label,
        "token_files": token_files,
        "keyring_markers": sorted(keyring_markers),
        "has_unified_session_flag": has_unified_flag,
        "unified_session_flag_mtime": unified_flag_mtime,
        "has_credential_scope": has_cred_scope,
    }


# ---------------------------------------------------------------------------
# Rename-Safe Windows Shortcuts (stdin JSON only — zero PS interpolation!)
# ---------------------------------------------------------------------------


def create_windows_shortcut(
    lnk_path: Path,
    profile_id: str,
    cli_script: Path,
    icon_exe: str = "",
    description: str = "",
) -> tuple[bool, str]:
    """Create or update a .lnk shortcut passing immutable --launch-id <id>."""
    if os.name != "nt":
        return False, "Windows shortcuts are only supported on Windows."
    if not is_valid_profile_id(profile_id):
        return False, f"Invalid profile ID for shortcut: {profile_id}"

    target, pre_args = win.find_real_pythonw()
    if win.is_windows_apps_stub(target):
        return False, f"Could not find a real pythonw.exe (rejected WindowsApps stub: {target})."

    lnk_path.parent.mkdir(parents=True, exist_ok=True)
    resolved_script = cli_script.resolve()
    args_str = subprocess.list2cmdline([*pre_args, str(resolved_script), "--launch-id", profile_id])

    payload = {
        "lnkPath": str(lnk_path),
        "targetPath": target,
        "arguments": args_str,
        "workDir": str(resolved_script.parent),
        "iconLocation": f"{icon_exe},0" if icon_exe and Path(icon_exe).is_file() else "",
        "description": description or f"Antigravity Profile ({profile_id})",
    }
    ps = (
        "$ErrorActionPreference = 'Stop'; "
        "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; "
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$cfg = [Console]::In.ReadToEnd() | ConvertFrom-Json; "
        "$ws = New-Object -ComObject WScript.Shell; "
        "$sc = $ws.CreateShortcut([string]$cfg.lnkPath); "
        "$sc.TargetPath = [string]$cfg.targetPath; "
        "$sc.Arguments = [string]$cfg.arguments; "
        "$sc.WorkingDirectory = [string]$cfg.workDir; "
        "$sc.Description = [string]$cfg.description; "
        "if ($cfg.iconLocation) { $sc.IconLocation = [string]$cfg.iconLocation }; "
        "$sc.Save()"
    )
    r = win.run_powershell_encoded(ps, stdin_payload=payload, timeout=15)
    if r.returncode == 0 and lnk_path.is_file():
        return True, str(lnk_path)
    return False, (r.stderr or r.stdout or f"PowerShell exit {r.returncode}").strip()


def scan_shortcuts_by_profile_id(
    dirs: list[Path] | None = None,
) -> dict[str, list[dict[str, str]]]:
    """Scan shortcut directories via stdin-JSON PowerShell and group .lnk by --launch-id."""
    if os.name != "nt":
        return {}
    scan_dirs = dirs or [
        win.get_desktop_dir() / SHORTCUT_FOLDER_NAME,
        win.get_start_menu_programs_dir(),
    ]
    existing_dirs = [str(d) for d in scan_dirs if d.is_dir()]
    if not existing_dirs:
        return {}

    ps = (
        "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; "
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "$dirs = @(([Console]::In.ReadToEnd() | ConvertFrom-Json).dirs); "
        "$ws = New-Object -ComObject WScript.Shell; "
        "$out = @(); "
        "foreach ($d in $dirs) { "
        "  Get-ChildItem -LiteralPath $d -Filter '*.lnk' -ErrorAction SilentlyContinue | ForEach-Object { "
        "    try { "
        "      $sc = $ws.CreateShortcut($_.FullName); "
        "      $out += [PSCustomObject]@{ "
        "        path = [string]$_.FullName; "
        "        name = [string]$_.BaseName; "
        "        target = [string]$sc.TargetPath; "
        "        args = [string]$sc.Arguments "
        "      } "
        "    } catch {} "
        "  } "
        "}; "
        "if ($out.Count -gt 0) { @($out) | ConvertTo-Json -Compress -Depth 3 } else { '[]' }"
    )
    try:
        r = win.run_powershell_encoded(ps, stdin_payload={"dirs": existing_dirs}, timeout=15)
        raw = (r.stdout or "").strip()
        if not raw:
            return {}
        rows = json.loads(raw)
        if isinstance(rows, dict):
            rows = [rows]
    except Exception:
        return {}

    grouped: dict[str, list[dict[str, str]]] = {}
    for row in rows:
        args = str(row.get("args") or "")
        pid = extract_launch_id(args)
        if pid:
            grouped.setdefault(pid, []).append(
                {
                    "path": str(row.get("path") or ""),
                    "name": str(row.get("name") or ""),
                    "target": str(row.get("target") or ""),
                    "args": args,
                }
            )
    return grouped


# ---------------------------------------------------------------------------
# Live Compatibility Guard (4 MiB Overlapping Chunk Scan + mtime_ns/ctime_ns Cache)
# ---------------------------------------------------------------------------


def _parse_version_tuple(ver: str) -> tuple[int, ...] | None:
    parts = re.findall(r"\d+", ver or "")
    if not parts:
        return None
    return tuple(int(x) for x in parts[:4])


def _scan_file_for_markers_streaming(
    file_path: Path,
    markers: tuple[str, ...] = EXPECTED_LS_MARKERS,
    chunk_size: int = MARKER_SCAN_CHUNK_BYTES,
) -> dict[str, bool]:
    """
    Stream-scan a binary file in overlapping chunks (default 4 MiB) so large
    executables are never loaded wholly into RAM and markers split across chunk
    boundaries are always detected.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    marker_bytes = {m: m.encode("ascii") for m in markers}
    found = {m: False for m in markers}
    if not marker_bytes:
        return found

    max_len = max(len(b) for b in marker_bytes.values())
    overlap = max(0, max_len - 1)
    tail = b""

    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            window = tail + chunk
            for name, needle in marker_bytes.items():
                if not found[name] and needle in window:
                    found[name] = True
            if all(found.values()):
                break
            tail = window[-overlap:] if overlap > 0 else b""

    return found


def scan_ls_isolation_markers(
    exe_path: Path,
    *,
    chunk_size: int = MARKER_SCAN_CHUNK_BYTES,
) -> dict[str, Any]:
    """
    Read-only 4 MiB overlapping-chunk scan of resources/bin/language_server.exe,
    cached by (norm_path, st_size, st_mtime_ns, st_ctime_ns).
    """
    ls_exe = exe_path.parent / "resources" / "bin" / "language_server.exe"
    if not ls_exe.is_file():
        return {
            "exists": False,
            "path": str(ls_exe),
            "markers": {},
            "cached": False,
            "error": "language_server.exe not found",
        }
    try:
        st = ls_exe.stat()
        key = (win.norm_path(ls_exe), int(st.st_size), int(st.st_mtime_ns), int(st.st_ctime_ns))
        with _LS_MARKER_CACHE_LOCK:
            cached = _LS_MARKER_CACHE.get(key)
        if cached is not None:
            return {
                "exists": True,
                "path": str(ls_exe),
                "markers": dict(cached),
                "cached": True,
                "error": "",
            }

        markers = _scan_file_for_markers_streaming(
            ls_exe,
            markers=EXPECTED_LS_MARKERS,
            chunk_size=chunk_size,
        )
        with _LS_MARKER_CACHE_LOCK:
            _LS_MARKER_CACHE[key] = dict(markers)
        return {
            "exists": True,
            "path": str(ls_exe),
            "markers": dict(markers),
            "cached": False,
            "error": "",
        }
    except OSError as exc:
        return {
            "exists": True,
            "path": str(ls_exe),
            "markers": {},
            "cached": False,
            "error": str(exc),
        }


def inspect_antigravity_compatibility(
    installs: dict[str, Any] | None = None,
    main_info: dict[str, Any] | None = None,
    override_version: str | None = None,
    override_markers: dict[str, bool] | None = None,
    override_ls_exists: bool | None = None,
    override_updater_running: bool | None = None,
) -> dict[str, Any]:
    """Evaluate live Antigravity version, storage layout, markers, and updater state."""
    ins = installs if installs is not None else detect_antigravity_installs()
    mi = main_info if main_info is not None else check_main_antigravity_info()
    updater_active = (
        bool(override_updater_running)
        if override_updater_running is not None
        else win.is_updater_running()
    )

    diagnostics = [
        _HUB_AUTH_NOTE_EN,
    ]

    exe_str = str(ins.get("app_exe") or ins.get("ide_exe") or "").strip()
    if not exe_str:
        return {
            "status": "missing",
            "version": "",
            "verified_version": VERIFIED_AG_VERSION,
            "badge": "AG Not Found",
            "summary_en": (
                "Antigravity executable was not found. Install Antigravity or select a custom "
                "executable path in Settings & Storage."
            ),
            "summary_fr": (
                "L'exécutable Antigravity est introuvable. Installez Antigravity ou sélectionnez "
                "un chemin personnalisé dans Paramètres."
            ),
            "summary_ar": (
                "لم يتم العثور على ملف تشغيل Antigravity. ثبّت البرنامج أو حدّد مساره يدوياً "
                "من صفحة الإعدادات والتخزين."
            ),
            "issues": ["Executable missing (Antigravity.exe / Antigravity IDE.exe)."],
            "warnings": ["Antigravity updater appears to be running."] if updater_active else [],
            "diagnostics": diagnostics,
            "auth_provider_note_en": _HUB_AUTH_NOTE_EN,
            "auth_provider_note_fr": _HUB_AUTH_NOTE_FR,
            "auth_provider_note_ar": _HUB_AUTH_NOTE_AR,
            "markers": {},
            "ls_exists": False,
            "updater_running": updater_active,
            "exe": "",
            "version_source": "none",
        }

    detected_ver = override_version
    ver_source = "override"
    if detected_ver is None:
        raw_ver = str(ins.get("app_version") or ins.get("ide_version") or "").strip()
        if raw_ver and raw_ver.lower() != "unknown":
            detected_ver = raw_ver
            ver_source = str(ins.get("app_version_source") or ins.get("ide_version_source") or "installs")
        else:
            pe_info = win.get_pe_version_info(Path(exe_str))
            detected_ver = pe_info["file_version"] or pe_info["product_version"] or "unknown"
            ver_source = pe_info["source"]

    ls_scan = (
        {"exists": bool(override_ls_exists), "markers": dict(override_markers or {}), "error": "", "cached": False}
        if (override_ls_exists is not None and override_markers is not None)
        else scan_ls_isolation_markers(Path(exe_str))
    )
    ls_exists = bool(override_ls_exists) if override_ls_exists is not None else bool(ls_scan["exists"])
    markers = dict(override_markers) if override_markers is not None else dict(ls_scan["markers"])

    issues: list[str] = []
    warnings: list[str] = []

    if updater_active:
        warnings.append(
            "antigravity-updater is currently running. Avoid launching or mutating profiles until updating finishes."
        )

    if not ls_exists:
        issues.append("resources/bin/language_server.exe is missing — internal folder layout may have changed.")
    elif ls_scan.get("error") and override_markers is None:
        warnings.append(f"Could not scan language_server.exe ({ls_scan['error']}).")
    else:
        missing_core = [m for m in CORE_LS_MARKERS if not markers.get(m, False)]
        missing_opt = [m for m in SECONDARY_LS_MARKERS if not markers.get(m, False)]
        if missing_core:
            issues.append(f"Core isolation marker(s) missing in language_server.exe: {', '.join(missing_core)}.")
        if missing_opt:
            warnings.append(f"Secondary isolation marker(s) changed/missing: {', '.join(missing_opt)}.")

    gemini_dir = str(mi.get("gemini_dir") or "").strip()
    if not gemini_dir or not Path(gemini_dir).exists():
        warnings.append("Primary ~/.gemini folder not found yet (fresh install or changed path).")

    unknown_targets = [
        t
        for t in mi.get("credential_targets", [])
        if not str(t).lower().startswith("gemini:antigravity")
    ]
    if unknown_targets:
        warnings.append(f"Unexpected credential target(s) detected: {', '.join(unknown_targets)}.")

    ver_cmp = 0
    v_det = _parse_version_tuple(detected_ver)
    v_ref = _parse_version_tuple(VERIFIED_AG_VERSION)
    if v_det and v_ref:
        if v_det > v_ref:
            ver_cmp = 1
        elif v_det < v_ref:
            ver_cmp = -1

    if issues:
        status = "incompatible"
        badge = f"AG v{detected_ver} • Changed"
        summary_en = (
            f"Antigravity v{detected_ver} appears to have changed its layout or authentication mechanism. "
            "Automatic account isolation may NOT work safely — review Doctor & Help before signing in."
        )
        summary_fr = (
            f"Antigravity v{detected_ver} semble avoir modifié sa structure ou son mécanisme d'authentification. "
            "L'isolation automatique des comptes peut ne PAS fonctionner sûrement — vérifiez Diagnostic avant de vous connecter."
        )
        summary_ar = (
            f"يبدو أن الإصدار Antigravity v{detected_ver} غيّر بنيته أو طريقة المصادقة. "
            "قد لا يعمل العزل التلقائي للحسابات بأمان — راجع الفحص والمساعدة قبل تسجيل الدخول."
        )
    elif ver_cmp > 0 and not any("Secondary isolation marker" in w for w in warnings):
        status = "newer-markers-ok"
        badge = f"AG v{detected_ver} • Newer"
        summary_en = (
            f"Detected newer Antigravity v{detected_ver} (verified: v{VERIFIED_AG_VERSION}). "
            "All isolation markers are intact — test Sign In on 1 secondary profile first."
        )
        summary_fr = (
            f"Version plus récente détectée : Antigravity v{detected_ver} (vérifiée : v{VERIFIED_AG_VERSION}). "
            "Tous les marqueurs d'isolation sont présents — testez la connexion sur 1 profil secondaire d'abord."
        )
        summary_ar = (
            f"تم اكتشاف إصدار أحدث Antigravity v{detected_ver} (المتحقق منه: v{VERIFIED_AG_VERSION}). "
            "جميع علامات العزل سليمة — جرّب تسجيل الدخول على بروفايل ثانوي واحد أولاً."
        )
    elif detected_ver == "unknown" or ver_cmp != 0 or warnings:
        status = "changed-minor"
        badge = f"AG v{detected_ver} • Check"
        summary_en = (
            f"Detected Antigravity v{detected_ver} (verified: v{VERIFIED_AG_VERSION}) with minor changes or warnings. "
            "Core isolation markers are present — review Doctor & Help and test 1 secondary profile first."
        )
        summary_fr = (
            f"Antigravity v{detected_ver} détecté (vérifié : v{VERIFIED_AG_VERSION}) avec des changements mineurs ou avertissements. "
            "Les marqueurs essentiels sont présents — vérifiez Diagnostic et testez 1 profil secondaire d'abord."
        )
        summary_ar = (
            f"تم اكتشاف Antigravity v{detected_ver} (المتحقق منه: v{VERIFIED_AG_VERSION}) مع تغييرات طفيفة أو تنبيهات. "
            "علامات العزل الأساسية موجودة — راجع الفحص والمساعدة وجرّب بروفايلاً ثانوياً واحداً أولاً."
        )
    else:
        status = "verified"
        badge = f"AG v{detected_ver} • Verified"
        summary_en = f"Antigravity v{detected_ver} matches the verified layout and all isolation markers are intact."
        summary_fr = f"Antigravity v{detected_ver} correspond à la configuration vérifiée et tous les marqueurs d'isolation sont intacts."
        summary_ar = f"الإصدار Antigravity v{detected_ver} مطابق للنسخة المختبرة وجميع علامات العزل سليمة."

    return {
        "status": status,
        "version": detected_ver,
        "verified_version": VERIFIED_AG_VERSION,
        "badge": badge,
        "summary_en": summary_en,
        "summary_fr": summary_fr,
        "summary_ar": summary_ar,
        "issues": issues,
        "warnings": warnings,
        "diagnostics": diagnostics,
        "auth_provider_note_en": _HUB_AUTH_NOTE_EN,
        "auth_provider_note_fr": _HUB_AUTH_NOTE_FR,
        "auth_provider_note_ar": _HUB_AUTH_NOTE_AR,
        "markers": markers,
        "ls_exists": ls_exists,
        "ls_cached": bool(ls_scan.get("cached", False)),
        "updater_running": updater_active,
        "exe": exe_str,
        "version_source": ver_source,
    }


# ---------------------------------------------------------------------------
# ProfileRecord v2 Schema
# ---------------------------------------------------------------------------


def _normalize_color(val: Any) -> str:
    s = str(val or "").strip().lower()
    return s if s in PROFILE_COLOR_HEXES else DEFAULT_PROFILE_COLOR


def _normalize_icon(val: Any) -> str:
    s = str(val or "").strip().lower()
    return s if s in PROFILE_ICON_IDS else DEFAULT_PROFILE_ICON


@dataclass
class ProfileRecord:
    id: str
    name: str
    color: str = DEFAULT_PROFILE_COLOR
    icon: str = DEFAULT_PROFILE_ICON
    badge_label: str = ""
    notes: str = ""
    path: str = ""
    is_external: bool = False
    mode: str = "full"  # "full" | "shared-ext"
    target: str = "auto"  # "auto" | "app" | "ide"
    isolation_mode: str = "strict"  # "strict" | "ssh-only" | "force-file-only"
    created_at: str = field(default_factory=now_iso)
    last_launched_at: str = ""
    last_backup_at_utc: str = ""
    shortcut_name: str = ""
    imported_from: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProfileRecord":
        raw_id = str(data.get("id") or "").strip()
        pid = raw_id if is_valid_profile_id(raw_id) else generate_profile_id()
        return cls(
            id=pid,
            name=str(data.get("name") or pid).strip() or pid,
            color=_normalize_color(data.get("color")),
            icon=_normalize_icon(data.get("icon")),
            badge_label=str(data.get("badge_label") or "").strip()[:24],
            notes=str(data.get("notes") or "").strip(),
            path=str(data.get("path") or pid),
            is_external=bool(data.get("is_external", False)),
            mode=str(data.get("mode") if data.get("mode") in PROFILE_MODES else "full"),
            target=str(data.get("target") if data.get("target") in TARGET_MODES else "auto"),
            isolation_mode=str(
                data.get("isolation_mode") if data.get("isolation_mode") in ISOLATION_MODES else "strict"
            ),
            created_at=str(data.get("created_at") or now_iso()),
            last_launched_at=str(data.get("last_launched_at") or ""),
            last_backup_at_utc=str(data.get("last_backup_at_utc") or ""),
            shortcut_name=str(data.get("shortcut_name") or ""),
            imported_from=str(data.get("imported_from") or ""),
        )


# ---------------------------------------------------------------------------
# Terminal SSH Clearing Helper
# ---------------------------------------------------------------------------


def apply_terminal_ssh_setting(user_data_dir: Path, enabled: bool) -> tuple[bool, str]:
    """
    When enabled=True, safely merge `terminal.integrated.env.windows: {"SSH_CONNECTION": null}`
    into `<user_data_dir>/User/settings.json` without clobbering unrelated keys.
    Does nothing when enabled=False.
    """
    if not enabled:
        return True, "disabled"

    settings_file = user_data_dir / "User" / "settings.json"
    data: dict[str, Any]
    if settings_file.exists():
        loaded = read_json_safe(settings_file, None)
        if not isinstance(loaded, dict):
            return False, f"Skipped clear_ssh_in_terminal: existing {settings_file} is not valid JSON object."
        data = loaded
    else:
        data = {}

    term_key = "terminal.integrated.env.windows"
    existing_term = data.get(term_key)
    if existing_term is None:
        term_dict: dict[str, Any] = {}
    elif isinstance(existing_term, dict):
        term_dict = dict(existing_term)
    else:
        return False, f"Skipped clear_ssh_in_terminal: '{term_key}' in {settings_file} is not an object."

    if "SSH_CONNECTION" in term_dict and term_dict["SSH_CONNECTION"] is None:
        return True, "already-set"

    term_dict["SSH_CONNECTION"] = None
    data[term_key] = term_dict
    atomic_write_json(settings_file, data)
    return True, "updated"


# ---------------------------------------------------------------------------
# ProfileManager (Registry v2, Isolation, Migration, Shortcuts, Doctor)
# ---------------------------------------------------------------------------


class ProfileManager:
    """Portable, thread/process-safe Multi-Antigravity profile registry & launcher."""

    def __init__(
        self,
        app_dir: Path | None = None,
        data_dir: Path | None = None,
        storage_root_override: Path | None = None,
    ) -> None:
        self.app_dir = (app_dir or get_default_app_dir()).resolve()
        self.bootstrap_dir = (data_dir or (self.app_dir / PORTABLE_STORAGE_DIR_NAME)).resolve()
        self.bootstrap_dir.mkdir(parents=True, exist_ok=True)
        self._storage_root_override = storage_root_override.resolve() if storage_root_override else None
        self.settings_path = self.bootstrap_dir / "settings.json"
        self.settings: dict[str, Any] = self._load_settings()
        self.registry_path = self.storage_root / "registry.json"
        self.last_registry_recovery: dict[str, Any] | None = None
        self.profiles: list[ProfileRecord] = []
        self._load_registry()

    def _default_settings(self) -> dict[str, Any]:
        return {
            "schema_version": SETTINGS_SCHEMA,
            "language": "en",
            "theme": "dark",
            "onboarding_done": False,
            "storage_mode": "portable",
            "custom_storage_root": "",
            "recent_roots": [],
            "backup_root": "",
            "backup_keep_count": 7,
            "backup_reminder_days": 7,
            "window_mode": "app",
            "default_isolation_mode": "strict",
            "default_profile_mode": "full",
            "default_target_mode": "auto",
            "custom_app_exe": "",
            "create_desktop_shortcuts": True,
            "create_start_menu_shortcuts": False,
            "clear_ssh_in_terminal": False,
            "hidden_leftover_keys": [],
        }

    def _real_gemini_dir(self) -> Path:
        return win.get_real_userprofile() / ".gemini"

    def _validate_root_candidate(self, candidate: str | Path) -> dict[str, Any]:
        return win.check_storage_path_safety(
            candidate,
            forbidden_roots=[self._real_gemini_dir()],
        )

    def _load_settings(self) -> dict[str, Any]:
        base = self._default_settings()
        loaded = read_json_safe(self.settings_path, None)
        if isinstance(loaded, dict):
            for k in base:
                if k in loaded:
                    base[k] = loaded[k]
        # Normalize enum/type fields safely without rejecting an existing file on load
        base["schema_version"] = SETTINGS_SCHEMA
        if base["language"] not in SUPPORTED_LANGUAGES:
            base["language"] = "en"
        if base["theme"] not in SUPPORTED_THEMES:
            base["theme"] = "dark"
        base["onboarding_done"] = bool(base["onboarding_done"])
        if base["storage_mode"] not in SUPPORTED_STORAGE_MODES:
            base["storage_mode"] = "portable"
        base["custom_storage_root"] = str(base["custom_storage_root"] or "").strip()
        if not isinstance(base["recent_roots"], list):
            base["recent_roots"] = []
        base["recent_roots"] = [str(r) for r in base["recent_roots"] if str(r).strip()][:10]
        base["backup_root"] = str(base["backup_root"] or "").strip()
        try:
            base["backup_keep_count"] = max(1, int(base["backup_keep_count"]))
        except (TypeError, ValueError):
            base["backup_keep_count"] = 7
        try:
            base["backup_reminder_days"] = max(0, int(base["backup_reminder_days"]))
        except (TypeError, ValueError):
            base["backup_reminder_days"] = 7
        if base["window_mode"] not in SUPPORTED_WINDOW_MODES:
            base["window_mode"] = "app"
        if base["default_isolation_mode"] not in ISOLATION_MODES:
            base["default_isolation_mode"] = "strict"
        if base["default_profile_mode"] not in PROFILE_MODES:
            base["default_profile_mode"] = "full"
        if base["default_target_mode"] not in TARGET_MODES:
            base["default_target_mode"] = "auto"
        base["custom_app_exe"] = str(base["custom_app_exe"] or "").strip()
        base["create_desktop_shortcuts"] = bool(base["create_desktop_shortcuts"])
        base["create_start_menu_shortcuts"] = bool(base["create_start_menu_shortcuts"])
        base["clear_ssh_in_terminal"] = bool(base["clear_ssh_in_terminal"])
        base["hidden_leftover_keys"] = _normalize_hidden_leftover_keys(
            base.get("hidden_leftover_keys")
        )
        return base

    def update_settings(self, updates: dict[str, Any], *, active_tasks: int = 0) -> dict[str, Any]:
        """Validate and persist settings updates (rejects unsafe custom/backup roots and exe)."""
        warnings: list[str] = []
        cand = dict(self.settings)
        old_storage_mode = self.settings.get("storage_mode")
        old_custom_root = str(self.settings.get("custom_storage_root") or "").strip()
        old_backup_root = str(self.settings.get("backup_root") or "").strip()

        if "custom_storage_root" in updates:
            raw_custom = str(updates["custom_storage_root"] or "").strip()
            if raw_custom:
                safety = self._validate_root_candidate(raw_custom)
                if not safety["ok"]:
                    raise ValueError("; ".join(safety["errors"]))
                warnings.extend(safety["warnings"])
            cand["custom_storage_root"] = raw_custom

        if "storage_mode" in updates:
            sm = str(updates["storage_mode"] or "").strip()
            if sm not in SUPPORTED_STORAGE_MODES:
                raise ValueError(f"Unsupported storage_mode: {sm}")
            if sm == "custom":
                effective_custom = str(cand.get("custom_storage_root") or "").strip()
                if not effective_custom:
                    raise ValueError("custom_storage_root is required when storage_mode='custom'.")
                safety = self._validate_root_candidate(effective_custom)
                if not safety["ok"]:
                    raise ValueError("; ".join(safety["errors"]))
                warnings.extend(safety["warnings"])
            elif sm == "desktop":
                safety = self._validate_root_candidate(win.get_desktop_dir() / DESKTOP_STORAGE_DIR_NAME)
                if not safety["ok"]:
                    raise ValueError("; ".join(safety["errors"]))
                warnings.extend(safety["warnings"])
            cand["storage_mode"] = sm

        if "backup_root" in updates:
            raw_bkp = str(updates["backup_root"] or "").strip()
            if active_tasks > 0 and raw_bkp != old_backup_root:
                raise RuntimeError(
                    f"{active_tasks} background task(s) are currently active. "
                    "Wait or cancel them before changing backup_root."
                )
            if raw_bkp:
                safety = self._validate_root_candidate(raw_bkp)
                if not safety["ok"]:
                    raise ValueError("; ".join(safety["errors"]))
                warnings.extend(safety["warnings"])
            cand["backup_root"] = raw_bkp

        enum_checks = (
            ("language", SUPPORTED_LANGUAGES),
            ("theme", SUPPORTED_THEMES),
            ("window_mode", SUPPORTED_WINDOW_MODES),
            ("default_isolation_mode", tuple(ISOLATION_MODES.keys())),
            ("default_profile_mode", tuple(PROFILE_MODES.keys())),
            ("default_target_mode", tuple(TARGET_MODES.keys())),
        )
        for key, allowed in enum_checks:
            if key in updates:
                val = str(updates[key] or "").strip()
                if val not in allowed:
                    raise ValueError(f"Invalid value for {key}: {val}")
                cand[key] = val

        for bool_key in (
            "onboarding_done",
            "create_desktop_shortcuts",
            "create_start_menu_shortcuts",
            "clear_ssh_in_terminal",
        ):
            if bool_key in updates:
                cand[bool_key] = bool(updates[bool_key])

        if "backup_keep_count" in updates:
            cand["backup_keep_count"] = max(1, int(updates["backup_keep_count"]))
        if "backup_reminder_days" in updates:
            cand["backup_reminder_days"] = max(0, int(updates["backup_reminder_days"]))
        if "custom_app_exe" in updates:
            cand["custom_app_exe"] = _validate_custom_app_exe(updates["custom_app_exe"])
        if "recent_roots" in updates and isinstance(updates["recent_roots"], list):
            cand["recent_roots"] = [str(r) for r in updates["recent_roots"] if str(r).strip()][:10]

        cand["schema_version"] = SETTINGS_SCHEMA
        storage_changed = (
            cand["storage_mode"] != old_storage_mode
            or str(cand.get("custom_storage_root") or "").strip() != old_custom_root
        )
        self.settings = cand
        self.save_settings()
        if storage_changed:
            self._load_registry()
        return {"settings": dict(self.settings), "warnings": warnings}

    def save_settings(self) -> None:
        self.settings["schema_version"] = SETTINGS_SCHEMA
        atomic_write_json(self.settings_path, self.settings, use_lock=True)
        self.registry_path = self.storage_root / "registry.json"

    @property
    def storage_root(self) -> Path:
        if self._storage_root_override is not None:
            return self._storage_root_override
        mode = self.settings.get("storage_mode", "portable")
        custom = str(self.settings.get("custom_storage_root") or "").strip()
        if mode == "custom" and custom:
            return Path(custom).resolve()
        if mode == "desktop":
            return (win.get_desktop_dir() / DESKTOP_STORAGE_DIR_NAME).resolve()
        return self.bootstrap_dir

    @property
    def profiles_dir(self) -> Path:
        return self.storage_root / "profiles"

    @property
    def log_path(self) -> Path:
        return self.bootstrap_dir / "logs" / "manager.log"

    def append_log(self, msg: str, level: str = "INFO") -> None:
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            ts = now_iso()
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(f"[{ts}] [{level}] {msg}\n")
        except OSError:
            pass

    def _parse_profile_rows(self, rows: list[Any]) -> list[ProfileRecord]:
        seen: set[str] = set()
        loaded: list[ProfileRecord] = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            rec = ProfileRecord.from_dict(row)
            if rec.id in seen:
                rec.id = generate_profile_id(seen)
            seen.add(rec.id)
            loaded.append(rec)
        return loaded

    def discover_orphan_profiles(self, existing_ids: set[str] | None = None) -> list[ProfileRecord]:
        """Discover valid orphan p-<8hex> folders inside profiles_dir not yet in registry."""
        if not self.profiles_dir.is_dir():
            return []
        known_ids = set(existing_ids or set())
        orphans: list[ProfileRecord] = []
        try:
            entries = sorted(self.profiles_dir.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            return []
        for entry in entries:
            if not is_valid_profile_id(entry.name):
                continue
            if entry.name in known_ids:
                continue
            if win.is_reparse_point(entry) or not entry.is_dir():
                continue
            ext_dir = entry / ".antigravity" / "extensions"
            ide_ext_dir = entry / ".antigravity-ide" / "extensions"
            inferred_mode = (
                "shared-ext"
                if (win.is_reparse_point(ext_dir) or win.is_reparse_point(ide_ext_dir))
                else "full"
            )
            created_ts = now_iso()
            try:
                created_ts = dt.datetime.fromtimestamp(entry.stat().st_ctime).strftime("%Y-%m-%d %H:%M:%S")
            except OSError:
                pass
            orphans.append(
                ProfileRecord(
                    id=entry.name,
                    name=f"Recovered ({entry.name[-4:]})",
                    color=DEFAULT_PROFILE_COLOR,
                    icon="folder",
                    badge_label="Recovered",
                    notes="Auto-recovered orphan profile folder",
                    path=entry.name,
                    is_external=False,
                    mode=inferred_mode,
                    target="auto",
                    isolation_mode=str(self.settings.get("default_isolation_mode", "strict")),
                    created_at=created_ts,
                    shortcut_name=self._shortcut_basename(f"Recovered ({entry.name[-4:]})", entry.name),
                )
            )
            known_ids.add(entry.name)
        return orphans

    def _inspect_unlinked_dir_metadata(self, entry: Path) -> dict[str, Any]:
        """Collect read-only metadata for a validated unlinked p-<8hex> directory."""
        ext_dir = entry / ".antigravity" / "extensions"
        ide_ext_dir = entry / ".antigravity-ide" / "extensions"
        inferred_mode = (
            "shared-ext"
            if (win.is_reparse_point(ext_dir) or win.is_reparse_point(ide_ext_dir))
            else "full"
        )
        db_path = entry / ".gemini" / "antigravity" / "conversation_summaries.db"
        roam_dir = entry / "AppData" / "Roaming" / "Antigravity"
        local_state = roam_dir / "Local State"
        has_db = db_path.is_file()
        has_roam = local_state.is_file()

        last_used = ""
        for probe in (db_path, roam_dir):
            if probe.exists():
                try:
                    last_used = dt.datetime.fromtimestamp(probe.stat().st_mtime).strftime(
                        "%Y-%m-%d %H:%M:%S"
                    )
                    break
                except OSError:
                    pass

        created_at = ""
        try:
            created_at = dt.datetime.fromtimestamp(entry.stat().st_ctime).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
        except OSError:
            pass

        return {
            "id": entry.name,
            "name": f"Recovered ({entry.name[-4:]})",
            "path": str(entry.resolve()),
            "mode": inferred_mode,
            "has_db": has_db,
            "has_roam": has_roam,
            "last_used": last_used,
            "created_at": created_at,
        }

    def list_unlinked_profiles(self) -> list[dict[str, Any]]:
        """
        Read-only detection of valid p-<8hex> non-reparse directories inside
        self.profiles_dir that are NOT currently registered in self.profiles.
        NEVER writes registry.json or creates directories.
        """
        raw_pdir = self.profiles_dir
        if (
            not raw_pdir.is_dir()
            or win.is_reparse_point(raw_pdir)
            or win.has_reparse_point_or_ancestor(raw_pdir)
        ):
            return []
        registered_ids = {p.id for p in self.profiles}
        try:
            profiles_root_resolved = raw_pdir.resolve()
            entries = sorted(raw_pdir.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            return []

        results: list[dict[str, Any]] = []
        for entry in entries:
            if not is_valid_profile_id(entry.name):
                continue
            if entry.name in registered_ids:
                continue
            if win.is_reparse_point(entry) or not entry.is_dir():
                continue
            try:
                resolved = entry.resolve()
                rel = resolved.relative_to(profiles_root_resolved)
                if len(rel.parts) != 1 or resolved == profiles_root_resolved:
                    continue
            except (OSError, ValueError):
                continue
            results.append(self._inspect_unlinked_dir_metadata(entry))
        results.sort(key=lambda item: item["id"])
        return results

    def get_leftover_snapshot(
        self,
        *,
        legacy_data: dict[str, Any] | None = None,
        unlinked_data: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Compute read-only leftover folder counts and persistent button visibility state."""
        unlinked_list = unlinked_data if unlinked_data is not None else self.list_unlinked_profiles()
        legacy_obj = legacy_data if legacy_data is not None else self.detect_legacy_profiles()
        pending_legacy = [
            c
            for c in (legacy_obj.get("candidates") or [])
            if not c.get("already_imported") and (c.get("has_db") or c.get("has_roam"))
        ]
        managed_keys = {
            leftover_item_key("managed", u["path"])
            for u in unlinked_list
            if isinstance(u, dict) and u.get("path")
        }
        legacy_keys = {
            leftover_item_key("legacy", c["path"])
            for c in pending_legacy
            if isinstance(c, dict) and c.get("path")
        }
        current_keys = managed_keys | legacy_keys
        hidden_set = set(_normalize_hidden_leftover_keys(self.settings.get("hidden_leftover_keys")))
        unseen_keys = current_keys - hidden_set
        return {
            "managed_count": len(managed_keys),
            "legacy_count": len(legacy_keys),
            "total_count": len(current_keys),
            "unseen_count": len(unseen_keys),
            "button_visible": bool(unseen_keys),
            "button_hidden": bool(current_keys) and not bool(unseen_keys),
            "current_keys": sorted(current_keys),
        }

    def hide_leftover_button(self) -> dict[str, Any]:
        """Acknowledge all currently detected leftover folders so the Profiles button hides."""
        snap = self.get_leftover_snapshot()
        self.settings["hidden_leftover_keys"] = _normalize_hidden_leftover_keys(snap["current_keys"])
        self.save_settings()
        return self.get_leftover_snapshot()

    def show_leftover_button(self) -> dict[str, Any]:
        """Clear leftover acknowledgement hashes so the Profiles button shows again."""
        self.settings["hidden_leftover_keys"] = []
        self.save_settings()
        return self.get_leftover_snapshot()

    def prune_hidden_leftover_keys(self, *, remove_keys: set[str] | None = None) -> bool:
        """Drop stale or explicitly invalidated hashes so re-unlinking resurfaces the button."""
        existing = _normalize_hidden_leftover_keys(self.settings.get("hidden_leftover_keys"))
        if not existing:
            return False
        current = set(self.get_leftover_snapshot()["current_keys"])
        kept = sorted(k for k in existing if k in current and (not remove_keys or k not in remove_keys))
        if kept == existing:
            return False
        self.settings["hidden_leftover_keys"] = kept
        self.save_settings()
        return True

    def relink_unlinked_profile(
        self,
        profile_id: str,
        *,
        create_shortcuts: bool = False,
    ) -> tuple[ProfileRecord, list[str]]:
        """
        Safely re-register an unlinked managed p-<8hex> folder in registry.json
        while preserving all existing folder contents.
        """
        if not isinstance(profile_id, str) or profile_id != profile_id.strip() or not is_valid_profile_id(profile_id):
            raise ValueError(f"Invalid profile ID: {profile_id!r}")

        raw_pdir = self.profiles_dir / profile_id
        if win.is_reparse_point(raw_pdir) or win.has_reparse_point_or_ancestor(raw_pdir):
            raise RuntimeError(
                f"Refused to re-link symlink/junction profile directory: {raw_pdir}"
            )
        if not self.storage_root.exists():
            raise FileNotFoundError(f"Unlinked profile directory not found: {raw_pdir}")

        lock_path = self.registry_path.with_name("registry.json.lock")
        with file_lock(lock_path):
            reg_data = read_json_safe(self.registry_path, None) if self.registry_path.is_file() else None
            if _is_valid_registry_payload(reg_data):
                self.profiles = self._parse_profile_rows(reg_data["profiles"])

            if any(p.id == profile_id for p in self.profiles):
                raise RuntimeError(f"Profile '{profile_id}' is already registered.")

            if not raw_pdir.exists() or not raw_pdir.is_dir():
                raise FileNotFoundError(f"Unlinked profile directory not found: {raw_pdir}")
            if win.is_reparse_point(raw_pdir) or win.has_reparse_point_or_ancestor(raw_pdir):
                raise RuntimeError(
                    f"Refused to re-link symlink/junction profile directory: {raw_pdir}"
                )

            profiles_root_resolved = self.profiles_dir.resolve()
            pdir = raw_pdir.resolve()
            try:
                rel = pdir.relative_to(profiles_root_resolved)
            except ValueError:
                raise RuntimeError(
                    f"Refused to re-link profile outside profiles_dir ({pdir})."
                )
            if not rel.parts or len(rel.parts) != 1 or pdir == profiles_root_resolved:
                raise RuntimeError(
                    f"Refused to re-link unsafe profile path ({pdir})."
                )

            meta = self._inspect_unlinked_dir_metadata(pdir)
            display_name = meta["name"]
            swatch = PROFILE_ACCENT_COLORS[len(self.profiles) % len(PROFILE_ACCENT_COLORS)]["hex"]
            rec = ProfileRecord(
                id=profile_id,
                name=display_name,
                color=swatch,
                icon="folder",
                badge_label="Recovered",
                notes="Re-linked unlinked profile folder",
                path=profile_id,
                is_external=False,
                mode=meta["mode"],
                target="auto",
                isolation_mode=str(self.settings.get("default_isolation_mode", "strict")),
                created_at=meta["created_at"] or now_iso(),
                last_launched_at=meta["last_used"],
                shortcut_name=self._allocate_shortcut_basename(display_name, profile_id),
            )
            self.profiles.append(rec)
            payload = {
                "schema_version": REGISTRY_SCHEMA,
                "app_version": APP_VERSION,
                "updated_at_utc": now_utc_iso(),
                "profiles": [p.to_dict() for p in self.profiles],
            }
            atomic_write_json(self.registry_path, payload, make_backup=True, use_lock=False)

        warnings: list[str] = []
        if create_shortcuts:
            warnings.extend(self.sync_shortcuts_for_profile(rec))

        self.prune_hidden_leftover_keys()
        self.append_log(
            f"Re-linked unlinked profile {rec.id} ('{rec.name}', mode={rec.mode})"
        )
        return rec, warnings

    def delete_unlinked_profile(
        self,
        profile_id: str,
        *,
        active_tasks: int = 0,
        all_procs: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """
        Safely delete an unlinked managed p-<8hex> folder and any matching legacy
        shortcuts after enforcing registration, reparse, containment, safety,
        active-task, updater, unknown-elevated, and running-process checks.
        """
        if not isinstance(profile_id, str) or profile_id != profile_id.strip() or not is_valid_profile_id(profile_id):
            raise ValueError(f"Invalid profile ID: {profile_id!r}")

        if self.storage_root.exists():
            lock_path = self.registry_path.with_name("registry.json.lock")
            with file_lock(lock_path):
                reg_data = read_json_safe(self.registry_path, None) if self.registry_path.is_file() else None
                if _is_valid_registry_payload(reg_data):
                    self.profiles = self._parse_profile_rows(reg_data["profiles"])

        if any(p.id == profile_id for p in self.profiles):
            raise RuntimeError(
                f"Profile '{profile_id}' is registered. Use normal profile deletion instead."
            )

        raw_pdir = self.profiles_dir / profile_id
        if win.is_reparse_point(raw_pdir) or win.has_reparse_point_or_ancestor(raw_pdir):
            raise RuntimeError(
                f"Refused to delete symlink/junction unlinked profile directory: {raw_pdir}"
            )
        if not raw_pdir.exists() or not raw_pdir.is_dir():
            raise FileNotFoundError(f"Unlinked profile directory not found: {raw_pdir}")

        profiles_root_resolved = self.profiles_dir.resolve()
        pdir = raw_pdir.resolve()
        try:
            rel = pdir.relative_to(profiles_root_resolved)
        except ValueError:
            raise RuntimeError(
                f"Refused to delete unlinked profile outside profiles_dir ({pdir})."
            )
        if not rel.parts or len(rel.parts) != 1 or pdir == profiles_root_resolved:
            raise RuntimeError(
                f"Refused to delete unsafe unlinked profile path ({pdir})."
            )

        safety = self._validate_root_candidate(pdir)
        if not safety["ok"]:
            raise RuntimeError(
                f"Refused to delete unsafe unlinked profile directory ({pdir}): {'; '.join(safety['errors'])}"
            )

        udd_norm = win.norm_path(pdir / "AppData" / "Roaming" / "Antigravity")
        blockers: list[str] = []
        if active_tasks > 0:
            blockers.append(
                f"{active_tasks} background task(s) are currently active. Wait or cancel them first."
            )

        procs = (
            all_procs
            if all_procs is not None
            else win.list_running_antigravity_processes(
                profile_data_dirs_norm=self._all_profile_user_data_dirs() | {udd_norm, win.norm_path(pdir)}
            )
        )
        if win.is_updater_running(procs):
            blockers.append(
                "Antigravity updater (antigravity-updater) is currently running. Wait for it to finish."
            )
        elevated = [
            p
            for p in procs
            if bool(p.get("is_unknown_elevated")) or p.get("attribution") == "unknown-elevated"
        ]
        if elevated:
            pids = ", ".join(str(p.get("pid", "?")) for p in elevated)
            blockers.append(
                f"Cannot verify running state due to elevated Antigravity process (unknown-elevated, PID: {pids}). Close it first."
            )
        running = [pr for pr in procs if str(pr.get("user_data_dir_norm") or "") == udd_norm]
        if running:
            pids = ", ".join(str(x["pid"]) for x in running if not x.get("is_helper")) or ", ".join(
                str(x["pid"]) for x in running
            )
            blockers.append(
                f"Unlinked profile '{profile_id}' is currently running (PID: {pids}). Close it first."
            )
        if blockers:
            raise RuntimeError("; ".join(blockers))

        win.safe_remove_dir(pdir)
        sc_removed = self.remove_shortcuts_for_profile(profile_id, deleted_profile_dir=pdir)
        self.prune_hidden_leftover_keys()
        self.append_log(
            f"Deleted unlinked profile {profile_id} (path={pdir}, shortcuts_removed={sc_removed})"
        )
        return {
            "id": profile_id,
            "deleted_path": str(pdir),
            "shortcuts_removed": sc_removed,
        }

    def _load_registry(self) -> None:
        self.registry_path = self.storage_root / "registry.json"
        bak_path = self.registry_path.with_name("registry.json.bak")
        lock_path = self.registry_path.with_name("registry.json.lock")
        self.last_registry_recovery = None

        needs_recovery = False
        corrupt_reason = ""
        recovered_from_bak = False
        orphan_ids: list[str] = []
        loaded: list[ProfileRecord] = []

        # Only create/acquire lock file if storage root already exists (avoid creating random dirs on uninitialized custom root)
        ctx = file_lock(lock_path) if self.storage_root.exists() else contextlib.nullcontext()
        with ctx:
            reg_exists = self.registry_path.exists()
            data = read_json_safe(self.registry_path, None) if reg_exists else None

            if reg_exists and _is_valid_registry_payload(data):
                loaded = self._parse_profile_rows(data["profiles"])
            else:
                if reg_exists:
                    needs_recovery = True
                    corrupt_reason = "corrupt registry.json"
                    try:
                        quarantine = self.registry_path.with_name(
                            f"registry.json.corrupt-{now_utc_compact()}"
                        )
                        shutil.copy2(self.registry_path, quarantine)
                    except OSError:
                        pass
                elif bak_path.is_file() or self.profiles_dir.is_dir():
                    needs_recovery = True
                    corrupt_reason = "missing registry.json"

                if needs_recovery:
                    bak_data = read_json_safe(bak_path, None) if bak_path.is_file() else None
                    if _is_valid_registry_payload(bak_data):
                        loaded = self._parse_profile_rows(bak_data["profiles"])
                        recovered_from_bak = True

                    orphans = self.discover_orphan_profiles({p.id for p in loaded})
                    if orphans:
                        loaded.extend(orphans)
                        orphan_ids = [o.id for o in orphans]

        self.profiles = loaded
        if needs_recovery and (recovered_from_bak or orphan_ids):
            self.last_registry_recovery = {
                "reason": corrupt_reason,
                "recovered_from_bak": recovered_from_bak,
                "recovered_orphans": orphan_ids,
                "profile_count": len(loaded),
            }
            self.append_log(
                f"Registry auto-recovery ({corrupt_reason}): "
                f"from_bak={recovered_from_bak}, orphans={orphan_ids}",
                level="WARN",
            )
            # Save recovered registry cleanly without clobbering the good .bak
            self._write_registry_unlocked_or_locked(make_backup=False)

    def _write_registry_unlocked_or_locked(self, *, make_backup: bool = True) -> None:
        self.storage_root.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": REGISTRY_SCHEMA,
            "app_version": APP_VERSION,
            "updated_at_utc": now_utc_iso(),
            "profiles": [p.to_dict() for p in self.profiles],
        }
        atomic_write_json(
            self.registry_path,
            payload,
            make_backup=make_backup,
            use_lock=True,
        )

    def reload(self) -> None:
        self.settings = self._load_settings()
        self._load_registry()

    def save_registry(self) -> None:
        """Atomically persist registry.json (v2) with msvcrt exclusive lock and .bak."""
        self._write_registry_unlocked_or_locked(make_backup=True)

    def resolve_profile_dir(self, rec: ProfileRecord) -> Path:
        p = Path(rec.path)
        if rec.is_external or p.is_absolute():
            return p.resolve()
        return (self.profiles_dir / rec.path).resolve()

    def _all_profile_user_data_dirs(self) -> set[str]:
        out: set[str] = set()
        for p in self.profiles:
            try:
                pdir = self.resolve_profile_dir(p)
                out.add(win.norm_path(pdir / "AppData" / "Roaming" / "Antigravity"))
                out.add(win.norm_path(pdir))
            except Exception:
                continue
        return out

    def get_profile(self, profile_id: str) -> ProfileRecord | None:
        for p in self.profiles:
            if p.id == profile_id:
                return p
        return None

    def find_profile_by_name(self, name: str) -> ProfileRecord | None:
        low = name.strip().lower()
        for p in self.profiles:
            if p.name.strip().lower() == low:
                return p
        return None

    def get_executable(self, target_mode: str | None = None) -> tuple[Path | None, str]:
        custom = str(self.settings.get("custom_app_exe") or "").strip()
        if custom:
            try:
                validated = _validate_custom_app_exe(custom)
            except ValueError:
                validated = ""
            if validated:
                return Path(validated), "custom"
        info = detect_antigravity_installs()
        mode = target_mode or self.settings.get("default_target_mode", "auto")
        if mode == "ide":
            if info["ide_exe"]:
                return Path(info["ide_exe"]), "ide"
            if info["app_exe"]:
                return Path(info["app_exe"]), "app-fallback"
        elif mode == "app":
            if info["app_exe"]:
                return Path(info["app_exe"]), "app"
            if info["ide_exe"]:
                return Path(info["ide_exe"]), "ide-fallback"
        else:
            if info["app_exe"]:
                return Path(info["app_exe"]), "app"
            if info["ide_exe"]:
                return Path(info["ide_exe"]), "ide"
        return None, "missing"

    def _active_ext_subdir(self, rec: ProfileRecord) -> str:
        """Resolve .antigravity vs .antigravity-ide consistently for target mode."""
        if rec.target == "ide":
            return ".antigravity-ide"
        if rec.target == "app":
            return ".antigravity"
        exe, _ = self.get_executable("auto")
        if exe is not None and "ide" in exe.name.lower():
            return ".antigravity-ide"
        return ".antigravity"

    def _scaffold_profile_dirs(
        self,
        profile_dir: Path,
        mode: str,
    ) -> tuple[str, list[str]]:
        """
        Create isolated profile folder structure.
        Automatically disables shared-ext on non-NTFS volumes where junctions are unsupported.
        Returns (effective_mode, warnings).
        """
        warnings: list[str] = []
        effective_mode = mode if mode in PROFILE_MODES else "full"
        (profile_dir / ".gemini").mkdir(parents=True, exist_ok=True)
        (profile_dir / "AppData" / "Roaming" / "Antigravity").mkdir(parents=True, exist_ok=True)
        (profile_dir / "AppData" / "Local").mkdir(parents=True, exist_ok=True)
        ext_dir = profile_dir / ".antigravity" / "extensions"
        ide_ext_dir = profile_dir / ".antigravity-ide" / "extensions"

        if effective_mode == "shared-ext":
            vol = win.get_volume_info(profile_dir)
            if not vol.get("supports_reparse_points", False):
                fs_label = vol.get("fs_name") or "non-NTFS"
                warnings.append(
                    f"Shared extensions disabled automatically on {fs_label} volume (junctions unsupported); using Full Isolated mode."
                )
                effective_mode = "full"

        if effective_mode == "shared-ext":
            real_up = win.get_real_userprofile()
            main_ext = real_up / ".antigravity" / "extensions"
            linked_any = False
            if main_ext.is_dir():
                ok, msg = win.create_junction(ext_dir, main_ext)
                if ok:
                    linked_any = True
                else:
                    warnings.append(f"Shared extensions junction failed ({msg}); using isolated folder.")
                    ext_dir.mkdir(parents=True, exist_ok=True)
            else:
                ext_dir.mkdir(parents=True, exist_ok=True)
                warnings.append("Main extensions folder not found; created empty extensions dir.")

            main_ide_ext = real_up / ".antigravity-ide" / "extensions"
            if main_ide_ext.is_dir():
                ok, msg = win.create_junction(ide_ext_dir, main_ide_ext)
                if ok:
                    linked_any = True
                else:
                    warnings.append(f"Shared IDE extensions junction failed ({msg}); using isolated folder.")
                    ide_ext_dir.mkdir(parents=True, exist_ok=True)
            else:
                ide_ext_dir.mkdir(parents=True, exist_ok=True)

            if not linked_any and not main_ext.is_dir() and not main_ide_ext.is_dir():
                effective_mode = "full"
        else:
            ext_dir.mkdir(parents=True, exist_ok=True)
            ide_ext_dir.mkdir(parents=True, exist_ok=True)

        return effective_mode, warnings

    def _shortcut_basename(self, display_name: str, profile_id: str) -> str:
        safe = win.sanitize_filename(display_name, fallback=profile_id)
        return f"AG - {safe}"

    def _allocate_shortcut_basename(self, display_name: str, profile_id: str) -> str:
        """Compute unique Windows-safe shortcut name with (<last4_id>) disambiguation."""
        base = self._shortcut_basename(display_name, profile_id)
        other_names = {
            p.shortcut_name.lower()
            for p in self.profiles
            if p.id != profile_id and p.shortcut_name
        }
        other_display_bases = {
            self._shortcut_basename(p.name, p.id).lower()
            for p in self.profiles
            if p.id != profile_id
        }
        if base.lower() not in other_names and base.lower() not in other_display_bases:
            return base
        disambig = f"{base} ({profile_id[-4:]})"
        if disambig.lower() not in other_names:
            return disambig
        return f"{base} ({profile_id})"

    def _shortcut_cli_script(self) -> Path:
        cand = self.app_dir / "ag_cli.py"
        if cand.is_file():
            return cand
        return Path(__file__).resolve().with_name("ag_cli.py")

    def create_profile(
        self,
        name: str,
        mode: str | None = None,
        target: str | None = None,
        isolation_mode: str | None = None,
        color: str | None = None,
        icon: str | None = None,
        badge_label: str = "",
        notes: str = "",
        create_shortcuts: bool = True,
    ) -> tuple[ProfileRecord, list[str]]:
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("Profile name cannot be empty.")

        pid = generate_profile_id({p.id for p in self.profiles})
        req_mode = mode if mode in PROFILE_MODES else str(self.settings.get("default_profile_mode", "full"))
        use_target = target if target in TARGET_MODES else str(self.settings.get("default_target_mode", "auto"))
        use_iso = (
            isolation_mode
            if isolation_mode in ISOLATION_MODES
            else str(self.settings.get("default_isolation_mode", "strict"))
        )
        default_swatch = PROFILE_ACCENT_COLORS[len(self.profiles) % len(PROFILE_ACCENT_COLORS)]["hex"]
        use_color = _normalize_color(color if color else default_swatch)
        use_icon = _normalize_icon(icon if icon else DEFAULT_PROFILE_ICON)

        self.profiles_dir.mkdir(parents=True, exist_ok=True)
        profile_dir = self.profiles_dir / pid
        effective_mode, warnings = self._scaffold_profile_dirs(profile_dir, req_mode)

        rec = ProfileRecord(
            id=pid,
            name=clean_name,
            color=use_color,
            icon=use_icon,
            badge_label=badge_label.strip()[:24],
            notes=notes.strip(),
            path=pid,
            is_external=False,
            mode=effective_mode,
            target=use_target,
            isolation_mode=use_iso,
            created_at=now_iso(),
            shortcut_name=self._allocate_shortcut_basename(clean_name, pid),
        )
        self.profiles.append(rec)
        self.save_registry()

        if create_shortcuts:
            warnings.extend(self.sync_shortcuts_for_profile(rec))

        self.append_log(f"Created profile {rec.id} ('{rec.name}', mode={effective_mode}, iso={use_iso})")
        return rec, warnings

    def batch_create_profiles(
        self,
        count: int,
        prefix: str = "Profile",
        mode: str | None = None,
        target: str | None = None,
        isolation_mode: str | None = None,
        color: str | None = None,
        icon: str | None = None,
        badge_label: str = "",
        create_shortcuts: bool = True,
    ) -> tuple[list[ProfileRecord], list[str]]:
        if count < 1 or count > 50:
            raise ValueError("Batch count must be between 1 and 50.")
        clean_prefix = prefix.strip() or "Profile"
        existing_names = {p.name.strip().lower() for p in self.profiles}
        created: list[ProfileRecord] = []
        all_warnings: list[str] = []
        idx = 1
        while len(created) < count:
            candidate = f"{clean_prefix} {idx}"
            idx += 1
            if candidate.lower() in existing_names:
                continue
            existing_names.add(candidate.lower())
            rec, warns = self.create_profile(
                name=candidate,
                mode=mode,
                target=target,
                isolation_mode=isolation_mode,
                color=color,
                icon=icon,
                badge_label=badge_label,
                create_shortcuts=create_shortcuts,
            )
            created.append(rec)
            all_warnings.extend(warns)
        return created, all_warnings

    def remove_shortcuts_for_profile(
        self,
        rec: ProfileRecord | str,
        deleted_profile_dir: Path | None = None,
        *,
        shortcut_dirs: list[Path] | None = None,
    ) -> int:
        """
        Remove managed shortcuts (--launch-id <id>) and, when `deleted_profile_dir`
        is provided (i.e. files were deleted), also remove legacy .lnk files in
        Desktop\\Antigravity Profiles\\ and top-level Start Menu whose resolved
        TargetPath or Arguments references the exact normalized `deleted_profile_dir`
        with strict path-boundary checks. Batch-reads .lnk metadata via PowerShell.
        """
        if os.name != "nt":
            return 0
        profile_id = rec if isinstance(rec, str) else rec.id
        scan_dirs = (
            shortcut_dirs
            if shortcut_dirs is not None
            else [
                win.get_desktop_dir() / SHORTCUT_FOLDER_NAME,
                win.get_start_menu_programs_dir(),
            ]
        )
        lnk_files: list[Path] = []
        for d in scan_dirs:
            if not d.is_dir() or win.is_reparse_point(d):
                continue
            try:
                for entry in d.iterdir():
                    if (
                        entry.suffix.lower() == ".lnk"
                        and entry.is_file()
                        and not win.is_reparse_point(entry)
                    ):
                        lnk_files.append(entry)
            except OSError:
                continue

        if not lnk_files:
            return 0

        meta_map = win.read_shortcuts_metadata(lnk_files)
        removed = 0
        for fp in lnk_files:
            target_path, arguments = meta_map.get(win.norm_path(fp), ("", ""))
            matches_id = bool(profile_id) and extract_launch_id(arguments) == profile_id
            matches_legacy = (
                deleted_profile_dir is not None
                and (
                    _text_contains_exact_path(target_path, deleted_profile_dir)
                    or _text_contains_exact_path(arguments, deleted_profile_dir)
                )
            )
            if not (matches_id or matches_legacy):
                continue
            try:
                if fp.is_file() and not win.is_reparse_point(fp):
                    fp.unlink()
                    removed += 1
            except OSError:
                pass
        return removed

    def sync_shortcuts_for_profile(
        self,
        rec: ProfileRecord,
        replace_existing: bool = True,
        *,
        existing_map: dict[str, list[dict[str, str]]] | None = None,
    ) -> list[str]:
        """Create or update Desktop (+ optional Start Menu) .lnk bound to immutable ID."""
        if os.name != "nt":
            return []
        warnings: list[str] = []
        want_desktop = bool(self.settings.get("create_desktop_shortcuts", True))
        want_sm = bool(self.settings.get("create_start_menu_shortcuts", False))
        if not want_desktop and not want_sm:
            return []

        if replace_existing:
            if existing_map is not None:
                for sc in existing_map.get(rec.id, []):
                    try:
                        Path(sc["path"]).unlink(missing_ok=True)
                    except OSError:
                        pass
            else:
                self.remove_shortcuts_for_profile(rec)

        exe, _ = self.get_executable(rec.target)
        icon_exe = str(exe) if exe else ""
        base = self._allocate_shortcut_basename(rec.name, rec.id)
        rec.shortcut_name = base
        self.save_registry()

        cli_script = self._shortcut_cli_script()
        desc = f"Antigravity Profile: {rec.name} [{rec.id}]"
        if want_desktop:
            desk_lnk = win.get_desktop_dir() / SHORTCUT_FOLDER_NAME / f"{base}.lnk"
            ok, msg = create_windows_shortcut(desk_lnk, rec.id, cli_script, icon_exe, desc)
            if not ok:
                warnings.append(f"Desktop shortcut failed for {rec.name}: {msg}")
        if want_sm:
            sm_lnk = win.get_start_menu_programs_dir() / f"{base}.lnk"
            ok, msg = create_windows_shortcut(sm_lnk, rec.id, cli_script, icon_exe, desc)
            if not ok:
                warnings.append(f"Start Menu shortcut failed for {rec.name}: {msg}")
        return warnings

    def repair_shortcuts(
        self,
        profile_id: str | None = None,
        *,
        shortcut_dirs: list[Path] | None = None,
    ) -> dict[str, Any]:
        """
        Inspect and repair shortcuts using regex-extracted .py script path
        (never norm_path(full_args)). Preserves externally renamed .lnk paths
        by updating stale targets/args in place, and creates missing shortcuts.
        """
        targets = [self.get_profile(profile_id)] if profile_id else list(self.profiles)
        targets = [t for t in targets if t is not None]
        if profile_id and not targets:
            raise ValueError(f"Profile ID '{profile_id}' not found.")

        if os.name != "nt":
            return {"repaired": 0, "unchanged": len(targets), "created": 0, "warnings": []}

        cli_script = self._shortcut_cli_script()
        expected_script_norm = win.norm_path(cli_script)
        real_pythonw, _ = win.find_real_pythonw()
        expected_target_norm = win.norm_path(real_pythonw)

        sc_map = scan_shortcuts_by_profile_id(dirs=shortcut_dirs)
        repaired = 0
        unchanged = 0
        created = 0
        warnings: list[str] = []

        for rec in targets:
            exe, _ = self.get_executable(rec.target)
            icon_exe = str(exe) if exe else ""
            desc = f"Antigravity Profile: {rec.name} [{rec.id}]"
            existing = sc_map.get(rec.id, [])

            if existing:
                for sc in existing:
                    sc_script = extract_python_script_from_args(sc.get("args", ""))
                    sc_target = str(sc.get("target") or "")
                    script_ok = bool(sc_script) and win.norm_path(sc_script) == expected_script_norm
                    target_ok = (
                        bool(sc_target)
                        and not win.is_windows_apps_stub(sc_target)
                        and win.norm_path(sc_target) == expected_target_norm
                    )
                    if script_ok and target_ok:
                        unchanged += 1
                        continue
                    ok, msg = create_windows_shortcut(Path(sc["path"]), rec.id, cli_script, icon_exe, desc)
                    if ok:
                        repaired += 1
                    else:
                        warnings.append(f"Repair failed for {sc['path']}: {msg}")
            elif shortcut_dirs is None:
                ws = self.sync_shortcuts_for_profile(rec, replace_existing=False)
                if ws:
                    warnings.extend(ws)
                else:
                    created += 1

        self.append_log(
            f"Shortcut repair: repaired={repaired}, created={created}, unchanged={unchanged}, warnings={len(warnings)}"
        )
        return {
            "repaired": repaired,
            "created": created,
            "unchanged": unchanged,
            "warnings": warnings,
        }

    def repair_all_shortcuts(self) -> tuple[int, list[str]]:
        """Convenience wrapper repairing all profile shortcuts."""
        res = self.repair_shortcuts(profile_id=None)
        return int(res["repaired"]) + int(res["created"]), list(res["warnings"])

    def update_profile(
        self,
        profile_id: str,
        *,
        name: str | None = None,
        color: str | None = None,
        icon: str | None = None,
        badge_label: str | None = None,
        notes: str | None = None,
        target: str | None = None,
        isolation_mode: str | None = None,
        update_shortcut: bool = False,
    ) -> list[str]:
        """Update mutable display/config metadata without ever changing ID or folder."""
        rec = self.get_profile(profile_id)
        if not rec:
            raise ValueError(f"Profile ID '{profile_id}' not found.")
        if name is not None:
            clean = name.strip()
            if not clean:
                raise ValueError("Profile name cannot be empty.")
            rec.name = clean
        if color is not None:
            rec.color = _normalize_color(color)
        if icon is not None:
            rec.icon = _normalize_icon(icon)
        if badge_label is not None:
            rec.badge_label = badge_label.strip()[:24]
        if notes is not None:
            rec.notes = notes.strip()
        if target in TARGET_MODES:
            rec.target = str(target)
        if isolation_mode in ISOLATION_MODES:
            rec.isolation_mode = str(isolation_mode)
        self.save_registry()

        warnings: list[str] = []
        if update_shortcut:
            warnings = self.sync_shortcuts_for_profile(rec, replace_existing=True)
        return warnings

    def rename_profile(
        self,
        profile_id: str,
        new_name: str,
        new_notes: str | None = None,
        update_shortcut: bool = True,
    ) -> list[str]:
        """Rename a profile display name safely (ID and folder stay immutable)."""
        rec = self.get_profile(profile_id)
        if not rec:
            raise ValueError(f"Profile ID '{profile_id}' not found.")
        old_name = rec.name
        warns = self.update_profile(
            profile_id,
            name=new_name,
            notes=new_notes,
            update_shortcut=update_shortcut,
        )
        self.append_log(f"Renamed {rec.id}: '{old_name}' -> '{rec.name}' (ID & folder unchanged)")
        return warns

    def get_running_pids_for_profile(
        self,
        rec: ProfileRecord,
        all_procs: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        """
        Match running processes strictly by normalized --user-data-dir= equality
        so 'profile1' never matches 'profile10'.
        """
        procs = (
            all_procs
            if all_procs is not None
            else win.list_running_antigravity_processes(
                profile_data_dirs_norm=self._all_profile_user_data_dirs()
            )
        )
        pdir = self.resolve_profile_dir(rec)
        udd_norm = win.norm_path(pdir / "AppData" / "Roaming" / "Antigravity")
        return [pr for pr in procs if str(pr.get("user_data_dir_norm") or "") == udd_norm]

    def check_destructive_blockers(
        self,
        target_rec: ProfileRecord | None = None,
        *,
        active_tasks: int = 0,
        all_procs: list[dict[str, Any]] | None = None,
    ) -> list[str]:
        """
        Check mandatory safety gates before delete or storage migration:
          - antigravity-updater running
          - unknown-elevated unreadable Antigravity process running
          - target profile running (or ANY profile when target_rec is None)
          - active background tasks (> 0)
        """
        blockers: list[str] = []
        if active_tasks > 0:
            blockers.append(
                f"{active_tasks} background task(s) are currently active. Wait or cancel them first."
            )

        procs = (
            all_procs
            if all_procs is not None
            else win.list_running_antigravity_processes(
                profile_data_dirs_norm=self._all_profile_user_data_dirs()
            )
        )
        if win.is_updater_running(procs):
            blockers.append(
                "Antigravity updater (antigravity-updater) is currently running. Wait for it to finish."
            )

        elevated = [
            p
            for p in procs
            if bool(p.get("is_unknown_elevated")) or p.get("attribution") == "unknown-elevated"
        ]
        if elevated:
            pids = ", ".join(str(p.get("pid", "?")) for p in elevated)
            blockers.append(
                f"Cannot verify running state due to elevated Antigravity process (unknown-elevated, PID: {pids}). Close it first."
            )

        if target_rec is not None:
            running = self.get_running_pids_for_profile(target_rec, all_procs=procs)
            if running:
                pids = ", ".join(str(x["pid"]) for x in running if not x.get("is_helper")) or ", ".join(
                    str(x["pid"]) for x in running
                )
                blockers.append(
                    f"Profile '{target_rec.name}' is currently running (PID: {pids}). Close it first."
                )
        else:
            for rec in self.profiles:
                running = self.get_running_pids_for_profile(rec, all_procs=procs)
                if running:
                    pids = ", ".join(str(x["pid"]) for x in running if not x.get("is_helper")) or ", ".join(
                        str(x["pid"]) for x in running
                    )
                    blockers.append(
                        f"Profile '{rec.name}' is currently running (PID: {pids}). Close all profiles first."
                    )

        return blockers

    def _should_strip_on_clone(self, rel_parts_low: list[str], filename: str) -> bool:
        """Pure filename/path-only check; NEVER opens or reads secret file contents."""
        fn_low = filename.lower()
        if fn_low == "lockfile" or fn_low.endswith(".lock") or fn_low.endswith(".pb.tmp"):
            return True
        if rel_parts_low == [".gemini"]:
            if fn_low in AUTH_STRIP_GEMINI_FILES_LOWER:
                return True
            if any(fn_low.startswith(pref) for pref in AUTH_STRIP_GEMINI_PREFIXES_LOWER):
                return True
        if rel_parts_low == ["appdata", "roaming", "antigravity"]:
            if fn_low in AUTH_STRIP_APPDATA_FILES_LOWER:
                return True
        if rel_parts_low == ["appdata", "roaming", "antigravity", "network"]:
            if any(fn_low.startswith(pref) for pref in AUTH_STRIP_NETWORK_PREFIXES_LOWER):
                return True
        return False

    def _copy_profile_tree_for_clone(self, src: Path, dst: Path) -> int:
        """Copy profile files skipping reparse points, disposable caches, and auth files."""
        dst.mkdir(parents=True, exist_ok=True)
        stripped_count = 0
        for root, dirs, files in os.walk(src, topdown=True, followlinks=False):
            root_p = Path(root)
            rel_root = root_p.relative_to(src)
            rel_parts_low = [pt.lower() for pt in rel_root.parts]

            kept_dirs: list[str] = []
            for d in dirs:
                dp = root_p / d
                if win.is_reparse_point(dp):
                    continue
                if d.lower() in CLONE_SKIP_CACHE_DIRS_LOWER:
                    continue
                kept_dirs.append(d)
            dirs[:] = kept_dirs

            out_dir = dst / rel_root
            out_dir.mkdir(parents=True, exist_ok=True)
            for fn in files:
                src_f = root_p / fn
                if win.is_reparse_point(src_f):
                    continue
                if self._should_strip_on_clone(rel_parts_low, fn):
                    stripped_count += 1
                    continue
                dst_f = out_dir / fn
                try:
                    shutil.copy2(src_f, dst_f, follow_symlinks=False)
                except OSError:
                    continue
        return stripped_count

    def clone_profile(
        self,
        src_id: str,
        new_name: str,
        create_shortcuts: bool = True,
        *,
        active_tasks: int = 0,
        all_procs: list[dict[str, Any]] | None = None,
    ) -> tuple[ProfileRecord, list[str]]:
        """
        Clone a stopped profile with zero auth/cookies/markers copied
        (filename-only stripping; secret contents are never read) and reparse points skipped.
        """
        src = self.get_profile(src_id)
        if not src:
            raise ValueError(f"Source profile '{src_id}' not found.")
        blockers = self.check_destructive_blockers(
            target_rec=src,
            active_tasks=active_tasks,
            all_procs=all_procs,
        )
        if blockers:
            raise RuntimeError("; ".join(blockers))

        src_dir = self.resolve_profile_dir(src)
        if not src_dir.is_dir():
            raise FileNotFoundError(f"Source profile directory does not exist: {src_dir}")

        clean_name = new_name.strip()
        if not clean_name:
            raise ValueError("Clone name cannot be empty.")

        pid = generate_profile_id({p.id for p in self.profiles})
        self.profiles_dir.mkdir(parents=True, exist_ok=True)
        dst_dir = self.profiles_dir / pid

        stripped = self._copy_profile_tree_for_clone(src_dir, dst_dir)
        effective_mode, warnings = self._scaffold_profile_dirs(dst_dir, src.mode)

        rec = ProfileRecord(
            id=pid,
            name=clean_name,
            color=src.color,
            icon=src.icon,
            badge_label=src.badge_label,
            notes=src.notes,
            path=pid,
            is_external=False,
            mode=effective_mode,
            target=src.target,
            isolation_mode=src.isolation_mode,
            created_at=now_iso(),
            shortcut_name=self._allocate_shortcut_basename(clean_name, pid),
        )
        self.profiles.append(rec)
        self.save_registry()
        if create_shortcuts:
            warnings.extend(self.sync_shortcuts_for_profile(rec))
        self.append_log(
            f"Cloned {src.id} -> {rec.id} ('{rec.name}', auth_stripped={stripped}, mode={effective_mode})"
        )
        return rec, warnings

    def _protected_external_delete_roots(self) -> list[Path]:
        user_home = win.get_real_userprofile()
        docs_known = win.sh_get_known_folder("{FDD39AD0-238F-46AF-ADB4-6C85480369C7}")
        roots: list[Path] = [
            user_home,
            Path.home(),
            win.get_desktop_dir(),
            user_home / "Desktop",
            user_home / "Documents",
            self.app_dir,
            self.bootstrap_dir,
            self.storage_root,
            self.profiles_dir,
        ]
        if docs_known is not None:
            roots.append(docs_known)
        return roots

    def delete_profile(
        self,
        profile_id: str,
        delete_files: bool | None = None,
        *,
        active_tasks: int = 0,
        all_procs: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """
        Delete a profile after checking running/unknown-elevated/updater/task blockers.
        Reloads registry under lock before mutating, validates and deletes the folder
        FIRST (when deleting files), THEN removes shortcuts, and returns
        files_deleted, shortcuts_removed, and deleted_path.
        """
        self._load_registry()
        rec = self.get_profile(profile_id)
        if not rec:
            raise ValueError(f"Profile ID '{profile_id}' not found.")

        blockers = self.check_destructive_blockers(
            target_rec=rec,
            active_tasks=active_tasks,
            all_procs=all_procs,
        )
        if blockers:
            raise RuntimeError("; ".join(blockers))

        effective_delete = (
            (not rec.is_external and not bool(rec.imported_from))
            if delete_files is None
            else bool(delete_files)
        )

        raw_path_obj = Path(rec.path)
        if rec.is_external or raw_path_obj.is_absolute():
            raw_pdir = raw_path_obj
        else:
            raw_pdir = self.profiles_dir / rec.path

        files_deleted = False
        pdir: Path | None = None

        if effective_delete:
            if win.is_reparse_point(raw_pdir) or win.has_reparse_point_or_ancestor(raw_pdir):
                raise RuntimeError(
                    f"Refused to delete symlink/junction profile directory: {raw_pdir}"
                )
            pdir = raw_pdir.resolve()
            safety = self._validate_root_candidate(pdir)
            if not safety["ok"]:
                raise RuntimeError(
                    f"Refused to delete unsafe profile directory ({pdir}): {'; '.join(safety['errors'])}"
                )
            if not rec.is_external:
                profiles_root_resolved = self.profiles_dir.resolve()
                try:
                    rel = pdir.relative_to(profiles_root_resolved)
                except ValueError:
                    raise RuntimeError(
                        f"Refused to delete managed profile outside profiles_dir ({pdir})."
                    )
                if not rel.parts or pdir == profiles_root_resolved:
                    raise RuntimeError(
                        f"Refused to delete profiles_dir itself ({pdir})."
                    )
            else:
                norm_pdir = win.norm_path(pdir).rstrip("\\/")
                for prot in self._protected_external_delete_roots():
                    norm_prot = win.norm_path(prot).rstrip("\\/")
                    if norm_pdir == norm_prot:
                        raise RuntimeError(
                            f"Refused to delete protected directory root ({pdir})."
                        )
                norm_home = win.norm_path(win.get_real_userprofile()).rstrip("\\/")
                if norm_home.startswith(norm_pdir + os.sep):
                    raise RuntimeError(
                        f"Refused to delete ancestor of user home directory ({pdir})."
                    )

            if pdir.exists():
                win.safe_remove_dir(pdir)
                files_deleted = True

        # Remove shortcuts ONLY after folder validation/deletion succeeded.
        # When delete_files=False, remove ONLY managed --launch-id shortcuts.
        sc_removed = self.remove_shortcuts_for_profile(
            rec,
            deleted_profile_dir=pdir if effective_delete else None,
        )

        lock_path = self.registry_path.with_name("registry.json.lock")
        if self.storage_root.exists():
            with file_lock(lock_path):
                reg_data = read_json_safe(self.registry_path, None) if self.registry_path.is_file() else None
                if _is_valid_registry_payload(reg_data):
                    self.profiles = self._parse_profile_rows(reg_data["profiles"])
                self.profiles = [p for p in self.profiles if p.id != rec.id]
                payload = {
                    "schema_version": REGISTRY_SCHEMA,
                    "app_version": APP_VERSION,
                    "updated_at_utc": now_utc_iso(),
                    "profiles": [p.to_dict() for p in self.profiles],
                }
                atomic_write_json(self.registry_path, payload, make_backup=True, use_lock=False)
        else:
            self.profiles = [p for p in self.profiles if p.id != rec.id]
            self.save_registry()

        if effective_delete:
            self.prune_hidden_leftover_keys()
        else:
            unlinked_path = os.path.abspath(str(raw_pdir))
            self.prune_hidden_leftover_keys(
                remove_keys={
                    leftover_item_key("managed", unlinked_path),
                    leftover_item_key("legacy", unlinked_path),
                }
            )

        self.append_log(
            f"Deleted profile {rec.id} ('{rec.name}', files_deleted={files_deleted}, shortcuts_removed={sc_removed})"
        )
        return {
            "id": rec.id,
            "name": rec.name,
            "files_deleted": files_deleted,
            "shortcuts_removed": sc_removed,
            "deleted_path": str(pdir) if files_deleted and pdir is not None else "",
        }

    # ------------------------------------------------------------------
    # Safe Storage Root Migration (move / copy / connect / fresh)
    # ------------------------------------------------------------------

    def _copy_dir_junction_safe(
        self,
        src: Path,
        dst: Path,
        *,
        dst_supports_junctions: bool,
    ) -> tuple[int, list[str]]:
        """
        Copy a directory tree without descending into reparse points.
        Recreates junctions on NTFS targets when the original link target exists;
        otherwise leaves an empty directory and records a warning.
        """
        dst.mkdir(parents=True, exist_ok=True)
        relinked = 0
        warnings: list[str] = []

        for root, dirs, files in os.walk(src, topdown=True, followlinks=False):
            root_p = Path(root)
            rel_root = root_p.relative_to(src)
            out_dir = dst / rel_root
            out_dir.mkdir(parents=True, exist_ok=True)

            kept_dirs: list[str] = []
            for d in dirs:
                dp = root_p / d
                if win.is_reparse_point(dp):
                    link_dst = out_dir / d
                    if dst_supports_junctions:
                        try:
                            target = os.readlink(dp)
                            if target.startswith("\\\\?\\") and len(target) >= 6 and target[5] == ":":
                                target = target[4:]
                            target_p = Path(target)
                            if target_p.is_dir():
                                ok, msg = win.create_junction(link_dst, target_p)
                                if ok:
                                    relinked += 1
                                else:
                                    warnings.append(f"Could not recreate junction {link_dst}: {msg}")
                                    link_dst.mkdir(parents=True, exist_ok=True)
                            else:
                                warnings.append(f"Skipped dangling junction {dp} -> {target}")
                                link_dst.mkdir(parents=True, exist_ok=True)
                        except OSError as exc:
                            warnings.append(f"Could not read junction {dp}: {exc}")
                            link_dst.mkdir(parents=True, exist_ok=True)
                    else:
                        warnings.append(
                            f"Target volume does not support junctions; skipped link {dp} and created regular directory."
                        )
                        link_dst.mkdir(parents=True, exist_ok=True)
                    continue
                kept_dirs.append(d)
            dirs[:] = kept_dirs

            for fn in files:
                src_f = root_p / fn
                if win.is_reparse_point(src_f):
                    continue
                dst_f = out_dir / fn
                shutil.copy2(src_f, dst_f, follow_symlinks=False)

        return relinked, warnings

    def _nearest_existing_parent(self, p: Path) -> Path:
        cur = p.resolve()
        while not cur.exists() and cur != cur.parent:
            cur = cur.parent
        return cur

    def _record_recent_root(self, root_path: Path) -> None:
        raw = str(root_path.resolve())
        norm_new = win.norm_path(raw)
        existing = [r for r in self.settings.get("recent_roots", []) if win.norm_path(r) != norm_new]
        self.settings["recent_roots"] = [raw, *existing][:10]

    def _storage_mode_for_path(self, target_root: Path) -> tuple[str, str]:
        tn = win.norm_path(target_root)
        if tn == win.norm_path(self.bootstrap_dir):
            return "portable", ""
        desk_root = win.get_desktop_dir() / DESKTOP_STORAGE_DIR_NAME
        if tn == win.norm_path(desk_root):
            return "desktop", ""
        return "custom", str(target_root.resolve())

    def switch_storage_root(
        self,
        new_root: str | Path,
        strategy: str,
        *,
        active_tasks: int = 0,
        all_procs: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """
        Safely switch the active profile storage root with strategy:
          - 'move':    copy managed profiles (junction-safe, >=1.2x free space), write new
                       registry, switch settings, then safe_remove_dir() old managed dirs.
          - 'copy':    same as move but leaves old folder completely intact.
          - 'connect': switch to an existing registry.json (or .bak) in new_root.
          - 'fresh':   keep old folder safe & start an empty registry in new_root.
        Strictly blocked if ANY profile, updater, unknown-elevated process, or task is active.
        """
        strat = (strategy or "").strip().lower()
        if strat not in STORAGE_SWITCH_STRATEGIES:
            raise ValueError(
                f"Invalid storage switch strategy '{strategy}'. Expected one of: {', '.join(STORAGE_SWITCH_STRATEGIES)}"
            )

        blockers = self.check_destructive_blockers(
            target_rec=None,
            active_tasks=active_tasks,
            all_procs=all_procs,
        )
        if blockers:
            raise RuntimeError("; ".join(blockers))

        safety = self._validate_root_candidate(new_root)
        if not safety["ok"]:
            raise ValueError("; ".join(safety["errors"]))
        warnings: list[str] = list(safety["warnings"])

        old_root = self.storage_root.resolve()
        target_root = Path(new_root).resolve()
        old_norm = win.norm_path(old_root)
        target_norm = win.norm_path(target_root)

        if old_norm == target_norm:
            return {
                "ok": True,
                "changed": False,
                "strategy": strat,
                "old_root": str(old_root),
                "new_root": str(target_root),
                "transferred_profiles": 0,
                "relinked_junctions": 0,
                "warnings": warnings,
                "recent_roots": list(self.settings.get("recent_roots", [])),
                "profile_count": len(self.profiles),
            }

        managed = [p for p in self.profiles if not p.is_external and not Path(p.path).is_absolute()]
        transferred = 0
        relinked_total = 0

        if strat in ("move", "copy"):
            if target_norm.startswith(old_norm.rstrip("\\/") + os.sep):
                raise ValueError("Destination storage root cannot be inside the current storage root.")
            if old_norm.startswith(target_norm.rstrip("\\/") + os.sep):
                raise ValueError("Destination storage root cannot be an ancestor of the current storage root.")

            total_bytes = 0
            for rec in managed:
                pdir = self.resolve_profile_dir(rec)
                total_bytes += win.get_dir_size_bytes(pdir, skip_reparse=True)
            if self.registry_path.is_file():
                try:
                    total_bytes += self.registry_path.stat().st_size
                except OSError:
                    pass

            required_bytes = int(total_bytes * 1.2)
            free_bytes = shutil.disk_usage(self._nearest_existing_parent(target_root)).free
            if free_bytes < required_bytes:
                raise RuntimeError(
                    f"Insufficient free disk space at destination: need {human_size(required_bytes)} "
                    f"(1.2x), available {human_size(free_bytes)}."
                )

            dst_vol = win.get_volume_info(target_root)
            dst_supports_junctions = bool(dst_vol.get("supports_reparse_points", False))
            dst_profiles_dir = target_root / "profiles"
            dst_profiles_dir.mkdir(parents=True, exist_ok=True)

            old_managed_dirs: list[Path] = []
            for rec in managed:
                src_dir = self.resolve_profile_dir(rec)
                if not src_dir.is_dir():
                    warnings.append(f"Managed profile folder missing during {strat}: {src_dir}")
                    continue
                dst_dir = dst_profiles_dir / rec.id
                relinked, copy_warns = self._copy_dir_junction_safe(
                    src_dir,
                    dst_dir,
                    dst_supports_junctions=dst_supports_junctions,
                )
                relinked_total += relinked
                warnings.extend(copy_warns)
                if not dst_supports_junctions and rec.mode == "shared-ext":
                    rec.mode = "full"
                old_managed_dirs.append(src_dir)
                transferred += 1

            # Atomically write destination registry before switching settings
            target_reg = target_root / "registry.json"
            payload = {
                "schema_version": REGISTRY_SCHEMA,
                "app_version": APP_VERSION,
                "updated_at_utc": now_utc_iso(),
                "profiles": [p.to_dict() for p in self.profiles],
            }
            atomic_write_json(target_reg, payload, make_backup=True, use_lock=True)

            # Switch active pointer
            self._record_recent_root(old_root)
            mode_name, custom_val = self._storage_mode_for_path(target_root)
            self._storage_root_override = None
            self.settings["storage_mode"] = mode_name
            self.settings["custom_storage_root"] = custom_val
            self.save_settings()
            self._load_registry()

            if strat == "move":
                for old_dir in old_managed_dirs:
                    if old_dir.exists() or win.is_reparse_point(old_dir):
                        win.safe_remove_dir(old_dir)
                old_reg = old_root / "registry.json"
                if old_reg.is_file():
                    try:
                        archived = old_root / f"registry.json.moved-{now_utc_compact()}"
                        os.replace(old_reg, archived)
                    except OSError as exc:
                        warnings.append(f"Could not archive old registry.json: {exc}")

        elif strat == "connect":
            target_reg = target_root / "registry.json"
            target_bak = target_root / "registry.json.bak"
            target_profiles_dir = target_root / "profiles"
            has_orphan = False
            if target_profiles_dir.is_dir() and not win.is_reparse_point(target_profiles_dir):
                try:
                    for entry in target_profiles_dir.iterdir():
                        if (
                            is_valid_profile_id(entry.name)
                            and entry.is_dir()
                            and not win.is_reparse_point(entry)
                        ):
                            has_orphan = True
                            break
                except OSError:
                    has_orphan = False
            if not target_reg.is_file() and not target_bak.is_file() and not has_orphan:
                raise FileNotFoundError(
                    f"No registry.json, registry.json.bak, or valid profile folders found in '{target_root}'. "
                    "Use 'copy', 'move', or 'fresh' instead."
                )
            self._record_recent_root(old_root)
            mode_name, custom_val = self._storage_mode_for_path(target_root)
            self._storage_root_override = None
            self.settings["storage_mode"] = mode_name
            self.settings["custom_storage_root"] = custom_val
            self.save_settings()
            self._load_registry()

        elif strat == "fresh":
            target_reg = target_root / "registry.json"
            if target_reg.is_file():
                raise FileExistsError(
                    f"'{target_root}' already contains a registry.json. Use 'connect' to avoid overwriting it."
                )
            (target_root / "profiles").mkdir(parents=True, exist_ok=True)
            self._record_recent_root(old_root)
            mode_name, custom_val = self._storage_mode_for_path(target_root)
            self._storage_root_override = None
            self.settings["storage_mode"] = mode_name
            self.settings["custom_storage_root"] = custom_val
            self.save_settings()
            self.profiles = []
            self.save_registry()

        self.append_log(
            f"Switched storage root ({strat}): {old_root} -> {target_root} "
            f"(transferred={transferred}, relinked={relinked_total}, profiles={len(self.profiles)})"
        )
        return {
            "ok": True,
            "changed": True,
            "strategy": strat,
            "old_root": str(old_root),
            "new_root": str(target_root),
            "transferred_profiles": transferred,
            "relinked_junctions": relinked_total,
            "warnings": warnings,
            "recent_roots": list(self.settings.get("recent_roots", [])),
            "profile_count": len(self.profiles),
        }

    # ------------------------------------------------------------------
    # Launch Isolation
    # ------------------------------------------------------------------

    def build_launch_spec(
        self,
        rec: ProfileRecord,
        extra_args: list[str] | None = None,
    ) -> dict[str, Any]:
        """
        Compute exact executable, CLI args, and child-only isolated environment dict
        WITHOUT mutating parent os.environ. Always preserves real OS LOCALAPPDATA.
        """
        exe, exe_kind = self.get_executable(rec.target)
        if exe is None:
            raise FileNotFoundError(
                "Antigravity executable not found. Install Antigravity or set a custom path in Settings & Storage."
            )
        pdir = self.resolve_profile_dir(rec)
        if not pdir.exists():
            raise FileNotFoundError(f"Profile folder missing: {pdir}")

        user_data_dir = pdir / "AppData" / "Roaming" / "Antigravity"
        ext_subdir = ".antigravity-ide" if "ide" in exe.name.lower() else ".antigravity"
        ext_dir = pdir / ext_subdir / "extensions"
        user_data_dir.mkdir(parents=True, exist_ok=True)
        (pdir / ".gemini").mkdir(parents=True, exist_ok=True)
        (pdir / "AppData" / "Local").mkdir(parents=True, exist_ok=True)
        if not ext_dir.exists() and not win.is_reparse_point(ext_dir):
            ext_dir.mkdir(parents=True, exist_ok=True)

        real_local_appdata = win.get_real_local_appdata()
        drive, tail = os.path.splitdrive(str(pdir))

        env = os.environ.copy()
        env["USERPROFILE"] = str(pdir)
        env["HOME"] = str(pdir)
        if drive:
            env["HOMEDRIVE"] = drive
        env["HOMEPATH"] = tail or "\\"
        env["APPDATA"] = str(pdir / "AppData" / "Roaming")
        env["LOCALAPPDATA"] = str(real_local_appdata)

        # Strip forwarding vars that can interfere with child helpers
        for k in ("SSH_AUTH_SOCK", "DISPLAY", "XAUTHORITY"):
            env.pop(k, None)

        iso_env_set: dict[str, str] = {}
        if rec.isolation_mode in ("strict", "ssh-only"):
            env["SSH_CONNECTION"] = DEFAULT_SSH_CONNECTION
            iso_env_set["SSH_CONNECTION"] = DEFAULT_SSH_CONNECTION
        else:
            env.pop("SSH_CONNECTION", None)

        if rec.isolation_mode in ("strict", "force-file-only"):
            env["AGY_CLI_FORCE_FILE_TOKEN_STORAGE"] = "1"
            iso_env_set["AGY_CLI_FORCE_FILE_TOKEN_STORAGE"] = "1"
        else:
            env.pop("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", None)

        cmd = [
            str(exe),
            f"--user-data-dir={user_data_dir}",
            f"--extensions-dir={ext_dir}",
        ]
        if extra_args:
            cmd.extend(extra_args)

        return {
            "exe": str(exe),
            "exe_kind": exe_kind,
            "cmd": cmd,
            "env": env,
            "iso_env": iso_env_set,
            "profile_dir": str(pdir),
            "user_data_dir": str(user_data_dir),
            "ext_dir": str(ext_dir),
            "ext_subdir": ext_subdir,
            "real_local_appdata": str(real_local_appdata),
        }

    def launch_profile(
        self,
        profile_id: str,
        extra_args: list[str] | None = None,
        *,
        skip_compat_check: bool = False,
    ) -> dict[str, Any]:
        """
        Launch a profile serialized under Local\\MultiAntigravity_Launch_<id>.
        Warns (without silently swallowing) if compatibility status is 'incompatible'
        or if antigravity-updater is running.
        """
        rec = self.get_profile(profile_id)
        if not rec:
            raise ValueError(f"Profile ID '{profile_id}' not found.")

        mutex = win.NamedMutex(f"Local\\MultiAntigravity_Launch_{rec.id}")
        if not mutex.acquire():
            raise RuntimeError(f"Launch already in progress for profile '{rec.name}' ({rec.id}).")
        try:
            warnings: list[str] = []
            compat_status = "skipped"
            procs = win.list_running_antigravity_processes(
                profile_data_dirs_norm=self._all_profile_user_data_dirs()
            )
            updater_active = win.is_updater_running(procs)
            if updater_active:
                warnings.append(
                    "Antigravity updater (antigravity-updater) appears to be running. Watch for restarts or partial updates."
                )

            if not skip_compat_check:
                compat = inspect_antigravity_compatibility(override_updater_running=updater_active)
                compat_status = str(compat["status"])
                if compat_status == "incompatible":
                    warnings.append(str(compat["summary_en"]))
                elif compat_status in ("newer-markers-ok", "changed-minor"):
                    warnings.append(str(compat["summary_en"]))

            spec = self.build_launch_spec(rec, extra_args=extra_args)

            if bool(self.settings.get("clear_ssh_in_terminal", False)):
                ok_term, term_msg = apply_terminal_ssh_setting(Path(spec["user_data_dir"]), enabled=True)
                if not ok_term:
                    warnings.append(term_msg)

            flags = (win.DETACHED_PROCESS | win.CREATE_NEW_PROCESS_GROUP) if os.name == "nt" else 0
            proc = subprocess.Popen(
                spec["cmd"],
                env=spec["env"],
                cwd=spec["profile_dir"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
                close_fds=True,
            )
            rec.last_launched_at = now_iso()
            self.save_registry()
            self.append_log(
                f"Launched {rec.id} ('{rec.name}') PID={proc.pid} iso={rec.isolation_mode} "
                f"exe={spec['exe_kind']} compat={compat_status} warnings={len(warnings)}"
            )
            return {
                "pid": proc.pid,
                "profile": rec.to_dict(),
                "spec": {k: v for k, v in spec.items() if k != "env"},
                "warnings": warnings,
                "compat_status": compat_status,
            }
        finally:
            mutex.release()

    # ------------------------------------------------------------------
    # Legacy Import (Non-Destructive)
    # ------------------------------------------------------------------

    def _validate_legacy_root(self, legacy_root: Path | None) -> Path:
        raw_root = legacy_root if legacy_root is not None else (win.get_real_userprofile() / "AntigravityProfiles")
        if win.is_reparse_point(raw_root) or win.has_reparse_point_or_ancestor(raw_root):
            raise ValueError(
                f"Refused legacy_root because it is or sits under a reparse point: {raw_root}"
            )
        safety = self._validate_root_candidate(raw_root)
        if not safety["ok"]:
            raise ValueError(f"Unsafe legacy_root ({raw_root}): {'; '.join(safety['errors'])}")
        return raw_root.resolve()

    def detect_legacy_profiles(self, legacy_root: Path | None = None) -> dict[str, Any]:
        """Non-destructively inspect %USERPROFILE%\\AntigravityProfiles for importable profiles."""
        try:
            root = self._validate_legacy_root(legacy_root)
        except ValueError:
            if legacy_root is not None:
                raise
            raw_default = win.get_real_userprofile() / "AntigravityProfiles"
            return {"exists": False, "root": str(raw_default), "candidates": []}
        if not root.is_dir():
            return {"exists": False, "root": str(root), "candidates": []}
        already_paths = {win.norm_path(self.resolve_profile_dir(p)) for p in self.profiles}
        candidates: list[dict[str, Any]] = []
        for entry in sorted(root.iterdir(), key=lambda x: x.name.lower()):
            if not entry.is_dir() or entry.name.startswith(".") or win.is_reparse_point(entry):
                continue
            has_db = (entry / ".gemini" / "antigravity" / "conversation_summaries.db").is_file()
            has_roam = (entry / "AppData" / "Roaming" / "Antigravity" / "Local State").is_file()
            candidates.append(
                {
                    "name": entry.name,
                    "path": str(entry.resolve()),
                    "has_db": has_db,
                    "has_roam": has_roam,
                    "already_imported": win.norm_path(entry) in already_paths,
                    "shared_ext_hint": (entry / ".auth-only").is_file(),
                }
            )
        return {"exists": True, "root": str(root), "candidates": candidates}

    def import_legacy_profiles(
        self,
        legacy_root: Path | None = None,
        skip_empty: bool = True,
        create_shortcuts: bool = False,
    ) -> tuple[list[ProfileRecord], list[str]]:
        """Non-destructively register existing AntigravityProfiles folders (source untouched)."""
        root = self._validate_legacy_root(legacy_root)
        if not root.is_dir():
            raise FileNotFoundError(f"Legacy profiles folder not found: {root}")

        already_paths = {win.norm_path(self.resolve_profile_dir(p)) for p in self.profiles}
        imported: list[ProfileRecord] = []
        warnings: list[str] = []

        for entry in sorted(root.iterdir(), key=lambda x: x.name.lower()):
            if not entry.is_dir() or entry.name.startswith(".") or win.is_reparse_point(entry):
                continue
            if win.norm_path(entry) in already_paths:
                continue
            has_db = (entry / ".gemini" / "antigravity" / "conversation_summaries.db").is_file()
            has_roam = (entry / "AppData" / "Roaming" / "Antigravity" / "Local State").is_file()
            if skip_empty and not has_db and not has_roam:
                continue

            pid = generate_profile_id({p.id for p in self.profiles})
            mode = "shared-ext" if (entry / ".auth-only").is_file() else "full"
            last_used = ""
            for probe in (
                entry / ".gemini" / "antigravity" / "conversation_summaries.db",
                entry / "AppData" / "Roaming" / "Antigravity",
            ):
                if probe.exists():
                    try:
                        last_used = dt.datetime.fromtimestamp(probe.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")
                        break
                    except OSError:
                        pass

            swatch = PROFILE_ACCENT_COLORS[len(self.profiles) % len(PROFILE_ACCENT_COLORS)]["hex"]
            rec = ProfileRecord(
                id=pid,
                name=entry.name,
                color=swatch,
                icon="folder",
                badge_label="Imported",
                notes=f"Imported from {entry.name} (original folder untouched)",
                path=str(entry.resolve()),
                is_external=True,
                mode=mode,
                target="auto",
                isolation_mode=str(self.settings.get("default_isolation_mode", "strict")),
                created_at=now_iso(),
                last_launched_at=last_used,
                shortcut_name=self._allocate_shortcut_basename(entry.name, pid),
                imported_from=str(root),
            )
            self.profiles.append(rec)
            imported.append(rec)
            already_paths.add(win.norm_path(entry))
            if create_shortcuts:
                warnings.extend(self.sync_shortcuts_for_profile(rec))

        self.save_registry()
        self.prune_hidden_leftover_keys()
        self.append_log(f"Imported {len(imported)} legacy profile(s) from {root}")
        return imported, warnings

    # ------------------------------------------------------------------
    # Inspector & Doctor
    # ------------------------------------------------------------------

    def get_profile_details(
        self,
        rec: ProfileRecord,
        all_procs: list[dict[str, Any]] | None = None,
        shortcuts_map: dict[str, list[dict[str, str]]] | None = None,
        compute_size: bool = False,
    ) -> dict[str, Any]:
        """Inspect a profile's metadata, active IDE/App extensions dir, auth markers, and state."""
        pdir = self.resolve_profile_dir(rec)
        roam = pdir / "AppData" / "Roaming" / "Antigravity"
        gem = pdir / ".gemini"
        db_path = gem / "antigravity" / "conversation_summaries.db"

        ext_subdir = self._active_ext_subdir(rec)
        ext_dir = pdir / ext_subdir / "extensions"
        app_ext_dir = pdir / ".antigravity" / "extensions"
        ide_ext_dir = pdir / ".antigravity-ide" / "extensions"

        running = self.get_running_pids_for_profile(rec, all_procs=all_procs)
        main_pids = [x["pid"] for x in running if not x.get("is_helper")] or [x["pid"] for x in running]
        sc_map = shortcuts_map if shortcuts_map is not None else {}
        sc_list = sc_map.get(rec.id, [])
        shortcut_renamed = False
        if rec.shortcut_name and sc_list:
            shortcut_renamed = not any(sc["name"].lower() == rec.shortcut_name.lower() for sc in sc_list)

        auth = inspect_profile_auth_state(pdir)
        ext_is_link = win.is_reparse_point(ext_dir)
        size_bytes = win.get_dir_size_bytes(pdir, skip_reparse=True) if compute_size else -1

        iso_env: dict[str, str] = {}
        if rec.isolation_mode in ("strict", "ssh-only"):
            iso_env["SSH_CONNECTION"] = DEFAULT_SSH_CONNECTION
        if rec.isolation_mode in ("strict", "force-file-only"):
            iso_env["AGY_CLI_FORCE_FILE_TOKEN_STORAGE"] = "1"

        return {
            "record": rec.to_dict(),
            "profile_dir": str(pdir),
            "exists": pdir.is_dir(),
            "roaming_dir": str(roam),
            "gemini_dir": str(gem),
            "ext_subdir": ext_subdir,
            "extensions_dir": str(ext_dir),
            "extensions_is_link": ext_is_link,
            "extensions_count": _count_ext_entries(ext_dir) if not ext_is_link else -1,
            "app_extensions_dir": str(app_ext_dir),
            "app_extensions_count": _count_ext_entries(app_ext_dir),
            "ide_extensions_dir": str(ide_ext_dir),
            "ide_extensions_count": _count_ext_entries(ide_ext_dir),
            "has_db": db_path.is_file(),
            "conversation_count": count_conversations_ro(db_path),
            "running": bool(running),
            "running_pids": main_pids,
            "process_count": len(running),
            "auth": auth,
            "shortcuts": sc_list,
            "shortcut_renamed_externally": shortcut_renamed,
            "size_bytes": size_bytes,
            "size_text": human_size(size_bytes) if size_bytes >= 0 else "—",
            "isolation_env": iso_env,
        }

    def run_doctor(self) -> dict[str, Any]:
        """Run a thorough read-only environment & isolation audit (NO secrets read)."""
        checks: list[dict[str, str]] = []
        installs = detect_antigravity_installs()
        main_info = check_main_antigravity_info()
        procs = win.list_running_antigravity_processes(
            profile_data_dirs_norm=self._all_profile_user_data_dirs()
        )
        updater_active = win.is_updater_running(procs)
        compat = inspect_antigravity_compatibility(
            installs,
            main_info,
            override_updater_running=updater_active,
        )
        sc_map = scan_shortcuts_by_profile_id()

        py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
        checks.append({"level": "OK", "area": "Python", "message": f"Python {py_ver} ({sys.executable})"})

        pyw_path, _ = win.find_real_pythonw()
        if win.is_windows_apps_stub(pyw_path):
            checks.append({"level": "WARN", "area": "Shortcuts", "message": f"No non-stub pythonw.exe found ({pyw_path})."})
        else:
            checks.append({"level": "OK", "area": "Shortcuts", "message": f"Shortcut launcher: {pyw_path}"})

        if compat["status"] == "verified":
            checks.append({"level": "OK", "area": "Compatibility", "message": f"{compat['badge']} — {compat['summary_en']}"})
        elif compat["status"] in ("newer-markers-ok", "changed-minor"):
            checks.append({"level": "WARN", "area": "Compatibility", "message": f"{compat['badge']} — {compat['summary_en']}"})
        else:
            checks.append({"level": "FAIL", "area": "Compatibility", "message": f"{compat['badge']} — {compat['summary_en']}"})
        for iss in compat.get("issues", []):
            checks.append({"level": "FAIL", "area": "Compat Issue", "message": iss})
        for wrn in compat.get("warnings", []):
            checks.append({"level": "WARN", "area": "Compat Warn", "message": wrn})
        if compat.get("markers"):
            found_m = [k for k, v in compat["markers"].items() if v]
            checks.append(
                {
                    "level": "OK",
                    "area": "LS Markers",
                    "message": f"Detected {len(found_m)}/{len(EXPECTED_LS_MARKERS)}: {', '.join(found_m)}",
                }
            )
        checks.append({"level": "INFO", "area": "Auth Diagnostic", "message": _HUB_AUTH_NOTE_EN})

        elevated = [p for p in procs if p.get("is_unknown_elevated") or p.get("attribution") == "unknown-elevated"]
        if elevated:
            checks.append(
                {
                    "level": "WARN",
                    "area": "Processes",
                    "message": f"Elevated unreadable Antigravity process detected (PID: {', '.join(str(p['pid']) for p in elevated)}). Destructive actions are blocked.",
                }
            )

        local_app = installs["real_local_appdata"]
        if installs["chrome_user_data_exists"]:
            checks.append(
                {
                    "level": "OK",
                    "area": "Chrome OAuth",
                    "message": f"Real LOCALAPPDATA preserved: {local_app} (Chrome User Data found)",
                }
            )
        else:
            checks.append(
                {
                    "level": "WARN",
                    "area": "Chrome OAuth",
                    "message": f"Chrome User Data not found under {local_app} (default browser will be used).",
                }
            )

        if main_info["uses_unified_keyring"]:
            checks.append(
                {
                    "level": "WARN",
                    "area": "Main Keyring",
                    "message": "Windows Credential Manager holds 'gemini:antigravity-unified'. Standard Isolation bypasses this slot per profile.",
                }
            )
        elif main_info["credential_targets"]:
            checks.append(
                {
                    "level": "OK",
                    "area": "Main Keyring",
                    "message": f"Detected keyring target(s): {', '.join(main_info['credential_targets'])}",
                }
            )
        else:
            checks.append({"level": "OK", "area": "Main Keyring", "message": "No shared gemini:antigravity keyring target detected."})

        storage_safety = self._validate_root_candidate(self.storage_root)
        if not storage_safety["ok"]:
            checks.append({"level": "FAIL", "area": "Storage Root", "message": "; ".join(storage_safety["errors"])})
        else:
            for wrn in storage_safety["warnings"]:
                checks.append({"level": "WARN", "area": "Storage Root", "message": wrn})
            try:
                self.storage_root.mkdir(parents=True, exist_ok=True)
                probe = self.storage_root / ".write_probe"
                probe.write_text("ok", encoding="utf-8")
                probe.unlink()
                checks.append(
                    {
                        "level": "OK",
                        "area": "Storage Root",
                        "message": f"{self.settings.get('storage_mode', 'portable').upper()}: {self.storage_root} (writable)",
                    }
                )
            except OSError as exc:
                checks.append({"level": "FAIL", "area": "Storage Root", "message": f"Not writable: {self.storage_root} ({exc})"})

        cli_script_norm = win.norm_path(self._shortcut_cli_script())
        for rec in self.profiles:
            d = self.get_profile_details(rec, all_procs=procs, shortcuts_map=sc_map, compute_size=False)
            if not d["exists"]:
                checks.append({"level": "FAIL", "area": rec.name, "message": f"Folder missing for ID {rec.id}: {d['profile_dir']}"})
                continue
            auth = d["auth"]
            if auth["status"] == "isolated-token":
                t_names = ", ".join(x["name"] for x in auth["token_files"])
                checks.append({"level": "OK", "area": rec.name, "message": f"Isolated file token present ({t_names}) [ID {rec.id}]"})
            elif auth["status"] == "needs-resignin":
                checks.append(
                    {
                        "level": "WARN",
                        "area": rec.name,
                        "message": f"Has legacy antigravity-unified-session without local file token [ID {rec.id}].",
                    }
                )
            else:
                checks.append({"level": "OK", "area": rec.name, "message": f"Ready (isolation={rec.isolation_mode}) [ID {rec.id}]"})

            if d["shortcut_renamed_externally"]:
                sc_names = ", ".join(s["name"] for s in d["shortcuts"])
                checks.append(
                    {
                        "level": "OK",
                        "area": rec.name,
                        "message": f"Shortcut renamed externally to '{sc_names}' — still works via --launch-id {rec.id}.",
                    }
                )
            for sc in d["shortcuts"]:
                sc_script = extract_python_script_from_args(sc["args"])
                if not sc_script or win.norm_path(sc_script) != cli_script_norm:
                    checks.append(
                        {
                            "level": "WARN",
                            "area": rec.name,
                            "message": f"Shortcut points to a different script path ({sc['path']}). Run Repair Shortcuts.",
                        }
                    )

        if main_info["legacy_profiles_exists"]:
            checks.append(
                {
                    "level": "INFO",
                    "area": "Legacy Profiles",
                    "message": f"Detected existing folder {main_info['legacy_profiles_dir']} (non-destructive import available).",
                }
            )

        return {
            "checks": checks,
            "installs": installs,
            "main_info": main_info,
            "compat": compat,
            "profile_count": len(self.profiles),
            "running_process_count": len([p for p in procs if not p.get("is_helper")]),
            "updater_running": updater_active,
            "elevated_blocker": bool(elevated),
        }
