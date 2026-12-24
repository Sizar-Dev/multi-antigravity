#!/usr/bin/env python3
"""
Backup, verification, restore, and safe conversation transfer engine for Multi-Antigravity.
Zero external dependencies (Python 3.10+ standard library only).

Required Notice: Copyright (c) 2026 Sizar-Dev (https://github.com/Sizar-Dev)
Licensed under the PolyForm Noncommercial License 1.0.0.

Key guarantees:
  - Strict validation (lowercase UUID conversation_id, safe project_id) and
    confined non-reparse path checks (Path.resolve().is_relative_to + is_reparse_point).
  - Reuses ag_platform_win.py and ag_core.py directly (zero duplicated helpers).
  - SQLite Online Backup API (?mode=ro -> backup(pages=256, progress=cancel_check)
    -> commit -> PRAGMA quick_check == ["ok"]). Disallows silent WAL-less fallback:
    on error/lock, copies .db + -wal + -shm + -journal together as a sidecar bundle
    and marks the backup degraded=True with the exact reason.
  - Full read-only verify_backup(): 1 MiB streaming SHA-256 on every manifest file,
    PRAGMA quick_check on every .db, read-only FTS5 integrity-check (via temp/memory
    copy so backup files are never mutated), wire-format parse of agyhub_summaries_proto.pb,
    stray -journal detection, and non-empty root_dbs_missing checks.
  - Per-target closed-process gate (NO force bypass on Restore/Merge/Move; only
    skip_process_check=True for isolated temp-dir tests).
  - Restore (replace) preserves excluded config/{config.json,mcp_config.json}, fresh
    auth files, and installation_id, removes stale SQLite sidecars, and creates an
    automatic pre-restore-safety-YYYYMMDDTHHMMSSZ-<4hex> rollback copy first.
  - Paginated read-only conversation listing, iterative BFS sub-agent bundler
    (parent_conversation_id union conversation_parents + non-recursive UUID battle_id),
    referenced-only media_cas copy (never deleted on Move), FTS5/schema preflights,
    lossless protobuf upsert/delete via .pb.tmp validate + os.replace, cross-machine-only
    URI rewriting, cancel-safe .staging-<tx_id> commits, and 4-phase atomic Move
    (.move-quarantine/<tx_id>/ with cancel locked out during Phase 3).
"""

from __future__ import annotations

import collections
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote

import ag_core as core
import ag_platform_win as win

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MANIFEST_SCHEMA_VERSION = 3
SQLITE_HEADER = b"SQLite format 3\x00"
HASH_CHUNK_BYTES = 1024 * 1024  # 1 MiB streaming SHA-256
COPY_CHUNK_BYTES = 1024 * 1024  # 1 MiB cancel-aware streaming copy
SQLITE_BACKUP_PAGES = 256
FTS_MEM_VERIFY_LIMIT_BYTES = 64 * 1024 * 1024  # 64 MiB; larger DBs verify FTS via temp file

MIN_FREE_MARGIN_RATIO = 1.2
MIN_FREE_BUFFER_BYTES = 512 * 1024 * 1024  # 512 MiB
DEFAULT_KEEP_COUNT = 7
DEFAULT_FAILED_KEEP_COUNT = 5

BACKUP_DIR_NAME_RE = re.compile(
    r"^(?:backup-\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}-[0-9a-f]{4}|\d{8}T\d{6}Z-[0-9a-f]{4})$"
)
FAILED_BACKUP_PREFIX = "FAILED-backup-"
PRE_RESTORE_SAFETY_PREFIX = "pre-restore-safety-"
BACKUP_LOG_NAME = "backup.log"

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
UUID_BYTES_RE = re.compile(rb"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
HEX_TOKEN_RE = re.compile(r"[0-9a-f]{16,128}", re.IGNORECASE)

AG_SUBDIRS: tuple[str, ...] = (
    "annotations",
    "chapter_titles",
    "brain",
    "media_cas",
    "voice_chats",
    "sidecar_data",
    "plugin_data",
    "knowledge",
    "scratch",
    "mcp",
)

AG_IDE_SUBDIRS: tuple[str, ...] = (
    "conversations",
    "brain",
    "html_artifacts",
    "implicit",
)

CONFIG_SUBDIRS: tuple[str, ...] = (
    "projects",
    "plugins",
    "sidecars",
)

CONFIG_FILES_NON_SECRET: tuple[str, ...] = (
    "hooks.json",
    "remote_plugin_sync_state.json",
)

CONFIG_FILES_SECRETS: tuple[str, ...] = (
    "config.json",
    "mcp_config.json",
)

SQLITE_SIDECAR_SUFFIXES: tuple[str, ...] = ("-wal", "-shm", "-journal")
STALE_DB_SIDECARS: tuple[str, ...] = (".db-wal", ".db-shm", ".db-journal")

EXCLUDED_DIR_NAMES_LOWER: frozenset[str] = frozenset(
    {
        "node_modules",
        "__pycache__",
        "network",
        "bin",
        "builtin",
        "cache",
        "crashes",
        "daemon",
        "presence",
        "antigravity-updater",
    }
)

EXCLUDED_SUFFIXES_LOWER: tuple[str, ...] = (
    ".lock",
    ".db-wal",
    ".db-shm",
    ".db-journal",
    ".pb.tmp",
)

EXCLUDED_EXACT_FILES_LOWER: frozenset[str] = (
    core.AUTH_STRIP_GEMINI_FILES_LOWER
    | core.AUTH_STRIP_APPDATA_FILES_LOWER
    | frozenset({"lockfile"})
)

EXCLUDED_FILE_PREFIXES_LOWER: tuple[str, ...] = tuple(
    sorted(set(core.AUTH_STRIP_GEMINI_PREFIXES_LOWER) | {"cookies"})
)

# Files preserved untouched during Restore (replace)
RESTORE_PRESERVE_EXACT_LOWER: frozenset[str] = (
    EXCLUDED_EXACT_FILES_LOWER | frozenset({"installation_id"})
)

# Reference-only non-auth files: (source relative to gemini_home, output filename in reference/)
GEMINI_REFERENCE_FILES: tuple[tuple[str, str], ...] = (
    ("antigravity/antigravity_state.pbtxt", "antigravity_state.pbtxt"),
    ("antigravity/installation_id", "antigravity_installation_id"),
    ("installation_id", "gemini_installation_id"),
    ("projects.json", "gemini_projects.json"),
    ("settings.json", "gemini_settings.json"),
)

APPDATA_REFERENCE_FILES: tuple[str, ...] = (
    "window_state.json",
    "app_storage.json",
)

MEDIA_TEXT_SUFFIXES_LOWER: frozenset[str] = frozenset(
    {".md", ".txt", ".pbtxt", ".json", ".jsonl", ".html", ".htm", ".xml", ".csv", ".log", ".yaml", ".yml"}
)
MEDIA_SCAN_FILE_LIMIT_BYTES = 16 * 1024 * 1024

BUILTIN_FTS5_TOKENIZERS: frozenset[str] = frozenset({"unicode61", "ascii", "porter", "trigram"})

CancelCheck = Callable[[], bool]
ProgressCallback = Callable[[str, float], None]
PhaseCallback = Callable[..., None]
FreeSpaceFn = Callable[[Path], int]


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class BackupError(RuntimeError):
    """Base error for backup, verify, restore, and transfer failures."""


class CancelledError(BackupError):
    """Raised when cancel_check() requests safe cancellation."""


class ProcessRunningError(BackupError):
    """Raised when a required target Antigravity process gate is blocked."""


class ValidationError(ValueError):
    """Raised on invalid IDs, path traversal, reparse points, or missing confirmation."""


class InsufficientSpaceError(BackupError):
    """Raised when available disk space fails preflight margin requirements."""


# ---------------------------------------------------------------------------
# Validation & Path Confinement
# ---------------------------------------------------------------------------


def _check_cancel(cancel_check: CancelCheck | None) -> None:
    if cancel_check is not None and cancel_check():
        raise CancelledError("Operation cancelled safely.")


def is_valid_conversation_id(conversation_id: str) -> bool:
    """Strictly validate lowercase UUID v4-style conversation_id."""
    return isinstance(conversation_id, str) and bool(UUID_RE.fullmatch(conversation_id))


def validate_conversation_id(conversation_id: str) -> str:
    """Return conversation_id or raise ValidationError if not a strict lowercase UUID."""
    if not is_valid_conversation_id(conversation_id):
        raise ValidationError(
            f"Invalid conversation_id {conversation_id!r}: expected lowercase UUID."
        )
    return conversation_id


def is_valid_project_id(project_id: str) -> bool:
    """Strictly validate project_id: ^[A-Za-z0-9._-]{1,128}$ with no '..', '/', '\\', or ':'."""
    if not isinstance(project_id, str) or not project_id:
        return False
    if ".." in project_id or "/" in project_id or "\\" in project_id or ":" in project_id:
        return False
    if project_id == ".":
        return False
    return bool(PROJECT_ID_RE.fullmatch(project_id))


def validate_project_id(project_id: str) -> str:
    """Return project_id or raise ValidationError if unsafe."""
    if not is_valid_project_id(project_id):
        raise ValidationError(
            f"Invalid project_id {project_id!r}: must match ^[A-Za-z0-9._-]{{1,128}}$ with no .., /, \\, or :."
        )
    return project_id


def _reject_raw_path_hazards(raw_path: str | Path) -> str:
    raw = str(raw_path)
    if not raw or "\x00" in raw:
        raise ValidationError("Path is empty or contains NUL bytes.")
    return raw


def _check_relative_reparse_chain(path: Path, allowed_root: Path) -> None:
    """
    Check that no existing path component strictly inside allowed_root (nor path itself)
    is a symlink or Windows junction BEFORE resolving symlinks.
    """
    root_abs = Path(os.path.abspath(str(allowed_root)))
    cand_abs = Path(os.path.abspath(str(path)))
    try:
        rel = cand_abs.relative_to(root_abs)
    except ValueError:
        # Also verify direct reparse point on cand_abs before confinement check fails
        if win.is_reparse_point(cand_abs):
            raise ValidationError(f"Reparse point rejected: {cand_abs}")
        return
    cur = root_abs
    for part in rel.parts:
        cur = cur / part
        if win.is_reparse_point(cur):
            raise ValidationError(f"Reparse point rejected inside confined root: {cur}")


def ensure_confined_path(
    path: Path,
    allowed_root: Path,
    *,
    allow_root: bool = False,
    reject_reparse: bool = True,
) -> Path:
    """
    Verify path resolves strictly inside allowed_root (or equals allowed_root when allow_root=True)
    and rejects symlinks/junctions along the confined chain.
    """
    _reject_raw_path_hazards(path)
    _reject_raw_path_hazards(allowed_root)

    if reject_reparse:
        _check_relative_reparse_chain(path, allowed_root)

    root_resolved = allowed_root.resolve(strict=False)
    cand_resolved = path.resolve(strict=False)

    if not cand_resolved.is_relative_to(root_resolved):
        raise ValidationError(f"Path escapes allowed root ({root_resolved}): {path}")
    if not allow_root and cand_resolved == root_resolved:
        raise ValidationError(f"Path must be strictly inside allowed root ({root_resolved}): {path}")
    if reject_reparse and win.is_reparse_point(cand_resolved):
        raise ValidationError(f"Reparse point rejected: {cand_resolved}")
    return cand_resolved


def safe_join(allowed_root: Path, *parts: str) -> Path:
    """Join untrusted single path segments onto allowed_root with strict confinement."""
    cur = allowed_root
    for seg in parts:
        if not isinstance(seg, str) or not seg or "\x00" in seg:
            raise ValidationError(f"Invalid path segment: {seg!r}")
        if seg in (".", "..") or "/" in seg or "\\" in seg or ":" in seg:
            raise ValidationError(f"Path traversal or separator rejected in segment: {seg!r}")
        cur = cur / seg
    return ensure_confined_path(cur, allowed_root, allow_root=False, reject_reparse=True)


def safe_join_relpath(allowed_root: Path, relpath: str, *, reject_reparse: bool = True) -> Path:
    """Resolve a forward-slash relative manifest path strictly inside allowed_root."""
    if not isinstance(relpath, str) or not relpath or "\x00" in relpath:
        raise ValidationError(f"Invalid relative path: {relpath!r}")
    if relpath.startswith(("/", "\\")) or "\\" in relpath or ":" in relpath:
        raise ValidationError(f"Unsafe relative path: {relpath!r}")
    parts = relpath.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ValidationError(f"Traversal segment rejected in relative path: {relpath!r}")
    return safe_join(allowed_root, *parts) if reject_reparse else ensure_confined_path(
        allowed_root.joinpath(*parts), allowed_root, allow_root=False, reject_reparse=False
    )


def _nearest_existing_parent(path: Path) -> Path:
    cur = path.resolve(strict=False)
    while not cur.exists() and cur != cur.parent:
        cur = cur.parent
    return cur


def default_free_space_fn(path: Path) -> int:
    """Return available free bytes on the volume containing path."""
    return int(shutil.disk_usage(_nearest_existing_parent(path)).free)


def validate_backup_destination(
    dest: Path,
    *,
    profiles_dir: Path | None = None,
    gemini_dir: Path | None = None,
) -> dict[str, Any]:
    """
    Refuse backup destinations that are drive roots, UNC/device paths, Windows system
    directories, inside any `.gemini` directory, or inside any `profiles/` directory.
    """
    raw = _reject_raw_path_hazards(dest)
    if win.is_unc_or_device_path(raw):
        raise ValidationError("Backup destination cannot be a UNC or device path.")
    abs_dest = Path(os.path.abspath(raw))
    if win.is_drive_root(abs_dest):
        raise ValidationError(f"Backup destination cannot be a drive root: {abs_dest}")
    if win.is_reparse_point(abs_dest):
        raise ValidationError(f"Backup destination cannot be a symlink or junction: {abs_dest}")

    forbidden: list[str | Path] = [win.get_real_userprofile() / ".gemini"]
    if gemini_dir is not None:
        forbidden.append(gemini_dir)
    if profiles_dir is not None:
        forbidden.append(profiles_dir)

    safety = win.check_storage_path_safety(abs_dest, forbidden_roots=forbidden)
    errors = list(safety.get("errors") or [])

    resolved = abs_dest.resolve(strict=False)
    for part in resolved.parts:
        low = part.lower()
        if low == ".gemini":
            errors.append("Backup destination cannot be inside a .gemini directory.")
            break
        if low == "profiles":
            errors.append("Backup destination cannot be inside a profiles/ directory.")
            break

    if errors:
        raise ValidationError("; ".join(dict.fromkeys(errors)))
    return safety


def _make_backup_folder_name(*, with_prefix: bool = True) -> str:
    """Return readable local-time folder name + 4 hex suffix: backup-YYYY-MM-DD_HH-MM-SS-<4hex>."""
    ts = dt.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    suffix = secrets.token_hex(2)
    return f"backup-{ts}-{suffix}" if with_prefix else f"{ts}-{suffix}"


def _safe_remove_confined(path: Path, allowed_root: Path) -> None:
    """Delete a directory/link only after verifying strict confinement inside allowed_root."""
    if not path.exists() and not win.is_reparse_point(path):
        return
    # Verify confinement BEFORE deletion without descending into reparse points.
    root_resolved = allowed_root.resolve(strict=False)
    raw_abs = Path(os.path.abspath(str(path)))
    if not raw_abs.is_relative_to(Path(os.path.abspath(str(allowed_root)))):
        raise ValidationError(f"Refused to remove path outside {allowed_root}: {path}")
    if raw_abs == Path(os.path.abspath(str(allowed_root))):
        raise ValidationError(f"Refused to remove root directory itself: {allowed_root}")
    if win.is_reparse_point(raw_abs):
        win.safe_remove_dir(raw_abs)
        return
    resolved = ensure_confined_path(raw_abs, root_resolved, allow_root=False, reject_reparse=True)
    win.safe_remove_dir(resolved)


def _safe_unlink_confined(path: Path, allowed_root: Path) -> None:
    """Unlink a single regular file only after verifying strict confinement."""
    if not path.exists() and not win.is_reparse_point(path):
        return
    resolved = ensure_confined_path(path, allowed_root, allow_root=False, reject_reparse=True)
    try:
        resolved.chmod(0o666)
    except OSError:
        pass
    resolved.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Exclusion Rules (Strict Auth / Temp / Cache / Volatile Filtering)
# ---------------------------------------------------------------------------


def is_excluded_dir_name(name: str) -> bool:
    return name.lower() in EXCLUDED_DIR_NAMES_LOWER


def is_excluded_file_name(name: str) -> bool:
    low = name.lower()
    if low in EXCLUDED_EXACT_FILES_LOWER:
        return True
    if any(low.startswith(pref) for pref in EXCLUDED_FILE_PREFIXES_LOWER):
        return True
    if any(low.endswith(suf) for suf in EXCLUDED_SUFFIXES_LOWER):
        return True
    return False


def is_excluded_rel_path(rel_path: Path) -> bool:
    """Check whether any directory segment or filename violates backup exclusions."""
    parts = rel_path.parts
    if not parts:
        return False
    for d in parts[:-1]:
        if is_excluded_dir_name(d):
            return True
    return is_excluded_file_name(parts[-1])


def _is_restore_preserved_file(name: str) -> bool:
    low = name.lower()
    if low in RESTORE_PRESERVE_EXACT_LOWER:
        return True
    if any(low.startswith(pref) for pref in EXCLUDED_FILE_PREFIXES_LOWER):
        return True
    return False


# ---------------------------------------------------------------------------
# Streaming Hashing, Copy & SQLite Helpers
# ---------------------------------------------------------------------------


def sha256_file(path: Path, *, cancel_check: CancelCheck | None = None) -> str:
    """Compute SHA-256 digest using 1 MiB streaming reads."""
    if win.is_reparse_point(path):
        raise ValidationError(f"Refused to hash reparse point: {path}")
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            _check_cancel(cancel_check)
            chunk = fh.read(HASH_CHUNK_BYTES)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _copy_file_streaming(
    src: Path,
    dst: Path,
    *,
    cancel_check: CancelCheck | None = None,
) -> int:
    """Copy a single non-reparse file in 1 MiB chunks while honoring cancel_check."""
    if win.is_reparse_point(src):
        raise ValidationError(f"Refused to copy reparse point: {src}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    bytes_copied = 0
    tmp_dst = dst.with_name(f".{dst.name}.{secrets.token_hex(4)}.part")
    try:
        with src.open("rb") as f_in, tmp_dst.open("wb") as f_out:
            while True:
                _check_cancel(cancel_check)
                chunk = f_in.read(COPY_CHUNK_BYTES)
                if not chunk:
                    break
                f_out.write(chunk)
                bytes_copied += len(chunk)
            f_out.flush()
            os.fsync(f_out.fileno())
        try:
            shutil.copystat(src, tmp_dst, follow_symlinks=False)
        except OSError:
            pass
        os.replace(tmp_dst, dst)
        return bytes_copied
    except Exception:
        try:
            tmp_dst.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _copy_file_with_sha256(
    src: Path,
    dst: Path,
    *,
    cancel_check: CancelCheck | None = None,
    on_bytes: Callable[[int], None] | None = None,
) -> tuple[int, str]:
    """
    Fast single-pass copy + SHA-256 directly into the atomic `.partial` staging dir.
    Avoids per-file temp/fsync/replace overhead and avoids reopening the destination
    a second time for hashing; `manifest.json` is fsynced before final atomic rename.
    """
    if win.is_reparse_point(src):
        raise ValidationError(f"Refused to copy reparse point: {src}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    bytes_copied = 0
    try:
        with src.open("rb") as f_in, dst.open("wb") as f_out:
            while True:
                _check_cancel(cancel_check)
                chunk = f_in.read(COPY_CHUNK_BYTES)
                if not chunk:
                    break
                f_out.write(chunk)
                h.update(chunk)
                n = len(chunk)
                bytes_copied += n
                if on_bytes is not None:
                    on_bytes(n)
        try:
            shutil.copystat(src, dst, follow_symlinks=False)
        except OSError:
            pass
        return bytes_copied, h.hexdigest()
    except Exception:
        try:
            dst.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _append_backup_log(backup_root: Path, level: str, message: str) -> None:
    """Append a timestamped UTF-8 line to `<backup_root>/backup.log` (best-effort)."""
    try:
        if not backup_root.is_dir() or win.is_reparse_point(backup_root):
            return
        log_path = ensure_confined_path(backup_root / BACKUP_LOG_NAME, backup_root, allow_root=False, reject_reparse=True)
        ts = core.now_iso()
        line = f"[{ts}] [{level.upper()}] {message}\n"
        with log_path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(line)
    except (OSError, ValidationError):
        pass


class _BackupProgressTracker:
    """Throttled byte/file progress reporter emitting monotonic 0.02..0.96 updates."""

    def __init__(
        self,
        on_progress: ProgressCallback | None,
        *,
        total_bytes: int,
        total_files: int,
        min_interval_s: float = 0.25,
    ) -> None:
        self._cb = on_progress
        self.total_bytes = max(0, int(total_bytes))
        self.total_files = max(0, int(total_files))
        self.bytes_done = 0
        self.files_done = 0
        self._min_interval_s = max(0.05, float(min_interval_s))
        self._last_emit = 0.0
        self._last_frac = 0.0
        self._label = "Starting backup..."

    def set_label(self, label: str, *, force: bool = True) -> None:
        self._label = label
        if force:
            self.emit(force=True)

    def add_bytes(self, delta: int) -> None:
        if delta > 0:
            self.bytes_done += int(delta)
            self.emit(force=False)

    def file_done(self, size_bytes: int = 0, *, already_counted_bytes: bool = False) -> None:
        self.files_done += 1
        if not already_counted_bytes and size_bytes > 0:
            self.bytes_done += int(size_bytes)
        self.emit(force=False)

    def _fraction(self) -> float:
        if self.total_bytes > 0:
            raw = min(1.0, self.bytes_done / self.total_bytes)
        elif self.total_files > 0:
            raw = min(1.0, self.files_done / self.total_files)
        else:
            raw = 0.0
        frac = 0.02 + raw * 0.94
        if frac < self._last_frac:
            frac = self._last_frac
        self._last_frac = min(0.96, frac)
        return self._last_frac

    def emit(self, *, force: bool = False) -> None:
        if self._cb is None:
            return
        now = time.monotonic()
        if not force and (now - self._last_emit) < self._min_interval_s:
            return
        self._last_emit = now
        frac = self._fraction()
        if self.total_files > 0:
            msg = f"{self._label} ({self.files_done:,} / {self.total_files:,} files)"
        else:
            msg = self._label
        self._cb(msg, frac)


def is_sqlite_file(path: Path) -> bool:
    """Return True iff file is non-reparse, size >= 100 bytes, and starts with SQLite magic header."""
    try:
        if win.is_reparse_point(path) or not path.is_file():
            return False
        if path.stat(follow_symlinks=False).st_size < 100:
            return False
        with path.open("rb") as fh:
            return fh.read(16) == SQLITE_HEADER
    except OSError:
        return False


def _sqlite_sidecar_paths(db_path: Path) -> list[Path]:
    return [Path(f"{db_path}{suf}") for suf in SQLITE_SIDECAR_SUFFIXES]


def _has_nonempty_wal(db_path: Path) -> bool:
    wal = Path(f"{db_path}-wal")
    try:
        return wal.is_file() and not win.is_reparse_point(wal) and wal.stat(follow_symlinks=False).st_size > 0
    except OSError:
        return False


def _remove_stale_sqlite_sidecars(db_path: Path, allowed_root: Path) -> int:
    removed = 0
    for sc in _sqlite_sidecar_paths(db_path):
        if sc.exists() or win.is_reparse_point(sc):
            _safe_unlink_confined(sc, allowed_root)
            removed += 1
    return removed


def _sqlite_ro_uri(db_path: Path, *, allow_immutable: bool = False) -> str:
    """
    Build a read-only SQLite URI. Uses `&immutable=1` ONLY when allow_immutable=True
    AND no non-empty `-wal` sibling exists.
    """
    resolved = db_path.resolve(strict=True)
    use_immutable = allow_immutable and not _has_nonempty_wal(resolved)
    suffix = "?mode=ro&immutable=1" if use_immutable else "?mode=ro"
    return f"{resolved.as_uri()}{suffix}"


def _connect_sqlite_ro(db_path: Path, *, allow_immutable: bool = False, timeout: float = 5.0) -> sqlite3.Connection:
    uri = _sqlite_ro_uri(db_path, allow_immutable=allow_immutable)
    return sqlite3.connect(uri, uri=True, timeout=timeout)


def sqlite_quick_check(
    db_path: Path,
    *,
    allow_immutable: bool = True,
) -> tuple[bool, list[str]]:
    """Run PRAGMA quick_check read-only (immutable=1 only if no non-empty -wal exists)."""
    if not is_sqlite_file(db_path):
        return False, ["not a valid SQLite file (size < 100 or bad header)"]
    conn: sqlite3.Connection | None = None
    try:
        conn = _connect_sqlite_ro(db_path, allow_immutable=allow_immutable)
        rows = [str(r[0]) for r in conn.execute("PRAGMA quick_check").fetchall()]
        return rows == ["ok"], rows
    except sqlite3.Error as exc:
        return False, [f"sqlite error: {exc}"]
    finally:
        if conn is not None:
            conn.close()


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type IN ('table', 'view') AND name = ?",
        (table_name,),
    ).fetchone()
    return row is not None


def _table_columns_info(conn: sqlite3.Connection, table_name: str) -> list[dict[str, Any]]:
    quoted = '"' + table_name.replace('"', '""') + '"'
    rows = conn.execute(f"PRAGMA table_info({quoted})").fetchall()
    return [
        {
            "cid": int(r[0]),
            "name": str(r[1]),
            "type": str(r[2] or ""),
            "notnull": int(r[3] or 0),
            "dflt_value": r[4],
            "pk": int(r[5] or 0),
        }
        for r in rows
    ]


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def sqlite_fts_integrity_check_ro(
    db_path: Path,
    *,
    table_name: str = "conversations_fts",
    allow_immutable: bool = True,
) -> tuple[bool | None, str]:
    """
    Read-only FTS5 integrity-check.
    SQLite requires a writable connection for `INSERT INTO fts(fts) VALUES('integrity-check')`,
    so we back up via `?mode=ro` into `:memory:` (<= 64 MiB) or a temp file without ever
    mutating the source backup file.
    Returns (None, "no-fts") if the table does not exist.
    """
    src: sqlite3.Connection | None = None
    work: sqlite3.Connection | None = None
    try:
        src = _connect_sqlite_ro(db_path, allow_immutable=allow_immutable)
        if not _table_exists(src, table_name):
            return None, "no-fts"

        db_size = db_path.stat(follow_symlinks=False).st_size
        q_table = _quote_ident(table_name)
        if db_size <= FTS_MEM_VERIFY_LIMIT_BYTES:
            work = sqlite3.connect(":memory:")
            src.backup(work)
            work.execute(f"INSERT INTO {q_table}({q_table}) VALUES('integrity-check')")
            return True, "ok"

        with tempfile.TemporaryDirectory(prefix="ma-fts-verify-") as td:
            tmp_db = Path(td) / "verify.db"
            work = sqlite3.connect(str(tmp_db))
            try:
                src.backup(work)
                work.execute(f"INSERT INTO {q_table}({q_table}) VALUES('integrity-check')")
                return True, "ok"
            finally:
                work.close()
                work = None
    except sqlite3.Error as exc:
        return False, str(exc)
    finally:
        if work is not None:
            work.close()
        if src is not None:
            src.close()


def _copy_degraded_sidecar_bundle(
    src_db: Path,
    dst_db: Path,
    reason: str,
    *,
    cancel_check: CancelCheck | None = None,
) -> dict[str, Any]:
    """
    Copy .db + existing -wal / -shm / -journal siblings together as a sidecar bundle
    and explicitly mark degraded=True (NEVER silently copy only .db without its WAL).
    """
    dst_db.parent.mkdir(parents=True, exist_ok=True)
    # Remove any incomplete output from failed online backup attempt
    dst_db.unlink(missing_ok=True)
    for sc in _sqlite_sidecar_paths(dst_db):
        sc.unlink(missing_ok=True)

    sidecars_copied: list[str] = []
    _copy_file_streaming(src_db, dst_db, cancel_check=cancel_check)
    for sc_src in _sqlite_sidecar_paths(src_db):
        if sc_src.is_file() and not win.is_reparse_point(sc_src):
            suf = sc_src.name[len(src_db.name) :]
            sc_dst = Path(f"{dst_db}{suf}")
            _copy_file_streaming(sc_src, sc_dst, cancel_check=cancel_check)
            sidecars_copied.append(sc_dst.name)

    return {
        "ok": False,
        "degraded": True,
        "method": "degraded_sidecar_bundle",
        "reason": reason,
        "sidecars_copied": sidecars_copied,
        "quick_check": ["skipped-degraded"],
    }


def sqlite_online_backup(
    src_db: Path,
    dst_db: Path,
    *,
    cancel_check: CancelCheck | None = None,
    run_quick_check: bool = True,
    pages: int = SQLITE_BACKUP_PAGES,
) -> dict[str, Any]:
    """
    Snapshot a SQLite database using the Online Backup API (?mode=ro -> backup -> commit
    -> PRAGMA quick_check == ["ok"]). Checks cancel_check inside the progress callback.
    On lock/SQLite/IO failure, copies .db + -wal + -shm + -journal together and marks
    degraded=True with the exact reason (disallowing silent WAL-less raw fallback).
    """
    _check_cancel(cancel_check)
    if win.is_reparse_point(src_db):
        raise ValidationError(f"Refused to back up reparse-point DB: {src_db}")
    if not is_sqlite_file(src_db):
        raise BackupError(f"Not a valid SQLite database (size < 100 or invalid header): {src_db}")

    dst_db.parent.mkdir(parents=True, exist_ok=True)
    # Remove any prior destination + sidecars before writing fresh snapshot
    dst_db.unlink(missing_ok=True)
    for sc in _sqlite_sidecar_paths(dst_db):
        sc.unlink(missing_ok=True)

    src_conn: sqlite3.Connection | None = None
    dst_conn: sqlite3.Connection | None = None

    def _progress(_status: int, _remaining: int, _total: int) -> None:
        _check_cancel(cancel_check)

    try:
        src_conn = _connect_sqlite_ro(src_db, allow_immutable=False, timeout=5.0)
        dst_conn = sqlite3.connect(str(dst_db), timeout=10.0)
        src_conn.backup(dst_conn, pages=pages, progress=_progress)
        _check_cancel(cancel_check)
        dst_conn.commit()
        qc_rows = ["ok"]
        if run_quick_check:
            qc_rows = [str(r[0]) for r in dst_conn.execute("PRAGMA quick_check").fetchall()]
            if qc_rows != ["ok"]:
                raise sqlite3.DatabaseError(f"PRAGMA quick_check failed: {'; '.join(qc_rows[:5])}")
        return {
            "ok": True,
            "degraded": False,
            "method": "sqlite_online_backup",
            "reason": "",
            "sidecars_copied": [],
            "quick_check": qc_rows,
        }
    except CancelledError:
        if dst_conn is not None:
            try:
                dst_conn.close()
            except Exception:
                pass
            dst_conn = None
        dst_db.unlink(missing_ok=True)
        for sc in _sqlite_sidecar_paths(dst_db):
            sc.unlink(missing_ok=True)
        raise
    except (sqlite3.Error, OSError) as exc:
        if dst_conn is not None:
            try:
                dst_conn.close()
            except Exception:
                pass
            dst_conn = None
        if src_conn is not None:
            try:
                src_conn.close()
            except Exception:
                pass
            src_conn = None
        # NO silent WAL-less copy! Copy full sidecar bundle and flag degraded=True.
        return _copy_degraded_sidecar_bundle(
            src_db,
            dst_db,
            reason=f"{type(exc).__name__}: {exc}",
            cancel_check=cancel_check,
        )
    finally:
        if dst_conn is not None:
            dst_conn.close()
        if src_conn is not None:
            src_conn.close()


# ---------------------------------------------------------------------------
# Protobuf Wire-Format Parser / Deterministic Upsert & Delete
# ---------------------------------------------------------------------------


def _read_varint(buf: bytes, idx: int) -> tuple[int, int]:
    val = 0
    shift = 0
    n = len(buf)
    while idx < n:
        b = buf[idx]
        idx += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, idx
        shift += 7
        if shift > 70:
            raise ValueError("varint exceeds 70 bits")
    raise ValueError("truncated varint")


def _extract_map_entry_uuid(chunk: bytes) -> str | None:
    """Extract lowercase UUID key from protobuf map<string, Value> entry field 1."""
    if not chunk:
        return None
    try:
        tag, i = _read_varint(chunk, 0)
        if (tag >> 3) == 1 and (tag & 7) == 2:
            ln, i = _read_varint(chunk, i)
            end = i + ln
            if end <= len(chunk):
                raw_key = chunk[i:end]
                if UUID_BYTES_RE.fullmatch(raw_key):
                    return raw_key.decode("ascii")
    except Exception:
        return None
    return None


def parse_proto_entries(buf: bytes) -> tuple[bool, list[tuple[bytes, str | None]]]:
    """
    Parse top-level wire records of agyhub_summaries_proto.pb losslessly.
    Supports wire types 0 (varint), 1 (64-bit), 2 (length-delimited), 5 (32-bit).
    Returns (ok, [(raw_record_bytes, uuid_key_or_None), ...]).
    """
    entries: list[tuple[bytes, str | None]] = []
    i = 0
    n = len(buf)
    while i < n:
        start = i
        try:
            tag, i = _read_varint(buf, i)
            field_num = tag >> 3
            if field_num <= 0:
                return False, []
            wtype = tag & 7
            if wtype == 0:
                _, i = _read_varint(buf, i)
                if i > n:
                    return False, []
                entries.append((buf[start:i], None))
            elif wtype == 1:
                i += 8
                if i > n:
                    return False, []
                entries.append((buf[start:i], None))
            elif wtype == 2:
                ln, i = _read_varint(buf, i)
                end = i + ln
                if end > n:
                    return False, []
                chunk = buf[i:end]
                key_uuid = _extract_map_entry_uuid(chunk) if field_num == 1 else None
                entries.append((buf[start:end], key_uuid))
                i = end
            elif wtype == 5:
                i += 4
                if i > n:
                    return False, []
                entries.append((buf[start:i], None))
            else:
                return False, []
        except Exception:
            return False, []
    return (i == n), entries


def _write_proto_atomic_validated(
    target_path: Path,
    allowed_root: Path,
    data: bytes,
    expected_count: int,
    *,
    cancel_check: CancelCheck | None = None,
) -> None:
    """
    Write protobuf bytes to `<name>.pb.tmp`, re-parse from disk to validate integrity
    and exact record count, then atomically commit via os.replace().
    """
    ensure_confined_path(target_path, allowed_root, allow_root=False, reject_reparse=True)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = ensure_confined_path(
        target_path.with_name(f"{target_path.name}.tmp" if target_path.name.endswith(".pb") else f"{target_path.name}.pb.tmp"),
        allowed_root,
        allow_root=False,
        reject_reparse=True,
    )
    try:
        _check_cancel(cancel_check)
        with tmp_path.open("wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        re_bytes = tmp_path.read_bytes()
        ok, reparsed = parse_proto_entries(re_bytes)
        if not ok or len(reparsed) != expected_count or re_bytes != data:
            raise BackupError(
                f"Protobuf re-parse validation failed for {tmp_path.name} "
                f"(ok={ok}, got={len(reparsed)}, expected={expected_count})."
            )
        _check_cancel(cancel_check)
        os.replace(tmp_path, target_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def upsert_proto_entries(
    target_path: Path,
    allowed_root: Path,
    incoming_entries: list[tuple[bytes, str | None]],
    *,
    mode: str = "upsert",
    filter_uuids: set[str] | None = None,
    cancel_check: CancelCheck | None = None,
) -> dict[str, Any]:
    """
    Deterministically upsert (or insert_missing) protobuf map entries by UUID key while
    preserving all other raw field bytes losslessly. Always writes .pb.tmp -> re-parse -> os.replace.
    """
    if mode not in ("upsert", "insert_missing"):
        raise ValidationError(f"Unsupported protobuf mode: {mode}")

    filtered_incoming: dict[str, bytes] = {}
    for raw, key in incoming_entries:
        if key is None or not is_valid_conversation_id(key):
            continue
        if filter_uuids is not None and key not in filter_uuids:
            continue
        filtered_incoming[key] = raw

    if target_path.is_file() and target_path.stat(follow_symlinks=False).st_size > 0:
        ensure_confined_path(target_path, allowed_root, allow_root=False, reject_reparse=True)
        ok_t, target_entries = parse_proto_entries(target_path.read_bytes())
        if not ok_t:
            raise BackupError(f"Existing protobuf is malformed; refusing to mutate: {target_path}")
    else:
        target_entries = []

    live_before = len(target_entries)
    out_records: list[bytes] = []
    seen_target_keys: set[str] = set()
    replaced = 0

    for raw, key in target_entries:
        if key is not None and key in filtered_incoming:
            if mode == "upsert":
                out_records.append(filtered_incoming[key])
                replaced += 1
            else:
                out_records.append(raw)
            seen_target_keys.add(key)
        else:
            if key is not None:
                seen_target_keys.add(key)
            out_records.append(raw)

    added = 0
    for key in sorted(filtered_incoming.keys()):
        if key not in seen_target_keys:
            out_records.append(filtered_incoming[key])
            added += 1

    if added == 0 and replaced == 0 and target_path.is_file():
        return {
            "ok": True,
            "live_before": live_before,
            "added": 0,
            "replaced": 0,
            "live_after": live_before,
        }

    merged = b"".join(out_records)
    _write_proto_atomic_validated(
        target_path,
        allowed_root,
        merged,
        expected_count=len(out_records),
        cancel_check=cancel_check,
    )
    return {
        "ok": True,
        "live_before": live_before,
        "added": added,
        "replaced": replaced,
        "live_after": len(out_records),
    }


def delete_proto_entries(
    target_path: Path,
    allowed_root: Path,
    remove_uuids: set[str],
    *,
    cancel_check: CancelCheck | None = None,
) -> dict[str, Any]:
    """
    Remove specified UUID map entries from agyhub_summaries_proto.pb losslessly.
    Always writes .pb.tmp -> re-parse -> os.replace.
    """
    valid_remove = {validate_conversation_id(u) for u in remove_uuids}
    if not target_path.is_file() or target_path.stat(follow_symlinks=False).st_size == 0:
        return {"ok": True, "live_before": 0, "removed": 0, "live_after": 0}

    ensure_confined_path(target_path, allowed_root, allow_root=False, reject_reparse=True)
    ok_t, target_entries = parse_proto_entries(target_path.read_bytes())
    if not ok_t:
        raise BackupError(f"Source protobuf is malformed; refusing to mutate: {target_path}")

    kept: list[bytes] = []
    removed = 0
    for raw, key in target_entries:
        if key is not None and key in valid_remove:
            removed += 1
            continue
        kept.append(raw)

    if removed == 0:
        return {"ok": True, "live_before": len(target_entries), "removed": 0, "live_after": len(target_entries)}

    merged = b"".join(kept)
    _write_proto_atomic_validated(
        target_path,
        allowed_root,
        merged,
        expected_count=len(kept),
        cancel_check=cancel_check,
    )
    return {
        "ok": True,
        "live_before": len(target_entries),
        "removed": removed,
        "live_after": len(kept),
    }


# ---------------------------------------------------------------------------
# Home / Directory Layout Helpers
# ---------------------------------------------------------------------------


def _resolve_home_layout(root: Path) -> tuple[Path, Path, Path | None]:
    """
    Resolve (gemini_dir, antigravity_dir, appdata_ag_dir_or_None) for a user home,
    profile folder, `.gemini` directory, or direct `antigravity` directory.
    """
    resolved = root.resolve(strict=False)
    if (resolved / ".gemini").is_dir() or (resolved / ".gemini" / "antigravity").is_dir():
        gem = resolved / ".gemini"
        appdata_cand = resolved / "AppData" / "Roaming" / "Antigravity"
        return gem, gem / "antigravity", (appdata_cand if appdata_cand.is_dir() else None)
    if (resolved / "antigravity").is_dir() or (resolved / "config").is_dir():
        return resolved, resolved / "antigravity", None
    if resolved.name.lower() == "antigravity":
        return resolved.parent, resolved, None
    gem = resolved / ".gemini"
    appdata_cand = resolved / "AppData" / "Roaming" / "Antigravity"
    return gem, gem / "antigravity", (appdata_cand if appdata_cand.is_dir() else None)


def resolve_antigravity_dir(source_dir: Path) -> Path:
    """Resolve the `antigravity` directory holding conversation_summaries.db."""
    _, ag_dir, _ = _resolve_home_layout(source_dir)
    return ag_dir


def _is_empty_gemini_home(gemini_dir: Path) -> bool:
    """Return True if a profile/home has no conversation DBs, protos, subdirs, or configs."""
    if not gemini_dir.is_dir() or win.is_reparse_point(gemini_dir):
        return True
    ag_dir = gemini_dir / "antigravity"
    if ag_dir.is_dir() and not win.is_reparse_point(ag_dir):
        sdb = ag_dir / "conversation_summaries.db"
        if sdb.is_file() and not win.is_reparse_point(sdb):
            return False
        conv_dir = ag_dir / "conversations"
        if conv_dir.is_dir() and not win.is_reparse_point(conv_dir):
            try:
                if any(
                    e.is_file(follow_symlinks=False) and e.name.lower().endswith(".db")
                    for e in os.scandir(conv_dir)
                ):
                    return False
            except OSError:
                pass
        try:
            for e in os.scandir(ag_dir):
                low = e.name.lower()
                if e.is_file(follow_symlinks=False) and low.startswith("agyhub_summaries_proto.pb") and not low.endswith(".pb.tmp"):
                    return False
        except OSError:
            pass
        for sub in AG_SUBDIRS:
            sub_p = ag_dir / sub
            if sub_p.is_dir() and not win.is_reparse_point(sub_p):
                if _dir_has_any_non_excluded_file(sub_p):
                    return False

    cfg_dir = gemini_dir / "config"
    if cfg_dir.is_dir() and not win.is_reparse_point(cfg_dir):
        if _dir_has_any_non_excluded_file(cfg_dir):
            return False
    return True


def _dir_has_any_non_excluded_file(root: Path) -> bool:
    stack = [root]
    while stack:
        cur = stack.pop()
        if win.is_reparse_point(cur):
            continue
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    ep = Path(entry.path)
                    if win.is_reparse_point(ep):
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        if not is_excluded_dir_name(entry.name):
                            stack.append(ep)
                    elif entry.is_file(follow_symlinks=False):
                        if not is_excluded_file_name(entry.name):
                            return True
        except OSError:
            continue
    return False


# ---------------------------------------------------------------------------
# Per-Target Closed-Process Gate
# ---------------------------------------------------------------------------


def check_target_process_gate(
    target_kind: str,
    *,
    profile_dir: Path | None = None,
    profile_id: str | None = None,
    profile_manager: core.ProfileManager | None = None,
    all_procs: list[dict[str, Any]] | None = None,
) -> list[str]:
    """
    Per-target closed-process gate:
      - Always blocks on antigravity-updater or unknown-elevated processes.
      - 'profile' (Profile X): blocks ONLY if Profile X is running (Main & other profiles may stay open).
      - 'main': blocks ONLY if Main is running (secondary profiles may stay open).
      - 'all': blocks if Main or ANY registered profile is running.
    """
    kind = (target_kind or "").strip().lower()
    if kind not in ("main", "profile", "all"):
        raise ValidationError(f"Invalid target_kind for process gate: {target_kind!r}")

    known_udd_dirs: set[str] | None = None
    if profile_manager is not None:
        known_udd_dirs = profile_manager._all_profile_user_data_dirs()
    elif profile_dir is not None:
        known_udd_dirs = {
            win.norm_path(profile_dir / "AppData" / "Roaming" / "Antigravity"),
            win.norm_path(profile_dir),
        }

    procs = (
        all_procs
        if all_procs is not None
        else win.list_running_antigravity_processes(profile_data_dirs_norm=known_udd_dirs)
    )
    blockers: list[str] = []

    if win.is_updater_running(procs):
        blockers.append(
            "Antigravity updater (antigravity-updater) is currently running. Wait until updating finishes."
        )

    elevated = [
        p
        for p in procs
        if bool(p.get("is_unknown_elevated")) or p.get("attribution") == "unknown-elevated"
    ]
    if elevated:
        pids = ", ".join(str(p.get("pid", "?")) for p in elevated)
        blockers.append(
            f"Cannot verify target state due to elevated Antigravity process (unknown-elevated, PID: {pids}). Close it first."
        )

    if kind == "profile":
        resolved_pdir = profile_dir
        if resolved_pdir is None and profile_manager is not None and profile_id:
            rec = profile_manager.get_profile(profile_id)
            if rec is not None:
                resolved_pdir = profile_manager.resolve_profile_dir(rec)
        if resolved_pdir is not None:
            udd_norm = win.norm_path(resolved_pdir / "AppData" / "Roaming" / "Antigravity")
            pdir_norm = win.norm_path(resolved_pdir).rstrip("\\/")
            matched = []
            for p in procs:
                if p.get("is_updater") or p.get("is_unknown_elevated") or p.get("attribution") == "unknown-elevated":
                    continue
                p_udd = str(p.get("user_data_dir_norm") or "")
                p_gem = str(p.get("gemini_dir_norm") or "")
                if p_udd == udd_norm or p_udd == pdir_norm:
                    matched.append(p)
                elif p_gem and (p_gem == pdir_norm or p_gem.startswith(pdir_norm + os.sep)):
                    matched.append(p)
            if matched:
                pids = ", ".join(str(x.get("pid", "?")) for x in matched if not x.get("is_helper")) or ", ".join(
                    str(x.get("pid", "?")) for x in matched
                )
                label = profile_id or resolved_pdir.name
                blockers.append(f"Profile '{label}' is currently running (PID: {pids}). Close it first.")
    elif kind == "main":
        main_procs = [
            p
            for p in procs
            if p.get("attribution") == "main"
            and not p.get("is_updater")
            and not p.get("is_unknown_elevated")
        ]
        if main_procs:
            pids = ", ".join(str(x.get("pid", "?")) for x in main_procs if not x.get("is_helper")) or ", ".join(
                str(x.get("pid", "?")) for x in main_procs
            )
            blockers.append(f"Main Antigravity is currently running (PID: {pids}). Close it first.")
    else:  # "all"
        active = [
            p
            for p in procs
            if not p.get("is_updater")
            and not p.get("is_unknown_elevated")
            and p.get("attribution") in ("main", "profile")
        ]
        if active:
            pids = ", ".join(str(x.get("pid", "?")) for x in active if not x.get("is_helper")) or ", ".join(
                str(x.get("pid", "?")) for x in active
            )
            blockers.append(f"Antigravity process(es) are currently running (PID: {pids}). Close them first.")

    return blockers


def assert_target_closed(
    target_kind: str,
    *,
    profile_dir: Path | None = None,
    profile_id: str | None = None,
    profile_manager: core.ProfileManager | None = None,
    all_procs: list[dict[str, Any]] | None = None,
    skip_process_check: bool = False,
) -> None:
    """Enforce closed-process gate (NO force bypass; skip_process_check reserved for tests)."""
    if skip_process_check:
        return
    blockers = check_target_process_gate(
        target_kind,
        profile_dir=profile_dir,
        profile_id=profile_id,
        profile_manager=profile_manager,
        all_procs=all_procs,
    )
    if blockers:
        raise ProcessRunningError("; ".join(blockers))


# ---------------------------------------------------------------------------
# Backup Engine (main | <profile_id> | all)
# ---------------------------------------------------------------------------


def _estimate_gemini_source_stats(
    gemini_dir: Path,
    *,
    appdata_ag_dir: Path | None,
    include_secrets_config: bool,
    include_ide: bool,
    include_agents_skills: bool,
    agents_skills_dir: Path | None,
    shortcuts_dir: Path | None,
    cancel_check: CancelCheck | None = None,
) -> tuple[int, int]:
    """Estimate backup payload (total_bytes, total_files) skipping reparse points and excluded paths."""
    total_bytes = 0
    total_files = 0

    def _sum_tree(root: Path) -> tuple[int, int]:
        sub_bytes = 0
        sub_files = 0
        if not root.is_dir() or win.is_reparse_point(root):
            return 0, 0
        stack = [root]
        while stack:
            _check_cancel(cancel_check)
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        ep = Path(entry.path)
                        if win.is_reparse_point(ep):
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if not is_excluded_dir_name(entry.name):
                                stack.append(ep)
                        elif entry.is_file(follow_symlinks=False):
                            if not is_excluded_file_name(entry.name):
                                try:
                                    sub_bytes += entry.stat(follow_symlinks=False).st_size
                                    sub_files += 1
                                except OSError:
                                    pass
            except OSError:
                continue
        return sub_bytes, sub_files

    def _add_file(fp: Path) -> None:
        nonlocal total_bytes, total_files
        if fp.is_file() and not win.is_reparse_point(fp):
            try:
                total_bytes += fp.stat(follow_symlinks=False).st_size
                total_files += 1
            except OSError:
                pass

    ag_dir = gemini_dir / "antigravity"
    if ag_dir.is_dir() and not win.is_reparse_point(ag_dir):
        b, n = _sum_tree(ag_dir / "conversations")
        total_bytes += b
        total_files += n
        _add_file(ag_dir / "conversation_summaries.db")
        try:
            for e in os.scandir(ag_dir):
                low = e.name.lower()
                if e.is_file(follow_symlinks=False) and not win.is_reparse_point(Path(e.path)):
                    if low.startswith("agyhub_summaries_proto.pb") and not low.endswith(".pb.tmp") and not is_excluded_file_name(e.name):
                        try:
                            total_bytes += e.stat(follow_symlinks=False).st_size
                            total_files += 1
                        except OSError:
                            pass
        except OSError:
            pass
        for sub in AG_SUBDIRS:
            b, n = _sum_tree(ag_dir / sub)
            total_bytes += b
            total_files += n

    cfg_dir = gemini_dir / "config"
    if cfg_dir.is_dir() and not win.is_reparse_point(cfg_dir):
        for sub in CONFIG_SUBDIRS:
            b, n = _sum_tree(cfg_dir / sub)
            total_bytes += b
            total_files += n
        cfg_files = list(CONFIG_FILES_NON_SECRET)
        if include_secrets_config:
            cfg_files.extend(CONFIG_FILES_SECRETS)
        for fn in cfg_files:
            _add_file(cfg_dir / fn)

    if include_ide:
        ide_dir = gemini_dir / "antigravity-ide"
        if ide_dir.is_dir() and not win.is_reparse_point(ide_dir):
            for sub in AG_IDE_SUBDIRS:
                b, n = _sum_tree(ide_dir / sub)
                total_bytes += b
                total_files += n

    if include_agents_skills and agents_skills_dir is not None:
        b, n = _sum_tree(agents_skills_dir)
        total_bytes += b
        total_files += n

    if shortcuts_dir is not None and shortcuts_dir.is_dir() and not win.is_reparse_point(shortcuts_dir):
        try:
            for e in os.scandir(shortcuts_dir):
                if e.is_file(follow_symlinks=False) and e.name.lower().endswith(".lnk") and not win.is_reparse_point(Path(e.path)):
                    try:
                        total_bytes += e.stat(follow_symlinks=False).st_size
                        total_files += 1
                    except OSError:
                        pass
        except OSError:
            pass

    for rel_src, _ in GEMINI_REFERENCE_FILES:
        _add_file(gemini_dir / rel_src)
    if appdata_ag_dir is not None and appdata_ag_dir.is_dir() and not win.is_reparse_point(appdata_ag_dir):
        for fn in APPDATA_REFERENCE_FILES:
            fp = appdata_ag_dir / fn
            if not is_excluded_file_name(fn):
                _add_file(fp)
    return total_bytes, total_files


def _estimate_gemini_source_bytes(
    gemini_dir: Path,
    *,
    appdata_ag_dir: Path | None,
    include_secrets_config: bool,
    include_ide: bool,
    include_agents_skills: bool,
    agents_skills_dir: Path | None,
    shortcuts_dir: Path | None,
    cancel_check: CancelCheck | None = None,
) -> int:
    """Estimate backup payload size skipping reparse points and excluded paths."""
    total_bytes, _ = _estimate_gemini_source_stats(
        gemini_dir,
        appdata_ag_dir=appdata_ag_dir,
        include_secrets_config=include_secrets_config,
        include_ide=include_ide,
        include_agents_skills=include_agents_skills,
        agents_skills_dir=agents_skills_dir,
        shortcuts_dir=shortcuts_dir,
        cancel_check=cancel_check,
    )
    return total_bytes


def _record_manifest_file(
    files_map: dict[str, dict[str, Any]],
    backup_root: Path,
    file_path: Path,
    *,
    cancel_check: CancelCheck | None = None,
    size: int | None = None,
    sha256: str | None = None,
) -> None:
    resolved = ensure_confined_path(file_path, backup_root, allow_root=False, reject_reparse=True)
    rel = resolved.relative_to(backup_root.resolve(strict=False)).as_posix()
    final_size = int(resolved.stat(follow_symlinks=False).st_size if size is None else size)
    digest = sha256 if sha256 is not None else sha256_file(resolved, cancel_check=cancel_check)
    files_map[rel] = {"size": final_size, "sha256": digest}


def _copy_tree_into_backup(
    src_root: Path,
    dst_root: Path,
    backup_stage_root: Path,
    files_map: dict[str, dict[str, Any]],
    degraded_files: list[dict[str, Any]],
    *,
    sqlite_online: bool = False,
    cancel_check: CancelCheck | None = None,
    progress: _BackupProgressTracker | None = None,
    log_root: Path | None = None,
    log_prefix: str = "",
) -> None:
    """Copy a directory tree into backup staging with exclusions, reparse skip, and optional SQLite Online Backup."""
    if not src_root.is_dir() or win.is_reparse_point(src_root):
        return
    dst_root.mkdir(parents=True, exist_ok=True)
    for root, dirs, files in os.walk(src_root, topdown=True, followlinks=False):
        _check_cancel(cancel_check)
        root_p = Path(root)
        rel_dir = root_p.relative_to(src_root)

        kept_dirs: list[str] = []
        for d in sorted(dirs):
            dp = root_p / d
            if win.is_reparse_point(dp):
                continue
            if is_excluded_dir_name(d):
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        out_dir = ensure_confined_path(dst_root / rel_dir, backup_stage_root, allow_root=True, reject_reparse=True)
        out_dir.mkdir(parents=True, exist_ok=True)

        for fn in sorted(files):
            _check_cancel(cancel_check)
            src_f = root_p / fn
            if win.is_reparse_point(src_f):
                continue
            if is_excluded_file_name(fn):
                continue
            dst_f = ensure_confined_path(out_dir / fn, backup_stage_root, allow_root=False, reject_reparse=True)
            if sqlite_online and fn.lower().endswith(".db") and is_sqlite_file(src_f):
                try:
                    src_size = src_f.stat(follow_symlinks=False).st_size
                except OSError:
                    src_size = 0
                rec = sqlite_online_backup(src_f, dst_f, cancel_check=cancel_check, run_quick_check=True)
                _record_manifest_file(files_map, backup_stage_root, dst_f, cancel_check=cancel_check)
                if rec.get("degraded"):
                    rel_db = dst_f.resolve(strict=False).relative_to(backup_stage_root.resolve(strict=False)).as_posix()
                    reason = str(rec.get("reason", ""))
                    degraded_files.append(
                        {
                            "path": rel_db,
                            "reason": reason,
                            "method": rec.get("method", "degraded_sidecar_bundle"),
                            "sidecars_copied": list(rec.get("sidecars_copied") or []),
                        }
                    )
                    if log_root is not None:
                        _append_backup_log(log_root, "WARN", f"{log_prefix}DEGRADED SQLite backup for {rel_db}: {reason}")
                    for sc_name in rec.get("sidecars_copied") or []:
                        sc_path = dst_f.parent / sc_name
                        if sc_path.is_file():
                            _record_manifest_file(files_map, backup_stage_root, sc_path, cancel_check=cancel_check)
                if progress is not None:
                    progress.file_done(src_size, already_counted_bytes=False)
            else:
                copied_bytes, digest = _copy_file_with_sha256(
                    src_f,
                    dst_f,
                    cancel_check=cancel_check,
                    on_bytes=(progress.add_bytes if progress is not None else None),
                )
                _record_manifest_file(
                    files_map,
                    backup_stage_root,
                    dst_f,
                    cancel_check=cancel_check,
                    size=copied_bytes,
                    sha256=digest,
                )
                if progress is not None:
                    progress.file_done(copied_bytes, already_counted_bytes=True)


def _find_missing_root_dbs(ag_backup_dir: Path, *, prefix: str = "") -> list[str]:
    """Identify root conversations missing local conversations/<cid>.db in a backed-up ag dir."""
    sdb = ag_backup_dir / "conversation_summaries.db"
    if not sdb.is_file():
        return [f"{prefix}conversation_summaries.db"] if _dir_has_any_non_excluded_file(ag_backup_dir) else []
    if not is_sqlite_file(sdb):
        return [f"{prefix}conversation_summaries.db"]

    missing: list[str] = []
    conn: sqlite3.Connection | None = None
    try:
        conn = _connect_sqlite_ro(sdb, allow_immutable=True)
        if not _table_exists(conn, "conversation_summaries"):
            return missing
        cols = {c["name"] for c in _table_columns_info(conn, "conversation_summaries")}
        if "conversation_id" not in cols:
            return missing
        if "parent_conversation_id" in cols:
            sql = (
                "SELECT conversation_id FROM conversation_summaries "
                "WHERE parent_conversation_id IS NULL OR parent_conversation_id = ''"
            )
        else:
            sql = "SELECT conversation_id FROM conversation_summaries"
        for (cid,) in conn.execute(sql):
            if not cid or not is_valid_conversation_id(str(cid)):
                continue
            db_file = ag_backup_dir / "conversations" / f"{cid}.db"
            if not db_file.is_file():
                missing.append(f"{prefix}{cid}")
    except sqlite3.Error:
        missing.append(f"{prefix}conversation_summaries.db")
    finally:
        if conn is not None:
            conn.close()
    return sorted(set(missing))


def _backup_one_home_into_stage(
    gemini_src: Path,
    target_stage_dir: Path,
    backup_stage_root: Path,
    files_map: dict[str, dict[str, Any]],
    degraded_files: list[dict[str, Any]],
    *,
    entry_label: str,
    appdata_ag_dir: Path | None,
    include_secrets_config: bool,
    include_ide: bool,
    include_agents_skills: bool,
    agents_skills_dir: Path | None,
    shortcuts_dir: Path | None,
    cancel_check: CancelCheck | None = None,
    progress: _BackupProgressTracker | None = None,
    log_root: Path | None = None,
    target_label: str = "main",
) -> dict[str, Any]:
    """Back up one .gemini home into target_stage_dir (inside backup_stage_root)."""
    ensure_confined_path(target_stage_dir, backup_stage_root, allow_root=True, reject_reparse=True)
    target_stage_dir.mkdir(parents=True, exist_ok=True)
    ag_src = gemini_src / "antigravity"
    ag_dst = target_stage_dir / "antigravity"
    ag_dst.mkdir(parents=True, exist_ok=True)

    entry_degraded_start = len(degraded_files)
    log_prefix = f"[{target_label}] "

    def _stage_label(section: str, log_msg: str | None = None) -> None:
        if progress is not None:
            progress.set_label(f"Backing up {target_label} — {section}", force=True)
        if log_root is not None and log_msg:
            _append_backup_log(log_root, "INFO", f"{log_prefix}{log_msg}")

    def _copy_single(src_fp: Path, dst_fp: Path) -> None:
        copied_bytes, digest = _copy_file_with_sha256(
            src_fp,
            dst_fp,
            cancel_check=cancel_check,
            on_bytes=(progress.add_bytes if progress is not None else None),
        )
        _record_manifest_file(
            files_map,
            backup_stage_root,
            dst_fp,
            cancel_check=cancel_check,
            size=copied_bytes,
            sha256=digest,
        )
        if progress is not None:
            progress.file_done(copied_bytes, already_counted_bytes=True)

    # conversations/*.db
    conv_src = ag_src / "conversations"
    if conv_src.is_dir() and not win.is_reparse_point(conv_src):
        _stage_label("conversations", "Backing up conversations/ (SQLite Online Backup)...")
        _copy_tree_into_backup(
            conv_src,
            ag_dst / "conversations",
            backup_stage_root,
            files_map,
            degraded_files,
            sqlite_online=True,
            cancel_check=cancel_check,
            progress=progress,
            log_root=log_root,
            log_prefix=log_prefix,
        )

    # conversation_summaries.db
    sdb_src = ag_src / "conversation_summaries.db"
    if sdb_src.is_file() and not win.is_reparse_point(sdb_src):
        _stage_label("conversation_summaries.db", "Backing up conversation_summaries.db...")
        try:
            sdb_size = sdb_src.stat(follow_symlinks=False).st_size
        except OSError:
            sdb_size = 0
        sdb_dst = ensure_confined_path(ag_dst / "conversation_summaries.db", backup_stage_root, allow_root=False)
        if is_sqlite_file(sdb_src):
            rec = sqlite_online_backup(sdb_src, sdb_dst, cancel_check=cancel_check, run_quick_check=True)
            _record_manifest_file(files_map, backup_stage_root, sdb_dst, cancel_check=cancel_check)
            if rec.get("degraded"):
                rel_db = sdb_dst.resolve(strict=False).relative_to(backup_stage_root.resolve(strict=False)).as_posix()
                reason = str(rec.get("reason", ""))
                degraded_files.append(
                    {
                        "path": rel_db,
                        "reason": reason,
                        "method": rec.get("method", "degraded_sidecar_bundle"),
                        "sidecars_copied": list(rec.get("sidecars_copied") or []),
                    }
                )
                if log_root is not None:
                    _append_backup_log(log_root, "WARN", f"{log_prefix}DEGRADED SQLite backup for {rel_db}: {reason}")
                for sc_name in rec.get("sidecars_copied") or []:
                    sc_path = sdb_dst.parent / sc_name
                    if sc_path.is_file():
                        _record_manifest_file(files_map, backup_stage_root, sc_path, cancel_check=cancel_check)
            if progress is not None:
                progress.file_done(sdb_size, already_counted_bytes=False)
        else:
            # Non-SQLite corrupt file: copy bytes and mark degraded explicitly
            _copy_single(sdb_src, sdb_dst)
            rel_db = sdb_dst.resolve(strict=False).relative_to(backup_stage_root.resolve(strict=False)).as_posix()
            reason = "conversation_summaries.db failed is_sqlite_file() header/size check"
            degraded_files.append(
                {
                    "path": rel_db,
                    "reason": reason,
                    "method": "raw_invalid_header",
                    "sidecars_copied": [],
                }
            )
            if log_root is not None:
                _append_backup_log(log_root, "WARN", f"{log_prefix}DEGRADED {rel_db}: {reason}")

    # agyhub_summaries_proto.pb* (STRICTLY excluding *.pb.tmp!)
    if ag_src.is_dir() and not win.is_reparse_point(ag_src):
        try:
            pb_candidates = sorted(ag_src.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            pb_candidates = []
        for pb in pb_candidates:
            _check_cancel(cancel_check)
            low = pb.name.lower()
            if not low.startswith("agyhub_summaries_proto.pb") or low.endswith(".pb.tmp"):
                continue
            if is_excluded_file_name(pb.name) or not pb.is_file() or win.is_reparse_point(pb):
                continue
            dst_pb = ensure_confined_path(ag_dst / pb.name, backup_stage_root, allow_root=False)
            _copy_single(pb, dst_pb)

    # 10 AG_SUBDIRS
    for sub in AG_SUBDIRS:
        sub_src = ag_src / sub
        if sub_src.is_dir() and not win.is_reparse_point(sub_src):
            _stage_label(sub, f"Backing up {sub}/..." if sub in ("brain", "media_cas", "sidecar_data") else None)
            _copy_tree_into_backup(
                sub_src,
                ag_dst / sub,
                backup_stage_root,
                files_map,
                degraded_files,
                sqlite_online=False,
                cancel_check=cancel_check,
                progress=progress,
                log_root=log_root,
                log_prefix=log_prefix,
            )

    # .gemini/config/{projects,plugins,sidecars} + hooks.json + remote_plugin_sync_state.json + optional secrets
    cfg_src = gemini_src / "config"
    cfg_dst = target_stage_dir / "config"
    if cfg_src.is_dir() and not win.is_reparse_point(cfg_src):
        _stage_label("config")
        cfg_dst.mkdir(parents=True, exist_ok=True)
        for sub in CONFIG_SUBDIRS:
            _copy_tree_into_backup(
                cfg_src / sub,
                cfg_dst / sub,
                backup_stage_root,
                files_map,
                degraded_files,
                sqlite_online=False,
                cancel_check=cancel_check,
                progress=progress,
                log_root=log_root,
                log_prefix=log_prefix,
            )
        cfg_files = list(CONFIG_FILES_NON_SECRET)
        if include_secrets_config:
            cfg_files.extend(CONFIG_FILES_SECRETS)
        for fn in cfg_files:
            _check_cancel(cancel_check)
            fp = cfg_src / fn
            if fp.is_file() and not win.is_reparse_point(fp):
                dst_fp = ensure_confined_path(cfg_dst / fn, backup_stage_root, allow_root=False)
                _copy_single(fp, dst_fp)

    # Optional antigravity-ide/
    ide_src = gemini_src / "antigravity-ide"
    if include_ide and ide_src.is_dir() and not win.is_reparse_point(ide_src):
        _stage_label("antigravity-ide", "Backing up legacy antigravity-ide/...")
        ide_dst = target_stage_dir / "antigravity-ide"
        for sub in AG_IDE_SUBDIRS:
            _copy_tree_into_backup(
                ide_src / sub,
                ide_dst / sub,
                backup_stage_root,
                files_map,
                degraded_files,
                sqlite_online=(sub == "conversations"),
                cancel_check=cancel_check,
                progress=progress,
                log_root=log_root,
                log_prefix=log_prefix,
            )

    # Optional ~/.agents/skills/
    if include_agents_skills and agents_skills_dir is not None and agents_skills_dir.is_dir() and not win.is_reparse_point(agents_skills_dir):
        _stage_label("skills", "Copying ~/.agents/skills/...")
        _copy_tree_into_backup(
            agents_skills_dir,
            target_stage_dir / "agents_skills",
            backup_stage_root,
            files_map,
            degraded_files,
            sqlite_online=False,
            cancel_check=cancel_check,
            progress=progress,
            log_root=log_root,
            log_prefix=log_prefix,
        )

    # Optional Desktop shortcuts (.lnk only)
    if shortcuts_dir is not None and shortcuts_dir.is_dir() and not win.is_reparse_point(shortcuts_dir):
        sc_dst = target_stage_dir / "desktop_shortcuts"
        try:
            sc_entries = sorted(shortcuts_dir.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            sc_entries = []
        for sc in sc_entries:
            _check_cancel(cancel_check)
            if sc.is_file() and not win.is_reparse_point(sc) and sc.name.lower().endswith(".lnk"):
                sc_dst.mkdir(parents=True, exist_ok=True)
                dst_sc = ensure_confined_path(sc_dst / sc.name, backup_stage_root, allow_root=False)
                _copy_single(sc, dst_sc)

    # Reference-only non-auth state files
    ref_dst = target_stage_dir / "reference"
    for rel_src, out_name in GEMINI_REFERENCE_FILES:
        _check_cancel(cancel_check)
        fp = gemini_src / rel_src
        if fp.is_file() and not win.is_reparse_point(fp):
            ref_dst.mkdir(parents=True, exist_ok=True)
            dst_fp = ensure_confined_path(ref_dst / out_name, backup_stage_root, allow_root=False)
            _copy_single(fp, dst_fp)
    if appdata_ag_dir is not None and appdata_ag_dir.is_dir() and not win.is_reparse_point(appdata_ag_dir):
        for fn in APPDATA_REFERENCE_FILES:
            _check_cancel(cancel_check)
            fp = appdata_ag_dir / fn
            if fp.is_file() and not win.is_reparse_point(fp) and not is_excluded_file_name(fn):
                ref_dst.mkdir(parents=True, exist_ok=True)
                dst_fp = ensure_confined_path(ref_dst / fn, backup_stage_root, allow_root=False)
                _copy_single(fp, dst_fp)

    missing_prefix = f"{entry_label}:" if entry_label else ""
    root_missing = _find_missing_root_dbs(ag_dst, prefix=missing_prefix)
    return {
        "root_dbs_missing": root_missing,
        "degraded": len(degraded_files) > entry_degraded_start,
    }


def _update_profile_last_backup_at(
    profile_manager: core.ProfileManager,
    profile_ids: list[str],
    utc_iso: str,
) -> None:
    """Persist last_backup_at_utc under ProfileManager's exclusive lock and atomic write."""
    valid_ids = {pid for pid in profile_ids if core.is_valid_profile_id(pid)}
    if not valid_ids:
        return
    reg_path = profile_manager.registry_path
    lock_path = reg_path.with_name(f"{reg_path.name}.lock")
    with core.file_lock(lock_path):
        disk_data = core.read_json_safe(reg_path, None)
        updated_any = False
        if isinstance(disk_data, dict) and isinstance(disk_data.get("profiles"), list):
            for row in disk_data["profiles"]:
                if isinstance(row, dict) and row.get("id") in valid_ids:
                    row["last_backup_at_utc"] = utc_iso
                    updated_any = True
            if updated_any:
                disk_data["schema_version"] = core.REGISTRY_SCHEMA
                disk_data["app_version"] = core.APP_VERSION
                disk_data["updated_at_utc"] = core.now_utc_iso()
                core.atomic_write_json(reg_path, disk_data, make_backup=True, use_lock=False)
        for rec in profile_manager.profiles:
            if rec.id in valid_ids:
                rec.last_backup_at_utc = utc_iso
                updated_any = True
        if not reg_path.is_file() and updated_any:
            payload = {
                "schema_version": core.REGISTRY_SCHEMA,
                "app_version": core.APP_VERSION,
                "updated_at_utc": core.now_utc_iso(),
                "profiles": [p.to_dict() for p in profile_manager.profiles],
            }
            core.atomic_write_json(reg_path, payload, make_backup=True, use_lock=False)


def _cap_failed_backups(backup_root: Path, failed_keep_count: int = DEFAULT_FAILED_KEEP_COUNT) -> list[str]:
    """Keep only the newest `failed_keep_count` FAILED-backup-* directories."""
    if not backup_root.is_dir() or failed_keep_count < 0:
        return []
    failed_dirs: list[Path] = []
    try:
        for entry in backup_root.iterdir():
            if not entry.name.startswith(FAILED_BACKUP_PREFIX):
                continue
            if win.is_reparse_point(entry) or not entry.is_dir():
                continue
            failed_dirs.append(entry)
    except OSError:
        return []

    def _sort_key(p: Path) -> tuple[str, float, str]:
        m = core.read_json_safe(p / "manifest.json", None)
        created = str(m.get("created_at_utc") or "") if isinstance(m, dict) else ""
        try:
            mt = p.stat(follow_symlinks=False).st_mtime
        except OSError:
            mt = 0.0
        return (created, mt, p.name)

    failed_dirs.sort(key=_sort_key, reverse=True)
    removed: list[str] = []
    for old_dir in failed_dirs[failed_keep_count:]:
        _safe_remove_confined(old_dir, backup_root)
        removed.append(old_dir.name)
    return removed


def _rotate_healthy_backups(backup_root: Path, keep_count: int = DEFAULT_KEEP_COUNT) -> list[str]:
    """
    Rotate healthy backups ONLY (folders matching BACKUP_DIR_NAME_RE with valid manifest.json).
    Sorted strictly by manifest['created_at_utc'] descending; never touches FAILED-backup-*
    or pre-restore-safety-* snapshots.
    """
    if keep_count < 1 or not backup_root.is_dir():
        return []
    healthy: list[tuple[str, str, Path]] = []
    try:
        for entry in backup_root.iterdir():
            if not BACKUP_DIR_NAME_RE.fullmatch(entry.name):
                continue
            if win.is_reparse_point(entry) or not entry.is_dir():
                continue
            manifest = core.read_json_safe(entry / "manifest.json", None)
            if not isinstance(manifest, dict) or manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION:
                continue
            created = str(manifest.get("created_at_utc") or "")
            if not created:
                continue
            healthy.append((created, entry.name, entry))
    except OSError:
        return []

    healthy.sort(key=lambda t: (t[0], t[1]), reverse=True)
    removed: list[str] = []
    for _, name, old_dir in healthy[keep_count:]:
        _safe_remove_confined(old_dir, backup_root)
        removed.append(name)
    return removed


def list_backups(backup_root: Path, *, include_safety: bool = True) -> list[dict[str, Any]]:
    """List valid snapshots sorted strictly descending by manifest['created_at_utc']."""
    if not backup_root.is_dir() or win.is_reparse_point(backup_root):
        return []
    items: list[dict[str, Any]] = []
    try:
        entries = list(backup_root.iterdir())
    except OSError:
        return []
    for entry in entries:
        if win.is_reparse_point(entry) or not entry.is_dir():
            continue
        is_safety = entry.name.startswith(PRE_RESTORE_SAFETY_PREFIX)
        is_healthy_name = bool(BACKUP_DIR_NAME_RE.fullmatch(entry.name))
        if not is_healthy_name and not (include_safety and is_safety):
            continue
        manifest = core.read_json_safe(entry / "manifest.json", None)
        if not isinstance(manifest, dict):
            continue
        items.append(
            {
                "name": entry.name,
                "path": str(entry.resolve()),
                "is_safety": is_safety,
                "schema_version": manifest.get("schema_version"),
                "profile_id": str(manifest.get("profile_id") or ""),
                "source_kind": str(manifest.get("source_kind") or ""),
                "created_at_utc": str(manifest.get("created_at_utc") or ""),
                "app_version": str(manifest.get("app_version") or ""),
                "ag_version": str(manifest.get("ag_version") or ""),
                "degraded": bool(manifest.get("degraded", False)),
                "root_dbs_missing": list(manifest.get("root_dbs_missing") or []),
                "include_secrets_config": bool(manifest.get("include_secrets_config", False)),
                "file_count": len(manifest.get("files") or {}),
            }
        )
    items.sort(key=lambda x: (x["created_at_utc"], x["name"]), reverse=True)
    return items


def list_failed_backups(backup_root: Path) -> list[Path]:
    if not backup_root.is_dir() or win.is_reparse_point(backup_root):
        return []
    out = [
        p
        for p in backup_root.iterdir()
        if p.name.startswith(FAILED_BACKUP_PREFIX) and p.is_dir() and not win.is_reparse_point(p)
    ]
    out.sort(key=lambda p: p.name, reverse=True)
    return out


def _move_partial_to_failed(
    partial_dir: Path,
    backup_root: Path,
    backup_name: str,
    reason: str,
    failed_keep_count: int,
) -> Path | None:
    """Move a failed/cancelled .partial stage to FAILED-backup-* and cap old failed dirs."""
    if not partial_dir.exists() and not win.is_reparse_point(partial_dir):
        return None
    clean_failed_suffix = backup_name[7:] if backup_name.startswith("backup-") else backup_name
    failed_name = f"{FAILED_BACKUP_PREFIX}{clean_failed_suffix}"
    failed_dir = backup_root / failed_name
    counter = 1
    while failed_dir.exists():
        failed_dir = backup_root / f"{failed_name}-{counter}"
        counter += 1
    try:
        ensure_confined_path(partial_dir, backup_root, allow_root=False, reject_reparse=True)
        ensure_confined_path(failed_dir, backup_root, allow_root=False, reject_reparse=True)
        os.replace(partial_dir, failed_dir)
        try:
            (failed_dir / "FAILURE_REASON.txt").write_text(
                f"utc={core.now_utc_iso()}\nreason={reason}\n",
                encoding="utf-8",
            )
        except OSError:
            pass
    except OSError:
        failed_dir = None
    _cap_failed_backups(backup_root, failed_keep_count=failed_keep_count)
    return failed_dir


def create_backup(
    dest_root: Path,
    *,
    scope: str = "main",
    source_home: Path | None = None,
    profile_manager: core.ProfileManager | None = None,
    include_secrets_config: bool = False,
    include_ide: bool = True,
    include_agents_skills: bool = True,
    shortcuts_dir: Path | None = None,
    keep_count: int = DEFAULT_KEEP_COUNT,
    failed_keep_count: int = DEFAULT_FAILED_KEEP_COUNT,
    ag_version: str = "",
    free_space_fn: FreeSpaceFn | None = None,
    cancel_check: CancelCheck | None = None,
    on_progress: ProgressCallback | None = None,
    skip_process_check: bool = False,
    all_procs: list[dict[str, Any]] | None = None,
    folder_prefix: str = "",
    rotate: bool = True,
) -> dict[str, Any]:
    """
    Create a verified atomic backup snapshot (`main` | `<profile_id>` | `all`).
    - Stages into `<dest_root>/<name>.partial` and atomically renames on success.
    - On any failure/cancellation, moves to `FAILED-backup-*`, SKIPS healthy rotation,
      and caps `FAILED-backup-*` to `failed_keep_count` newest folders.
    - Enforces aggregate disk space preflight: free >= sum(source_sizes) * 1.2 + 512 MiB.
    - Updates `last_backup_at_utc` on ProfileRecord after successful profile backups.
    """
    free_fn = free_space_fn or default_free_space_fn
    clean_scope = (scope or "main").strip()
    if clean_scope not in ("main", "all") and not core.is_valid_profile_id(clean_scope):
        raise ValidationError(f"Invalid backup scope {scope!r}: expected 'main', 'all', or p-<8hex>.")

    dest_abs = Path(os.path.abspath(str(dest_root)))
    main_home = (source_home or win.get_real_userprofile()).resolve(strict=False)
    main_gemini, _, main_appdata_ag = _resolve_home_layout(main_home)
    profiles_dir = profile_manager.profiles_dir if profile_manager is not None else None
    validate_backup_destination(dest_abs, profiles_dir=profiles_dir, gemini_dir=main_gemini)

    # Resolve backup targets & enforce per-target process gate
    targets: list[dict[str, Any]] = []
    skipped_profiles: list[dict[str, str]] = []
    is_safety_snapshot = folder_prefix.startswith(PRE_RESTORE_SAFETY_PREFIX)

    if clean_scope == "main":
        assert_target_closed(
            "main",
            profile_manager=profile_manager,
            all_procs=all_procs,
            skip_process_check=skip_process_check,
        )
        eff_shortcuts = shortcuts_dir
        if eff_shortcuts is None and source_home is None:
            cand_sc = win.get_desktop_dir() / core.SHORTCUT_FOLDER_NAME
            eff_shortcuts = cand_sc if cand_sc.is_dir() else None
        targets.append(
            {
                "profile_id": "main",
                "source_kind": "main",
                "home": main_home,
                "gemini": main_gemini,
                "appdata_ag": main_appdata_ag if main_appdata_ag is not None else (win.get_real_appdata() / "Antigravity" if source_home is None else None),
                "agents_skills": (main_home / ".agents" / "skills") if include_agents_skills else None,
                "shortcuts_dir": eff_shortcuts,
                "rel_root": "",
            }
        )
    elif core.is_valid_profile_id(clean_scope):
        if profile_manager is None:
            raise ValidationError("profile_manager is required when backing up a profile ID.")
        rec = profile_manager.get_profile(clean_scope)
        if rec is None:
            raise ValidationError(f"Profile ID not found: {clean_scope}")
        pdir = profile_manager.resolve_profile_dir(rec)
        assert_target_closed(
            "profile",
            profile_dir=pdir,
            profile_id=rec.id,
            profile_manager=profile_manager,
            all_procs=all_procs,
            skip_process_check=skip_process_check,
        )
        pgem, _, pappdata = _resolve_home_layout(pdir)
        targets.append(
            {
                "profile_id": rec.id,
                "source_kind": "profile",
                "home": pdir,
                "gemini": pgem,
                "appdata_ag": pappdata,
                "agents_skills": (pdir / ".agents" / "skills") if include_agents_skills else None,
                "shortcuts_dir": shortcuts_dir,
                "rel_root": "",
            }
        )
    else:  # "all"
        if not skip_process_check:
            assert_target_closed(
                "all",
                profile_manager=profile_manager,
                all_procs=all_procs,
                skip_process_check=False,
            )
        eff_shortcuts = shortcuts_dir
        if eff_shortcuts is None and source_home is None:
            cand_sc = win.get_desktop_dir() / core.SHORTCUT_FOLDER_NAME
            eff_shortcuts = cand_sc if cand_sc.is_dir() else None
        targets.append(
            {
                "profile_id": "main",
                "source_kind": "main",
                "home": main_home,
                "gemini": main_gemini,
                "appdata_ag": main_appdata_ag if main_appdata_ag is not None else (win.get_real_appdata() / "Antigravity" if source_home is None else None),
                "agents_skills": (main_home / ".agents" / "skills") if include_agents_skills else None,
                "shortcuts_dir": eff_shortcuts,
                "rel_root": "main",
            }
        )
        if profile_manager is not None:
            for rec in profile_manager.profiles:
                pdir = profile_manager.resolve_profile_dir(rec)
                pgem, _, pappdata = _resolve_home_layout(pdir)
                if _is_empty_gemini_home(pgem):
                    skipped_profiles.append({"id": rec.id, "name": rec.name, "reason": "empty"})
                    continue
                targets.append(
                    {
                        "profile_id": rec.id,
                        "source_kind": "profile",
                        "home": pdir,
                        "gemini": pgem,
                        "appdata_ag": pappdata,
                        "agents_skills": (pdir / ".agents" / "skills") if include_agents_skills else None,
                        "shortcuts_dir": None,
                        "rel_root": f"profiles/{rec.id}",
                    }
                )

    # Aggregate disk space preflight: sum(source_sizes) * 1.2 + 512 MiB
    _check_cancel(cancel_check)
    total_source_bytes = 0
    total_source_files = 0
    for t in targets:
        t_bytes, t_files = _estimate_gemini_source_stats(
            t["gemini"],
            appdata_ag_dir=t["appdata_ag"],
            include_secrets_config=include_secrets_config,
            include_ide=include_ide,
            include_agents_skills=include_agents_skills,
            agents_skills_dir=t["agents_skills"],
            shortcuts_dir=t["shortcuts_dir"],
            cancel_check=cancel_check,
        )
        total_source_bytes += t_bytes
        total_source_files += t_files
    required_bytes = int(total_source_bytes * MIN_FREE_MARGIN_RATIO) + MIN_FREE_BUFFER_BYTES
    dest_abs.mkdir(parents=True, exist_ok=True)
    free_bytes = int(free_fn(dest_abs))
    if free_bytes < required_bytes:
        msg = (
            f"Insufficient free space at backup destination '{dest_abs}': "
            f"need {core.human_size(required_bytes)} (1.2x + 512 MiB), "
            f"available {core.human_size(free_bytes)}."
        )
        _append_backup_log(dest_abs, "ERROR", f"BACKUP BLOCKED (scope={clean_scope}): {msg}")
        raise InsufficientSpaceError(msg)

    backup_name = f"{folder_prefix}{_make_backup_folder_name(with_prefix=not bool(folder_prefix))}"
    partial_dir = ensure_confined_path(dest_abs / f"{backup_name}.partial", dest_abs, allow_root=False)
    final_dir = ensure_confined_path(dest_abs / backup_name, dest_abs, allow_root=False)
    created_at_utc = core.now_utc_iso()
    started_at = time.monotonic()

    files_map: dict[str, dict[str, Any]] = {}
    degraded_files: list[dict[str, Any]] = []
    root_dbs_missing: list[str] = []
    entries_meta: list[dict[str, Any]] = []
    excluded_config_files = [] if include_secrets_config else [f"config/{fn}" for fn in CONFIG_FILES_SECRETS]

    resolved_ag_version = ag_version
    if not resolved_ag_version:
        resolved_ag_version = core.VERIFIED_AG_VERSION

    progress = _BackupProgressTracker(
        on_progress,
        total_bytes=total_source_bytes,
        total_files=total_source_files,
    )
    _append_backup_log(
        dest_abs,
        "INFO",
        f"Backup started (scope={clean_scope}) -> {final_dir} "
        f"(est. {total_source_files:,} files, {core.human_size(total_source_bytes)})",
    )

    try:
        partial_dir.mkdir(parents=True, exist_ok=False)
        for t in targets:
            _check_cancel(cancel_check)
            progress.set_label(f"Backing up {t['profile_id']}...", force=True)
            stage_sub = partial_dir if not t["rel_root"] else ensure_confined_path(
                partial_dir.joinpath(*t["rel_root"].split("/")),
                partial_dir,
                allow_root=False,
            )
            entry_label = t["profile_id"] if clean_scope == "all" else ""
            res = _backup_one_home_into_stage(
                t["gemini"],
                stage_sub,
                partial_dir,
                files_map,
                degraded_files,
                entry_label=entry_label,
                appdata_ag_dir=t["appdata_ag"],
                include_secrets_config=include_secrets_config,
                include_ide=include_ide,
                include_agents_skills=include_agents_skills,
                agents_skills_dir=t["agents_skills"],
                shortcuts_dir=t["shortcuts_dir"],
                cancel_check=cancel_check,
                progress=progress,
                log_root=dest_abs,
                target_label=t["profile_id"],
            )
            root_dbs_missing.extend(res["root_dbs_missing"])
            entries_meta.append(
                {
                    "profile_id": t["profile_id"],
                    "source_kind": t["source_kind"],
                    "rel_root": t["rel_root"],
                    "degraded": bool(res["degraded"]),
                    "root_dbs_missing": list(res["root_dbs_missing"]),
                }
            )

        manifest: dict[str, Any] = {
            "schema_version": MANIFEST_SCHEMA_VERSION,
            "profile_id": clean_scope,
            "source_kind": ("main" if clean_scope == "main" else ("profile" if core.is_valid_profile_id(clean_scope) else "all")),
            "created_at_utc": created_at_utc,
            "app_version": core.APP_VERSION,
            "ag_version": resolved_ag_version,
            "include_secrets_config": bool(include_secrets_config),
            "excluded_config_files": excluded_config_files,
            "degraded": bool(degraded_files),
            "degraded_files": degraded_files,
            "root_dbs_missing": sorted(set(root_dbs_missing)),
            "skipped_profiles": skipped_profiles,
            "entries": entries_meta,
            "files": dict(sorted(files_map.items())),
        }

        _check_cancel(cancel_check)
        if on_progress is not None:
            on_progress("Finalizing manifest.json...", 0.98)
        manifest_path = ensure_confined_path(partial_dir / "manifest.json", partial_dir, allow_root=False)
        core.atomic_write_json(manifest_path, manifest, make_backup=False, use_lock=False)

        _check_cancel(cancel_check)
        os.replace(partial_dir, final_dir)
    except CancelledError:
        # User explicitly cancelled: DELETE the partial folder cleanly (no FAILED-backup-* junk)
        try:
            _safe_remove_confined(partial_dir, dest_abs)
        except (OSError, ValidationError):
            pass
        elapsed = time.monotonic() - started_at
        _append_backup_log(
            dest_abs,
            "CANCELLED",
            f"BACKUP CANCELLED ({backup_name}) after {elapsed:.1f}s — partial folder deleted cleanly.",
        )
        raise
    except Exception as exc:
        # Real error/failure: preserve FAILED-backup-* + FAILURE_REASON.txt, SKIP healthy rotation
        failed_dir = _move_partial_to_failed(
            partial_dir,
            dest_abs,
            backup_name,
            reason=f"{type(exc).__name__}: {exc}",
            failed_keep_count=failed_keep_count,
        )
        elapsed = time.monotonic() - started_at
        extra = f" -> {failed_dir}" if failed_dir is not None else ""
        _append_backup_log(
            dest_abs,
            "ERROR",
            f"BACKUP FAILED ({backup_name}) after {elapsed:.1f}s: {type(exc).__name__}: {exc}{extra}",
        )
        raise

    # Update last_backup_at_utc ONLY after atomic success (and never for safety rollback copies)
    backed_up_profile_ids = [
        t["profile_id"] for t in targets if t["source_kind"] == "profile"
    ]
    if profile_manager is not None and backed_up_profile_ids and not is_safety_snapshot:
        _update_profile_last_backup_at(profile_manager, backed_up_profile_ids, created_at_utc)

    rotated: list[str] = []
    if rotate and not is_safety_snapshot:
        rotated = _rotate_healthy_backups(dest_abs, keep_count=keep_count)

    elapsed = time.monotonic() - started_at
    total_backed_bytes = sum(int(meta.get("size") or 0) for meta in files_map.values())
    status_tag = "WARN" if degraded_files else "INFO"
    degraded_note = f", degraded={len(degraded_files)}" if degraded_files else ""
    _append_backup_log(
        dest_abs,
        status_tag,
        f"BACKUP OK: {final_dir} ({len(files_map):,} files, {core.human_size(total_backed_bytes)}, "
        f"{elapsed:.1f}s{degraded_note})",
    )
    if rotated:
        _append_backup_log(dest_abs, "INFO", f"Rotated out old healthy backups: {', '.join(rotated)}")
    if not is_safety_snapshot:
        healthy_count = sum(1 for item in list_backups(dest_abs, include_safety=False))
        _append_backup_log(dest_abs, "INFO", f"Healthy backups kept in destination: {healthy_count} (limit: {keep_count}).")

    if on_progress is not None:
        on_progress("Backup complete.", 1.0)

    return {
        "ok": True,
        "backup_dir": str(final_dir),
        "backup_name": backup_name,
        "manifest": manifest,
        "rotated_removed": rotated,
        "skipped_profiles": skipped_profiles,
        "required_bytes": required_bytes,
        "free_bytes": free_bytes,
    }


# ---------------------------------------------------------------------------
# Full Read-Only Verification
# ---------------------------------------------------------------------------


def verify_backup(
    backup_dir: Path,
    *,
    cancel_check: CancelCheck | None = None,
) -> dict[str, Any]:
    """
    Full read-only verification of a backup snapshot:
      - Manifest schema_version == 3
      - 1 MiB streaming SHA-256 + size check on every file in manifest.json
      - PRAGMA quick_check == ["ok"] on EVERY .db file (root + conversations/*.db)
        using ?mode=ro&immutable=1 ONLY when no non-empty -wal sibling exists
      - conversations_fts integrity-check whenever table exists (non-mutating)
      - Wire-format parse validation of every agyhub_summaries_proto.pb
      - Flags stray -journal files, stray .pb.tmp files, degraded backups, and root_dbs_missing
    """
    errors: list[str] = []
    warnings: list[str] = []
    stray_journals: list[str] = []

    if not backup_dir.is_dir() or win.is_reparse_point(backup_dir):
        return {
            "ok": False,
            "backup_dir": str(backup_dir),
            "schema_version": 0,
            "created_at_utc": "",
            "profile_id": "",
            "source_kind": "",
            "degraded": False,
            "degraded_files": [],
            "root_dbs_missing": [],
            "files_checked": 0,
            "dbs_checked": 0,
            "fts_checked": 0,
            "protos_checked": 0,
            "stray_journals": [],
            "errors": [f"Backup directory missing or is a reparse point: {backup_dir}"],
            "warnings": [],
        }

    manifest_path = backup_dir / "manifest.json"
    if not manifest_path.is_file() or win.is_reparse_point(manifest_path):
        return {
            "ok": False,
            "backup_dir": str(backup_dir),
            "schema_version": 0,
            "created_at_utc": "",
            "profile_id": "",
            "source_kind": "",
            "degraded": False,
            "degraded_files": [],
            "root_dbs_missing": [],
            "files_checked": 0,
            "dbs_checked": 0,
            "fts_checked": 0,
            "protos_checked": 0,
            "stray_journals": [],
            "errors": ["manifest.json missing or is a reparse point."],
            "warnings": [],
        }

    manifest = core.read_json_safe(manifest_path, None)
    if not isinstance(manifest, dict):
        errors.append("manifest.json is corrupt or unreadable JSON.")
        manifest = {}

    schema_ver = manifest.get("schema_version")
    if schema_ver != MANIFEST_SCHEMA_VERSION:
        errors.append(f"Unsupported manifest schema_version: {schema_ver!r} (expected {MANIFEST_SCHEMA_VERSION}).")

    files_map = manifest.get("files")
    if not isinstance(files_map, dict):
        errors.append("manifest.json 'files' entry is missing or not an object.")
        files_map = {}

    degraded = bool(manifest.get("degraded", False))
    degraded_files = list(manifest.get("degraded_files") or [])
    root_dbs_missing = list(manifest.get("root_dbs_missing") or [])

    if degraded:
        errors.append(f"Backup is marked degraded ({len(degraded_files)} degraded file(s)).")
    if root_dbs_missing:
        errors.append(f"Missing root conversation DB(s): {', '.join(str(x) for x in root_dbs_missing)}")

    # 1. Verify every file listed in manifest.json
    files_checked = 0
    for rel, meta in files_map.items():
        _check_cancel(cancel_check)
        try:
            fp = safe_join_relpath(backup_dir, str(rel), reject_reparse=True)
        except ValidationError as exc:
            errors.append(f"Unsafe manifest path {rel!r}: {exc}")
            continue
        if not fp.is_file():
            errors.append(f"Missing file listed in manifest: {rel}")
            continue
        if not isinstance(meta, dict):
            errors.append(f"Invalid manifest metadata for: {rel}")
            continue
        expected_size = meta.get("size")
        expected_hash = str(meta.get("sha256") or "").lower()
        actual_size = fp.stat(follow_symlinks=False).st_size
        if expected_size is not None and actual_size != int(expected_size):
            errors.append(f"Size mismatch for {rel}: expected {expected_size}, got {actual_size}")
            continue
        actual_hash = sha256_file(fp, cancel_check=cancel_check)
        if not expected_hash or actual_hash != expected_hash:
            errors.append(f"SHA-256 mismatch for {rel}: expected {expected_hash}, got {actual_hash}")
            continue
        files_checked += 1

    # 2. Walk entire backup dir for .db files, protos, stray -journal & .pb.tmp
    dbs_checked = 0
    fts_checked = 0
    protos_checked = 0
    bkp_resolved = backup_dir.resolve(strict=False)
    for root, dirs, files in os.walk(backup_dir, topdown=True, followlinks=False):
        _check_cancel(cancel_check)
        root_p = Path(root)
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            dp = root_p / d
            if win.is_reparse_point(dp):
                errors.append(f"Unexpected reparse point inside backup: {dp.name}")
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        for fn in sorted(files):
            _check_cancel(cancel_check)
            fp = root_p / fn
            if win.is_reparse_point(fp):
                errors.append(f"Unexpected reparse point file inside backup: {fn}")
                continue
            rel = fp.resolve(strict=False).relative_to(bkp_resolved).as_posix()
            low = fn.lower()

            if low.endswith("-journal"):
                stray_journals.append(rel)
                errors.append(f"Stray SQLite journal file found: {rel}")
                continue
            if low.endswith(".pb.tmp"):
                warnings.append(f"Stray temporary protobuf file found: {rel}")
                continue

            if low.endswith(".db"):
                dbs_checked += 1
                ok_qc, qc_rows = sqlite_quick_check(fp, allow_immutable=True)
                if not ok_qc:
                    errors.append(f"SQLite quick_check failed for {rel}: {'; '.join(qc_rows[:5])}")
                else:
                    fts_ok, fts_msg = sqlite_fts_integrity_check_ro(fp, allow_immutable=True)
                    if fts_ok is not None:
                        fts_checked += 1
                        if not fts_ok:
                            errors.append(f"FTS5 integrity-check failed for {rel}: {fts_msg}")

            elif fn == "agyhub_summaries_proto.pb":
                protos_checked += 1
                ok_pb, _ = parse_proto_entries(fp.read_bytes())
                if not ok_pb:
                    errors.append(f"Protobuf wire-format parse failed for {rel}")

    return {
        "ok": len(errors) == 0,
        "backup_dir": str(backup_dir),
        "schema_version": int(schema_ver) if isinstance(schema_ver, int) else 0,
        "created_at_utc": str(manifest.get("created_at_utc") or ""),
        "profile_id": str(manifest.get("profile_id") or ""),
        "source_kind": str(manifest.get("source_kind") or ""),
        "degraded": degraded,
        "degraded_files": degraded_files,
        "root_dbs_missing": root_dbs_missing,
        "files_checked": files_checked,
        "dbs_checked": dbs_checked,
        "fts_checked": fts_checked,
        "protos_checked": protos_checked,
        "stray_journals": stray_journals,
        "errors": errors,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# Restore (replace mode)
# ---------------------------------------------------------------------------


def _choose_writable_safety_root(
    preferred_roots: list[Path | None],
) -> Path:
    """Pick the first writable safe directory for pre-restore safety rollback snapshots."""
    for cand in preferred_roots:
        if cand is None:
            continue
        try:
            abs_c = Path(os.path.abspath(str(cand)))
            validate_backup_destination(abs_c)
            abs_c.mkdir(parents=True, exist_ok=True)
            probe = abs_c / f".ma_write_probe_{secrets.token_hex(4)}"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
            return abs_c
        except Exception:
            continue
    fallback = win.get_real_userprofile() / "Multi-Antigravity-Safety-Backups"
    fallback.mkdir(parents=True, exist_ok=True)
    return fallback


def _replace_dir_cleanly(
    src_dir: Path,
    dst_dir: Path,
    allowed_root: Path,
    *,
    skip_restore_preserved: bool = False,
    cancel_check: CancelCheck | None = None,
) -> int:
    """Replace dst_dir with src_dir (confined, non-reparse, removes stale SQLite sidecars)."""
    ensure_confined_path(dst_dir, allowed_root, allow_root=False, reject_reparse=True)
    if dst_dir.exists() or win.is_reparse_point(dst_dir):
        _safe_remove_confined(dst_dir, allowed_root)
    if not src_dir.is_dir() or win.is_reparse_point(src_dir):
        return 0

    copied = 0
    dst_dir.mkdir(parents=True, exist_ok=True)
    for root, dirs, files in os.walk(src_dir, topdown=True, followlinks=False):
        _check_cancel(cancel_check)
        root_p = Path(root)
        rel = root_p.relative_to(src_dir)
        dirs[:] = [d for d in sorted(dirs) if not win.is_reparse_point(root_p / d) and not is_excluded_dir_name(d)]
        out_dir = ensure_confined_path(dst_dir / rel, allowed_root, allow_root=False, reject_reparse=True)
        out_dir.mkdir(parents=True, exist_ok=True)
        for fn in sorted(files):
            _check_cancel(cancel_check)
            src_f = root_p / fn
            if win.is_reparse_point(src_f) or is_excluded_file_name(fn):
                continue
            if skip_restore_preserved and _is_restore_preserved_file(fn):
                continue
            dst_f = ensure_confined_path(out_dir / fn, allowed_root, allow_root=False, reject_reparse=True)
            if fn.lower().endswith(".db"):
                _remove_stale_sqlite_sidecars(dst_f, allowed_root)
            _copy_file_streaming(src_f, dst_f, cancel_check=cancel_check)
            copied += 1
    return copied


def restore_backup(
    backup_dir: Path,
    target_home: Path,
    *,
    target_kind: str = "main",
    profile_id: str | None = None,
    backup_subpath: str | None = None,
    safety_backup_root: Path | None = None,
    app_fallback_dir: Path | None = None,
    confirmed: bool = False,
    installed_ag_version: str = "",
    free_space_fn: FreeSpaceFn | None = None,
    cancel_check: CancelCheck | None = None,
    skip_process_check: bool = False,
    all_procs: list[dict[str, Any]] | None = None,
    profile_manager: core.ProfileManager | None = None,
) -> dict[str, Any]:
    """
    Restore a snapshot in `replace` mode with mandatory safety guarantees:
      - Requires `confirmed=True`
      - Per-target closed-process gate (NO force bypass)
      - Full read-only verify_backup() before mutating target
      - Version mismatch warning
      - Automatic `pre-restore-safety-YYYYMMDDTHHMMSSZ-<4hex>` rollback copy
        (falls back to writable app/home dir if backup volume is read-only)
      - Preserves excluded config/{config.json,mcp_config.json}
      - Preserves fresh auth files & installation_id
      - Deletes stale -wal / -shm / -journal files before placing restored DBs
    """
    if not confirmed:
        raise ValidationError("Restore requires explicit confirmed=True.")

    target_home_abs = target_home.resolve(strict=False)
    target_gemini, target_ag, target_appdata = _resolve_home_layout(target_home_abs)

    assert_target_closed(
        target_kind,
        profile_dir=target_home_abs if target_kind == "profile" else None,
        profile_id=profile_id,
        profile_manager=profile_manager,
        all_procs=all_procs,
        skip_process_check=skip_process_check,
    )

    verification = verify_backup(backup_dir, cancel_check=cancel_check)
    manifest = core.read_json_safe(backup_dir / "manifest.json", {}) or {}
    # Block restore on any integrity/SHA-256/SQLite/FTS/protobuf/manifest error
    if not verification["ok"]:
        raise BackupError(
            "Backup verification failed; refusing to restore: " + "; ".join(verification["errors"][:5])
        )

    warnings: list[str] = list(verification.get("warnings") or [])
    bkp_ag_ver = str(manifest.get("ag_version") or "").strip()
    if installed_ag_version and bkp_ag_ver and installed_ag_version != bkp_ag_ver:
        warnings.append(
            f"Version mismatch: backup is from Antigravity v{bkp_ag_ver}, target is v{installed_ag_version}."
        )

    # Locate the source slice inside backup_dir (for `all` backups)
    if backup_subpath:
        src_root = safe_join_relpath(backup_dir, backup_subpath, reject_reparse=True)
    elif manifest.get("source_kind") == "all":
        if target_kind == "profile" and profile_id:
            src_root = safe_join_relpath(backup_dir, f"profiles/{validate_profile_id_str(profile_id)}")
        else:
            src_root = safe_join_relpath(backup_dir, "main")
    else:
        src_root = backup_dir.resolve(strict=True)

    src_ag = src_root / "antigravity"
    if not src_ag.is_dir():
        raise BackupError(f"Backup slice missing antigravity/ folder: {src_ag}")

    # Determine which config files were excluded (must be preserved in target!)
    excluded_cfg = {str(x).lower() for x in (manifest.get("excluded_config_files") or [])}
    preserve_config_files: set[str] = set()
    for fn in CONFIG_FILES_SECRETS:
        rel_cfg = f"config/{fn}".lower()
        if (
            not bool(manifest.get("include_secrets_config", False))
            or rel_cfg in excluded_cfg
            or not (src_root / "config" / fn).is_file()
        ):
            preserve_config_files.add(fn.lower())

    # Automatic pre-restore safety rollback copy of current target (falls back if backup volume is RO)
    preferred_safety: list[Path | None] = [
        safety_backup_root,
        backup_dir.parent,
        (app_fallback_dir / "safety-backups") if app_fallback_dir else None,
        (profile_manager.bootstrap_dir / "safety-backups") if profile_manager else None,
        Path(__file__).resolve().parent / "data" / "safety-backups",
    ]
    chosen_safety_root = _choose_writable_safety_root(preferred_safety)
    safety_result = create_backup(
        chosen_safety_root,
        scope="main",
        source_home=target_home_abs,
        include_secrets_config=True,
        include_ide=True,
        include_agents_skills=True,
        folder_prefix=PRE_RESTORE_SAFETY_PREFIX,
        rotate=False,
        free_space_fn=free_space_fn,
        cancel_check=cancel_check,
        skip_process_check=True,  # already verified above
    )

    _check_cancel(cancel_check)
    target_gemini.mkdir(parents=True, exist_ok=True)
    target_ag.mkdir(parents=True, exist_ok=True)

    files_restored = 0
    stale_sidecars_removed = 0
    preserved_configs: list[str] = []

    # 1. conversations/ (clean replace, stale sidecars removed first)
    conv_src = src_ag / "conversations"
    conv_dst = ensure_confined_path(target_ag / "conversations", target_gemini, allow_root=False)
    if conv_dst.is_dir():
        for existing_db in list(conv_dst.glob("*.db")):
            stale_sidecars_removed += _remove_stale_sqlite_sidecars(existing_db, target_gemini)
    files_restored += _replace_dir_cleanly(
        conv_src,
        conv_dst,
        target_gemini,
        skip_restore_preserved=True,
        cancel_check=cancel_check,
    )

    # 2. conversation_summaries.db (stale sidecars removed BEFORE copy!)
    sdb_src = src_ag / "conversation_summaries.db"
    sdb_dst = ensure_confined_path(target_ag / "conversation_summaries.db", target_gemini, allow_root=False)
    if sdb_src.is_file() and not win.is_reparse_point(sdb_src):
        stale_sidecars_removed += _remove_stale_sqlite_sidecars(sdb_dst, target_gemini)
        _copy_file_streaming(sdb_src, sdb_dst, cancel_check=cancel_check)
        files_restored += 1

    # 3. agyhub_summaries_proto.pb* (skip .pb.tmp)
    for existing_pb in list(target_ag.glob("agyhub_summaries_proto.pb*")):
        if not win.is_reparse_point(existing_pb) and existing_pb.is_file():
            _safe_unlink_confined(existing_pb, target_gemini)
    for pb in sorted(src_ag.iterdir(), key=lambda p: p.name.lower()):
        low = pb.name.lower()
        if not low.startswith("agyhub_summaries_proto.pb") or low.endswith(".pb.tmp"):
            continue
        if pb.is_file() and not win.is_reparse_point(pb):
            dst_pb = ensure_confined_path(target_ag / pb.name, target_gemini, allow_root=False)
            _copy_file_streaming(pb, dst_pb, cancel_check=cancel_check)
            files_restored += 1

    # 4. 10 AG_SUBDIRS
    for sub in AG_SUBDIRS:
        sub_src = src_ag / sub
        sub_dst = ensure_confined_path(target_ag / sub, target_gemini, allow_root=False)
        files_restored += _replace_dir_cleanly(
            sub_src,
            sub_dst,
            target_gemini,
            skip_restore_preserved=True,
            cancel_check=cancel_check,
        )

    # 5. config/ — preserve excluded config.json & mcp_config.json!
    cfg_src = src_root / "config"
    cfg_dst = ensure_confined_path(target_gemini / "config", target_gemini, allow_root=False)
    cfg_dst.mkdir(parents=True, exist_ok=True)
    for fn in CONFIG_FILES_SECRETS:
        if fn.lower() in preserve_config_files and (cfg_dst / fn).exists():
            preserved_configs.append(f"config/{fn}")

    if cfg_src.is_dir() and not win.is_reparse_point(cfg_src):
        for sub in CONFIG_SUBDIRS:
            files_restored += _replace_dir_cleanly(
                cfg_src / sub,
                ensure_confined_path(cfg_dst / sub, target_gemini, allow_root=False),
                target_gemini,
                skip_restore_preserved=True,
                cancel_check=cancel_check,
            )
        for fn in CONFIG_FILES_NON_SECRET:
            fp = cfg_src / fn
            if fp.is_file() and not win.is_reparse_point(fp):
                dst_fp = ensure_confined_path(cfg_dst / fn, target_gemini, allow_root=False)
                _copy_file_streaming(fp, dst_fp, cancel_check=cancel_check)
                files_restored += 1
        for fn in CONFIG_FILES_SECRETS:
            if fn.lower() in preserve_config_files:
                continue
            fp = cfg_src / fn
            if fp.is_file() and not win.is_reparse_point(fp):
                dst_fp = ensure_confined_path(cfg_dst / fn, target_gemini, allow_root=False)
                _copy_file_streaming(fp, dst_fp, cancel_check=cancel_check)
                files_restored += 1

    # 6. Optional antigravity-ide/ (only if present in backup)
    ide_src = src_root / "antigravity-ide"
    if ide_src.is_dir() and not win.is_reparse_point(ide_src):
        ide_dst = ensure_confined_path(target_gemini / "antigravity-ide", target_gemini, allow_root=False)
        for sub in AG_IDE_SUBDIRS:
            sub_dst = ensure_confined_path(ide_dst / sub, target_gemini, allow_root=False)
            if sub == "conversations" and sub_dst.is_dir():
                for existing_db in list(sub_dst.glob("*.db")):
                    stale_sidecars_removed += _remove_stale_sqlite_sidecars(existing_db, target_gemini)
            files_restored += _replace_dir_cleanly(
                ide_src / sub,
                sub_dst,
                target_gemini,
                skip_restore_preserved=True,
                cancel_check=cancel_check,
            )

    # 7. Optional ~/.agents/skills/
    skills_src = src_root / "agents_skills"
    if skills_src.is_dir() and not win.is_reparse_point(skills_src):
        skills_dst = target_home_abs / ".agents" / "skills"
        if skills_dst.resolve(strict=False).is_relative_to(target_home_abs):
            files_restored += _replace_dir_cleanly(
                skills_src,
                skills_dst,
                target_home_abs,
                skip_restore_preserved=True,
                cancel_check=cancel_check,
            )

    # 8. Post-restore verification of restored DBs and protobuf
    post_errors: list[str] = []
    if sdb_dst.is_file():
        ok_qc, qc_rows = sqlite_quick_check(sdb_dst, allow_immutable=True)
        if not ok_qc:
            post_errors.append(f"Restored conversation_summaries.db failed quick_check: {qc_rows}")
        fts_ok, fts_msg = sqlite_fts_integrity_check_ro(sdb_dst, allow_immutable=True)
        if fts_ok is False:
            post_errors.append(f"Restored FTS5 integrity-check failed: {fts_msg}")
    pb_dst = target_ag / "agyhub_summaries_proto.pb"
    if pb_dst.is_file():
        ok_pb, _ = parse_proto_entries(pb_dst.read_bytes())
        if not ok_pb:
            post_errors.append("Restored agyhub_summaries_proto.pb failed wire-format parse.")

    return {
        "ok": len(post_errors) == 0,
        "backup_dir": str(backup_dir),
        "target_home": str(target_home_abs),
        "safety_backup_dir": safety_result["backup_dir"],
        "files_restored": files_restored,
        "stale_sidecars_removed": stale_sidecars_removed,
        "preserved_configs": sorted(preserved_configs),
        "warnings": warnings,
        "errors": post_errors,
    }


def validate_profile_id_str(profile_id: str) -> str:
    if not core.is_valid_profile_id(profile_id):
        raise ValidationError(f"Invalid profile ID: {profile_id!r}")
    return profile_id


# ---------------------------------------------------------------------------
# Paginated Conversation Listing (Server-Side SQLite LIMIT/OFFSET)
# ---------------------------------------------------------------------------


def _load_parent_adjacency(conn: sqlite3.Connection) -> tuple[dict[str, set[str]], set[str], dict[str, str]]:
    """
    Build parent->children adjacency from UNION of:
      - conversation_summaries.parent_conversation_id
      - conversation_parents table (if present)
    Also returns (known_cids, battle_id_map).
    """
    children_map: dict[str, set[str]] = collections.defaultdict(set)
    known_cids: set[str] = set()
    battle_map: dict[str, str] = {}

    if _table_exists(conn, "conversation_summaries"):
        cols = {c["name"] for c in _table_columns_info(conn, "conversation_summaries")}
        if "conversation_id" in cols:
            has_parent = "parent_conversation_id" in cols
            has_battle = "battle_id" in cols
            select_parts = [_quote_ident("conversation_id")]
            select_parts.append(_quote_ident("parent_conversation_id") if has_parent else "''")
            select_parts.append(_quote_ident("battle_id") if has_battle else "''")
            for cid_raw, parent_raw, battle_raw in conn.execute(
                f"SELECT {', '.join(select_parts)} FROM conversation_summaries"
            ):
                cid = str(cid_raw or "")
                if not cid:
                    continue
                known_cids.add(cid)
                parent = str(parent_raw or "").strip()
                if parent and is_valid_conversation_id(parent) and is_valid_conversation_id(cid) and parent != cid:
                    children_map[parent].add(cid)
                bid = str(battle_raw or "").strip()
                if bid and is_valid_conversation_id(bid):
                    battle_map[cid] = bid

    if _table_exists(conn, "conversation_parents"):
        p_cols = {c["name"] for c in _table_columns_info(conn, "conversation_parents")}
        # Support standard (conversation_id, parent_conversation_id) or (conversation_id, parent_id)
        parent_col = (
            "parent_conversation_id"
            if "parent_conversation_id" in p_cols
            else ("parent_id" if "parent_id" in p_cols else "")
        )
        if "conversation_id" in p_cols and parent_col:
            for cid_raw, parent_raw in conn.execute(
                f"SELECT {_quote_ident('conversation_id')}, {_quote_ident(parent_col)} FROM conversation_parents"
            ):
                cid = str(cid_raw or "").strip()
                parent = str(parent_raw or "").strip()
                if cid and parent and is_valid_conversation_id(cid) and is_valid_conversation_id(parent) and parent != cid:
                    children_map[parent].add(cid)
    return children_map, known_cids, battle_map


def _bfs_descendants(seed_id: str, children_map: dict[str, set[str]]) -> list[str]:
    """Iterative cycle-safe BFS descendants excluding seed_id itself."""
    visited: set[str] = {seed_id}
    queue: collections.deque[str] = collections.deque([seed_id])
    out: list[str] = []
    while queue:
        cur = queue.popleft()
        for child in sorted(children_map.get(cur, ())):
            if child in visited:
                continue
            visited.add(child)
            out.append(child)
            queue.append(child)
    return out


def _read_target_existing_ids(target_dir: Path | None) -> set[str]:
    if target_dir is None:
        return set()
    target_ag = resolve_antigravity_dir(target_dir)
    sdb = target_ag / "conversation_summaries.db"
    if not sdb.is_file():
        return set()
    conn: sqlite3.Connection | None = None
    try:
        conn = _connect_sqlite_ro(sdb, allow_immutable=True)
        if not _table_exists(conn, "conversation_summaries"):
            return set()
        return {str(r[0]) for r in conn.execute("SELECT conversation_id FROM conversation_summaries") if r[0]}
    except sqlite3.Error:
        return set()
    finally:
        if conn is not None:
            conn.close()


def list_conversations(
    source_dir: Path,
    limit: int = 50,
    offset: int = 0,
    q: str = "",
    include_sub: bool = False,
    target_dir: Path | None = None,
) -> dict[str, Any]:
    """
    Paginated read-only conversation listing using server-side SQLite LIMIT ? OFFSET ?.
    Hides child rows (parent_conversation_id IS NULL OR '') by default unless include_sub=True.
    """
    eff_limit = max(1, min(500, int(limit)))
    eff_offset = max(0, int(offset))
    query_str = (q or "").strip()

    ag_dir = resolve_antigravity_dir(source_dir)
    sdb = ag_dir / "conversation_summaries.db"
    if not sdb.is_file() or not is_sqlite_file(sdb):
        return {
            "items": [],
            "total": 0,
            "limit": eff_limit,
            "offset": eff_offset,
            "q": query_str,
            "include_sub": bool(include_sub),
        }

    target_existing = _read_target_existing_ids(target_dir)
    conn: sqlite3.Connection | None = None
    try:
        conn = _connect_sqlite_ro(sdb, allow_immutable=True)
        if not _table_exists(conn, "conversation_summaries"):
            return {
                "items": [],
                "total": 0,
                "limit": eff_limit,
                "offset": eff_offset,
                "q": query_str,
                "include_sub": bool(include_sub),
            }

        available = {c["name"] for c in _table_columns_info(conn, "conversation_summaries")}
        if "conversation_id" not in available:
            return {
                "items": [],
                "total": 0,
                "limit": eff_limit,
                "offset": eff_offset,
                "q": query_str,
                "include_sub": bool(include_sub),
            }

        children_map, _, _ = _load_parent_adjacency(conn)

        where_clauses: list[str] = []
        params: list[Any] = []
        if not include_sub and "parent_conversation_id" in available:
            where_clauses.append("(parent_conversation_id IS NULL OR parent_conversation_id = '')")
        if query_str:
            like_val = f"%{query_str.lower()}%"
            search_cols = [c for c in ("title", "preview", "conversation_id", "project_id") if c in available]
            if search_cols:
                or_expr = " OR ".join(f"LOWER(COALESCE({_quote_ident(c)}, '')) LIKE ?" for c in search_cols)
                where_clauses.append(f"({or_expr})")
                params.extend([like_val] * len(search_cols))

        where_sql = (" WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
        total = int(conn.execute(f"SELECT COUNT(*) FROM conversation_summaries{where_sql}", params).fetchone()[0])

        desired_fields = (
            ("conversation_id", "''"),
            ("title", "''"),
            ("preview", "''"),
            ("step_count", "0"),
            ("last_modified_time", "''"),
            ("workspace_uris", "''"),
            ("project_id", "''"),
            ("parent_conversation_id", "''"),
            ("nesting_depth", "0"),
            ("battle_id", "''"),
            ("winning_conversation_id", "''"),
        )
        select_exprs = [
            f"COALESCE({_quote_ident(col)}, {default})" if col in available else default
            for col, default in desired_fields
        ]
        order_col = "last_modified_time DESC, conversation_id ASC" if "last_modified_time" in available else "conversation_id ASC"
        sql = (
            f"SELECT {', '.join(select_exprs)} FROM conversation_summaries"
            f"{where_sql} ORDER BY {order_col} LIMIT ? OFFSET ?"
        )
        rows = conn.execute(sql, [*params, eff_limit, eff_offset]).fetchall()

        items: list[dict[str, Any]] = []
        for row in rows:
            cid = str(row[0] or "")
            valid_cid = is_valid_conversation_id(cid)
            has_db = valid_cid and (ag_dir / "conversations" / f"{cid}.db").is_file()
            has_brain = valid_cid and (ag_dir / "brain" / cid).is_dir()
            has_annotations = valid_cid and (ag_dir / "annotations" / f"{cid}.pbtxt").is_file()
            has_chapter_titles = valid_cid and (ag_dir / "chapter_titles" / f"{cid}.pb").is_file()
            linked_subs = _bfs_descendants(cid, children_map) if valid_cid else []
            item: dict[str, Any] = {
                "conversation_id": cid,
                "title": str(row[1] or ""),
                "preview": str(row[2] or ""),
                "step_count": int(row[3] or 0) if str(row[3]).lstrip("-").isdigit() else 0,
                "last_modified_time": str(row[4] or ""),
                "workspace_uris": str(row[5] or ""),
                "project_id": str(row[6] or ""),
                "parent_conversation_id": str(row[7] or ""),
                "nesting_depth": int(row[8] or 0) if str(row[8]).lstrip("-").isdigit() else 0,
                "battle_id": str(row[9] or ""),
                "winning_conversation_id": str(row[10] or ""),
                "has_db": bool(has_db),
                "has_brain": bool(has_brain),
                "has_annotations": bool(has_annotations),
                "has_chapter_titles": bool(has_chapter_titles),
                "badge": "full" if has_db else "summary-only",
                "linked_sub_count": len(linked_subs),
            }
            if target_dir is not None:
                item["exists_in_target"] = cid in target_existing
            items.append(item)

        return {
            "items": items,
            "total": total,
            "limit": eff_limit,
            "offset": eff_offset,
            "q": query_str,
            "include_sub": bool(include_sub),
        }
    finally:
        if conn is not None:
            conn.close()


# ---------------------------------------------------------------------------
# Iterative BFS Sub-Agent Bundler & Referenced media_cas
# ---------------------------------------------------------------------------


def expand_conversation_bundle(
    source_ag: Path,
    seed_ids: list[str],
    *,
    include_subagents: bool = True,
) -> dict[str, Any]:
    """
    Expand seed conversation IDs via iterative BFS across the UNION of
    `conversation_summaries.parent_conversation_id` and `conversation_parents`
    with cycle-safe `visited`. Follows `battle_id` NON-RECURSIVELY for UUID-valid IDs only.
    """
    validated_seeds: list[str] = []
    seen_seed: set[str] = set()
    for s in seed_ids:
        cid = validate_conversation_id(s)
        if cid not in seen_seed:
            seen_seed.add(cid)
            validated_seeds.append(cid)

    if not include_subagents:
        return {
            "all_ids": list(validated_seeds),
            "seed_ids": list(validated_seeds),
            "linked_sub_chats": [],
            "battle_linked_ids": [],
            "cycle_detected": False,
        }

    children_map: dict[str, set[str]] = {}
    known_cids: set[str] = set()
    battle_map: dict[str, str] = {}
    sdb = source_ag / "conversation_summaries.db"
    if sdb.is_file() and is_sqlite_file(sdb):
        conn: sqlite3.Connection | None = None
        try:
            conn = _connect_sqlite_ro(sdb, allow_immutable=True)
            children_map, known_cids, battle_map = _load_parent_adjacency(conn)
        finally:
            if conn is not None:
                conn.close()

    visited: set[str] = set(validated_seeds)
    queue: collections.deque[str] = collections.deque(validated_seeds)
    ordered_ids: list[str] = list(validated_seeds)
    linked_sub_chats: list[str] = []
    battle_linked_ids: list[str] = []
    cycle_detected = False

    while queue:
        cur = queue.popleft()
        # 1. Recursive BFS along parent -> child edges
        for child in sorted(children_map.get(cur, ())):
            if child in visited:
                cycle_detected = True
                continue
            visited.add(child)
            ordered_ids.append(child)
            linked_sub_chats.append(child)
            queue.append(child)

        # 2. NON-RECURSIVE follow of UUID-valid battle_id (do NOT enqueue!)
        bid = battle_map.get(cur, "")
        if bid and is_valid_conversation_id(bid) and bid not in visited:
            if bid in known_cids or (source_ag / "conversations" / f"{bid}.db").is_file():
                visited.add(bid)
                ordered_ids.append(bid)
                battle_linked_ids.append(bid)
                linked_sub_chats.append(bid)

    return {
        "all_ids": ordered_ids,
        "seed_ids": validated_seeds,
        "linked_sub_chats": linked_sub_chats,
        "battle_linked_ids": battle_linked_ids,
        "cycle_detected": cycle_detected,
    }


def _find_uuid_prefixed_entries(parent_dir: Path, cid: str) -> list[Path]:
    """Find `<cid>`, `<cid>/`, or `<cid>.*` entries directly inside parent_dir."""
    if not parent_dir.is_dir() or win.is_reparse_point(parent_dir):
        return []
    matches: list[Path] = []
    prefix = f"{cid}."
    try:
        for entry in sorted(parent_dir.iterdir(), key=lambda p: p.name.lower()):
            if win.is_reparse_point(entry):
                continue
            if entry.name == cid or entry.name.startswith(prefix):
                matches.append(entry)
    except OSError:
        return []
    return matches


def collect_conversation_artifacts(source_ag: Path, cid: str) -> dict[str, Any]:
    """Collect confined, non-reparse artifact paths for a validated UUID conversation."""
    valid_cid = validate_conversation_id(cid)
    db_cand = safe_join(source_ag, "conversations", f"{valid_cid}.db")
    brain_cand = safe_join(source_ag, "brain", valid_cid)
    ann_cand = safe_join(source_ag, "annotations", f"{valid_cid}.pbtxt")
    chap_cand = safe_join(source_ag, "chapter_titles", f"{valid_cid}.pb")

    voice_matches = _find_uuid_prefixed_entries(source_ag / "voice_chats", valid_cid)
    scratch_matches = _find_uuid_prefixed_entries(source_ag / "scratch", valid_cid)

    return {
        "cid": valid_cid,
        "db": db_cand if (db_cand.is_file() and not win.is_reparse_point(db_cand)) else None,
        "brain": brain_cand if (brain_cand.is_dir() and not win.is_reparse_point(brain_cand)) else None,
        "annotations": ann_cand if (ann_cand.is_file() and not win.is_reparse_point(ann_cand)) else None,
        "chapter_titles": chap_cand if (chap_cand.is_file() and not win.is_reparse_point(chap_cand)) else None,
        "voice_chats": voice_matches,
        "scratch": scratch_matches,
    }


def find_referenced_media_cas_files(
    source_ag: Path,
    cids: list[str],
    *,
    cancel_check: CancelCheck | None = None,
) -> list[Path]:
    """
    Scan ONLY artifacts and summary rows belonging to `cids` for hash references matching
    existing blobs inside `source_ag/media_cas/`. Never copies the whole store blindly!
    """
    media_dir = source_ag / "media_cas"
    if not media_dir.is_dir() or win.is_reparse_point(media_dir) or not cids:
        return []

    by_stem: dict[str, list[Path]] = collections.defaultdict(list)
    by_name: dict[str, Path] = {}
    try:
        for entry in sorted(media_dir.iterdir(), key=lambda p: p.name.lower()):
            if not entry.is_file() or win.is_reparse_point(entry):
                continue
            by_name[entry.name.lower()] = entry
            stem = entry.stem.lower()
            if len(stem) >= 16:
                by_stem[stem].append(entry)
    except OSError:
        return []

    if not by_name:
        return []

    matched: dict[str, Path] = {}

    def _scan_text(text: str) -> None:
        if not text:
            return
        for m in HEX_TOKEN_RE.finditer(text):
            tok = m.group(0).lower()
            if tok in by_stem:
                for p in by_stem[tok]:
                    matched[p.name] = p
            if tok in by_name:
                p = by_name[tok]
                matched[p.name] = p

    def _scan_file(fp: Path) -> None:
        if not fp.is_file() or win.is_reparse_point(fp):
            return
        try:
            size = fp.stat(follow_symlinks=False).st_size
            if size > MEDIA_SCAN_FILE_LIMIT_BYTES and not fp.name.lower().endswith(".db"):
                return
            if fp.suffix.lower() in MEDIA_TEXT_SUFFIXES_LOWER:
                _scan_text(fp.read_text(encoding="utf-8", errors="ignore"))
            else:
                # Overlapping 4 MiB binary scan (matches DBs and .pb files safely)
                overlap = 256
                tail = b""
                with fp.open("rb") as fh:
                    while True:
                        _check_cancel(cancel_check)
                        chunk = fh.read(4 * 1024 * 1024)
                        if not chunk:
                            break
                        window = tail + chunk
                        _scan_text(window.decode("ascii", errors="ignore"))
                        tail = window[-overlap:]
        except OSError:
            pass

    def _scan_path(p: Path) -> None:
        if p.is_file():
            _scan_file(p)
        elif p.is_dir() and not win.is_reparse_point(p):
            for root, dirs, files in os.walk(p, topdown=True, followlinks=False):
                _check_cancel(cancel_check)
                rp = Path(root)
                dirs[:] = [d for d in sorted(dirs) if not win.is_reparse_point(rp / d)]
                for fn in sorted(files):
                    _scan_file(rp / fn)

    for cid in cids:
        _check_cancel(cancel_check)
        arts = collect_conversation_artifacts(source_ag, cid)
        for key in ("db", "brain", "annotations", "chapter_titles"):
            if arts[key] is not None:
                _scan_path(arts[key])
        for p in arts["voice_chats"]:
            _scan_path(p)
        for p in arts["scratch"]:
            _scan_path(p)

    # Scan conversation_summaries rows for selected cids
    sdb = source_ag / "conversation_summaries.db"
    if sdb.is_file() and is_sqlite_file(sdb):
        conn: sqlite3.Connection | None = None
        try:
            conn = _connect_sqlite_ro(sdb, allow_immutable=True)
            if _table_exists(conn, "conversation_summaries"):
                cols = [c["name"] for c in _table_columns_info(conn, "conversation_summaries")]
                scan_cols = [c for c in ("title", "preview", "workspace_uris", "raw_summary") if c in cols]
                if "conversation_id" in cols and scan_cols:
                    placeholders = ", ".join("?" for _ in cids)
                    sql = (
                        f"SELECT {', '.join(_quote_ident(c) for c in scan_cols)} "
                        f"FROM conversation_summaries WHERE conversation_id IN ({placeholders})"
                    )
                    for row in conn.execute(sql, cids):
                        for val in row:
                            if isinstance(val, bytes):
                                _scan_text(val.decode("ascii", errors="ignore"))
                            elif isinstance(val, str):
                                _scan_text(val)
        except sqlite3.Error:
            pass
        finally:
            if conn is not None:
                conn.close()

    return [matched[k] for k in sorted(matched.keys())]


# ---------------------------------------------------------------------------
# FTS5 & Schema Preflights
# ---------------------------------------------------------------------------


def inspect_fts5_state(
    conn: sqlite3.Connection,
    table_name: str = "conversations_fts",
) -> dict[str, Any]:
    """
    Detect whether `conversations_fts` exists, uses external-content (`content=...`),
    is contentless (`content=''`), is managed by triggers on `conversation_summaries`,
    or declares a custom (non-built-in) tokenizer.
    """
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name=?",
        (table_name,),
    ).fetchone()
    if row is None:
        return {
            "exists": False,
            "sql": "",
            "external_content": False,
            "contentless": False,
            "tokenizer": "",
            "custom_tokenizer_incompatible": False,
            "triggers": [],
            "has_triggers": False,
            "can_direct_write": False,
            "skip_reason": "table-missing",
        }

    create_sql = str(row[0] or "")
    low_sql = create_sql.lower()

    # Check content=... option in FTS5 definition
    content_match = re.search(r"\bcontent\s*=\s*(?:'([^']*)'|\"([^\"]*)\"|([^\s,)]+))", create_sql, re.IGNORECASE)
    contentless = False
    external_content = False
    if content_match:
        val = next((g for g in content_match.groups() if g is not None), "")
        if val == "":
            contentless = True
        else:
            external_content = True

    # Check tokenize=... option
    tok_match = re.search(r"\btokenize\s*=\s*(?:'([^']*)'|\"([^\"]*)\"|([^\s,)]+))", create_sql, re.IGNORECASE)
    tokenizer = ""
    custom_tok_bad = False
    if tok_match:
        raw_tok = next((g for g in tok_match.groups() if g is not None), "").strip()
        tokenizer = raw_tok.split()[0].lower() if raw_tok else ""
        if tokenizer and tokenizer not in BUILTIN_FTS5_TOKENIZERS:
            custom_tok_bad = True

    # Check triggers touching table_name
    triggers: list[str] = []
    for t_name, t_tbl, t_sql in conn.execute("SELECT name, tbl_name, sql FROM sqlite_master WHERE type='trigger'"):
        t_sql_low = str(t_sql or "").lower()
        if table_name.lower() in t_sql_low or str(t_tbl or "").lower() == table_name.lower():
            triggers.append(str(t_name))
    has_triggers = len(triggers) > 0

    reasons: list[str] = []
    if has_triggers:
        reasons.append(f"trigger-managed ({', '.join(triggers)})")
    if external_content:
        reasons.append("external-content")
    if contentless:
        reasons.append("contentless")
    if custom_tok_bad:
        reasons.append(f"custom-tokenizer ({tokenizer})")

    is_fts5 = "using fts5" in low_sql or "using fts4" in low_sql or "using fts3" in low_sql
    if not is_fts5:
        reasons.append("not-fts-virtual-table")

    return {
        "exists": True,
        "sql": create_sql,
        "external_content": external_content,
        "contentless": contentless,
        "tokenizer": tokenizer,
        "custom_tokenizer_incompatible": custom_tok_bad,
        "triggers": triggers,
        "has_triggers": has_triggers,
        "can_direct_write": len(reasons) == 0,
        "skip_reason": "; ".join(reasons),
    }


def check_table_schema_compatibility(
    src_conn: sqlite3.Connection,
    dst_conn: sqlite3.Connection,
    table_name: str,
) -> dict[str, Any]:
    """
    Dynamic PRAGMA table_info column intersection + verification that omitted destination
    columns do not violate NOT NULL with dflt_value IS NULL.
    """
    if not _table_exists(src_conn, table_name) or not _table_exists(dst_conn, table_name):
        return {
            "ok": False,
            "table": table_name,
            "common_cols": [],
            "omitted_cols": [],
            "blocking_columns": [f"table '{table_name}' missing"],
        }
    src_info = _table_columns_info(src_conn, table_name)
    dst_info = _table_columns_info(dst_conn, table_name)
    src_names = {c["name"] for c in src_info}
    common_cols = [c["name"] for c in dst_info if c["name"] in src_names]
    omitted = [c for c in dst_info if c["name"] not in src_names]
    blocking = [
        c["name"]
        for c in omitted
        if c["notnull"] == 1
        and c["dflt_value"] is None
        and not (c["pk"] >= 1 and c["type"].upper() == "INTEGER")
    ]
    return {
        "ok": len(blocking) == 0 and len(common_cols) > 0,
        "table": table_name,
        "common_cols": common_cols,
        "omitted_cols": [c["name"] for c in omitted],
        "blocking_columns": blocking,
    }


# ---------------------------------------------------------------------------
# Cross-Machine-Only URI Rewriting & project_id Collision Check
# ---------------------------------------------------------------------------


def _should_rewrite_uris(
    rewrite_uris: bool | None,
    source_home: str | None,
    target_home: str | None,
) -> bool:
    """
    NEVER rewrite URIs for same-machine transfers!
    Returns True ONLY when explicit source_home and target_home are provided, differ
    under case-insensitive normalized comparison, and rewrite_uris is not False.
    """
    if rewrite_uris is False:
        return False
    if not source_home or not target_home:
        return False
    if win.norm_path(source_home) == win.norm_path(target_home):
        return False
    return True


def rewrite_uris_in_text(
    text: str,
    source_home: str,
    target_home: str,
) -> tuple[str, int]:
    """
    Rewrite USERPROFILE path occurrences ONLY when source_home != target_home.
    Supports:
      - file:///c:/... and file:///C:/...
      - file:///c%3A/... and file:///c%3a/...
      - %20 encoded segments
      - JSON-escaped Windows paths C:\\...
    Preserves drive-letter case, colon encoding, and enforces path-boundary lookahead.
    """
    if not text or not source_home or not target_home:
        return text, 0
    if win.norm_path(source_home) == win.norm_path(target_home):
        return text, 0

    old_norm = source_home.rstrip("\\/").replace("\\", "/")
    new_norm = target_home.rstrip("\\/").replace("\\", "/")
    if old_norm.lower() == new_norm.lower():
        return text, 0

    m_old = re.match(r"^([A-Za-z]):(/.*)$", old_norm)
    m_new = re.match(r"^([A-Za-z]):(/.*)$", new_norm)
    boundary = r"(?=$|[/\\\"'\s,\}\]])"
    total_count = 0
    out = text

    if m_old and m_new:
        od, orest = m_old.group(1), m_old.group(2)
        nd, nrest = m_new.group(1), m_new.group(2)
        ore_enc = quote(orest, safe="/")
        nre_enc = quote(nrest, safe="/")

        # 1. Forward-slash URIs: file:///c:/Users/Old OR file:///c%3A/Users/Old%20Name
        rest_variants = [re.escape(orest)]
        if ore_enc.lower() != orest.lower():
            rest_variants.append(re.escape(ore_enc))
        uri_pat = re.compile(
            rf"({re.escape(od)})(:|%3[Aa])({'|'.join(rest_variants)}){boundary}",
            re.IGNORECASE,
        )

        def _uri_repl(m: re.Match[str]) -> str:
            nonlocal total_count
            matched_drive, matched_sep, matched_rest = m.group(1), m.group(2), m.group(3)
            prefix_ctx = out[max(0, m.start() - 10) : m.start()].lower()
            out_drive = nd.lower() if matched_drive.islower() else nd.upper()
            use_enc = ("%" in matched_rest) or ("%3" in matched_sep.lower()) or prefix_ctx.endswith("file:///")
            out_rest = nre_enc if use_enc else nrest
            total_count += 1
            return f"{out_drive}{matched_sep}{out_rest}"

        out = uri_pat.sub(_uri_repl, out)

        # 2. JSON-escaped Windows backslash paths: C:\\Users\\Old
        old_segs = [s for s in orest.split("/") if s]
        new_segs = [s for s in nrest.split("/") if s]
        bs_sep = r"\\"
        bs_old_expr = re.escape(bs_sep) + re.escape(bs_sep).join(re.escape(s) for s in old_segs)
        bs_new_rest = bs_sep + bs_sep.join(new_segs)
        bs_pat = re.compile(rf"({re.escape(od)}):({bs_old_expr}){boundary}", re.IGNORECASE)

        def _bs_repl(m: re.Match[str]) -> str:
            nonlocal total_count
            matched_drive = m.group(1)
            out_drive = nd.lower() if matched_drive.islower() else nd.upper()
            total_count += 1
            return f"{out_drive}:{bs_new_rest}"

        out = bs_pat.sub(_bs_repl, out)
    else:
        old_enc = quote(old_norm, safe="/")
        new_enc = quote(new_norm, safe="/")
        for pat_str, repl_str in ((old_norm, new_norm), (old_enc, new_enc)):
            pat = re.compile(re.escape(pat_str) + boundary, re.IGNORECASE)
            out, cnt = pat.subn(lambda _m, r=repl_str: r, out)
            total_count += cnt

    return out, total_count


def _inspect_project_configs(
    source_gemini: Path,
    target_gemini: Path,
    project_ids: set[str],
    *,
    do_rewrite: bool,
    source_home: str,
    target_home: str,
) -> dict[str, Any]:
    to_copy: list[str] = []
    identical: list[str] = []
    conflicts: list[dict[str, str]] = []
    rewrites: list[dict[str, Any]] = []

    src_proj_dir = source_gemini / "config" / "projects"
    dst_proj_dir = target_gemini / "config" / "projects"
    for pid in sorted(project_ids):
        if not pid:
            continue
        validate_project_id(pid)
        src_fp = safe_join(source_gemini, "config", "projects", f"{pid}.json")
        if not src_fp.is_file() or win.is_reparse_point(src_fp):
            continue
        raw_txt = src_fp.read_text(encoding="utf-8", errors="replace")
        final_txt = raw_txt
        if do_rewrite:
            final_txt, n_rew = rewrite_uris_in_text(raw_txt, source_home, target_home)
            if n_rew > 0:
                rewrites.append({"kind": "project_config", "project_id": pid, "replacements": n_rew})

        dst_fp = safe_join(target_gemini, "config", "projects", f"{pid}.json")
        if not dst_fp.exists():
            to_copy.append(pid)
        else:
            existing_txt = dst_fp.read_text(encoding="utf-8", errors="replace")
            src_json = core.read_json_safe(src_fp, None)
            dst_json = core.read_json_safe(dst_fp, None)
            if do_rewrite and isinstance(src_json, dict):
                try:
                    rew_json = json.loads(final_txt)
                except Exception:
                    rew_json = None
                matches = (rew_json is not None and rew_json == dst_json) or (final_txt == existing_txt)
            else:
                matches = (src_json is not None and src_json == dst_json) or (raw_txt == existing_txt)
            if matches:
                identical.append(pid)
            else:
                conflicts.append({"project_id": pid, "reason": "target project config exists with different contents"})

    return {
        "to_copy": to_copy,
        "identical": identical,
        "conflicts": conflicts,
        "rewrites": rewrites,
        "src_proj_dir": src_proj_dir,
        "dst_proj_dir": dst_proj_dir,
    }


# ---------------------------------------------------------------------------
# Transfer Engine (Preview, Merge, Selective Copy, 4-Phase Atomic Move)
# ---------------------------------------------------------------------------


def _estimate_transfer_bytes(
    source_ag: Path,
    source_gemini: Path,
    cids: list[str],
    project_ids: list[str],
    media_files: list[Path],
) -> int:
    total = 0
    for cid in cids:
        arts = collect_conversation_artifacts(source_ag, cid)
        for key in ("db", "annotations", "chapter_titles"):
            p = arts[key]
            if p is not None and p.is_file():
                total += p.stat(follow_symlinks=False).st_size
        if arts["brain"] is not None:
            total += win.get_dir_size_bytes(arts["brain"], skip_reparse=True)
        for p in [*arts["voice_chats"], *arts["scratch"]]:
            if p.is_file():
                total += p.stat(follow_symlinks=False).st_size
            elif p.is_dir():
                total += win.get_dir_size_bytes(p, skip_reparse=True)
    for pid in project_ids:
        fp = source_gemini / "config" / "projects" / f"{pid}.json"
        if fp.is_file() and not win.is_reparse_point(fp):
            total += fp.stat(follow_symlinks=False).st_size
    for mf in media_files:
        if mf.is_file() and not win.is_reparse_point(mf):
            total += mf.stat(follow_symlinks=False).st_size
    sdb = source_ag / "conversation_summaries.db"
    if sdb.is_file() and not win.is_reparse_point(sdb):
        total += min(sdb.stat(follow_symlinks=False).st_size, 16 * 1024 * 1024)
    return total


def preview_transfer(
    source_dir: Path,
    target_dir: Path,
    conversation_ids: list[str] | None = None,
    *,
    mode: str = "copy",
    include_subagents: bool = True,
    sync_projects: bool = True,
    sync_media_cas: bool = False,
    rewrite_uris: bool | None = None,
    source_home: str | None = None,
    target_home: str | None = None,
    free_space_fn: FreeSpaceFn | None = None,
) -> dict[str, Any]:
    """
    Dry-run transfer preview for whole-profile merge (`conversation_ids=None`),
    selective Copy (`mode='copy'`), or 4-phase atomic Move (`mode='move'`).
    """
    clean_mode = (mode or "copy").strip().lower()
    if clean_mode not in ("copy", "move", "merge"):
        raise ValidationError(f"Unsupported transfer mode {mode!r}: expected 'copy', 'merge', or 'move'.")

    free_fn = free_space_fn or default_free_space_fn
    source_gemini, source_ag, _ = _resolve_home_layout(source_dir)
    target_gemini, target_ag, _ = _resolve_home_layout(target_dir)

    warnings: list[str] = []
    errors: list[str] = []
    if win.norm_path(source_ag) == win.norm_path(target_ag):
        errors.append("Source and target directories cannot be the same.")

    do_rewrite = _should_rewrite_uris(rewrite_uris, source_home, target_home)
    src_home_str = str(source_home or "")
    dst_home_str = str(target_home or "")

    src_sdb = source_ag / "conversation_summaries.db"
    dst_sdb = target_ag / "conversation_summaries.db"

    seed_ids: list[str] = []
    if conversation_ids is None:
        if src_sdb.is_file() and is_sqlite_file(src_sdb):
            conn = _connect_sqlite_ro(src_sdb, allow_immutable=True)
            try:
                if _table_exists(conn, "conversation_summaries"):
                    for (raw_cid,) in conn.execute("SELECT conversation_id FROM conversation_summaries ORDER BY conversation_id"):
                        if is_valid_conversation_id(str(raw_cid or "")):
                            seed_ids.append(str(raw_cid))
            finally:
                conn.close()
    else:
        seed_ids = [validate_conversation_id(cid) for cid in conversation_ids]

    bundle = expand_conversation_bundle(source_ag, seed_ids, include_subagents=include_subagents)
    all_ids = bundle["all_ids"]
    linked_sub_chats = bundle["linked_sub_chats"]
    if bundle["cycle_detected"]:
        warnings.append("Detected cycle in parent_conversation_id / conversation_parents graph; handled safely.")

    target_existing = _read_target_existing_ids(target_dir)
    to_copy = [cid for cid in all_ids if cid not in target_existing]
    skipped_existing = [cid for cid in all_ids if cid in target_existing]

    summary_only_ids = [
        cid for cid in to_copy if not (source_ag / "conversations" / f"{cid}.db").is_file()
    ]
    if summary_only_ids:
        if clean_mode == "move":
            errors.append(
                f"Cannot Move summary-only conversation(s) without local .db: {', '.join(summary_only_ids[:5])}"
            )
        else:
            warnings.append(
                f"{len(summary_only_ids)} conversation(s) are summary-only (no local .db)."
            )

    # Schema & FTS5 preflight
    schema_status: dict[str, Any] = {"conversation_summaries": None, "conversation_parents": None}
    fts_status: dict[str, Any] = {"source": None, "target": None}
    project_ids_needed: set[str] = set()
    uri_rewrites: list[dict[str, Any]] = []

    if src_sdb.is_file() and is_sqlite_file(src_sdb):
        sconn = _connect_sqlite_ro(src_sdb, allow_immutable=True)
        try:
            fts_status["source"] = inspect_fts5_state(sconn)
            if _table_exists(sconn, "conversation_summaries") and to_copy:
                scols = {c["name"] for c in _table_columns_info(sconn, "conversation_summaries")}
                placeholders = ", ".join("?" for _ in to_copy)
                sel_cols = ["conversation_id"]
                if "project_id" in scols:
                    sel_cols.append("project_id")
                if "workspace_uris" in scols:
                    sel_cols.append("workspace_uris")
                for row in sconn.execute(
                    f"SELECT {', '.join(_quote_ident(c) for c in sel_cols)} "
                    f"FROM conversation_summaries WHERE conversation_id IN ({placeholders})",
                    to_copy,
                ):
                    idx = 1
                    if "project_id" in scols:
                        raw_pid = str(row[idx] or "").strip()
                        idx += 1
                        if raw_pid:
                            if is_valid_project_id(raw_pid):
                                project_ids_needed.add(raw_pid)
                            else:
                                warnings.append(f"Ignored invalid project_id {raw_pid!r} on {row[0]}.")
                    if "workspace_uris" in scols and do_rewrite:
                        w_uri = str(row[idx] or "")
                        if w_uri:
                            _, n_rew = rewrite_uris_in_text(w_uri, src_home_str, dst_home_str)
                            if n_rew > 0:
                                uri_rewrites.append(
                                    {"kind": "workspace_uris", "conversation_id": str(row[0]), "replacements": n_rew}
                                )

            if dst_sdb.is_file() and is_sqlite_file(dst_sdb):
                dconn = _connect_sqlite_ro(dst_sdb, allow_immutable=True)
                try:
                    fts_status["target"] = inspect_fts5_state(dconn)
                    if fts_status["target"]["exists"] and not fts_status["target"]["can_direct_write"]:
                        warnings.append(
                            f"Target conversations_fts direct write skipped ({fts_status['target']['skip_reason']})."
                        )
                    cs_compat = check_table_schema_compatibility(sconn, dconn, "conversation_summaries")
                    schema_status["conversation_summaries"] = cs_compat
                    if not cs_compat["ok"]:
                        errors.append(
                            f"Schema mismatch on conversation_summaries: blocking NOT NULL column(s) {cs_compat['blocking_columns']}"
                        )
                    if _table_exists(sconn, "conversation_parents") and _table_exists(dconn, "conversation_parents"):
                        cp_compat = check_table_schema_compatibility(sconn, dconn, "conversation_parents")
                        schema_status["conversation_parents"] = cp_compat
                        if not cp_compat["ok"]:
                            errors.append(
                                f"Schema mismatch on conversation_parents: blocking NOT NULL column(s) {cp_compat['blocking_columns']}"
                            )
                finally:
                    dconn.close()
        finally:
            sconn.close()

    # Project collision check
    proj_info = {"to_copy": [], "identical": [], "conflicts": [], "rewrites": []}
    if sync_projects and project_ids_needed:
        proj_info = _inspect_project_configs(
            source_gemini,
            target_gemini,
            project_ids_needed,
            do_rewrite=do_rewrite,
            source_home=src_home_str,
            target_home=dst_home_str,
        )
        uri_rewrites.extend(proj_info["rewrites"])
        for c in proj_info["conflicts"]:
            warnings.append(f"Project config conflict for '{c['project_id']}': {c['reason']} (will skip).")

    # Referenced-only media_cas discovery
    media_files: list[Path] = []
    if sync_media_cas and to_copy:
        media_files = find_referenced_media_cas_files(source_ag, to_copy)

    estimated_bytes = _estimate_transfer_bytes(
        source_ag,
        source_gemini,
        to_copy,
        proj_info["to_copy"],
        media_files,
    )
    source_free_bytes = int(free_fn(source_dir))
    target_free_bytes = int(free_fn(target_dir))

    target_required = int(estimated_bytes * MIN_FREE_MARGIN_RATIO) + MIN_FREE_BUFFER_BYTES
    if clean_mode == "move":
        src_total_bytes = win.get_dir_size_bytes(source_gemini, skip_reparse=True)
        dst_total_bytes = win.get_dir_size_bytes(target_gemini, skip_reparse=True)
        source_required = int(src_total_bytes * MIN_FREE_MARGIN_RATIO) + MIN_FREE_BUFFER_BYTES
        target_required = int((dst_total_bytes + estimated_bytes) * MIN_FREE_MARGIN_RATIO) + MIN_FREE_BUFFER_BYTES
        if source_free_bytes < source_required:
            errors.append(
                f"Insufficient source free space for Move safety backup: need {core.human_size(source_required)}, "
                f"available {core.human_size(source_free_bytes)}."
            )
    if target_free_bytes < target_required:
        errors.append(
            f"Insufficient target free space: need {core.human_size(target_required)}, "
            f"available {core.human_size(target_free_bytes)}."
        )

    return {
        "mode": clean_mode,
        "to_copy": to_copy,
        "linked_sub_chats": linked_sub_chats,
        "skipped_existing": skipped_existing,
        "summary_only_ids": summary_only_ids,
        "project_configs": proj_info["to_copy"],
        "project_conflicts": proj_info["conflicts"],
        "media_cas_files": [p.name for p in media_files],
        "uri_rewrites": uri_rewrites,
        "rewrite_uris_active": do_rewrite,
        "estimated_bytes": estimated_bytes,
        "source_free_bytes": source_free_bytes,
        "target_free_bytes": target_free_bytes,
        "fts_status": fts_status,
        "schema_status": schema_status,
        "warnings": warnings,
        "errors": errors,
    }


def _copy_dir_into_staging(
    src_dir: Path,
    dst_dir: Path,
    staging_root: Path,
    *,
    cancel_check: CancelCheck | None = None,
) -> None:
    if not src_dir.is_dir() or win.is_reparse_point(src_dir):
        return
    ensure_confined_path(dst_dir, staging_root, allow_root=False, reject_reparse=True)
    dst_dir.mkdir(parents=True, exist_ok=True)
    for root, dirs, files in os.walk(src_dir, topdown=True, followlinks=False):
        _check_cancel(cancel_check)
        rp = Path(root)
        rel = rp.relative_to(src_dir)
        dirs[:] = [d for d in sorted(dirs) if not win.is_reparse_point(rp / d) and not is_excluded_dir_name(d)]
        out_dir = ensure_confined_path(dst_dir / rel, staging_root, allow_root=False, reject_reparse=True)
        out_dir.mkdir(parents=True, exist_ok=True)
        for fn in sorted(files):
            _check_cancel(cancel_check)
            sf = rp / fn
            if win.is_reparse_point(sf) or is_excluded_file_name(fn):
                continue
            df = ensure_confined_path(out_dir / fn, staging_root, allow_root=False, reject_reparse=True)
            _copy_file_streaming(sf, df, cancel_check=cancel_check)


def _clone_schema_from_source(src_conn: sqlite3.Connection, dst_conn: sqlite3.Connection) -> None:
    """Create missing target tables/indexes/triggers from source sqlite_master DDL."""
    for obj_type, name, sql in src_conn.execute(
        "SELECT type, name, sql FROM sqlite_master "
        "WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' "
        "AND type IN ('table', 'index', 'trigger') "
        "AND name IN ('conversation_summaries', 'conversation_parents', 'conversations_fts') "
        "ORDER BY CASE type WHEN 'table' THEN 0 WHEN 'index' THEN 1 ELSE 2 END"
    ):
        if obj_type == "table" and not _table_exists(dst_conn, name):
            dst_conn.execute(sql)
    # Copy indexes/triggers associated with those tables
    for _obj_type, _name, tbl_name, sql in src_conn.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master "
        "WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' "
        "AND type IN ('index', 'trigger') "
        "AND tbl_name IN ('conversation_summaries', 'conversation_parents', 'conversations_fts')"
    ):
        try:
            dst_conn.execute(sql)
        except sqlite3.OperationalError:
            pass


def _build_staged_summaries_db(
    src_sdb: Path,
    dst_sdb: Path,
    staged_sdb: Path,
    to_copy: list[str],
    *,
    do_rewrite: bool,
    source_home: str,
    target_home: str,
    cancel_check: CancelCheck | None = None,
) -> dict[str, Any]:
    """
    Build the merged conversation_summaries.db inside staging so cancellation or
    schema/FTS/quick_check failure never mutates the live target DB.
    """
    _check_cancel(cancel_check)
    src_conn = _connect_sqlite_ro(src_sdb, allow_immutable=True)
    dst_conn: sqlite3.Connection | None = None
    stats = {"summaries_inserted": 0, "parents_inserted": 0, "fts_inserted": 0, "fts_skipped_reason": ""}
    try:
        if dst_sdb.is_file() and is_sqlite_file(dst_sdb):
            bk = sqlite_online_backup(dst_sdb, staged_sdb, cancel_check=cancel_check, run_quick_check=True)
            if not bk["ok"]:
                raise BackupError(f"Could not snapshot target conversation_summaries.db: {bk['reason']}")
            dst_conn = sqlite3.connect(str(staged_sdb), timeout=15.0)
        else:
            staged_sdb.parent.mkdir(parents=True, exist_ok=True)
            staged_sdb.unlink(missing_ok=True)
            dst_conn = sqlite3.connect(str(staged_sdb), timeout=15.0)
            _clone_schema_from_source(src_conn, dst_conn)

        cs_compat = check_table_schema_compatibility(src_conn, dst_conn, "conversation_summaries")
        if not cs_compat["ok"]:
            raise BackupError(
                f"Schema mismatch on conversation_summaries: blocking column(s) {cs_compat['blocking_columns']}"
            )
        common_cols = cs_compat["common_cols"]
        if "conversation_id" not in common_cols:
            raise BackupError("conversation_id column missing in conversation_summaries.")

        existing_cids = {str(r[0]) for r in dst_conn.execute("SELECT conversation_id FROM conversation_summaries")}
        placeholders_in = ", ".join("?" for _ in to_copy)
        col_sql = ", ".join(_quote_ident(c) for c in common_cols)
        val_placeholders = ", ".join("?" for _ in common_cols)
        cid_idx = common_cols.index("conversation_id")
        uri_idx = common_cols.index("workspace_uris") if "workspace_uris" in common_cols else -1

        rows_to_insert: list[tuple[Any, ...]] = []
        inserted_cids: set[str] = set()
        for row in src_conn.execute(
            f"SELECT {col_sql} FROM conversation_summaries WHERE conversation_id IN ({placeholders_in})",
            to_copy,
        ):
            _check_cancel(cancel_check)
            cid = str(row[cid_idx])
            if cid in existing_cids:
                continue
            row_list = list(row)
            if do_rewrite and uri_idx >= 0 and isinstance(row_list[uri_idx], str) and row_list[uri_idx]:
                row_list[uri_idx], _ = rewrite_uris_in_text(row_list[uri_idx], source_home, target_home)
            rows_to_insert.append(tuple(row_list))
            inserted_cids.add(cid)

        dst_conn.execute("BEGIN")
        try:
            if rows_to_insert:
                dst_conn.executemany(
                    f"INSERT OR IGNORE INTO conversation_summaries ({col_sql}) VALUES ({val_placeholders})",
                    rows_to_insert,
                )
                stats["summaries_inserted"] = len(rows_to_insert)

            # conversation_parents
            if inserted_cids and _table_exists(src_conn, "conversation_parents") and _table_exists(dst_conn, "conversation_parents"):
                cp_compat = check_table_schema_compatibility(src_conn, dst_conn, "conversation_parents")
                if not cp_compat["ok"]:
                    raise BackupError(
                        f"Schema mismatch on conversation_parents: blocking column(s) {cp_compat['blocking_columns']}"
                    )
                cp_cols = cp_compat["common_cols"]
                if "conversation_id" in cp_cols:
                    existing_p = {str(r[0]) for r in dst_conn.execute("SELECT conversation_id FROM conversation_parents")}
                    pc_sql = ", ".join(_quote_ident(c) for c in cp_cols)
                    pp_sql = ", ".join("?" for _ in cp_cols)
                    p_idx = cp_cols.index("conversation_id")
                    ins_ph = ", ".join("?" for _ in inserted_cids)
                    p_rows = [
                        r
                        for r in src_conn.execute(
                            f"SELECT {pc_sql} FROM conversation_parents WHERE conversation_id IN ({ins_ph})",
                            sorted(inserted_cids),
                        )
                        if str(r[p_idx]) not in existing_p
                    ]
                    if p_rows:
                        dst_conn.executemany(
                            f"INSERT OR IGNORE INTO conversation_parents ({pc_sql}) VALUES ({pp_sql})",
                            p_rows,
                        )
                        stats["parents_inserted"] = len(p_rows)

            # conversations_fts preflight before writing
            fts_dst = inspect_fts5_state(dst_conn)
            if inserted_cids and fts_dst["exists"]:
                if not fts_dst["can_direct_write"]:
                    stats["fts_skipped_reason"] = str(fts_dst["skip_reason"])
                elif _table_exists(src_conn, "conversations_fts"):
                    src_f_cols = {c["name"] for c in _table_columns_info(src_conn, "conversations_fts")}
                    dst_f_cols = [c["name"] for c in _table_columns_info(dst_conn, "conversations_fts")]
                    cf_cols = [c for c in dst_f_cols if c in src_f_cols]
                    if cf_cols and "conversation_id" in cf_cols:
                        fc_sql = ", ".join(_quote_ident(c) for c in cf_cols)
                        fp_sql = ", ".join("?" for _ in cf_cols)
                        existing_fts = {
                            str(r[0]) for r in dst_conn.execute("SELECT DISTINCT conversation_id FROM conversations_fts")
                        }
                        ins_ph = ", ".join("?" for _ in inserted_cids)
                        f_idx = cf_cols.index("conversation_id")
                        fts_rows = [
                            r
                            for r in src_conn.execute(
                                f"SELECT {fc_sql} FROM conversations_fts WHERE conversation_id IN ({ins_ph})",
                                sorted(inserted_cids),
                            )
                            if str(r[f_idx]) not in existing_fts
                        ]
                        if fts_rows:
                            dst_conn.executemany(
                                f"INSERT INTO conversations_fts ({fc_sql}) VALUES ({fp_sql})",
                                fts_rows,
                            )
                            stats["fts_inserted"] = len(fts_rows)
                else:
                    stats["fts_skipped_reason"] = "source-fts-missing"

            _check_cancel(cancel_check)
            dst_conn.commit()
        except Exception:
            try:
                dst_conn.rollback()
            except sqlite3.Error:
                pass
            raise

        # Post-merge integrity verification inside staging
        qc = [str(r[0]) for r in dst_conn.execute("PRAGMA quick_check").fetchall()]
        if qc != ["ok"]:
            raise BackupError(f"Merged conversation_summaries.db failed quick_check: {qc[:5]}")
        if fts_dst["exists"] and not fts_dst["custom_tokenizer_incompatible"]:
            try:
                dst_conn.execute('INSERT INTO "conversations_fts"("conversations_fts") VALUES(\'integrity-check\')')
            except sqlite3.Error as exc:
                if fts_dst["can_direct_write"] or fts_dst["has_triggers"]:
                    raise BackupError(f"Merged conversations_fts integrity-check failed: {exc}") from exc
                stats["fts_skipped_reason"] = (
                    f"{stats['fts_skipped_reason']}; integrity-check warning: {exc}"
                    if stats["fts_skipped_reason"]
                    else f"integrity-check warning: {exc}"
                )
        return stats
    finally:
        if dst_conn is not None:
            dst_conn.close()
        src_conn.close()


def _move_artifact_to_quarantine(
    src_path: Path,
    source_ag: Path,
    quarantine_dir: Path,
    rel_key: str,
    moved_log: list[tuple[Path, Path]],
) -> None:
    if not src_path.exists() or win.is_reparse_point(src_path):
        return
    ensure_confined_path(src_path, source_ag, allow_root=False, reject_reparse=True)
    q_dst = ensure_confined_path(quarantine_dir.joinpath(*rel_key.split("/")), quarantine_dir, allow_root=False)
    q_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(src_path), str(q_dst))
    moved_log.append((src_path, q_dst))


def _restore_from_quarantine(moved_log: list[tuple[Path, Path]]) -> None:
    for orig_path, q_path in reversed(moved_log):
        try:
            if q_path.exists() and not orig_path.exists():
                orig_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(q_path), str(orig_path))
        except OSError:
            pass


def _phase3_commit_source_move(
    source_ag: Path,
    committed_ids: list[str],
    tx_id: str,
) -> tuple[Path, list[str]]:
    """
    Phase 3 of atomic Move (CANCEL LOCKED OUT):
      - Moves transferred source artifacts into `<source_ag>/.move-quarantine/<tx_id>/`
        (NEVER touches `media_cas/` blobs or skipped/failed IDs!)
      - Saves DB + protobuf rollback copies in quarantine
      - Deletes transferred rows from source DB in ONE transaction + quick_check + FTS check
      - Deletes transferred UUID entries from source protobuf via .pb.tmp -> os.replace
      - On ANY error, restores every quarantined artifact and rollback copy so source stays intact.
    """
    quarantine_root = ensure_confined_path(source_ag / ".move-quarantine", source_ag, allow_root=False)
    quarantine_dir = ensure_confined_path(quarantine_root / tx_id, source_ag, allow_root=False)
    quarantine_dir.mkdir(parents=True, exist_ok=False)

    moved_log: list[tuple[Path, Path]] = []
    phase3_warnings: list[str] = []
    sdb = source_ag / "conversation_summaries.db"
    pb_path = source_ag / "agyhub_summaries_proto.pb"
    db_rollback_dir = quarantine_dir / "_rollback_db"
    pb_rollback = quarantine_dir / "_rollback_proto.pb"

    # Save rollback snapshots of DB (+ sidecars) and protobuf BEFORE mutating source
    if sdb.is_file() and not win.is_reparse_point(sdb):
        db_rollback_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(sdb, db_rollback_dir / sdb.name)
        for sc in _sqlite_sidecar_paths(sdb):
            if sc.is_file() and not win.is_reparse_point(sc):
                shutil.copy2(sc, db_rollback_dir / sc.name)
    if pb_path.is_file() and not win.is_reparse_point(pb_path):
        shutil.copy2(pb_path, pb_rollback)

    try:
        # 1. Quarantine per-UUID artifacts (NEVER media_cas!)
        for cid in committed_ids:
            arts = collect_conversation_artifacts(source_ag, cid)
            if arts["db"] is not None:
                db_p = arts["db"]
                _move_artifact_to_quarantine(db_p, source_ag, quarantine_dir, f"conversations/{db_p.name}", moved_log)
                for sc in _sqlite_sidecar_paths(db_p):
                    if sc.is_file() and not win.is_reparse_point(sc):
                        _move_artifact_to_quarantine(
                            sc, source_ag, quarantine_dir, f"conversations/{sc.name}", moved_log
                        )
            if arts["brain"] is not None:
                _move_artifact_to_quarantine(arts["brain"], source_ag, quarantine_dir, f"brain/{cid}", moved_log)
            if arts["annotations"] is not None:
                _move_artifact_to_quarantine(
                    arts["annotations"], source_ag, quarantine_dir, f"annotations/{cid}.pbtxt", moved_log
                )
            if arts["chapter_titles"] is not None:
                _move_artifact_to_quarantine(
                    arts["chapter_titles"], source_ag, quarantine_dir, f"chapter_titles/{cid}.pb", moved_log
                )
            for vc in arts["voice_chats"]:
                _move_artifact_to_quarantine(vc, source_ag, quarantine_dir, f"voice_chats/{vc.name}", moved_log)
            for sr in arts["scratch"]:
                _move_artifact_to_quarantine(sr, source_ag, quarantine_dir, f"scratch/{sr.name}", moved_log)

        # 2. Delete rows from source conversation_summaries.db in ONE transaction
        if sdb.is_file() and is_sqlite_file(sdb):
            conn = sqlite3.connect(str(sdb), timeout=15.0)
            try:
                fts_state = inspect_fts5_state(conn)
                ph = ", ".join("?" for _ in committed_ids)
                conn.execute("BEGIN")
                try:
                    if _table_exists(conn, "conversation_summaries"):
                        conn.execute(
                            f"DELETE FROM conversation_summaries WHERE conversation_id IN ({ph})",
                            committed_ids,
                        )
                    if _table_exists(conn, "conversation_parents"):
                        conn.execute(
                            f"DELETE FROM conversation_parents WHERE conversation_id IN ({ph})",
                            committed_ids,
                        )
                    if fts_state["exists"] and fts_state["can_direct_write"]:
                        conn.execute(
                            f'DELETE FROM "conversations_fts" WHERE conversation_id IN ({ph})',
                            committed_ids,
                        )
                    conn.commit()
                except Exception:
                    try:
                        conn.rollback()
                    except sqlite3.Error:
                        pass
                    raise

                qc = [str(r[0]) for r in conn.execute("PRAGMA quick_check").fetchall()]
                if qc != ["ok"]:
                    raise BackupError(f"Source DB quick_check failed after Move delete: {qc[:5]}")
                if fts_state["exists"] and not fts_state["custom_tokenizer_incompatible"]:
                    try:
                        conn.execute('INSERT INTO "conversations_fts"("conversations_fts") VALUES(\'integrity-check\')')
                    except sqlite3.Error as exc:
                        if fts_state["can_direct_write"] or fts_state["has_triggers"]:
                            raise BackupError(f"Source FTS5 integrity-check failed after Move delete: {exc}") from exc
                        phase3_warnings.append(f"Source FTS5 integrity-check warning: {exc}")
            finally:
                conn.close()

        # 3. Delete transferred UUID entries from source agyhub_summaries_proto.pb (.pb.tmp -> os.replace)
        if pb_path.is_file() and pb_path.stat(follow_symlinks=False).st_size > 0:
            delete_proto_entries(pb_path, source_ag, set(committed_ids), cancel_check=None)

        return quarantine_dir, phase3_warnings
    except Exception:
        # Roll back source artifacts + DB + proto so source stays intact!
        if db_rollback_dir.is_dir():
            rb_db = db_rollback_dir / sdb.name
            if rb_db.is_file():
                for sc in _sqlite_sidecar_paths(sdb):
                    sc.unlink(missing_ok=True)
                shutil.copy2(rb_db, sdb)
                for sc_rb in db_rollback_dir.iterdir():
                    if sc_rb.name != sdb.name:
                        shutil.copy2(sc_rb, sdb.parent / sc_rb.name)
        if pb_rollback.is_file():
            shutil.copy2(pb_rollback, pb_path)
        _restore_from_quarantine(moved_log)
        try:
            _safe_remove_confined(quarantine_dir, source_ag)
        except Exception:
            pass
        raise


def execute_transfer(
    source_dir: Path,
    target_dir: Path,
    conversation_ids: list[str] | None = None,
    *,
    mode: str = "copy",
    include_subagents: bool = True,
    sync_projects: bool = True,
    sync_media_cas: bool = False,
    rewrite_uris: bool | None = None,
    source_home: str | None = None,
    target_home: str | None = None,
    confirm_move: bool = False,
    confirm_move_twice: bool = False,
    skip_process_check: bool = False,
    source_target_kind: str = "profile",
    target_target_kind: str = "profile",
    source_profile_id: str | None = None,
    target_profile_id: str | None = None,
    safety_backup_root: Path | None = None,
    app_fallback_dir: Path | None = None,
    free_space_fn: FreeSpaceFn | None = None,
    cancel_check: CancelCheck | None = None,
    on_phase: PhaseCallback | None = None,
    on_progress: ProgressCallback | None = None,
    all_procs: list[dict[str, Any]] | None = None,
    profile_manager: core.ProfileManager | None = None,
) -> dict[str, Any]:
    """
    Execute whole-profile merge (`conversation_ids=None`), selective `copy`, or
    4-phase atomic `move`.
      - Cancel-safe staging under `<target_ag>/.staging-<tx_id>/`.
      - SQLite Online Backup (`pages=256`, progress=`cancel_check`).
      - Phase 3 of `move` locks out cancel (`on_phase("commit_source", cancel_locked=True)`)
        and uses `.move-quarantine/<tx_id>/` with rollback on failure.
      - NEVER deletes `skipped_existing`, failed IDs, or `media_cas/` blobs on `move`.
    """
    clean_mode = (mode or "copy").strip().lower()
    if clean_mode not in ("copy", "merge", "move"):
        raise ValidationError(f"Unsupported transfer mode {mode!r}: expected 'copy', 'merge', or 'move'.")

    if clean_mode == "move" and (not confirm_move or not confirm_move_twice):
        raise ValidationError("Move requires both confirm_move=True and confirm_move_twice=True.")

    source_home_abs = source_dir.resolve(strict=False)
    target_home_abs = target_dir.resolve(strict=False)
    source_gemini, source_ag, _ = _resolve_home_layout(source_home_abs)
    target_gemini, target_ag, _ = _resolve_home_layout(target_home_abs)

    # Per-target closed-process gate (NO force bypass!)
    assert_target_closed(
        target_target_kind,
        profile_dir=target_home_abs if target_target_kind == "profile" else None,
        profile_id=target_profile_id,
        profile_manager=profile_manager,
        all_procs=all_procs,
        skip_process_check=skip_process_check,
    )
    if clean_mode == "move":
        assert_target_closed(
            source_target_kind,
            profile_dir=source_home_abs if source_target_kind == "profile" else None,
            profile_id=source_profile_id,
            profile_manager=profile_manager,
            all_procs=all_procs,
            skip_process_check=skip_process_check,
        )

    preview = preview_transfer(
        source_home_abs,
        target_home_abs,
        conversation_ids=conversation_ids,
        mode=clean_mode,
        include_subagents=include_subagents,
        sync_projects=sync_projects,
        sync_media_cas=sync_media_cas,
        rewrite_uris=rewrite_uris,
        source_home=source_home,
        target_home=target_home,
        free_space_fn=free_space_fn,
    )
    if preview["errors"]:
        raise BackupError("Transfer preflight failed: " + "; ".join(preview["errors"]))

    to_copy: list[str] = list(preview["to_copy"])
    skipped_existing: list[str] = list(preview["skipped_existing"])
    if not to_copy:
        return {
            "ok": True,
            "mode": clean_mode,
            "tx_id": "",
            "transferred_ids": [],
            "linked_sub_chats": list(preview["linked_sub_chats"]),
            "skipped_existing": skipped_existing,
            "project_configs_copied": [],
            "project_conflicts": list(preview["project_conflicts"]),
            "media_cas_copied": [],
            "uri_rewrites": [],
            "safety_backups": {},
            "warnings": list(preview["warnings"]),
            "db_stats": {},
            "proto_stats": {},
        }

    tx_id = secrets.token_hex(6)
    do_rewrite = bool(preview["rewrite_uris_active"])
    src_home_str = str(source_home or "")
    dst_home_str = str(target_home or "")
    safety_backups: dict[str, str] = {}
    warnings: list[str] = list(preview["warnings"])

    def _emit_phase(name: str, *, cancel_locked: bool) -> None:
        if on_phase is not None:
            on_phase(name, cancel_locked=cancel_locked)

    # ---------------- Move Phase 1: Dual Rollback Safety Backups ----------------
    if clean_mode == "move":
        _emit_phase("safety_backups", cancel_locked=False)
        _check_cancel(cancel_check)
        chosen_safety_root = _choose_writable_safety_root(
            [
                safety_backup_root,
                (app_fallback_dir / "safety-backups") if app_fallback_dir else None,
                (profile_manager.storage_root / "safety-backups") if profile_manager else None,
                (target_home_abs.parent.parent / "safety-backups")
                if target_home_abs.parent.name.lower() == "profiles"
                else None,
                target_home_abs.parent / "safety-backups",
                Path(__file__).resolve().parent / "data" / "safety-backups",
            ]
        )
        src_bkp = create_backup(
            chosen_safety_root,
            scope="main",
            source_home=source_home_abs,
            include_secrets_config=True,
            include_ide=True,
            include_agents_skills=True,
            folder_prefix=f"{PRE_RESTORE_SAFETY_PREFIX}src-",
            rotate=False,
            free_space_fn=free_space_fn,
            cancel_check=cancel_check,
            skip_process_check=True,
        )
        dst_bkp = create_backup(
            chosen_safety_root,
            scope="main",
            source_home=target_home_abs,
            include_secrets_config=True,
            include_ide=True,
            include_agents_skills=True,
            folder_prefix=f"{PRE_RESTORE_SAFETY_PREFIX}dst-",
            rotate=False,
            free_space_fn=free_space_fn,
            cancel_check=cancel_check,
            skip_process_check=True,
        )
        safety_backups = {
            "source_backup_dir": src_bkp["backup_dir"],
            "target_backup_dir": dst_bkp["backup_dir"],
        }

    # ---------------- Phase 2: Cancel-Safe Stage & Target Commit ----------------
    _emit_phase("stage_and_commit_target", cancel_locked=False)
    target_ag.mkdir(parents=True, exist_ok=True)
    staging_dir = ensure_confined_path(target_ag / f".staging-{tx_id}", target_ag, allow_root=False)
    staging_dir.mkdir(parents=True, exist_ok=False)

    db_stats: dict[str, Any] = {}
    proto_stats: dict[str, Any] = {}
    project_configs_copied: list[str] = []
    media_cas_copied: list[str] = []
    committed_ids: list[str] = []
    placed_target_paths: list[Path] = []

    try:
        # 2a. Stage per-UUID artifacts
        staged_arts_by_cid: dict[str, dict[str, Any]] = {}
        for idx, cid in enumerate(to_copy):
            _check_cancel(cancel_check)
            if on_progress is not None:
                on_progress(f"Staging {cid} ({idx + 1}/{len(to_copy)})", idx / max(1, len(to_copy)) * 0.7)
            arts = collect_conversation_artifacts(source_ag, cid)
            staged_entry: dict[str, Any] = {"db": None, "brain": None, "annotations": None, "chapter_titles": None, "voice_chats": [], "scratch": []}
            if arts["db"] is not None:
                st_db = ensure_confined_path(staging_dir / "conversations" / f"{cid}.db", staging_dir, allow_root=False)
                bk = sqlite_online_backup(arts["db"], st_db, cancel_check=cancel_check, run_quick_check=True)
                if not bk["ok"]:
                    raise BackupError(f"Failed SQLite online backup for {cid}.db: {bk['reason']}")
                staged_entry["db"] = st_db
            if arts["brain"] is not None:
                st_brain = ensure_confined_path(staging_dir / "brain" / cid, staging_dir, allow_root=False)
                _copy_dir_into_staging(arts["brain"], st_brain, staging_dir, cancel_check=cancel_check)
                staged_entry["brain"] = st_brain
            if arts["annotations"] is not None:
                st_ann = ensure_confined_path(staging_dir / "annotations" / f"{cid}.pbtxt", staging_dir, allow_root=False)
                _copy_file_streaming(arts["annotations"], st_ann, cancel_check=cancel_check)
                staged_entry["annotations"] = st_ann
            if arts["chapter_titles"] is not None:
                st_ch = ensure_confined_path(staging_dir / "chapter_titles" / f"{cid}.pb", staging_dir, allow_root=False)
                _copy_file_streaming(arts["chapter_titles"], st_ch, cancel_check=cancel_check)
                staged_entry["chapter_titles"] = st_ch
            for vc in arts["voice_chats"]:
                st_vc = ensure_confined_path(staging_dir / "voice_chats" / vc.name, staging_dir, allow_root=False)
                if vc.is_dir():
                    _copy_dir_into_staging(vc, st_vc, staging_dir, cancel_check=cancel_check)
                else:
                    _copy_file_streaming(vc, st_vc, cancel_check=cancel_check)
                staged_entry["voice_chats"].append(st_vc)
            for sr in arts["scratch"]:
                st_sr = ensure_confined_path(staging_dir / "scratch" / sr.name, staging_dir, allow_root=False)
                if sr.is_dir():
                    _copy_dir_into_staging(sr, st_sr, staging_dir, cancel_check=cancel_check)
                else:
                    _copy_file_streaming(sr, st_sr, cancel_check=cancel_check)
                staged_entry["scratch"].append(st_sr)
            staged_arts_by_cid[cid] = staged_entry

        # 2b. Stage referenced-only media_cas blobs
        if sync_media_cas and preview["media_cas_files"]:
            src_media = source_ag / "media_cas"
            for name in preview["media_cas_files"]:
                _check_cancel(cancel_check)
                dst_blob = target_ag / "media_cas" / name
                if dst_blob.exists():
                    continue
                src_blob = safe_join(src_media, name)
                if src_blob.is_file() and not win.is_reparse_point(src_blob):
                    st_blob = ensure_confined_path(staging_dir / "media_cas" / name, staging_dir, allow_root=False)
                    _copy_file_streaming(src_blob, st_blob, cancel_check=cancel_check)
                    media_cas_copied.append(name)

        # 2c. Stage non-conflicting project configs (with cross-machine-only URI rewrite)
        staged_projects: dict[str, Path] = {}
        for pid in preview["project_configs"]:
            _check_cancel(cancel_check)
            validate_project_id(pid)
            src_proj = safe_join(source_gemini, "config", "projects", f"{pid}.json")
            if not src_proj.is_file() or win.is_reparse_point(src_proj):
                continue
            txt = src_proj.read_text(encoding="utf-8", errors="replace")
            if do_rewrite:
                txt, _ = rewrite_uris_in_text(txt, src_home_str, dst_home_str)
            st_proj = ensure_confined_path(staging_dir / "projects" / f"{pid}.json", staging_dir, allow_root=False)
            st_proj.parent.mkdir(parents=True, exist_ok=True)
            st_proj.write_text(txt, encoding="utf-8", newline="\n")
            staged_projects[pid] = st_proj

        # 2d. Build merged conversation_summaries.db inside staging
        src_sdb = source_ag / "conversation_summaries.db"
        dst_sdb = target_ag / "conversation_summaries.db"
        staged_sdb = ensure_confined_path(staging_dir / "conversation_summaries.db", staging_dir, allow_root=False)
        if src_sdb.is_file() and is_sqlite_file(src_sdb):
            db_stats = _build_staged_summaries_db(
                src_sdb,
                dst_sdb,
                staged_sdb,
                to_copy,
                do_rewrite=do_rewrite,
                source_home=src_home_str,
                target_home=dst_home_str,
                cancel_check=cancel_check,
            )
            if db_stats.get("fts_skipped_reason"):
                warnings.append(f"FTS5 write skipped: {db_stats['fts_skipped_reason']}")

        # 2e. Build merged agyhub_summaries_proto.pb inside staging
        src_pb = source_ag / "agyhub_summaries_proto.pb"
        dst_pb = target_ag / "agyhub_summaries_proto.pb"
        staged_pb = ensure_confined_path(staging_dir / "agyhub_summaries_proto.pb", staging_dir, allow_root=False)
        if src_pb.is_file() and src_pb.stat(follow_symlinks=False).st_size > 0:
            ok_s, src_entries = parse_proto_entries(src_pb.read_bytes())
            if not ok_s:
                raise BackupError("Source agyhub_summaries_proto.pb is malformed.")
            if dst_pb.is_file() and dst_pb.stat(follow_symlinks=False).st_size > 0:
                _copy_file_streaming(dst_pb, staged_pb, cancel_check=cancel_check)
            proto_stats = upsert_proto_entries(
                staged_pb,
                staging_dir,
                src_entries,
                mode="insert_missing",
                filter_uuids=set(to_copy),
                cancel_check=cancel_check,
            )

        # Final cancel check BEFORE placing staged files into target
        _check_cancel(cancel_check)

        # 2f. Commit staged non-colliding artifacts into target
        for cid, entry in staged_arts_by_cid.items():
            if entry["db"] is not None:
                dst_f = safe_join(target_ag, "conversations", f"{cid}.db")
                if not dst_f.exists():
                    dst_f.parent.mkdir(parents=True, exist_ok=True)
                    _remove_stale_sqlite_sidecars(dst_f, target_ag)
                    os.replace(entry["db"], dst_f)
                    placed_target_paths.append(dst_f)
            if entry["brain"] is not None:
                dst_b = safe_join(target_ag, "brain", cid)
                if not dst_b.exists():
                    dst_b.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(entry["brain"], dst_b)
                    placed_target_paths.append(dst_b)
            if entry["annotations"] is not None:
                dst_a = safe_join(target_ag, "annotations", f"{cid}.pbtxt")
                if not dst_a.exists():
                    dst_a.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(entry["annotations"], dst_a)
                    placed_target_paths.append(dst_a)
            if entry["chapter_titles"] is not None:
                dst_c = safe_join(target_ag, "chapter_titles", f"{cid}.pb")
                if not dst_c.exists():
                    dst_c.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(entry["chapter_titles"], dst_c)
                    placed_target_paths.append(dst_c)
            for st_vc in entry["voice_chats"]:
                dst_v = safe_join(target_ag, "voice_chats", st_vc.name)
                if not dst_v.exists():
                    dst_v.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(st_vc, dst_v)
                    placed_target_paths.append(dst_v)
            for st_sr in entry["scratch"]:
                dst_s = safe_join(target_ag, "scratch", st_sr.name)
                if not dst_s.exists():
                    dst_s.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(st_sr, dst_s)
                    placed_target_paths.append(dst_s)
            committed_ids.append(cid)

        for name in media_cas_copied:
            st_blob = staging_dir / "media_cas" / name
            dst_blob = safe_join(target_ag, "media_cas", name)
            if st_blob.is_file() and not dst_blob.exists():
                dst_blob.parent.mkdir(parents=True, exist_ok=True)
                os.replace(st_blob, dst_blob)
                placed_target_paths.append(dst_blob)

        for pid, st_proj in staged_projects.items():
            dst_proj = safe_join(target_gemini, "config", "projects", f"{pid}.json")
            if not dst_proj.exists():
                dst_proj.parent.mkdir(parents=True, exist_ok=True)
                os.replace(st_proj, dst_proj)
                project_configs_copied.append(pid)
                placed_target_paths.append(dst_proj)

        # Atomically replace target DB & proto from validated staging copies
        if staged_sdb.is_file():
            ensure_confined_path(dst_sdb, target_ag, allow_root=False, reject_reparse=True)
            _remove_stale_sqlite_sidecars(dst_sdb, target_ag)
            os.replace(staged_sdb, dst_sdb)
        if staged_pb.is_file():
            ensure_confined_path(dst_pb, target_ag, allow_root=False, reject_reparse=True)
            os.replace(staged_pb, dst_pb)

        # Post-commit target verification
        if dst_sdb.is_file():
            ok_qc, qc_rows = sqlite_quick_check(dst_sdb, allow_immutable=True)
            if not ok_qc:
                raise BackupError(f"Target conversation_summaries.db quick_check failed: {qc_rows[:5]}")
        if dst_pb.is_file():
            ok_pb, _ = parse_proto_entries(dst_pb.read_bytes())
            if not ok_pb:
                raise BackupError("Target agyhub_summaries_proto.pb parse failed after commit.")
        for cid in committed_ids:
            t_db = target_ag / "conversations" / f"{cid}.db"
            if t_db.is_file():
                ok_qc, qc_rows = sqlite_quick_check(t_db, allow_immutable=True)
                if not ok_qc:
                    raise BackupError(f"Target conversation DB {cid}.db failed quick_check: {qc_rows[:5]}")
    except Exception:
        # Remove any newly placed target files created before commit failure
        for p in reversed(placed_target_paths):
            try:
                if p.is_dir() and not win.is_reparse_point(p):
                    win.safe_remove_dir(p)
                elif p.is_file() and not win.is_reparse_point(p):
                    p.unlink(missing_ok=True)
            except OSError:
                pass
        raise
    finally:
        # Always clean staging directory via safe_remove_dir()
        if staging_dir.exists() or win.is_reparse_point(staging_dir):
            try:
                _safe_remove_confined(staging_dir, target_ag)
            except Exception:
                pass

    # ---------------- Move Phases 3 & 4 ----------------
    if clean_mode == "move" and committed_ids:
        # Last cancel check before locking out cancel for Phase 3
        _check_cancel(cancel_check)

        # Phase 3: CANCEL LOCKED OUT
        _emit_phase("commit_source", cancel_locked=True)
        quarantine_dir, p3_warns = _phase3_commit_source_move(source_ag, committed_ids, tx_id)
        warnings.extend(p3_warns)

        # Phase 4: Clean up .move-quarantine/<tx_id>/ ONLY after Phase 3 succeeded
        _emit_phase("cleanup_quarantine", cancel_locked=False)
        _safe_remove_confined(quarantine_dir, source_ag)
        q_root = source_ag / ".move-quarantine"
        try:
            if q_root.is_dir() and not any(q_root.iterdir()):
                q_root.rmdir()
        except OSError:
            pass

    if on_progress is not None:
        on_progress("Transfer complete.", 1.0)

    return {
        "ok": True,
        "mode": clean_mode,
        "tx_id": tx_id,
        "transferred_ids": committed_ids,
        "linked_sub_chats": list(preview["linked_sub_chats"]),
        "skipped_existing": skipped_existing,
        "project_configs_copied": project_configs_copied,
        "project_conflicts": list(preview["project_conflicts"]),
        "media_cas_copied": media_cas_copied,
        "uri_rewrites": list(preview["uri_rewrites"]),
        "safety_backups": safety_backups,
        "warnings": warnings,
        "db_stats": db_stats,
        "proto_stats": proto_stats,
    }
