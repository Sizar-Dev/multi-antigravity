#!/usr/bin/env python3
"""
Hardened local HTTP/JSON/SSE control-center server for Multi-Antigravity.
Zero external dependencies (Python 3.10+ standard library only).

Required Notice: Copyright (c) 2026 Sizar-Dev (https://github.com/Sizar-Dev)
Licensed under the PolyForm Noncommercial License 1.0.0.

Security guarantees:
  - Never elevates itself, Edge/Chrome --app=, or Antigravity.exe.
  - pythonw.exe safety installed BEFORE initializing HTTPServer; all logging
    goes through Python `logging` (never raw sys.stderr).
  - Binds strictly to ("127.0.0.1", 0) with allow_reuse_address=False and
    socket.SO_EXCLUSIVEADDRUSE (blocks port hijacking on Windows).
  - Single-instance lock via NamedMutex + user-SID-restricted Named Pipe
    (zero stale PID lockfiles).
  - Single-use CSPRNG bootstrap code (30s TTL) passed via /#boot=<code>,
    exchanged atomically via POST /api/auth/exchange for an HttpOnly,
    SameSite=Strict session cookie plus an in-memory-only CSRF token
    (X-MA-Token). SSE /api/events authenticates via cookie only.
  - Strict Host, Origin, Sec-Fetch-Site checks on ALL routes; strict CSP
    with fresh per-request nonce injected into /guide.html <style>/<script>.
  - Hardened static handler rejecting traversal, backslashes, colons, drive
    letters, NUL bytes, leading //, and symlinks/junctions escaping ui_root.
  - 4 MiB Content-Length cap (413), 10s socket timeout, structured JSON errors
    with zero leaked tracebacks.
  - SSE active_clients + active_tasks grace-timer shutdown (18s app / 300s tab).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import http.cookies
import http.server
import json
import logging
import mimetypes
import os
import queue
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser
from pathlib import Path
from typing import Any, Callable

APP_DIR_DEFAULT = Path(__file__).resolve().parent
if str(APP_DIR_DEFAULT) not in sys.path:
    sys.path.insert(0, str(APP_DIR_DEFAULT))

import ag_backup as backup
import ag_core as core
import ag_platform_win as win

# ---------------------------------------------------------------------------
# Security & Lifecycle Constants
# ---------------------------------------------------------------------------

BIND_HOST = "127.0.0.1"
MAX_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB
SOCKET_TIMEOUT_S = 10.0
BOOT_CODE_TTL_S = 30.0
MAX_BOOT_CODES = 64
MAX_ACTIVE_SESSIONS = 16
MAX_JOBS_RETAINED = 100
SSE_HEARTBEAT_S = 15.0
SSE_QUEUE_MAX = 256
GRACE_SHUTDOWN_APP_S = 18.0
GRACE_SHUTDOWN_TAB_S = 300.0
SESSION_COOKIE_NAME = "ma_session"
CSRF_HEADER_NAME = "X-MA-Token"
ALLOWED_SEC_FETCH_SITES = frozenset({"same-origin", "none"})
MUTATING_METHODS = frozenset({"POST", "PATCH", "DELETE", "PUT"})
ALLOWED_APP_RESET_KEYS = frozenset(
    {
        "mode",
        "confirmed",
        "confirm_reset_twice",
        "preserve_storage_pointers",
        "notify_on_complete",
    }
)
APP_RESET_MODES = frozenset({"onboarding", "settings_cache", "full_reset"})
ALLOWED_UNLINKED_RELINK_KEYS = frozenset({"id", "create_shortcuts"})
ALLOWED_UNLINKED_DELETE_KEYS = frozenset({"id", "confirmed"})
ALLOWED_LEFTOVER_HIDE_KEYS = frozenset({"confirmed"})
ALLOWED_LEFTOVER_SHOW_KEYS = frozenset()
DEFAULT_UI_WINDOW_WIDTH = 1280
DEFAULT_UI_WINDOW_HEIGHT = 800

APP_CSP = (
    "default-src 'self'; "
    "img-src 'self' data:; "
    "style-src 'self'; "
    "script-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none';"
)

def _build_guide_csp(nonce: str) -> str:
    return (
        "default-src 'self'; "
        "img-src 'self' data:; "
        f"style-src 'self' 'nonce-{nonce}'; "
        f"script-src 'self' 'nonce-{nonce}'; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "form-action 'self'; "
        "frame-ancestors 'none';"
    )


_STATIC_MIME_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
    ".ico": "image/x-icon",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
    ".txt": "text/plain; charset=utf-8",
}

_CONTENT_LENGTH_RE = re.compile(r"^\d+$")
_DRIVE_LETTER_PREFIX_RE = re.compile(r"^/?[A-Za-z]:")
_NONCE_ATTR_RE = re.compile(r"""\s+nonce\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)""", re.IGNORECASE)

# API route patterns
_RE_PROFILE_ID = re.compile(r"^/api/profiles/([^/]+)$")
_RE_PROFILE_LAUNCH = re.compile(r"^/api/profiles/([^/]+)/launch$")
_RE_PROFILE_CLONE = re.compile(r"^/api/profiles/([^/]+)/clone$")
_RE_PROFILE_SHORTCUTS_REPAIR = re.compile(r"^/api/profiles/([^/]+)/shortcuts/repair$")
_RE_PROFILE_DETAILS = re.compile(r"^/api/profiles/([^/]+)/details$")
_RE_JOB_ID = re.compile(r"^/api/jobs/([^/]+)$")
_RE_JOB_CANCEL = re.compile(r"^/api/jobs/([^/]+)/cancel$")

LOGGER = logging.getLogger("multi_antigravity.server")


# ---------------------------------------------------------------------------
# Logging / pythonw.exe Safety Setup
# ---------------------------------------------------------------------------


def configure_server_safety(log_dir: Path | None = None, *, show_crash_dialog: bool = False) -> Path | None:
    """
    Install pythonw.exe stdio safety and rotating UTF-8 logging BEFORE creating
    any HTTPServer. Falls back cleanly to os.devnull if log_dir is unwritable.
    """
    target_dir = log_dir or (win.get_real_local_appdata() / core.APP_NAME / "logs")
    try:
        log_path = win.install_pythonw_safety(
            target_dir,
            app_title=core.APP_NAME,
            log_name="server.log",
            show_crash_dialog=show_crash_dialog,
        )
        return log_path
    except OSError:
        # Fallback to os.devnull so stdout/stderr are never None under pythonw.exe
        if sys.stdout is None:
            sys.stdout = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
        if sys.stderr is None:
            sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
        base_logger = logging.getLogger("multi_antigravity")
        if not base_logger.handlers:
            base_logger.addHandler(logging.NullHandler())
        return None


# ---------------------------------------------------------------------------
# HTML Nonce Injector (single-pass scanner — ignores comments/JS/CSS bodies)
# ---------------------------------------------------------------------------


def _find_tag_close(html: str, start: int) -> int:
    """Find closing '>' of an HTML start tag respecting quoted attribute values."""
    i = start
    n = len(html)
    quote = ""
    while i < n:
        ch = html[i]
        if quote:
            if ch == quote:
                quote = ""
        else:
            if ch in ('"', "'"):
                quote = ch
            elif ch == ">":
                return i
        i += 1
    return -1


def inject_csp_nonce_into_html(html: str, nonce: str) -> str:
    """
    Inject `nonce="<nonce>"` onto real opening <style> and <script> tags without
    mutating HTML comments or string literals inside <style>/<script> bodies.
    """
    if not html:
        return html
    out: list[str] = []
    pos = 0
    n = len(html)
    low_html = html.lower()

    while pos < n:
        lt = html.find("<", pos)
        if lt == -1:
            out.append(html[pos:])
            break
        out.append(html[pos:lt])

        # Preserve HTML comments intact
        if html.startswith("<!--", lt):
            end_c = html.find("-->", lt + 4)
            if end_c == -1:
                out.append(html[lt:])
                break
            out.append(html[lt : end_c + 3])
            pos = end_c + 3
            continue

        matched_tag = ""
        for tag_name in ("script", "style"):
            tlen = len(tag_name)
            if low_html.startswith(f"<{tag_name}", lt):
                next_idx = lt + 1 + tlen
                if next_idx < n and (html[next_idx].isspace() or html[next_idx] in (">", "/")):
                    matched_tag = tag_name
                    break

        if not matched_tag:
            out.append("<")
            pos = lt + 1
            continue

        gt = _find_tag_close(html, lt + 1 + len(matched_tag))
        if gt == -1:
            out.append(html[lt:])
            break

        raw_open = html[lt : gt + 1]
        self_closing = raw_open.rstrip().endswith("/>")
        inner_attrs = html[lt + 1 + len(matched_tag) : (gt - 1 if self_closing else gt)]
        cleaned_attrs = _NONCE_ATTR_RE.sub("", inner_attrs)
        end_delim = "/>" if self_closing else ">"
        out.append(f"<{matched_tag}{cleaned_attrs} nonce=\"{nonce}\"{end_delim}")
        pos = gt + 1

        # Skip element body intact so embedded '<script>'/'<style>' literals are untouched
        if not self_closing:
            close_needle = f"</{matched_tag}"
            search_from = pos
            while True:
                close_pos = low_html.find(close_needle, search_from)
                if close_pos == -1:
                    out.append(html[pos:])
                    pos = n
                    break
                after_name = close_pos + len(close_needle)
                if after_name < n and (html[after_name].isspace() or html[after_name] == ">"):
                    close_gt = html.find(">", after_name)
                    if close_gt != -1:
                        out.append(html[pos : close_gt + 1])
                        pos = close_gt + 1
                        break
                search_from = after_name

    return "".join(out)


# ---------------------------------------------------------------------------
# Path Validation Helpers
# ---------------------------------------------------------------------------


def _reject_static_path_hazards(raw_path: str) -> bool:
    """Return True if raw_path contains any traversal, separator, drive, or NUL hazard."""
    if not raw_path or "\x00" in raw_path:
        return True
    if raw_path.startswith("//") or "\\" in raw_path or ":" in raw_path:
        return True
    low_raw = raw_path.lower()
    if "%5c" in low_raw or "%3a" in low_raw or "%00" in low_raw:
        return True
    if _DRIVE_LETTER_PREFIX_RE.match(raw_path):
        return True

    # Check both single-decoded and double-decoded forms against sneaky encodings
    cur = raw_path
    for _ in range(2):
        dec = urllib.parse.unquote(cur)
        if "\x00" in dec or "\\" in dec or ":" in dec or dec.startswith("//"):
            return True
        if _DRIVE_LETTER_PREFIX_RE.match(dec):
            return True
        if ".." in dec.split("/"):
            return True
        if any(ord(ch) < 32 for ch in dec):
            return True
        cur = dec

    return False


def _has_reparse_in_chain(target: Path, root: Path) -> bool:
    """Return True if any path component strictly inside root (or target itself) is a symlink/junction."""
    root_abs = Path(os.path.abspath(str(root)))
    cand_abs = Path(os.path.abspath(str(target)))
    try:
        rel = cand_abs.relative_to(root_abs)
    except ValueError:
        return True
    cur = root_abs
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink() or win.is_reparse_point(cur):
            return True
    return False


def _parse_utc_iso(ts: str) -> dt.datetime | None:
    raw = (ts or "").strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def _evaluate_backup_reminder(last_backup_at_utc: str, reminder_days: int) -> dict[str, Any]:
    interval = max(0, int(reminder_days))
    if interval <= 0:
        return {
            "enabled": False,
            "interval_days": 0,
            "due": False,
            "reason": "disabled",
            "days_since_backup": None,
            "last_backup_at_utc": str(last_backup_at_utc or ""),
        }
    last_dt = _parse_utc_iso(last_backup_at_utc)
    if last_dt is None:
        return {
            "enabled": True,
            "interval_days": interval,
            "due": True,
            "reason": "never",
            "days_since_backup": None,
            "last_backup_at_utc": "",
        }
    age_days = max(0.0, (dt.datetime.now(dt.timezone.utc) - last_dt).total_seconds() / 86400.0)
    return {
        "enabled": True,
        "interval_days": interval,
        "due": age_days >= interval,
        "reason": "overdue" if age_days >= interval else "ok",
        "days_since_backup": round(age_days, 2),
        "last_backup_at_utc": last_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _extract_cookie_value(cookie_header: str, name: str) -> str:
    if not cookie_header:
        return ""
    try:
        jar = http.cookies.SimpleCookie()
        jar.load(cookie_header)
        morsel = jar.get(name)
        if morsel is not None:
            return str(morsel.value or "")
    except http.cookies.CookieError:
        pass
    for part in cookie_header.split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        if k.strip() == name:
            return v.strip()
    return ""


def _parse_optional_bool(
    body: dict[str, Any],
    key: str,
    default: bool | None = None,
) -> bool | None:
    """Strictly parse an optional JSON boolean, rejecting non-bool values like 'false' or 0."""
    if key not in body or body[key] is None:
        return default
    val = body[key]
    if not isinstance(val, bool):
        raise backup.ValidationError(f"Field '{key}' must be a JSON boolean (true or false).")
    return val


def _map_exception_to_http(exc: Exception) -> tuple[int, str, str]:
    """Map domain exceptions to clean HTTP status codes and structured JSON error payloads."""
    if isinstance(exc, backup.ProcessRunningError):
        return 409, "process_running", str(exc)
    if isinstance(exc, backup.InsufficientSpaceError):
        return 507, "insufficient_space", str(exc)
    if isinstance(exc, backup.CancelledError):
        return 409, "cancelled", str(exc)
    if isinstance(exc, (backup.ValidationError, ValueError, json.JSONDecodeError)):
        return 400, "validation_error", str(exc)
    if isinstance(exc, FileNotFoundError):
        return 404, "not_found", str(exc)
    if isinstance(exc, FileExistsError):
        return 409, "conflict", str(exc)
    if isinstance(exc, TimeoutError):
        return 503, "lock_timeout", str(exc)
    if isinstance(exc, backup.BackupError):
        return 422, "backup_error", str(exc)
    if isinstance(exc, RuntimeError):
        return 409, "conflict_blocked", str(exc)
    return 500, "internal_error", "Internal server error."


# ---------------------------------------------------------------------------
# Browser Launcher (Isolated Edge/Chrome --app= Profile or Tab Fallback)
# ---------------------------------------------------------------------------


def launch_ui_browser(
    url: str,
    window_mode: str = "app",
    ui_profile_dir: Path | None = None,
) -> str:
    """
    Open the UI window without elevating.
      - window_mode == 'app': Edge/Chrome chromeless --app= window with an
        isolated --user-data-dir under %LOCALAPPDATA%\\Multi-Antigravity\\ui-profile.
      - Fallback to default browser tab when window_mode == 'tab' or neither exists.
    Returns effective mode: 'app' or 'tab'.
    """
    if window_mode == "app":
        browsers = win.detect_app_browsers()
        exe = str(browsers.get("preferred_app_exe") or "").strip()
        if exe and Path(exe).is_file():
            target_ui_profile = (
                ui_profile_dir
                if ui_profile_dir is not None
                else (win.get_real_local_appdata() / core.APP_NAME / "ui-profile")
            )
            try:
                target_ui_profile.mkdir(parents=True, exist_ok=True)
                cmd = [
                    exe,
                    f"--app={url}",
                    f"--user-data-dir={target_ui_profile}",
                    f"--window-size={DEFAULT_UI_WINDOW_WIDTH},{DEFAULT_UI_WINDOW_HEIGHT}",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--disable-extensions",
                ]
                flags = win.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
                subprocess.Popen(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=flags,
                    close_fds=True,
                )
                return "app"
            except OSError as exc:
                LOGGER.warning("Could not launch app-mode browser (%s); falling back to tab.", exc)

    webbrowser.open(url)
    return "tab"


def compute_app_hash(app_dir: Path) -> str:
    return core.compute_app_hash(app_dir)


# ---------------------------------------------------------------------------
# Hardened ThreadingHTTPServer (127.0.0.1 + SO_EXCLUSIVEADDRUSE)
# ---------------------------------------------------------------------------


class HardenedHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True
    request_queue_size = 64

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[http.server.BaseHTTPRequestHandler],
        app_server: "AppServer",
    ) -> None:
        host, port = server_address
        if host != BIND_HOST:
            raise ValueError(f"Refusing to bind to non-loopback address {host!r}; must be '{BIND_HOST}'.")
        self.app_server = app_server
        super().__init__((host, int(port)), handler_cls)

    def server_bind(self) -> None:
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, request: Any, client_address: Any) -> None:
        LOGGER.exception("Unhandled socket/request error from %s", client_address)


# ---------------------------------------------------------------------------
# Request Handler
# ---------------------------------------------------------------------------


class MultiAntigravityHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: HardenedHTTPServer  # type: ignore[assignment]

    def setup(self) -> None:
        super().setup()
        try:
            self.connection.settimeout(SOCKET_TIMEOUT_S)
        except OSError:
            pass

    def log_message(self, format: str, *args: Any) -> None:
        LOGGER.debug("%s - %s", self.client_address[0] if self.client_address else "-", format % args)

    def log_error(self, format: str, *args: Any) -> None:
        LOGGER.warning("%s - %s", self.client_address[0] if self.client_address else "-", format % args)

    @property
    def app(self) -> "AppServer":
        return self.server.app_server

    # ---------------- Header & Response Helpers ----------------

    def _send_security_headers(self, csp: str = APP_CSP) -> None:
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", csp)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        csp: str = APP_CSP,
        extra_headers: list[tuple[str, str]] | None = None,
        close_conn: bool = False,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers(csp=csp)
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        if close_conn:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)
        self.wfile.flush()

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        extra_headers: list[tuple[str, str]] | None = None,
        close_conn: bool = False,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(
            status,
            body,
            "application/json; charset=utf-8",
            extra_headers=extra_headers,
            close_conn=close_conn,
        )

    def _send_error_json(
        self,
        status: int,
        code: str,
        error: str,
        *,
        close_conn: bool = False,
    ) -> None:
        self._send_json(
            status,
            {"ok": False, "code": code, "error": error},
            close_conn=close_conn,
        )

    # ---------------- Request Security Guards ----------------

    def _validate_host_origin_fetch(self, *, is_api: bool, is_mutating: bool) -> bool:
        expected_host = self.app.expected_host
        expected_origin = self.app.expected_origin

        hosts = self.headers.get_all("Host")
        if not hosts or len(hosts) != 1 or hosts[0].strip() != expected_host:
            self._send_error_json(403, "invalid_host", "Invalid or missing Host header.", close_conn=True)
            return False

        sfs_vals = self.headers.get_all("Sec-Fetch-Site")
        if sfs_vals:
            if len(sfs_vals) != 1 or sfs_vals[0].strip().lower() not in ALLOWED_SEC_FETCH_SITES:
                self._send_error_json(403, "cross_site_blocked", "Cross-site request blocked.", close_conn=True)
                return False

        origins = self.headers.get_all("Origin")
        if origins:
            if len(origins) != 1 or origins[0].strip() != expected_origin:
                self._send_error_json(403, "invalid_origin", "Invalid Origin header.", close_conn=True)
                return False
        elif is_api and is_mutating:
            self._send_error_json(403, "missing_origin", "Origin header required for mutating API requests.", close_conn=True)
            return False

        return True

    def _read_body_bytes(self, *, require_content_length: bool = False) -> tuple[bytes | None, bool]:
        """
        Safely enforce Transfer-Encoding rejection and 4 MiB Content-Length bound.
        Returns (body_bytes, ok). When ok=False, an error response has already been sent.
        """
        if self.headers.get_all("Transfer-Encoding"):
            self._send_error_json(400, "unsupported_encoding", "Chunked transfer encoding is not supported.", close_conn=True)
            return None, False

        cl_vals = self.headers.get_all("Content-Length")
        if not cl_vals:
            if require_content_length:
                return b"", True
            return b"", True
        if len(cl_vals) != 1:
            self._send_error_json(400, "invalid_content_length", "Multiple Content-Length headers rejected.", close_conn=True)
            return None, False

        raw_cl = cl_vals[0].strip()
        if not _CONTENT_LENGTH_RE.fullmatch(raw_cl):
            self._send_error_json(400, "invalid_content_length", "Malformed Content-Length header.", close_conn=True)
            return None, False

        length = int(raw_cl)
        if length < 0:
            self._send_error_json(400, "invalid_content_length", "Negative Content-Length rejected.", close_conn=True)
            return None, False
        if length > MAX_BODY_BYTES:
            self._send_error_json(
                413,
                "payload_too_large",
                f"Request body exceeds {MAX_BODY_BYTES} bytes limit (4 MiB).",
                close_conn=True,
            )
            try:
                self.connection.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            return None, False

        if length == 0:
            return b"", True

        try:
            data = self.rfile.read(length)
        except (OSError, TimeoutError):
            self._send_error_json(408, "read_timeout", "Timed out reading request body.", close_conn=True)
            return None, False
        if len(data) != length:
            self._send_error_json(400, "incomplete_body", "Request body ended prematurely.", close_conn=True)
            return None, False
        return data, True

    def _read_json_body(self, *, allow_empty: bool = True) -> tuple[dict[str, Any] | None, bool]:
        raw, ok = self._read_body_bytes()
        if not ok:
            return None, False
        if not raw or not raw.strip():
            if allow_empty:
                return {}, True
            self._send_error_json(400, "empty_body", "JSON request body is required.")
            return None, False
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_error_json(400, "invalid_json", "Request body is not valid UTF-8 JSON.")
            return None, False
        if not isinstance(parsed, dict):
            self._send_error_json(400, "invalid_json", "JSON request body must be an object.")
            return None, False
        return parsed, True

    def _authenticate_api(self, *, require_csrf: bool) -> tuple[str | None, bool]:
        cookie_val = _extract_cookie_value(self.headers.get("Cookie", ""), SESSION_COOKIE_NAME)
        expected_csrf = self.app.verify_session_cookie(cookie_val)
        if expected_csrf is None:
            self._send_error_json(401, "auth_required", "Valid session cookie required.")
            return None, False
        if require_csrf:
            csrf_vals = self.headers.get_all(CSRF_HEADER_NAME)
            if not csrf_vals or len(csrf_vals) != 1 or not hmac.compare_digest(csrf_vals[0].strip(), expected_csrf):
                self._send_error_json(403, "csrf_invalid", f"Invalid or missing {CSRF_HEADER_NAME} header.")
                return None, False
        return cookie_val, True

    def _decode_path_segment(self, raw_seg: str) -> str | None:
        if any(tok in raw_seg.lower() for tok in ("%2f", "%5c", "%00", "%3a")):
            return None
        val = urllib.parse.unquote(raw_seg)
        if not val or "/" in val or "\\" in val or "\x00" in val or ":" in val or val in (".", ".."):
            return None
        return val

    # ---------------- Top-Level HTTP Method Dispatch ----------------

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_OPTIONS(self) -> None:
        if not self._validate_host_origin_fetch(is_api=False, is_mutating=False):
            return
        self._send_error_json(405, "method_not_allowed", "Method not allowed.")

    def _dispatch(self, method: str) -> None:
        try:
            raw_target = self.path or "/"
            parsed = urllib.parse.urlsplit(raw_target)
            raw_path = parsed.path or "/"
            is_api = raw_path == "/api" or raw_path.startswith("/api/")
            is_mutating = method in MUTATING_METHODS

            if not self._validate_host_origin_fetch(is_api=is_api, is_mutating=is_mutating):
                return

            # Enforce 4 MiB / malformed Content-Length bound early on ALL routes
            if self.headers.get_all("Transfer-Encoding"):
                self._send_error_json(400, "unsupported_encoding", "Chunked transfer encoding is not supported.", close_conn=True)
                return
            cl_headers = self.headers.get_all("Content-Length")
            if cl_headers:
                if len(cl_headers) != 1 or not _CONTENT_LENGTH_RE.fullmatch(cl_headers[0].strip()):
                    self._send_error_json(400, "invalid_content_length", "Malformed or duplicate Content-Length header.", close_conn=True)
                    return
                if int(cl_headers[0].strip()) > MAX_BODY_BYTES:
                    self._send_error_json(
                        413,
                        "payload_too_large",
                        f"Request body exceeds {MAX_BODY_BYTES} bytes limit (4 MiB).",
                        close_conn=True,
                    )
                    try:
                        self.connection.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    return
                if not is_mutating:
                    _, ok = self._read_body_bytes()
                    if not ok:
                        return

            if is_api:
                self._handle_api(method, raw_path, parsed.query)
                return

            if method not in ("GET", "HEAD"):
                self._send_error_json(405, "method_not_allowed", "Method not allowed.")
                return

            if _reject_static_path_hazards(raw_path):
                self._send_error_json(400, "invalid_path", "Rejected unsafe path.")
                return

            if raw_path == "/guide.html":
                self._serve_guide_html()
                return

            self._serve_static(raw_path)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            self.close_connection = True
        except Exception:
            LOGGER.exception("Unhandled error handling %s %s", method, self.path)
            try:
                self._send_error_json(500, "internal_error", "Internal server error.", close_conn=True)
            except OSError:
                self.close_connection = True

    # ---------------- Static & Nonce-Injected /guide.html ----------------

    def _serve_guide_html(self) -> None:
        nonce = secrets.token_urlsafe(16)
        csp = _build_guide_csp(nonce)
        app_root = self.app.app_dir
        guide_path = app_root / "guide.html"
        if _has_reparse_in_chain(guide_path, app_root):
            self._send_error_json(403, "reparse_rejected", "Refused to serve reparse-point guide.html.")
            return
        try:
            resolved = guide_path.resolve(strict=True)
        except OSError:
            self._send_bytes(
                404,
                json.dumps({"ok": False, "code": "not_found", "error": "guide.html not found."}).encode("utf-8"),
                "application/json; charset=utf-8",
                csp=csp,
            )
            return
        if not resolved.is_relative_to(app_root.resolve(strict=False)) or not resolved.is_file():
            self._send_bytes(
                403,
                json.dumps({"ok": False, "code": "forbidden", "error": "guide.html outside app root."}).encode("utf-8"),
                "application/json; charset=utf-8",
                csp=csp,
            )
            return
        raw_html = resolved.read_text(encoding="utf-8", errors="replace")
        injected = inject_csp_nonce_into_html(raw_html, nonce).encode("utf-8")
        self._send_bytes(200, injected, "text/html; charset=utf-8", csp=csp)

    def _serve_static(self, raw_path: str) -> None:
        dec_path = urllib.parse.unquote(raw_path)
        if dec_path == "/":
            rel_parts = ["index.html"]
        else:
            if not dec_path.startswith("/") or dec_path.endswith("/"):
                self._send_error_json(404, "not_found", "Static resource not found.")
                return
            rel_parts = [seg for seg in dec_path.lstrip("/").split("/") if seg]
            if not rel_parts or any(seg in (".", "..") or seg.startswith(".") for seg in rel_parts):
                self._send_error_json(400, "invalid_path", "Rejected unsafe path.")
                return

        ui_root = self.app.ui_dir
        candidate = ui_root.joinpath(*rel_parts)
        if _has_reparse_in_chain(candidate, ui_root):
            self._send_error_json(403, "reparse_rejected", "Refused to follow symlink or junction.")
            return

        ui_resolved = ui_root.resolve(strict=False)
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            self._send_error_json(404, "not_found", "Static resource not found.")
            return

        if (
            not resolved.is_relative_to(ui_resolved)
            or resolved == ui_resolved
            or resolved.is_symlink()
            or win.is_reparse_point(resolved)
            or not resolved.is_file()
        ):
            self._send_error_json(403, "forbidden", "Access denied.")
            return

        ext = resolved.suffix.lower()
        mime = _STATIC_MIME_TYPES.get(ext)
        if not mime:
            guessed, _ = mimetypes.guess_type(str(resolved))
            mime = guessed or "application/octet-stream"
        data = resolved.read_bytes()
        self._send_bytes(200, data, mime)

    # ---------------- REST & SSE API Dispatch ----------------

    def _handle_api(self, method: str, path: str, query_str: str) -> None:
        # 1. Unauthenticated bootstrap exchange (single-use, 30s TTL)
        if path == "/api/auth/exchange":
            if method != "POST":
                self._send_error_json(405, "method_not_allowed", "Use POST for /api/auth/exchange.")
                return
            body, ok = self._read_json_body(allow_empty=False)
            if not ok or body is None:
                return
            boot_code = str(body.get("boot") or "").strip()
            result = self.app.exchange_boot_code(boot_code)
            if result is None:
                self._send_error_json(401, "invalid_boot_code", "Invalid, expired, or already-used bootstrap code.")
                return
            sess_id, csrf_token = result
            cookie = f"{SESSION_COOKIE_NAME}={sess_id}; HttpOnly; SameSite=Strict; Path=/"
            self._send_json(
                200,
                {"ok": True, "csrf_token": csrf_token},
                extra_headers=[("Set-Cookie", cookie)],
            )
            return

        # 2. Session-cookie-authenticated CSRF recovery for F5 reload (strict Origin + Sec-Fetch-Site)
        if path == "/api/auth/refresh":
            if method != "POST":
                self._send_error_json(405, "method_not_allowed", "Use POST for /api/auth/refresh.")
                return
            _, ok_auth = self._authenticate_api(require_csrf=False)
            if not ok_auth:
                return
            _, ok_body = self._read_body_bytes()
            if not ok_body:
                return
            cookie_val = _extract_cookie_value(self.headers.get("Cookie", ""), SESSION_COOKIE_NAME)
            csrf = self.app.verify_session_cookie(cookie_val)
            if csrf is None:
                self._send_error_json(401, "auth_required", "Valid session cookie required.")
                return
            self._send_json(200, {"ok": True, "csrf_token": csrf})
            return

        # 3. SSE endpoint (cookie-only auth — NO ?token= URL param, NO custom header required)
        if path == "/api/events":
            if method != "GET":
                self._send_error_json(405, "method_not_allowed", "Use GET for /api/events.")
                return
            _, ok_auth = self._authenticate_api(require_csrf=False)
            if not ok_auth:
                return
            self._serve_sse()
            return

        # 4. ALL remaining /api/* routes require BOTH valid session cookie AND X-MA-Token CSRF header
        _, ok_auth = self._authenticate_api(require_csrf=True)
        if not ok_auth:
            return

        if method in MUTATING_METHODS and self.app.is_reset_pending():
            self._send_error_json(
                409,
                "reset_in_progress",
                "A reset is already in progress; the server is shutting down.",
            )
            return

        # Strict pre-body guards for POST /api/app/reset
        if path == "/api/app/reset" and method == "POST":
            sfs_vals = self.headers.get_all("Sec-Fetch-Site")
            if not sfs_vals or len(sfs_vals) != 1 or sfs_vals[0].strip().lower() != "same-origin":
                self._send_error_json(
                    403,
                    "cross_site_blocked",
                    "Sec-Fetch-Site: same-origin is required for app reset.",
                    close_conn=True,
                )
                return
            ct_vals = self.headers.get_all("Content-Type")
            if (
                not ct_vals
                or len(ct_vals) != 1
                or ct_vals[0].split(";", 1)[0].strip().lower() != "application/json"
            ):
                self._send_error_json(
                    415,
                    "unsupported_media_type",
                    "Content-Type: application/json is required for app reset.",
                )
                return

        query = urllib.parse.parse_qs(query_str, keep_blank_values=True)

        # Read JSON body for mutating calls up front (validates 4 MiB cap & UTF-8 JSON)
        body: dict[str, Any] = {}
        if method in MUTATING_METHODS:
            parsed_body, ok_body = self._read_json_body(allow_empty=True)
            if not ok_body or parsed_body is None:
                return
            body = parsed_body

        try:
            self._route_authenticated_api(method, path, query, body)
        except Exception as exc:
            status, code, msg = _map_exception_to_http(exc)
            if status >= 500:
                LOGGER.exception("API error on %s %s", method, path)
            self._send_error_json(status, code, msg)

    def _serve_sse(self) -> None:
        client_q = self.app.register_sse_client()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self._send_security_headers()
            self.end_headers()
            self.close_connection = True

            # Send initial status snapshot immediately
            init_payload = json.dumps(self.app.status_snapshot(), ensure_ascii=False)
            self.wfile.write(f"event: status\ndata: {init_payload}\n\n".encode("utf-8"))
            self.wfile.flush()

            # Allow socket read timeout not to interfere while idle-streaming
            try:
                self.connection.settimeout(None)
            except OSError:
                pass

            while not self.app.stop_event.is_set():
                try:
                    ev_name, ev_data = client_q.get(timeout=self.app.sse_heartbeat_s)
                except queue.Empty:
                    if self.app.stop_event.is_set():
                        break
                    hb = json.dumps({"ts": core.now_utc_iso()}, ensure_ascii=False)
                    self.wfile.write(f"event: heartbeat\ndata: {hb}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    continue

                if ev_name == "_close":
                    break
                payload_txt = json.dumps(ev_data, ensure_ascii=False)
                self.wfile.write(f"event: {ev_name}\ndata: {payload_txt}\n\n".encode("utf-8"))
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass
        finally:
            self.app.unregister_sse_client(client_q)

    def _route_authenticated_api(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        body: dict[str, Any],
    ) -> None:
        app = self.app

        # --- State / Settings / Storage / Shutdown ---
        if path == "/api/state" and method == "GET":
            self._send_json(200, app.build_state())
            return

        if path == "/api/settings" and method == "POST":
            res = app.update_settings(body)
            self._send_json(200, {"ok": True, **res})
            return

        if path == "/api/storage/switch" and method == "POST":
            new_root = str(body.get("new_root") or "").strip()
            strategy = str(body.get("strategy") or "").strip()
            if not new_root or not strategy:
                raise backup.ValidationError("Both 'new_root' and 'strategy' are required.")
            res = app.switch_storage_root(new_root, strategy)
            self._send_json(200, res)
            return

        if path == "/api/app/reset" and method == "POST":
            status, payload, extra_headers, schedule_shutdown = app.reset_app(body)
            self._send_json(status, payload, extra_headers=extra_headers or None)
            if schedule_shutdown:
                timer = threading.Timer(0.25, app.request_shutdown)
                timer.daemon = True
                timer.name = "ma-reset-shutdown"
                timer.start()
            return

        if path == "/api/shutdown" and method == "POST":
            if app.is_reset_pending():
                self._send_error_json(409, "reset_in_progress", "A reset is already in progress.")
                return
            if app.active_tasks > 0:
                self._send_error_json(
                    409,
                    "tasks_active",
                    f"{app.active_tasks} background task(s) are currently active. Wait or cancel them first.",
                )
                return
            self._send_json(200, {"ok": True, "stopping": True})
            threading.Thread(target=app.request_shutdown, daemon=True, name="ma-api-shutdown").start()
            return

        # --- Profiles ---
        if path == "/api/profiles" and method == "POST":
            res = app.create_profile(body)
            self._send_json(201, {"ok": True, **res})
            return

        if path == "/api/profiles/batch" and method == "POST":
            res = app.batch_create_profiles(body)
            self._send_json(201, {"ok": True, **res})
            return

        if path == "/api/profiles/unlinked/relink" and method == "POST":
            unknown_keys = sorted(set(body.keys()) - ALLOWED_UNLINKED_RELINK_KEYS)
            if unknown_keys:
                raise backup.ValidationError(
                    f"Unexpected field(s) in relink request: {', '.join(unknown_keys)}"
                )
            pid = body.get("id")
            if not isinstance(pid, str) or pid != pid.strip() or not core.is_valid_profile_id(pid):
                raise backup.ValidationError("Field 'id' must be a valid profile ID (p-<8hex>).")
            create_sc = bool(_parse_optional_bool(body, "create_shortcuts", default=False))
            res = app.relink_unlinked_profile(pid, create_shortcuts=create_sc)
            self._send_json(200, {"ok": True, **res})
            return

        if path == "/api/profiles/unlinked/delete" and method == "POST":
            unknown_keys = sorted(set(body.keys()) - ALLOWED_UNLINKED_DELETE_KEYS)
            if unknown_keys:
                raise backup.ValidationError(
                    f"Unexpected field(s) in unlinked delete request: {', '.join(unknown_keys)}"
                )
            pid = body.get("id")
            if not isinstance(pid, str) or pid != pid.strip() or not core.is_valid_profile_id(pid):
                raise backup.ValidationError("Field 'id' must be a valid profile ID (p-<8hex>).")
            if body.get("confirmed") is not True:
                raise backup.ValidationError("Field 'confirmed' must be literal JSON boolean true.")
            res = app.delete_unlinked_profile(pid)
            self._send_json(200, {"ok": True, **res})
            return

        if path == "/api/leftovers/hide" and method == "POST":
            unknown_keys = sorted(set(body.keys()) - ALLOWED_LEFTOVER_HIDE_KEYS)
            if unknown_keys:
                raise backup.ValidationError(
                    f"Unexpected field(s) in leftovers hide request: {', '.join(unknown_keys)}"
                )
            if body.get("confirmed") is not True:
                raise backup.ValidationError("Field 'confirmed' must be literal JSON boolean true.")
            res = app.hide_leftover_button()
            self._send_json(200, {"ok": True, **res})
            return

        if path == "/api/leftovers/show" and method == "POST":
            unknown_keys = sorted(set(body.keys()) - ALLOWED_LEFTOVER_SHOW_KEYS)
            if unknown_keys:
                raise backup.ValidationError(
                    f"Unexpected field(s) in leftovers show request: {', '.join(unknown_keys)}"
                )
            res = app.show_leftover_button()
            self._send_json(200, {"ok": True, **res})
            return

        m = _RE_PROFILE_LAUNCH.fullmatch(path)
        if m and method == "POST":
            pid = self._decode_path_segment(m.group(1))
            if not pid or not core.is_valid_profile_id(pid):
                self._send_error_json(400, "invalid_profile_id", "Invalid profile ID format.")
                return
            res = app.launch_profile(pid, body)
            self._send_json(200, {"ok": True, **res})
            return

        m = _RE_PROFILE_CLONE.fullmatch(path)
        if m and method == "POST":
            pid = self._decode_path_segment(m.group(1))
            if not pid or not core.is_valid_profile_id(pid):
                self._send_error_json(400, "invalid_profile_id", "Invalid profile ID format.")
                return
            res = app.clone_profile(pid, body)
            self._send_json(201, {"ok": True, **res})
            return

        m = _RE_PROFILE_SHORTCUTS_REPAIR.fullmatch(path)
        if m and method == "POST":
            pid = self._decode_path_segment(m.group(1))
            if not pid or not core.is_valid_profile_id(pid):
                self._send_error_json(400, "invalid_profile_id", "Invalid profile ID format.")
                return
            res = app.repair_shortcuts(pid)
            self._send_json(200, {"ok": True, **res})
            return

        m = _RE_PROFILE_DETAILS.fullmatch(path)
        if m and method == "GET":
            pid = self._decode_path_segment(m.group(1))
            if not pid or not core.is_valid_profile_id(pid):
                self._send_error_json(400, "invalid_profile_id", "Invalid profile ID format.")
                return
            compute_size = (query.get("size", ["0"])[0] or "0").lower() in ("1", "true", "yes")
            res = app.get_profile_details(pid, compute_size=compute_size)
            self._send_json(200, {"ok": True, **res})
            return

        m = _RE_PROFILE_ID.fullmatch(path)
        if m and method in ("PATCH", "DELETE"):
            pid = self._decode_path_segment(m.group(1))
            if not pid or not core.is_valid_profile_id(pid):
                self._send_error_json(400, "invalid_profile_id", "Invalid profile ID format.")
                return
            if method == "PATCH":
                res = app.update_profile(pid, body)
                self._send_json(200, {"ok": True, **res})
                return
            if "delete_files" in body:
                del_files = _parse_optional_bool(body, "delete_files", default=None)
            elif "delete_files" in query:
                qdf = (query["delete_files"][0] or "").strip().lower()
                if qdf in ("1", "true", "yes"):
                    del_files = True
                elif qdf in ("0", "false", "no"):
                    del_files = False
                else:
                    raise backup.ValidationError("Query parameter 'delete_files' must be a boolean.")
            else:
                del_files = None
            res = app.delete_profile(pid, delete_files=del_files)
            self._send_json(200, {"ok": True, **res})
            return

        # --- Shortcuts / Legacy / Doctor / Dialog / License / Admin Repair ---
        if path == "/api/shortcuts/repair-all" and method == "POST":
            res = app.repair_shortcuts(None)
            self._send_json(200, {"ok": True, **res})
            return

        if path == "/api/import-legacy" and method == "POST":
            res = app.import_legacy(body)
            self._send_json(200, {"ok": True, **res})
            return

        if path == "/api/doctor" and method == "GET":
            self._send_json(200, {"ok": True, **app.run_doctor()})
            return

        if path == "/api/dialog/pick-folder" and method == "POST":
            initial_dir = str(body.get("initial_dir") or "").strip()
            if initial_dir and win.is_unc_or_device_path(initial_dir):
                self._send_error_json(
                    400,
                    "validation_error",
                    "UNC/network and device paths are not allowed.",
                )
                return
            title = str(body.get("title") or "Select Folder")
            selected = win.pick_folder_dialog(initial_dir=initial_dir, title=title)
            self._send_json(200, {"ok": True, "path": selected})
            return

        if path == "/api/license" and method == "GET":
            self._send_json(200, app.get_license_info())
            return

        if path == "/api/admin-repair" and method == "POST":
            ok_rep, msg = app.trigger_admin_repair()
            if ok_rep:
                self._send_json(200, {"ok": True, "message": msg})
            else:
                self._send_error_json(409, "admin_repair_failed", msg)
            return

        # --- Conversations ---
        if path == "/api/conversations" and method == "GET":
            source = (query.get("source", ["main"])[0] or "main").strip()
            target = (query.get("target", [""])[0] or "").strip()
            q_str = query.get("q", [""])[0] or ""
            include_sub = (query.get("include_sub", ["0"])[0] or "0").lower() in ("1", "true", "yes")
            try:
                limit = int(query.get("limit", ["50"])[0])
                offset = int(query.get("offset", ["0"])[0])
            except ValueError:
                raise backup.ValidationError("Query parameters 'limit' and 'offset' must be integers.")
            res = app.list_conversations(
                source=source,
                limit=limit,
                offset=offset,
                q=q_str,
                include_sub=include_sub,
                target=target or None,
            )
            self._send_json(200, {"ok": True, **res})
            return

        # --- Backups ---
        if path == "/api/backups" and method == "GET":
            self._send_json(200, app.list_backups())
            return

        if path == "/api/backups" and method == "POST":
            job = app.start_backup_job(body)
            self._send_json(202, {"ok": True, "job_id": job["job_id"], "job": job})
            return

        if path == "/api/backups/verify" and method == "POST":
            job = app.start_verify_job(body)
            self._send_json(202, {"ok": True, "job_id": job["job_id"], "job": job})
            return

        # --- Transfer Preview & Execute ---
        if path == "/api/transfer/preview" and method == "POST":
            res = app.preview_transfer(body)
            self._send_json(200, {"ok": True, **res})
            return

        if path == "/api/transfer/execute" and method == "POST":
            job = app.start_transfer_job(body)
            self._send_json(202, {"ok": True, "job_id": job["job_id"], "job": job})
            return

        # --- Jobs ---
        if path == "/api/jobs" and method == "GET":
            self._send_json(200, {"ok": True, "active_tasks": app.active_tasks, "jobs": app.list_jobs()})
            return

        m = _RE_JOB_ID.fullmatch(path)
        if m and method == "GET":
            jid = self._decode_path_segment(m.group(1))
            if not jid:
                self._send_error_json(400, "invalid_job_id", "Invalid job ID.")
                return
            job = app.get_job(jid)
            if job is None:
                self._send_error_json(404, "job_not_found", f"Job '{jid}' not found.")
                return
            self._send_json(200, {"ok": True, "job": job})
            return

        m = _RE_JOB_CANCEL.fullmatch(path)
        if m and method == "POST":
            jid = self._decode_path_segment(m.group(1))
            if not jid:
                self._send_error_json(400, "invalid_job_id", "Invalid job ID.")
                return
            status, payload = app.cancel_job(jid)
            self._send_json(status, payload)
            return

        self._send_error_json(404, "not_found", f"Unknown API route: {method} {path}")


# ---------------------------------------------------------------------------
# AppServer Coordinator (Auth, SSE, Grace Timer, Jobs, Domain Operations)
# ---------------------------------------------------------------------------


class AppServer:
    """Self-contained local server controller with injectable dirs/ports for clean testing."""

    def __init__(
        self,
        *,
        app_dir: Path | None = None,
        ui_dir: Path | None = None,
        data_dir: Path | None = None,
        storage_root_override: Path | None = None,
        main_home: Path | None = None,
        port: int = 0,
        window_mode: str | None = None,
        open_browser: bool = False,
        grace_shutdown_s: float | None = None,
        sse_heartbeat_s: float = SSE_HEARTBEAT_S,
        log_dir: Path | None = None,
        ui_profile_dir: Path | None = None,
        reset_spawner: Callable[[Path, Path, str, int], None] | None = None,
        show_crash_dialog: bool = False,
        skip_process_check: bool = False,
    ) -> None:
        self.app_dir = (app_dir or APP_DIR_DEFAULT).resolve()
        self.ui_dir = (ui_dir or (self.app_dir / "ui")).resolve()
        self.data_dir = (data_dir or (self.app_dir / core.PORTABLE_STORAGE_DIR_NAME)).resolve()
        self._main_home_override = main_home.resolve() if main_home is not None else None
        self._skip_process_check = bool(skip_process_check)
        self.open_browser = bool(open_browser)
        self.sse_heartbeat_s = float(sse_heartbeat_s)

        self.log_dir = (log_dir or (win.get_real_local_appdata() / core.APP_NAME / "logs")).resolve()
        self.ui_profile_dir = (
            Path(os.path.abspath(str(ui_profile_dir)))
            if ui_profile_dir is not None
            else (win.get_real_local_appdata() / core.APP_NAME / "ui-profile")
        )
        self._reset_spawner = reset_spawner or win.launch_detached_reset_cleanup

        # Install pythonw.exe stdio/logging safety BEFORE creating HTTPServer
        self.log_path = configure_server_safety(log_dir=self.log_dir, show_crash_dialog=show_crash_dialog)

        self._mgr_lock = threading.RLock()
        self.manager = core.ProfileManager(
            app_dir=self.app_dir,
            data_dir=self.data_dir,
            storage_root_override=storage_root_override,
        )

        requested_mode = window_mode or str(self.manager.settings.get("window_mode") or "app")
        self.window_mode = requested_mode if requested_mode in core.SUPPORTED_WINDOW_MODES else "app"
        self._effective_window_mode = self.window_mode
        self._grace_override_s = float(grace_shutdown_s) if grace_shutdown_s is not None else None

        # Auth state (CSPRNG boot codes, HttpOnly sessions, in-memory CSRF tokens)
        self._auth_lock = threading.Lock()
        self._boot_codes: dict[str, float] = {}
        self._sessions: dict[str, str] = {}  # session_id -> csrf_token

        # SSE & lifecycle state
        self._lifecycle_lock = threading.Lock()
        self._sse_clients: list[queue.Queue[tuple[str, Any]]] = []
        self._grace_timer: threading.Timer | None = None
        self._shutdown_started = False
        self._reset_pending = False
        self.stop_event = threading.Event()

        # Background jobs state
        self._jobs_lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}

        # Bind strictly to 127.0.0.1 ephemeral port with SO_EXCLUSIVEADDRUSE
        self.httpd = HardenedHTTPServer((BIND_HOST, int(port)), MultiAntigravityHandler, self)
        self.port: int = int(self.httpd.server_address[1])
        self.expected_host = f"{BIND_HOST}:{self.port}"
        self.expected_origin = f"http://{BIND_HOST}:{self.port}"
        self._serve_thread: threading.Thread | None = None

    # ---------------- Lifecycle ----------------

    @property
    def grace_shutdown_s(self) -> float:
        if self._grace_override_s is not None:
            return self._grace_override_s
        return GRACE_SHUTDOWN_APP_S if self._effective_window_mode == "app" else GRACE_SHUTDOWN_TAB_S

    @property
    def active_clients(self) -> int:
        with self._lifecycle_lock:
            return len(self._sse_clients)

    @property
    def active_tasks(self) -> int:
        with self._jobs_lock:
            return sum(1 for j in self._jobs.values() if j["status"] == "running")

    def is_reset_pending(self) -> bool:
        with self._lifecycle_lock:
            return bool(self._reset_pending)

    def start_background(self) -> str:
        """Start serving in a daemon thread and return a freshly minted /#boot= launch URL."""
        if self._serve_thread is None or not self._serve_thread.is_alive():
            self._serve_thread = threading.Thread(
                target=self.httpd.serve_forever,
                kwargs={"poll_interval": 0.25},
                name="ma-http-server",
                daemon=True,
            )
            self._serve_thread.start()
        url = self.mint_launch_url()
        if self.open_browser:
            self._effective_window_mode = launch_ui_browser(
                url,
                window_mode=self.window_mode,
                ui_profile_dir=self.ui_profile_dir,
            )
        return url

    def serve_forever(self) -> None:
        """Block serving requests until shutdown is triggered."""
        url = self.mint_launch_url()
        if self.open_browser:
            self._effective_window_mode = launch_ui_browser(
                url,
                window_mode=self.window_mode,
                ui_profile_dir=self.ui_profile_dir,
            )
        try:
            self.httpd.serve_forever(poll_interval=0.25)
        finally:
            self.close()

    def request_shutdown(self) -> None:
        """Initiate graceful server shutdown (safe to call from any thread)."""
        with self._lifecycle_lock:
            if self._shutdown_started:
                return
            self._shutdown_started = True
            timer = self._grace_timer
            self._grace_timer = None
            clients = list(self._sse_clients)
        if timer is not None:
            timer.cancel()
        self.stop_event.set()
        for q in clients:
            try:
                q.put_nowait(("_close", {}))
            except queue.Full:
                pass
        try:
            self.httpd.shutdown()
        except Exception:
            pass

    def close(self) -> None:
        """Close sockets and clean timers idempotently."""
        self.request_shutdown()
        if self._serve_thread is not None and self._serve_thread.is_alive():
            if threading.current_thread() is not self._serve_thread:
                self._serve_thread.join(timeout=3.0)
        try:
            self.httpd.server_close()
        except Exception:
            pass

    # ---------------- Auth (Boot Code -> Cookie + CSRF) ----------------

    def mint_boot_code(self, ttl_s: float = BOOT_CODE_TTL_S) -> str:
        code = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self._auth_lock:
            expired = [k for k, exp in self._boot_codes.items() if now > exp]
            for k in expired:
                self._boot_codes.pop(k, None)
            while len(self._boot_codes) >= MAX_BOOT_CODES:
                oldest = next(iter(self._boot_codes))
                self._boot_codes.pop(oldest, None)
            self._boot_codes[code] = now + float(ttl_s)
        return code

    def mint_launch_url(self, ttl_s: float = BOOT_CODE_TTL_S) -> str:
        code = self.mint_boot_code(ttl_s=ttl_s)
        return f"http://{BIND_HOST}:{self.port}/#boot={code}"

    def exchange_boot_code(self, candidate: str) -> tuple[str, str] | None:
        if not candidate or len(candidate) > 256:
            return None
        now = time.monotonic()
        with self._auth_lock:
            expired = [k for k, exp in self._boot_codes.items() if now > exp]
            for k in expired:
                self._boot_codes.pop(k, None)

            matched_key: str | None = None
            for stored in list(self._boot_codes.keys()):
                if hmac.compare_digest(candidate, stored):
                    matched_key = stored
            if matched_key is None:
                return None

            exp = self._boot_codes.pop(matched_key, 0.0)
            if now > exp:
                return None

            sess_id = secrets.token_urlsafe(32)
            csrf_token = secrets.token_urlsafe(32)
            if len(self._sessions) >= MAX_ACTIVE_SESSIONS:
                oldest = next(iter(self._sessions))
                self._sessions.pop(oldest, None)
            self._sessions[sess_id] = csrf_token
            return sess_id, csrf_token

    def verify_session_cookie(self, candidate: str) -> str | None:
        if not candidate or len(candidate) > 256:
            return None
        matched_csrf: str | None = None
        with self._auth_lock:
            for stored_sess, csrf in self._sessions.items():
                if hmac.compare_digest(candidate, stored_sess):
                    matched_csrf = csrf
        return matched_csrf

    # ---------------- SSE & Grace Timer ----------------

    def _cancel_grace_timer_locked(self) -> None:
        if self._grace_timer is not None:
            self._grace_timer.cancel()
            self._grace_timer = None

    def _arm_grace_timer_locked(self, delay_s: float | None = None) -> None:
        if self._shutdown_started or self.stop_event.is_set():
            return
        self._cancel_grace_timer_locked()
        wait_s = self.grace_shutdown_s if delay_s is None else max(0.05, float(delay_s))
        t = threading.Timer(wait_s, self._on_grace_timer_expired)
        t.daemon = True
        t.name = "ma-grace-timer"
        self._grace_timer = t
        t.start()

    def _on_grace_timer_expired(self) -> None:
        with self._lifecycle_lock:
            if self._shutdown_started or self.stop_event.is_set():
                return
            if self._sse_clients:
                self._grace_timer = None
                return
        if self.active_tasks > 0:
            # Never shut down while background tasks are running; re-check periodically.
            with self._lifecycle_lock:
                if not self._shutdown_started and not self._sse_clients:
                    recheck = min(self.grace_shutdown_s, 5.0)
                    self._arm_grace_timer_locked(delay_s=recheck)
            return
        LOGGER.info("Grace timer expired with 0 clients and 0 active tasks; shutting down.")
        self.request_shutdown()

    def register_sse_client(self) -> queue.Queue[tuple[str, Any]]:
        q: queue.Queue[tuple[str, Any]] = queue.Queue(maxsize=SSE_QUEUE_MAX)
        with self._lifecycle_lock:
            self._sse_clients.append(q)
            self._cancel_grace_timer_locked()
        return q

    def unregister_sse_client(self, q: queue.Queue[tuple[str, Any]]) -> None:
        arm_timer = False
        with self._lifecycle_lock:
            if q in self._sse_clients:
                self._sse_clients.remove(q)
            if not self._sse_clients and not self._shutdown_started and not self.stop_event.is_set():
                self._arm_grace_timer_locked()
                arm_timer = True
        if arm_timer:
            LOGGER.debug("Last SSE client disconnected; grace shutdown armed (%.1fs).", self.grace_shutdown_s)

    def emit_sse(self, event_name: str, data: dict[str, Any]) -> None:
        with self._lifecycle_lock:
            clients = list(self._sse_clients)
        for q in clients:
            try:
                q.put_nowait((event_name, data))
            except queue.Full:
                try:
                    q.get_nowait()
                except queue.Empty:
                    pass
                try:
                    q.put_nowait((event_name, data))
                except queue.Full:
                    pass

    def status_snapshot(self) -> dict[str, Any]:
        return {
            "active_clients": self.active_clients,
            "active_tasks": self.active_tasks,
            "window_mode": self._effective_window_mode,
            "ts": core.now_utc_iso(),
        }

    # ---------------- Job Manager ----------------

    def _public_job(self, job: dict[str, Any]) -> dict[str, Any]:
        return {
            "job_id": job["job_id"],
            "kind": job["kind"],
            "status": job["status"],
            "phase": job["phase"],
            "message": job["message"],
            "progress": job["progress"],
            "cancel_locked": bool(job["cancel_locked"]),
            "created_at_utc": job["created_at_utc"],
            "finished_at_utc": job["finished_at_utc"],
            "result": job["result"],
            "error": job["error"],
        }

    def _create_job(self, kind: str, message: str = "Starting...") -> dict[str, Any]:
        jid = f"job-{secrets.token_hex(6)}"
        job: dict[str, Any] = {
            "job_id": jid,
            "kind": kind,
            "status": "running",
            "phase": "queued",
            "message": message,
            "progress": 0.0,
            "cancel_locked": False,
            "cancel_event": threading.Event(),
            "created_at_utc": core.now_utc_iso(),
            "finished_at_utc": "",
            "result": None,
            "error": None,
        }
        with self._jobs_lock:
            # Prune oldest completed jobs if retaining too many
            if len(self._jobs) >= MAX_JOBS_RETAINED:
                for old_id, old_j in list(self._jobs.items()):
                    if old_j["status"] != "running":
                        self._jobs.pop(old_id, None)
                        if len(self._jobs) < MAX_JOBS_RETAINED:
                            break
            self._jobs[jid] = job
            snap = self._public_job(job)
        self.emit_sse("job_progress", snap)
        self.emit_sse("status", self.status_snapshot())
        return job

    def _update_job(
        self,
        job_id: str,
        *,
        phase: str | None = None,
        message: str | None = None,
        progress: float | None = None,
        cancel_locked: bool | None = None,
    ) -> dict[str, Any] | None:
        with self._jobs_lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            if phase is not None:
                job["phase"] = str(phase)
            if message is not None:
                job["message"] = str(message)
            if progress is not None:
                job["progress"] = max(0.0, min(1.0, float(progress)))
            if cancel_locked is not None:
                job["cancel_locked"] = bool(cancel_locked)
            snap = self._public_job(job)
        self.emit_sse("job_progress", snap)
        return snap

    def _finish_job(
        self,
        job_id: str,
        *,
        status: str,
        result: dict[str, Any] | None = None,
        error: dict[str, str] | None = None,
        message: str = "",
    ) -> None:
        with self._jobs_lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            job["status"] = status
            job["cancel_locked"] = False
            job["finished_at_utc"] = core.now_utc_iso()
            if status == "done":
                job["progress"] = 1.0
            if message:
                job["message"] = message
            job["result"] = result
            job["error"] = error
            snap = self._public_job(job)
        self.emit_sse("job_done", snap)
        self.emit_sse("status", self.status_snapshot())

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._jobs_lock:
            job = self._jobs.get(job_id)
            return self._public_job(job) if job is not None else None

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._jobs_lock:
            return [self._public_job(j) for j in reversed(list(self._jobs.values()))]

    def cancel_job(self, job_id: str) -> tuple[int, dict[str, Any]]:
        with self._jobs_lock:
            job = self._jobs.get(job_id)
            if job is None:
                return 404, {"ok": False, "code": "job_not_found", "error": f"Job '{job_id}' not found."}
            if job["status"] != "running":
                return 409, {
                    "ok": False,
                    "code": "job_not_running",
                    "error": f"Job '{job_id}' is already {job['status']}.",
                    "job": self._public_job(job),
                }
            if job["cancel_locked"]:
                return 409, {
                    "ok": False,
                    "code": "cancel_locked",
                    "error": "Cancellation is locked during the critical commit phase.",
                    "job": self._public_job(job),
                }
            job["cancel_event"].set()
            job["message"] = "Cancelling safely..."
            snap = self._public_job(job)
        self.emit_sse("job_progress", snap)
        return 200, {"ok": True, "job": snap}

    def _run_job_thread(
        self,
        job: dict[str, Any],
        worker_fn: Callable[[Callable[[], bool], Callable[[str, float], None], Callable[..., None]], dict[str, Any]],
        *,
        emit_profiles_changed_on_done: bool = False,
    ) -> dict[str, Any]:
        jid = job["job_id"]
        cancel_ev: threading.Event = job["cancel_event"]

        def _cancel_check() -> bool:
            return cancel_ev.is_set()

        def _on_progress(msg: str, frac: float) -> None:
            self._update_job(jid, message=msg, progress=frac)

        def _on_phase(phase: str, *, cancel_locked: bool = False) -> None:
            self._update_job(jid, phase=phase, cancel_locked=cancel_locked)

        def _runner() -> None:
            try:
                res = worker_fn(_cancel_check, _on_progress, _on_phase)
                self._finish_job(jid, status="done", result=res, message="Complete.")
                if emit_profiles_changed_on_done:
                    self.emit_sse("profiles_changed", {"reason": job["kind"], "job_id": jid})
            except backup.CancelledError as exc:
                self._finish_job(
                    jid,
                    status="cancelled",
                    error={"code": "cancelled", "message": str(exc)},
                    message="Cancelled safely.",
                )
            except Exception as exc:
                _status, code, msg = _map_exception_to_http(exc)
                if _status >= 500:
                    LOGGER.exception("Background job %s (%s) failed", jid, job["kind"])
                self._finish_job(
                    jid,
                    status="error",
                    error={"code": code, "message": msg},
                    message=msg,
                )

        th = threading.Thread(target=_runner, name=f"ma-{job['kind']}-{jid}", daemon=True)
        th.start()
        return self._public_job(job)

    # ---------------- Root & Target Resolvers ----------------

    def _get_main_home(self) -> Path:
        return self._main_home_override if self._main_home_override is not None else win.get_real_userprofile()

    def _get_backup_root(self) -> Path:
        with self._mgr_lock:
            raw = str(self.manager.settings.get("backup_root") or "").strip()
            if raw:
                return Path(os.path.abspath(raw))
            return (self.manager.storage_root / "backups").resolve(strict=False)

    def _resolve_target_endpoint(self, ref: str) -> tuple[str, Path, str | None]:
        """Resolve 'main' or immutable profile ID into (kind, home_path, profile_id_or_None)."""
        clean = (ref or "").strip()
        if clean == "main":
            return "main", self._get_main_home(), None
        if not core.is_valid_profile_id(clean):
            raise backup.ValidationError(f"Invalid target identifier '{ref}': expected 'main' or p-<8hex>.")
        with self._mgr_lock:
            rec = self.manager.get_profile(clean)
            if rec is None:
                raise FileNotFoundError(f"Profile ID '{clean}' not found.")
            pdir = self.manager.resolve_profile_dir(rec)
        return "profile", pdir, clean

    def _resolve_backup_dir_confined(self, body: dict[str, Any]) -> Path:
        bkp_root = self._get_backup_root()
        root_resolved = bkp_root.resolve(strict=False)
        raw_name = str(body.get("name") or "").strip()
        raw_path = str(body.get("path") or "").strip()

        if raw_name:
            if "/" in raw_name or "\\" in raw_name or ":" in raw_name or "\x00" in raw_name or raw_name in (".", ".."):
                raise backup.ValidationError(f"Invalid backup snapshot name: {raw_name!r}")
            cand = bkp_root / raw_name
        elif raw_path:
            if "\x00" in raw_path:
                raise backup.ValidationError("Invalid backup path.")
            cand = Path(os.path.abspath(raw_path))
        else:
            raise backup.ValidationError("Either 'path' or 'name' is required.")

        return backup.ensure_confined_path(cand, root_resolved, allow_root=False, reject_reparse=True)

    def _list_procs(self) -> list[dict[str, Any]]:
        if self._skip_process_check:
            return []
        with self._mgr_lock:
            known = self.manager._all_profile_user_data_dirs()
        return win.list_running_antigravity_processes(profile_data_dirs_norm=known)

    # ---------------- Domain Actions ----------------

    def build_state(self) -> dict[str, Any]:
        procs = self._list_procs()
        installs = core.detect_antigravity_installs()
        main_info = core.check_main_antigravity_info()
        updater_active = win.is_updater_running(procs)
        elevated_blocker = any(
            bool(p.get("is_unknown_elevated")) or p.get("attribution") == "unknown-elevated"
            for p in procs
        )
        compat = core.inspect_antigravity_compatibility(
            installs=installs,
            main_info=main_info,
            override_updater_running=updater_active,
        )
        with self._mgr_lock:
            settings = dict(self.manager.settings)
            settings.pop("hidden_leftover_keys", None)
            storage_root = str(self.manager.storage_root)
            bootstrap_dir_str = str(self.manager.bootstrap_dir)
            settings_path_str = str(self.manager.settings_path)
            manager_log_dir_str = str(self.manager.log_path.parent)
            reminder_days = int(settings.get("backup_reminder_days", 7))
            legacy = self.manager.detect_legacy_profiles()
            unlinked = self.manager.list_unlinked_profiles()
            leftover_snap = self.manager.get_leftover_snapshot(
                legacy_data=legacy,
                unlinked_data=unlinked,
            )
            leftover_summary = {
                k: v for k, v in leftover_snap.items() if k != "current_keys"
            }
            recovery = self.manager.last_registry_recovery
            managed_udd_norms = {
                win.norm_path(self.manager.resolve_profile_dir(p) / "AppData" / "Roaming" / "Antigravity")
                for p in self.manager.profiles
            }
            profile_items: list[dict[str, Any]] = []
            due_ids: list[str] = []
            for rec in self.manager.profiles:
                running = self.manager.get_running_pids_for_profile(rec, all_procs=procs)
                main_pids = [x["pid"] for x in running if not x.get("is_helper")] or [x["pid"] for x in running]
                rem = _evaluate_backup_reminder(rec.last_backup_at_utc, reminder_days)
                if rem["due"]:
                    due_ids.append(rec.id)
                profile_items.append(
                    {
                        **rec.to_dict(),
                        "running": bool(running),
                        "running_pids": main_pids,
                        "process_count": len(running),
                        "backup_reminder": rem,
                    }
                )

        main_running = any(
            (not bool(p.get("is_helper")))
            and (not bool(p.get("is_updater")))
            and (str(p.get("user_data_dir_norm") or "") not in managed_udd_norms)
            for p in procs
        )
        ui_profile_exists = (
            self.ui_profile_dir.exists() and not win.is_reparse_point(self.ui_profile_dir)
        )
        app_paths = {
            "bootstrap_dir": bootstrap_dir_str,
            "settings_path": settings_path_str,
            "ui_profile_dir": str(self.ui_profile_dir),
            "server_log_dir": str(self.log_dir),
            "manager_log_dir": manager_log_dir_str,
            "ui_profile_exists": bool(ui_profile_exists),
        }

        return {
            "ok": True,
            "app": {
                "name": core.APP_NAME,
                "version": core.APP_VERSION,
                "verified_ag_version": core.VERIFIED_AG_VERSION,
                "author_name": core.AUTHOR_NAME,
                "author_url": core.AUTHOR_URL,
                "repo_url": core.REPO_URL,
                "license_name": core.LICENSE_NAME,
                "license_url": core.LICENSE_URL,
            },
            "app_paths": app_paths,
            "settings": settings,
            "storage_root": storage_root,
            "backup_root": str(self._get_backup_root()),
            "profiles": profile_items,
            "unlinked_profiles": unlinked,
            "leftover_summary": leftover_summary,
            "backup_reminder_summary": {
                "enabled": reminder_days > 0,
                "interval_days": reminder_days,
                "due_count": len(due_ids),
                "due_profile_ids": due_ids,
            },
            "accent_colors": list(core.PROFILE_ACCENT_COLORS),
            "icon_ids": list(core.PROFILE_ICON_IDS),
            "isolation_modes": dict(core.ISOLATION_MODES),
            "profile_modes": dict(core.PROFILE_MODES),
            "target_modes": dict(core.TARGET_MODES),
            "compat": compat,
            "installs": installs,
            "main_info": main_info,
            "legacy_profiles": legacy,
            "active_clients": self.active_clients,
            "active_tasks": self.active_tasks,
            "main_running": main_running,
            "jobs": self.list_jobs(),
            "is_admin": win.is_admin(),
            "updater_running": updater_active,
            "elevated_blocker": elevated_blocker,
            "window_mode": self._effective_window_mode,
            "last_registry_recovery": recovery,
        }

    def update_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        # Guard against changing active storage root via /api/settings while tasks/profiles run
        if any(k in updates for k in ("storage_mode", "custom_storage_root")):
            procs = self._list_procs()
            with self._mgr_lock:
                blockers = self.manager.check_destructive_blockers(
                    target_rec=None,
                    active_tasks=self.active_tasks,
                    all_procs=procs,
                )
            if blockers:
                raise RuntimeError("; ".join(blockers))

        if "backup_root" in updates:
            raw_bkp = str(updates["backup_root"] or "").strip()
            with self._mgr_lock:
                old_bkp = str(self.manager.settings.get("backup_root") or "").strip()
                profiles_dir = self.manager.profiles_dir
            if self.active_tasks > 0 and raw_bkp != old_bkp:
                raise RuntimeError(
                    f"{self.active_tasks} background task(s) are currently active. "
                    "Wait or cancel them before changing backup_root."
                )
            if raw_bkp:
                backup.validate_backup_destination(
                    Path(os.path.abspath(raw_bkp)),
                    profiles_dir=profiles_dir,
                    gemini_dir=self._get_main_home() / ".gemini",
                )

        with self._mgr_lock:
            old_mode = self.manager.settings.get("storage_mode")
            old_custom = str(self.manager.settings.get("custom_storage_root") or "").strip()
            res = self.manager.update_settings(updates, active_tasks=self.active_tasks)
            if "window_mode" in res["settings"]:
                self.window_mode = str(res["settings"]["window_mode"])
            storage_changed = (
                res["settings"].get("storage_mode") != old_mode
                or str(res["settings"].get("custom_storage_root") or "").strip() != old_custom
            )
        if storage_changed:
            self.emit_sse("profiles_changed", {"reason": "settings_storage_change"})
        self.emit_sse("status", self.status_snapshot())
        pub_settings = dict(res["settings"])
        pub_settings.pop("hidden_leftover_keys", None)
        return {**res, "settings": pub_settings}

    def reset_app(self, body: dict[str, Any]) -> tuple[int, dict[str, Any], list[tuple[str, str]], bool]:
        """Handle POST /api/app/reset cleanly without deleting ui-profile directly while live."""
        unknown_keys = sorted(set(body.keys()) - ALLOWED_APP_RESET_KEYS)
        if unknown_keys:
            raise backup.ValidationError(
                f"Unexpected field(s) in reset request: {', '.join(unknown_keys)}"
            )

        mode = body.get("mode")
        if not isinstance(mode, str) or mode not in APP_RESET_MODES:
            raise backup.ValidationError(
                "Field 'mode' must be one of: onboarding, settings_cache, full_reset."
            )

        confirmed = bool(_parse_optional_bool(body, "confirmed", False))
        confirm_reset_twice = bool(_parse_optional_bool(body, "confirm_reset_twice", False))
        preserve_storage_pointers = bool(
            _parse_optional_bool(body, "preserve_storage_pointers", False)
        )
        notify_on_complete = bool(_parse_optional_bool(body, "notify_on_complete", True))

        if mode == "onboarding":
            with self._mgr_lock:
                res = self.manager.update_settings({"onboarding_done": False})
            self.emit_sse("status", self.status_snapshot())
            return (
                200,
                {
                    "ok": True,
                    "mode": "onboarding",
                    "will_shutdown": False,
                    "settings": res["settings"],
                },
                [],
                False,
            )

        if not confirmed:
            raise backup.ValidationError("Reset requires explicit confirmed=true.")
        if mode == "full_reset" and not confirm_reset_twice:
            raise backup.ValidationError(
                "Full reset requires explicit confirm_reset_twice=true."
            )

        with self._lifecycle_lock:
            if self._reset_pending:
                return (
                    409,
                    {
                        "ok": False,
                        "code": "reset_in_progress",
                        "error": "A reset is already in progress.",
                    },
                    [],
                    False,
                )
            running_tasks = self.active_tasks
            if running_tasks > 0:
                return (
                    409,
                    {
                        "ok": False,
                        "code": "tasks_active",
                        "error": f"{running_tasks} background task(s) are currently active. Wait or cancel them first.",
                    },
                    [],
                    False,
                )
            self._reset_pending = True

        helper_mode = f"{mode}_keep_paths" if preserve_storage_pointers else mode
        with self._mgr_lock:
            settings_path = self.manager.settings_path
            settings_lock_path = settings_path.with_name("settings.json.lock")
            storage_root = self.manager.storage_root
            profiles_dir = self.manager.profiles_dir
            registry_path = self.manager.registry_path
            manager_log_dir = self.manager.log_path.parent
        backup_root = self._get_backup_root()

        targets: list[str] = []
        if not preserve_storage_pointers:
            targets.append(str(settings_path))
            targets.append(str(settings_lock_path))
        targets.append(str(self.ui_profile_dir))
        if mode == "full_reset":
            targets.append(str(self.log_dir))
            targets.append(str(manager_log_dir))

        protected: list[str] = [
            str(profiles_dir),
            str(registry_path),
            str(storage_root / "registry.json.bak"),
            str(backup_root),
            str(self._get_main_home() / ".gemini"),
        ]
        if preserve_storage_pointers:
            protected.insert(0, str(settings_path))

        cli_script = self.app_dir / "ag_cli.py"
        if not cli_script.is_file():
            cli_script = APP_DIR_DEFAULT / "ag_cli.py"

        try:
            self._reset_spawner(Path(sys.executable), cli_script, helper_mode, os.getpid())
        except Exception as exc:
            with self._lifecycle_lock:
                self._reset_pending = False
            LOGGER.exception("Failed to spawn detached reset cleanup helper")
            return (
                500,
                {
                    "ok": False,
                    "code": "cleanup_spawn_failed",
                    "error": f"Failed to launch reset cleanup helper: {exc}",
                },
                [],
                False,
            )

        if preserve_storage_pointers:
            with self._mgr_lock:
                kept = self.manager._default_settings()
                for k in ("storage_mode", "custom_storage_root", "recent_roots", "backup_root"):
                    val = self.manager.settings.get(k, kept[k])
                    kept[k] = list(val) if k == "recent_roots" and isinstance(val, list) else val
                kept["onboarding_done"] = False
                self.manager.settings = kept
                self.manager.save_settings()

        self.emit_sse(
            "app_reset",
            {
                "mode": mode,
                "window_mode": self._effective_window_mode,
                "will_shutdown": True,
            },
        )
        with self._auth_lock:
            self._sessions.clear()
            self._boot_codes.clear()

        clear_cookie = f"{SESSION_COOKIE_NAME}=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/"
        payload = {
            "ok": True,
            "mode": mode,
            "helper_mode": helper_mode,
            "preserve_storage_pointers": preserve_storage_pointers,
            "notify_on_complete": notify_on_complete,
            "window_mode": self._effective_window_mode,
            "will_shutdown": True,
            "targets": targets,
            "protected": protected,
        }
        return 200, payload, [("Set-Cookie", clear_cookie)], True

    def switch_storage_root(self, new_root: str, strategy: str) -> dict[str, Any]:
        procs = self._list_procs()
        with self._mgr_lock:
            res = self.manager.switch_storage_root(
                new_root,
                strategy,
                active_tasks=self.active_tasks,
                all_procs=procs,
            )
        self.emit_sse("profiles_changed", {"reason": "storage_switch"})
        self.emit_sse("status", self.status_snapshot())
        return res

    def create_profile(self, body: dict[str, Any]) -> dict[str, Any]:
        name = str(body.get("name") or "").strip()
        if not name:
            raise backup.ValidationError("Profile 'name' is required.")
        with self._mgr_lock:
            rec, warns = self.manager.create_profile(
                name=name,
                mode=body.get("mode"),
                target=body.get("target"),
                isolation_mode=body.get("isolation_mode"),
                color=body.get("color"),
                icon=body.get("icon"),
                badge_label=str(body.get("badge_label") or ""),
                notes=str(body.get("notes") or ""),
                create_shortcuts=bool(body.get("create_shortcuts", True)),
            )
        self.emit_sse("profiles_changed", {"reason": "create", "profile_id": rec.id})
        return {"profile": rec.to_dict(), "warnings": warns}

    def batch_create_profiles(self, body: dict[str, Any]) -> dict[str, Any]:
        try:
            count = int(body.get("count", 0))
        except (TypeError, ValueError):
            raise backup.ValidationError("'count' must be an integer between 1 and 50.")
        prefix = str(body.get("prefix") or "Profile")
        with self._mgr_lock:
            recs, warns = self.manager.batch_create_profiles(
                count=count,
                prefix=prefix,
                mode=body.get("mode"),
                target=body.get("target"),
                isolation_mode=body.get("isolation_mode"),
                color=body.get("color"),
                icon=body.get("icon"),
                badge_label=str(body.get("badge_label") or ""),
                create_shortcuts=bool(body.get("create_shortcuts", True)),
            )
        self.emit_sse("profiles_changed", {"reason": "batch_create", "count": len(recs)})
        return {"profiles": [r.to_dict() for r in recs], "warnings": warns}

    def update_profile(self, profile_id: str, body: dict[str, Any]) -> dict[str, Any]:
        with self._mgr_lock:
            if self.manager.get_profile(profile_id) is None:
                raise FileNotFoundError(f"Profile ID '{profile_id}' not found.")
            warns = self.manager.update_profile(
                profile_id,
                name=body.get("name") if "name" in body else None,
                color=body.get("color") if "color" in body else None,
                icon=body.get("icon") if "icon" in body else None,
                badge_label=body.get("badge_label") if "badge_label" in body else None,
                notes=body.get("notes") if "notes" in body else None,
                target=body.get("target") if "target" in body else None,
                isolation_mode=body.get("isolation_mode") if "isolation_mode" in body else None,
                update_shortcut=bool(body.get("update_shortcut", False)),
            )
            rec = self.manager.get_profile(profile_id)
        self.emit_sse("profiles_changed", {"reason": "update", "profile_id": profile_id})
        return {"profile": rec.to_dict() if rec else None, "warnings": warns}

    def delete_profile(self, profile_id: str, delete_files: bool | None = None) -> dict[str, Any]:
        procs = self._list_procs()
        with self._mgr_lock:
            if self.manager.get_profile(profile_id) is None:
                raise FileNotFoundError(f"Profile ID '{profile_id}' not found.")
            res = self.manager.delete_profile(
                profile_id,
                delete_files=delete_files,
                active_tasks=self.active_tasks,
                all_procs=procs,
            )
        self.emit_sse("profiles_changed", {"reason": "delete", "profile_id": profile_id})
        return res

    def relink_unlinked_profile(
        self,
        profile_id: str,
        *,
        create_shortcuts: bool = False,
    ) -> dict[str, Any]:
        with self._mgr_lock:
            rec, warns = self.manager.relink_unlinked_profile(
                profile_id,
                create_shortcuts=create_shortcuts,
            )
        self.emit_sse("profiles_changed", {"reason": "relink_unlinked", "profile_id": rec.id})
        return {"profile": rec.to_dict(), "warnings": warns}

    def delete_unlinked_profile(self, profile_id: str) -> dict[str, Any]:
        procs = self._list_procs()
        with self._mgr_lock:
            res = self.manager.delete_unlinked_profile(
                profile_id,
                active_tasks=self.active_tasks,
                all_procs=procs,
            )
        self.emit_sse("profiles_changed", {"reason": "delete_unlinked", "profile_id": profile_id})
        return res

    def hide_leftover_button(self) -> dict[str, Any]:
        with self._mgr_lock:
            snap = self.manager.hide_leftover_button()
        summary = {k: v for k, v in snap.items() if k != "current_keys"}
        self.emit_sse("profiles_changed", {"reason": "leftovers_hidden"})
        return {"leftover_summary": summary}

    def show_leftover_button(self) -> dict[str, Any]:
        with self._mgr_lock:
            snap = self.manager.show_leftover_button()
        summary = {k: v for k, v in snap.items() if k != "current_keys"}
        self.emit_sse("profiles_changed", {"reason": "leftovers_shown"})
        return {"leftover_summary": summary}

    def launch_profile(self, profile_id: str, body: dict[str, Any]) -> dict[str, Any]:
        extra_args = body.get("extra_args")
        if extra_args is not None:
            if not isinstance(extra_args, list):
                raise backup.ValidationError("'extra_args' must be a list of strings.")
            if len(extra_args) > 0:
                raise backup.ValidationError("Caller-supplied 'extra_args' are not allowed.")
        with self._mgr_lock:
            if self.manager.get_profile(profile_id) is None:
                raise FileNotFoundError(f"Profile ID '{profile_id}' not found.")
            res = self.manager.launch_profile(
                profile_id,
                extra_args=None,
                skip_compat_check=bool(body.get("skip_compat_check", False)),
            )
        self.emit_sse("status", self.status_snapshot())
        return res

    def clone_profile(self, profile_id: str, body: dict[str, Any]) -> dict[str, Any]:
        new_name = str(body.get("name") or body.get("new_name") or "").strip()
        if not new_name:
            raise backup.ValidationError("Clone 'name' is required.")
        procs = self._list_procs()
        with self._mgr_lock:
            if self.manager.get_profile(profile_id) is None:
                raise FileNotFoundError(f"Profile ID '{profile_id}' not found.")
            rec, warns = self.manager.clone_profile(
                profile_id,
                new_name,
                create_shortcuts=bool(body.get("create_shortcuts", True)),
                active_tasks=self.active_tasks,
                all_procs=procs,
            )
        self.emit_sse("profiles_changed", {"reason": "clone", "profile_id": rec.id})
        return {"profile": rec.to_dict(), "warnings": warns}

    def repair_shortcuts(self, profile_id: str | None) -> dict[str, Any]:
        with self._mgr_lock:
            if profile_id is not None and self.manager.get_profile(profile_id) is None:
                raise FileNotFoundError(f"Profile ID '{profile_id}' not found.")
            return self.manager.repair_shortcuts(profile_id=profile_id)

    def get_profile_details(self, profile_id: str, *, compute_size: bool = False) -> dict[str, Any]:
        procs = self._list_procs()
        with self._mgr_lock:
            rec = self.manager.get_profile(profile_id)
            if rec is None:
                raise FileNotFoundError(f"Profile ID '{profile_id}' not found.")
            sc_map = core.scan_shortcuts_by_profile_id()
            return self.manager.get_profile_details(
                rec,
                all_procs=procs,
                shortcuts_map=sc_map,
                compute_size=compute_size,
            )

    def import_legacy(self, body: dict[str, Any]) -> dict[str, Any]:
        raw_root = str(body.get("legacy_root") or "").strip()
        legacy_root = Path(raw_root) if raw_root else None
        with self._mgr_lock:
            imported, warns = self.manager.import_legacy_profiles(
                legacy_root=legacy_root,
                skip_empty=bool(body.get("skip_empty", True)),
                create_shortcuts=bool(body.get("create_shortcuts", False)),
            )
        self.emit_sse("profiles_changed", {"reason": "import_legacy", "count": len(imported)})
        return {"imported": [p.to_dict() for p in imported], "warnings": warns}

    def run_doctor(self) -> dict[str, Any]:
        with self._mgr_lock:
            return self.manager.run_doctor()

    def get_license_info(self) -> dict[str, Any]:
        license_text = ""
        for cand_root in (self.app_dir, APP_DIR_DEFAULT):
            lp = cand_root / "LICENSE"
            if lp.is_file() and not win.is_reparse_point(lp):
                if lp.resolve(strict=False).is_relative_to(cand_root.resolve(strict=False)):
                    license_text = lp.read_text(encoding="utf-8", errors="replace")
                    break
        return {
            "ok": True,
            "app_name": core.APP_NAME,
            "app_version": core.APP_VERSION,
            "author_name": core.AUTHOR_NAME,
            "author_url": core.AUTHOR_URL,
            "repo_url": core.REPO_URL,
            "license_name": core.LICENSE_NAME,
            "license_url": core.LICENSE_URL,
            "required_notice": f"Required Notice: Copyright (c) 2026 {core.AUTHOR_NAME} ({core.AUTHOR_URL})",
            "license_text": license_text,
        }

    def trigger_admin_repair(self) -> tuple[bool, str]:
        """Invoke ONLY the discrete DACL repair helper via ShellExecuteW('runas')."""
        cli_script = self.app_dir / "ag_cli.py"
        if not cli_script.is_file():
            cli_script = APP_DIR_DEFAULT / "ag_cli.py"
        return win.launch_elevated_admin_repair(
            sys.executable,
            cli_script,
            self.app_dir,
            target_user_sid=win.get_current_user_sid(),
        )

    def list_conversations(
        self,
        *,
        source: str,
        limit: int,
        offset: int,
        q: str,
        include_sub: bool,
        target: str | None,
    ) -> dict[str, Any]:
        _, src_dir, _ = self._resolve_target_endpoint(source)
        target_dir: Path | None = None
        if target:
            _, target_dir, _ = self._resolve_target_endpoint(target)
        return backup.list_conversations(
            src_dir,
            limit=limit,
            offset=offset,
            q=q,
            include_sub=include_sub,
            target_dir=target_dir,
        )

    def list_backups(self) -> dict[str, Any]:
        bkp_root = self._get_backup_root()
        items = backup.list_backups(bkp_root, include_safety=True)
        failed = [str(p) for p in backup.list_failed_backups(bkp_root)]
        return {
            "ok": True,
            "backup_root": str(bkp_root),
            "backups": items,
            "failed_backups": failed,
        }

    def start_backup_job(self, body: dict[str, Any]) -> dict[str, Any]:
        scope = str(body.get("scope") or "main").strip()
        if scope not in ("main", "all") and not core.is_valid_profile_id(scope):
            raise backup.ValidationError(f"Invalid backup scope '{scope}': expected 'main', 'all', or p-<8hex>.")
        bkp_root = self._get_backup_root()
        with self._mgr_lock:
            profiles_dir = self.manager.profiles_dir
            keep_count = int(self.manager.settings.get("backup_keep_count", backup.DEFAULT_KEEP_COUNT))
        backup.validate_backup_destination(
            bkp_root,
            profiles_dir=profiles_dir,
            gemini_dir=self._get_main_home() / ".gemini",
        )

        # Validate profile existence & closed-process gate synchronously before queuing job
        procs = self._list_procs()
        if core.is_valid_profile_id(scope):
            with self._mgr_lock:
                rec = self.manager.get_profile(scope)
                if rec is None:
                    raise FileNotFoundError(f"Profile ID '{scope}' not found.")
                pdir = self.manager.resolve_profile_dir(rec)
            backup.assert_target_closed(
                "profile",
                profile_dir=pdir,
                profile_id=scope,
                profile_manager=self.manager,
                all_procs=procs,
                skip_process_check=self._skip_process_check,
            )
        else:
            backup.assert_target_closed(
                scope,
                profile_manager=self.manager,
                all_procs=procs,
                skip_process_check=self._skip_process_check,
            )

        include_secrets_config = bool(body.get("include_secrets_config", False))
        include_ide = bool(body.get("include_ide", True))
        include_agents_skills = bool(body.get("include_agents_skills", True))
        main_home = self._get_main_home()

        job = self._create_job("backup", message=f"Backing up ({scope})...")

        def _work(cancel_check: Any, on_progress: Any, _on_phase: Any) -> dict[str, Any]:
            res = backup.create_backup(
                bkp_root,
                scope=scope,
                source_home=main_home,
                profile_manager=self.manager,
                include_secrets_config=include_secrets_config,
                include_ide=include_ide,
                include_agents_skills=include_agents_skills,
                keep_count=keep_count,
                cancel_check=cancel_check,
                on_progress=on_progress,
                skip_process_check=self._skip_process_check,
                all_procs=procs,
            )
            return res

        return self._run_job_thread(job, _work, emit_profiles_changed_on_done=True)

    def start_verify_job(self, body: dict[str, Any]) -> dict[str, Any]:
        bkp_dir = self._resolve_backup_dir_confined(body)
        if not bkp_dir.is_dir():
            raise FileNotFoundError(f"Backup snapshot not found: {bkp_dir.name}")
        job = self._create_job("verify", message=f"Verifying {bkp_dir.name}...")

        def _work(cancel_check: Any, _on_progress: Any, _on_phase: Any) -> dict[str, Any]:
            return backup.verify_backup(bkp_dir, cancel_check=cancel_check)

        return self._run_job_thread(job, _work)

    def preview_transfer(self, body: dict[str, Any]) -> dict[str, Any]:
        src_ref = str(body.get("source") or "").strip()
        dst_ref = str(body.get("target") or "").strip()
        if not src_ref or not dst_ref:
            raise backup.ValidationError("Both 'source' and 'target' are required.")
        _, src_dir, _ = self._resolve_target_endpoint(src_ref)
        _, dst_dir, _ = self._resolve_target_endpoint(dst_ref)

        conv_ids = body.get("conversation_ids")
        if conv_ids is not None:
            if not isinstance(conv_ids, list):
                raise backup.ValidationError("'conversation_ids' must be a list of UUID strings or null.")
            conv_ids = [str(cid) for cid in conv_ids]

        return backup.preview_transfer(
            src_dir,
            dst_dir,
            conversation_ids=conv_ids,
            mode=str(body.get("mode") or "copy"),
            include_subagents=bool(body.get("include_subagents", True)),
            sync_projects=bool(body.get("sync_projects", True)),
            sync_media_cas=bool(body.get("sync_media_cas", False)),
            rewrite_uris=body.get("rewrite_uris"),
            source_home=body.get("source_home"),
            target_home=body.get("target_home"),
        )

    def start_transfer_job(self, body: dict[str, Any]) -> dict[str, Any]:
        mode = str(body.get("mode") or "copy").strip().lower()
        if mode not in ("copy", "merge", "move", "restore"):
            raise backup.ValidationError(f"Unsupported transfer mode '{mode}'.")

        procs = self._list_procs()

        if mode == "restore":
            bkp_dir = self._resolve_backup_dir_confined(body)
            if not bkp_dir.is_dir():
                raise FileNotFoundError(f"Backup snapshot not found: {bkp_dir.name}")
            target_ref = str(body.get("target") or "main").strip()
            t_kind, t_home, t_pid = self._resolve_target_endpoint(target_ref)
            confirmed = _parse_optional_bool(body, "confirmed", False)
            if confirmed is not True:
                raise backup.ValidationError("Restore requires explicit confirmed=true.")
            backup.assert_target_closed(
                t_kind,
                profile_dir=t_home if t_kind == "profile" else None,
                profile_id=t_pid,
                profile_manager=self.manager,
                all_procs=procs,
                skip_process_check=self._skip_process_check,
            )
            bkp_root = self._get_backup_root()
            subpath = body.get("backup_subpath")
            installs = core.detect_antigravity_installs()
            installed_ag_ver = str(installs.get("app_version") or installs.get("ide_version") or "").strip()
            job = self._create_job("restore", message=f"Restoring {bkp_dir.name} to {target_ref}...")

            def _work_restore(cancel_check: Any, _on_progress: Any, on_phase: Any) -> dict[str, Any]:
                on_phase("restoring", cancel_locked=False)
                return backup.restore_backup(
                    bkp_dir,
                    t_home,
                    target_kind=t_kind,
                    profile_id=t_pid,
                    backup_subpath=str(subpath) if subpath else None,
                    safety_backup_root=bkp_root,
                    app_fallback_dir=self.data_dir,
                    confirmed=True,
                    installed_ag_version=installed_ag_ver,
                    cancel_check=cancel_check,
                    skip_process_check=self._skip_process_check,
                    all_procs=procs,
                    profile_manager=self.manager,
                )

            return self._run_job_thread(job, _work_restore, emit_profiles_changed_on_done=True)

        # copy | merge | move
        src_ref = str(body.get("source") or "").strip()
        dst_ref = str(body.get("target") or "").strip()
        if not src_ref or not dst_ref:
            raise backup.ValidationError("Both 'source' and 'target' are required.")
        s_kind, s_home, s_pid = self._resolve_target_endpoint(src_ref)
        t_kind, t_home, t_pid = self._resolve_target_endpoint(dst_ref)

        confirm_move = bool(_parse_optional_bool(body, "confirm_move", False))
        confirm_move_twice = bool(_parse_optional_bool(body, "confirm_move_twice", False))
        if mode == "move" and (not confirm_move or not confirm_move_twice):
            raise backup.ValidationError("Move requires both confirm_move=true and confirm_move_twice=true.")

        conv_ids = body.get("conversation_ids")
        if conv_ids is not None:
            if not isinstance(conv_ids, list):
                raise backup.ValidationError("'conversation_ids' must be a list of UUID strings or null.")
            conv_ids = [backup.validate_conversation_id(str(cid)) for cid in conv_ids]

        backup.assert_target_closed(
            t_kind,
            profile_dir=t_home if t_kind == "profile" else None,
            profile_id=t_pid,
            profile_manager=self.manager,
            all_procs=procs,
            skip_process_check=self._skip_process_check,
        )
        if mode == "move":
            backup.assert_target_closed(
                s_kind,
                profile_dir=s_home if s_kind == "profile" else None,
                profile_id=s_pid,
                profile_manager=self.manager,
                all_procs=procs,
                skip_process_check=self._skip_process_check,
            )

        bkp_root = self._get_backup_root()
        job = self._create_job("transfer", message=f"Transferring ({mode}) {src_ref} -> {dst_ref}...")

        def _work_transfer(cancel_check: Any, on_progress: Any, on_phase: Any) -> dict[str, Any]:
            return backup.execute_transfer(
                s_home,
                t_home,
                conversation_ids=conv_ids,
                mode=mode,
                include_subagents=bool(body.get("include_subagents", True)),
                sync_projects=bool(body.get("sync_projects", True)),
                sync_media_cas=bool(body.get("sync_media_cas", False)),
                rewrite_uris=body.get("rewrite_uris"),
                source_home=body.get("source_home"),
                target_home=body.get("target_home"),
                confirm_move=confirm_move,
                confirm_move_twice=confirm_move_twice,
                skip_process_check=self._skip_process_check,
                source_target_kind=s_kind,
                target_target_kind=t_kind,
                source_profile_id=s_pid,
                target_profile_id=t_pid,
                safety_backup_root=bkp_root,
                app_fallback_dir=self.data_dir,
                cancel_check=cancel_check,
                on_phase=on_phase,
                on_progress=on_progress,
                all_procs=procs,
                profile_manager=self.manager,
            )

        return self._run_job_thread(job, _work_transfer, emit_profiles_changed_on_done=True)


# ---------------------------------------------------------------------------
# CLI Entrypoint (with NamedMutex + SID-Restricted Named Pipe Single Instance)
# ---------------------------------------------------------------------------


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ag_server.py",
        description=f"{core.APP_NAME} local control-center server (v{core.APP_VERSION}).",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Start server without launching Edge/Chrome or browser tab.",
    )
    parser.add_argument(
        "--window-mode",
        choices=list(core.SUPPORTED_WINDOW_MODES),
        default=None,
        help="Override window launch mode ('app' or 'tab').",
    )
    parser.add_argument(
        "--app-dir",
        default="",
        help="Application root directory (defaults to script directory).",
    )
    parser.add_argument(
        "--data-dir",
        default="",
        help="Bootstrap data directory (defaults to <app_dir>/data).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Optional port override on 127.0.0.1 (default 0 = ephemeral OS port).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    # Keep stdio non-None for argparse while avoiding opening server.log before
    # waiting on any in-flight post-exit reset cleanup mutex.
    orig_stdout, orig_stderr = sys.stdout, sys.stderr
    try:
        if sys.stdout is None:
            sys.stdout = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
        if sys.stderr is None:
            sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
        args = _build_cli_parser().parse_args(argv)
    finally:
        if sys.stdout is not orig_stdout and sys.stdout is not None:
            sys.stdout.close()
        if sys.stderr is not orig_stderr and sys.stderr is not None:
            sys.stderr.close()
        sys.stdout, sys.stderr = orig_stdout, orig_stderr

    app_dir = Path(args.app_dir).resolve() if args.app_dir else APP_DIR_DEFAULT
    data_dir = Path(args.data_dir).resolve() if args.data_dir else (app_dir / core.PORTABLE_STORAGE_DIR_NAME)

    app_hash = compute_app_hash(app_dir)
    # Wait briefly if a post-exit reset cleanup helper is still finishing
    win.wait_for_mutex_release(f"Local\\MultiAntigravity_ResetCleanup_{app_hash}", timeout_s=5.0)

    # Install pythonw.exe safety after any in-flight reset cleanup finishes
    log_path = configure_server_safety(show_crash_dialog=True)

    mutex_name = f"Local\\MultiAntigravity_{app_hash}"
    pipe_name = f"MultiAntigravity_{app_hash}"

    mutex = win.NamedMutex(mutex_name)
    if not mutex.acquire():
        # Already running: ask existing instance over SID-restricted pipe for a fresh /#boot= URL
        resp = win.send_pipe_message(pipe_name, {"action": "open_window"}, timeout_ms=3000)
        if isinstance(resp, dict) and resp.get("ok") and resp.get("url"):
            if not args.no_browser:
                mode = args.window_mode or str(resp.get("window_mode") or "app")
                launch_ui_browser(str(resp["url"]), window_mode=mode)
            return 0
        win.show_message_box(
            core.APP_NAME,
            f"{core.APP_NAME} is already running, but could not open a new window.\n\nLog: {log_path or 'none'}",
            win.MB_OK | win.MB_ICONINFORMATION,
        )
        return 1

    server: AppServer | None = None
    pipe_server: win.SingleInstancePipeServer | None = None
    try:
        server = AppServer(
            app_dir=app_dir,
            data_dir=data_dir,
            port=args.port,
            window_mode=args.window_mode,
            open_browser=(not args.no_browser),
            show_crash_dialog=True,
        )

        def _handle_pipe(req: dict[str, Any]) -> dict[str, Any]:
            action = str(req.get("action") or "")
            if action == "open_window" and server is not None:
                return {
                    "ok": True,
                    "url": server.mint_launch_url(),
                    "window_mode": server.window_mode,
                }
            if action == "ping" and server is not None:
                return {"ok": True, "port": server.port}
            return {"ok": False, "error": "Unknown pipe action."}

        pipe_server = win.SingleInstancePipeServer(pipe_name, _handle_pipe)
        pipe_server.start()

        LOGGER.info("Starting %s v%s on http://%s:%d", core.APP_NAME, core.APP_VERSION, BIND_HOST, server.port)
        server.serve_forever()
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        LOGGER.exception("Fatal error in ag_server.py")
        win.show_message_box(
            core.APP_NAME,
            f"Could not start {core.APP_NAME}:\n\n{exc}\n\nLog: {log_path or 'none'}",
            win.MB_OK | win.MB_ICONERROR,
        )
        return 1
    finally:
        if pipe_server is not None:
            pipe_server.stop()
        if server is not None:
            server.close()
        mutex.release()


if __name__ == "__main__":
    raise SystemExit(main())
