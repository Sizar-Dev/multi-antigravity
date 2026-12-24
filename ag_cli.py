#!/usr/bin/env python3
"""
CLI & headless shortcut launcher for Multi-Antigravity (zero external dependencies).

Required Notice: Copyright (c) 2026 Sizar-Dev (https://github.com/Sizar-Dev)
Licensed under the PolyForm Noncommercial License 1.0.0.

Usage:
  python ag_cli.py --list [--folder <storage_root>] [--json]
  pythonw ag_cli.py --launch-id p-a1b2c3d4 [--folder <storage_root>]
  python ag_cli.py --doctor [--folder <storage_root>] [--json]
  python ag_cli.py --check-compat [--json]
  python ag_cli.py --repair-shortcuts [--folder <storage_root>]
  python ag_cli.py --admin-repair --app-dir <dir> --target-user-sid <S-1-5-...>
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Sequence

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import ag_core as core
import ag_platform_win as win


def _configure_stdio_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _make_manager(folder: str | None = None, app_dir: str | None = None) -> core.ProfileManager:
    resolved_app = Path(app_dir).resolve() if app_dir else APP_DIR
    override = Path(folder).resolve() if folder else None
    return core.ProfileManager(app_dir=resolved_app, storage_root_override=override)


def _headless_log_dir() -> Path:
    return win.get_real_local_appdata() / core.APP_NAME / "logs"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ag_cli.py",
        description=f"{core.APP_NAME} CLI & rename-safe shortcut launcher (v{core.APP_VERSION}).",
    )
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument(
        "--launch-id",
        metavar="ID",
        help="Launch a profile by its immutable ID (e.g. p-a1b2c3d4).",
    )
    action.add_argument(
        "--list",
        action="store_true",
        help="List all registered profiles.",
    )
    action.add_argument(
        "--doctor",
        action="store_true",
        help="Run a read-only environment and isolation audit.",
    )
    action.add_argument(
        "--check-compat",
        action="store_true",
        help="Inspect Antigravity version and isolation marker compatibility.",
    )
    action.add_argument(
        "--repair-shortcuts",
        action="store_true",
        help="Inspect and repair profile .lnk shortcuts.",
    )
    action.add_argument(
        "--admin-repair",
        action="store_true",
        help="Run discrete DACL repair helper (requires --app-dir and --target-user-sid).",
    )
    action.add_argument(
        "--cleanup-reset",
        choices=list(win.RESET_CLEANUP_MODES),
        default=None,
        help="Run post-exit reset cleanup helper (accepts no filesystem paths).",
    )

    parser.add_argument(
        "--wait-pid",
        type=int,
        default=0,
        help="Process ID to wait for exit before running --cleanup-reset.",
    )

    parser.add_argument(
        "--folder",
        metavar="PATH",
        default="",
        help="Optional profile storage root folder override (does not modify settings.json).",
    )
    parser.add_argument(
        "--app-dir",
        metavar="DIR",
        default="",
        help="Application directory (required with --admin-repair).",
    )
    parser.add_argument(
        "--target-user-sid",
        metavar="SID",
        default="",
        help="Standard user Windows SID (required with --admin-repair).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON output for --list, --doctor, or --check-compat.",
    )
    return parser


def _cmd_launch_id(args: argparse.Namespace) -> int:
    log_path = win.install_pythonw_safety(
        _headless_log_dir(),
        app_title=core.APP_NAME,
        log_name="cli-launch.log",
        show_crash_dialog=True,
    )
    pid_str = (args.launch_id or "").strip()
    if not core.is_valid_profile_id(pid_str):
        msg = f"Invalid profile ID format: '{pid_str}'. Expected p-<8 lowercase hex>."
        win.show_message_box(core.APP_NAME, f"{msg}\n\nLog: {log_path}", win.MB_OK | win.MB_ICONERROR)
        print(msg, file=sys.stderr)
        return 2

    try:
        mgr = _make_manager(folder=args.folder or None, app_dir=args.app_dir or None)
        res = mgr.launch_profile(pid_str)
    except Exception as exc:
        msg = f"Could not launch profile {pid_str}:\n\n{exc}\n\nLog: {log_path}"
        win.show_message_box(core.APP_NAME, msg, win.MB_OK | win.MB_ICONERROR)
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    warns = res.get("warnings") or []
    compat_status = str(res.get("compat_status") or "")
    if warns and (compat_status == "incompatible" or any("updater" in w.lower() for w in warns)):
        win.show_message_box(
            f"{core.APP_NAME} — Warning",
            "\n\n".join(str(w) for w in warns),
            win.MB_OK | win.MB_ICONWARNING,
        )

    print(f"Launched {pid_str} (PID={res['pid']}, compat={compat_status})")
    for w in warns:
        print(f"WARNING: {w}", file=sys.stderr)
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    mgr = _make_manager(folder=args.folder or None, app_dir=args.app_dir or None)
    if args.json:
        payload = {
            "storage_root": str(mgr.storage_root),
            "schema_version": core.REGISTRY_SCHEMA,
            "profiles": [p.to_dict() for p in mgr.profiles],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    if not mgr.profiles:
        print(f"No profiles registered in {mgr.storage_root}")
        return 0

    for rec in mgr.profiles:
        ext_tag = " [external]" if rec.is_external else ""
        label_tag = f" [{rec.badge_label}]" if rec.badge_label else ""
        print(
            f"{rec.id}  {rec.name}{label_tag}{ext_tag}  "
            f"mode={rec.mode}  target={rec.target}  iso={rec.isolation_mode}  path={rec.path}"
        )
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    mgr = _make_manager(folder=args.folder or None, app_dir=args.app_dir or None)
    report = mgr.run_doctor()
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        for item in report.get("checks", []):
            print(f"[{item['level']:4s}] {item['area']}: {item['message']}")
    has_fail = any(c.get("level") == "FAIL" for c in report.get("checks", []))
    return 1 if has_fail else 0


def _cmd_check_compat(args: argparse.Namespace) -> int:
    compat = core.inspect_antigravity_compatibility()
    if args.json:
        print(json.dumps(compat, indent=2, ensure_ascii=False))
    else:
        print(f"{compat['badge']} ({compat['status']})")
        print(f"EN: {compat['summary_en']}")
        print(f"FR: {compat['summary_fr']}")
        print(f"AR: {compat['summary_ar']}")
        for iss in compat.get("issues", []):
            print(f"ISSUE: {iss}")
        for wrn in compat.get("warnings", []):
            print(f"WARN: {wrn}")
        for diag in compat.get("diagnostics", []):
            print(f"NOTE: {diag}")
    return 2 if compat["status"] in ("incompatible", "missing") else 0


def _cmd_repair_shortcuts(args: argparse.Namespace) -> int:
    mgr = _make_manager(folder=args.folder or None, app_dir=args.app_dir or None)
    res = mgr.repair_shortcuts()
    print(
        f"Shortcuts repaired={res['repaired']} created={res['created']} "
        f"unchanged={res['unchanged']} warnings={len(res['warnings'])}"
    )
    for w in res["warnings"]:
        print(f"WARNING: {w}", file=sys.stderr)
    return 1 if res["warnings"] else 0


def _cmd_admin_repair(args: argparse.Namespace) -> int:
    if not args.app_dir or not args.target_user_sid:
        print(
            "Error: --admin-repair requires both --app-dir <dir> and --target-user-sid <sid>.",
            file=sys.stderr,
        )
        return 2
    ok, msg = win.run_admin_repair_dacls(Path(args.app_dir), args.target_user_sid)
    stream = sys.stdout if ok else sys.stderr
    print(msg, file=stream)
    return 0 if ok else 2


def _cmd_cleanup_reset(args: argparse.Namespace) -> int:
    if args.folder or args.app_dir or args.target_user_sid:
        print(
            "Error: --cleanup-reset does not accept filesystem paths or SID arguments.",
            file=sys.stderr,
        )
        return 2
    if int(args.wait_pid) < 0:
        print("Error: --wait-pid must be >= 0.", file=sys.stderr)
        return 2

    app_dir = APP_DIR
    bootstrap_dir = app_dir / core.PORTABLE_STORAGE_DIR_NAME
    local_appdata_dir = win.get_real_local_appdata() / core.APP_NAME
    res = core.run_reset_cleanup_targets(
        app_dir,
        bootstrap_dir,
        local_appdata_dir,
        args.cleanup_reset,
        int(args.wait_pid),
        notify=True,
        check_ui_procs=True,
    )
    return 0 if res.get("ok") else 1


def main(argv: Sequence[str] | None = None) -> int:
    _configure_stdio_utf8()
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.launch_id is not None:
        return _cmd_launch_id(args)
    if args.list:
        return _cmd_list(args)
    if args.doctor:
        return _cmd_doctor(args)
    if args.check_compat:
        return _cmd_check_compat(args)
    if args.repair_shortcuts:
        return _cmd_repair_shortcuts(args)
    if args.admin_repair:
        return _cmd_admin_repair(args)
    if args.cleanup_reset is not None:
        return _cmd_cleanup_reset(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
