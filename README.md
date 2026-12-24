# Multi-Antigravity

**English** · [Français](README.fr.md) · [العربية](README.ar.md)

Run multiple isolated Google Antigravity accounts side by side on Windows 10/11 without cross-account sign-outs, monitor compatibility across Antigravity updates, and safely back up, verify, restore, or transfer conversations — completely offline, with zero external Python packages and zero login credentials copied.

> **Version:** `v1.0.0` · **Platform:** Windows 10 / 11 · **Verified Baseline:** Google Antigravity `v2.43.1` (December 2026)  
> **Offline Manual:** Open [guide.html](guide.html) directly anytime (works with Python closed).  
> **License:** Source-available, non-commercial ([PolyForm Noncommercial License 1.0.0](LICENSE) — not an OSI-approved license).

---

## Key Features

### Multi-Profile & Account Isolation
- **Simultaneous isolated accounts:** Run personal, work, and client Antigravity accounts at the same time in separate profile folders.
- **Immutable profile IDs & rename-safe shortcuts:** Every profile folder uses a permanent ID (`p-<8 lowercase hex>`). Display names support Unicode, Arabic, French accents, and spaces freely. Creating a profile generates `AG - <name>.lnk` inside OneDrive-aware `Desktop\Antigravity Profiles\` (plus optional Start Menu shortcuts) launching via `--launch-id`, so renaming a profile or manually renaming its `.lnk` file never breaks launching.
- **Clean visual identity:** 8 accessible accent colors, 14 inline SVG icons, optional short label, and notes per profile.
- **Single or batch creation:** Create one profile or use **Batch Create** for **1–50** profiles at once.
- **Clean Clone & junction-safe Delete:** **Clone** strips auth tokens, cookies, and temporary caches by filename. **Delete** blocks while running, walks directories top-down, unlinks NTFS junctions (`mklink /J`) before entering them so main extensions are never wiped, and safely removes both its managed shortcut and any legacy `.lnk` pointing directly to that deleted profile folder (exact-path match, so deleting `profile1` leaves `profile10` untouched).
- **Live Compatibility Guard:** Reads installed `Antigravity.exe` / `Antigravity IDE.exe` versions via Windows PE metadata (`GetFileVersionInfoW`) and performs cached, read-only scans of `resources/bin/language_server.exe` isolation markers against baseline `v2.43.1`. Warns before launch if markers are missing or an updater (`antigravity-updater`) is active.
- **Legacy profile import & shortcut repair:** Non-destructively detects and imports an existing legacy profiles folder (skipping shortcut creation by default to avoid duplicates; optional) and updates launcher paths via **Repair Shortcuts** after moving a portable folder.

### Integrated Backup, Verify, Restore & Safe Chat Transfer
- **Snapshots (`Main`, single `Profile`, or `All`):** Defaults to `<app_dir>\Backups\` right beside the tool (configurable via **Settings & Storage**), saving readable timestamped folders (`backup-YYYY-MM-DD_HH-MM-SS-<4hex>`) alongside `Backups\backup.log` (`START`, milestones, `DEGRADED`, `CANCELLED`, `FAILED`, and `OK` with file count, size, and duration). Uses SQLite Online Backup API (`?mode=ro`, `pages=256`, `PRAGMA quick_check`), fast single-pass streaming SHA-256 hashing while copying into atomic `.partial` staging (`fsync` on `manifest.json` + final atomic rename, `schema_version: 3`), live byte/file progress updates, disk-space preflight, rotation (default `7` healthy snapshots), and optional dismissible backup reminder badges (`7 / 14 / 30 / Off`). If a database is locked, sidecar files (`.db`, `-wal`, `-shm`, `-journal`) are bundled together and flagged `degraded` rather than silently saved incomplete.
- **Full read-only Verify:** Streams 1 MiB SHA-256 hash checks across every file, runs `PRAGMA quick_check` on every `.db`, verifies FTS5 integrity read-only, parses `agyhub_summaries_proto.pb`, checks for stray `-journal` files, and ensures root databases are present.
- **Safe Restore (replace):** Requires the target profile (or Main) to be completely closed (no force bypass). Creates an automatic `pre-restore-safety-*` rollback copy first while preserving fresh sign-in state, `installation_id`, and excluded `config.json` / `mcp_config.json`.
- **Selective Chat Transfer (`Main ↔ Profile` and `Profile ↔ Profile`):** Paginated picker (`50` chats per page) with search and plain labels (**Full chat**, **Title only (no local history)**, **Already exists — skipped**). Automatically bundles linked sub-agent chats (**Include helper chats**, ON by default) by following `parent_conversation_id`, `conversation_parents`, and `battle_id` chains.
- **Copy default vs double-confirmed Move:** **Copy (Safe)** keeps originals intact and skips duplicates. Optional **Move (Double Confirm)** checks free space on both sides, requires warning + double confirmation, creates automatic rollback safety backups on **both** source and target, and uses a 4-phase atomic commit (`.move-quarantine/<tx_id>/`).
- **Safe Cancel / Stop:** Background Backup, Verify, Restore, and Transfer tasks support safe cancellation between items with clean rollback of staging folders and open SQLite transactions. Cancelling a **Backup** immediately deletes its `.partial` folder (no leftover `FAILED-backup-*`) and logs `CANCELLED` in `backup.log`, while real errors preserve `FAILED-backup-*` with `FAILURE_REASON.txt` (capped at `5`) and log `FAILED` without rotating healthy backups. Cancel locks briefly during Move Phase 3 (final source commit) to prevent partial deletion.

### Storage Freedom, Languages & Offline Guide
- **3 equal storage locations** (chosen in first-run onboarding and changeable anytime in **Settings & Storage** with Move / Copy / Connect / Fresh strategies):
  - **Beside This App (Portable):** `<app_dir>\data\profiles\`
  - **Desktop Folder:** `<Desktop>\Multi-Antigravity-Data\profiles\`
  - **Custom Folder:** Any local NTFS/custom folder (drive roots, `.gemini`, system directories, and UNC paths are blocked for safety)
- **Trilingual UI (`EN` / `FR` / `AR`):** Full parity across **Profiles**, **Backups & Transfer**, **Inspector**, **Settings & Storage**, and **Doctor & Help**, with real right-to-left mirroring for Arabic, Western digits (`0-9`), and Dark / Light / System themes.
- **Standalone offline guide:** [guide.html](guide.html) works both inside the control center (served with a per-request CSP nonce) and directly on double-click with Python closed.

---

## Quick Start

### Requirements
- **Windows 10 or Windows 11** (64-bit recommended)
- **Python 3.10+** real installation from `python.org` (with **Add python.exe to PATH** enabled). Microsoft Store `WindowsApps` 0-byte stub aliases are skipped automatically.
- **Zero `pip install`:** Standard library only.
- **Microsoft Edge or Google Chrome** (already installed on Windows) for the chromeless `--app=` desktop window — automatically falls back to your default browser tab (configurable in **Settings & Storage**).

### Launch the Control Center
1. Download or clone this repository into a folder you control (not inside `.gemini` or a protected system folder).
2. Double-click [Run-Multi-Antigravity.bat](Run-Multi-Antigravity.bat).  
   The launcher runs strictly as your **standard Windows user** (no Administrator prompt), finds a real Python 3.10+ interpreter, and opens the control center in an isolated Edge/Chrome `--app=` window.
3. Follow the short 3-step onboarding to pick your **language**, **theme**, and **storage location**.
4. Click **New Profile**, choose a name, color, and icon, then click **Launch** to sign in with a separate Google account.

### Optional Permission Repair Helper
Normal use, launching, NTFS junctions (`mklink /J`), shortcuts, backups, and transfers require **no Administrator rights**. Only if locked folder permissions ever prevent saving inside `data\`, run [Run-As-Admin.bat](Run-As-Admin.bat) (or trigger it from **Settings & Storage**). It captures your standard user SID before UAC elevation, runs `ag_cli.py --admin-repair` strictly to restore standard-user DACL access on `data\`, and exits immediately. It **never** elevates the UI, Edge/Chrome, or Antigravity.

### Command-Line Interface (`ag_cli.py`)
Run `python ag_cli.py --help` to inspect all supported flags:

```text
python ag_cli.py --list [--folder <storage_root>] [--json]
pythonw ag_cli.py --launch-id <p-xxxxxxxx> [--folder <storage_root>]
python ag_cli.py --doctor [--folder <storage_root>] [--json]
python ag_cli.py --check-compat [--json]
python ag_cli.py --repair-shortcuts [--folder <storage_root>]
python ag_cli.py --admin-repair --app-dir <dir> --target-user-sid <S-1-5-...>
```

The local server ([ag_server.py](ag_server.py)) also accepts `--no-browser`, `--window-mode {app,tab}`, `--app-dir`, `--data-dir`, and `--port` (always bound to `127.0.0.1`).

---

## How Isolation, Security & Privacy Work

- **Zero credential reading or copying:** Multi-Antigravity never reads, logs, exports, or copies OAuth tokens, cookies, or Windows Credential Manager secret blobs. **Clone** and **Back Up** exclude authentication files strictly by filename. **Inspector** and **Compatibility Guard** inspect metadata and target names only. Optional `config.json` and `mcp_config.json` backup inclusion is **off by default**.
- **Per-process isolation with real `LOCALAPPDATA`:** Each launch clones `os.environ` strictly for the child Antigravity process, redirects profile/AppData paths (`USERPROFILE`, `HOME`, `HOMEDRIVE`, `HOMEPATH`, `APPDATA`, `--user-data-dir`, `--extensions-dir`), removes `SSH_AUTH_SOCK`, `DISPLAY`, and `XAUTHORITY`, and applies **Standard Isolation (Recommended)** (`SSH_CONNECTION` + `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`), **Compatibility Mode A (SSH)**, or **Compatibility Mode B (File Flag)**. Your real OS `LOCALAPPDATA` is preserved so Chrome/Edge Sign In shows your real Google accounts.
- **Hardened loopback-only server:** Binds strictly to `127.0.0.1` on an ephemeral OS port with `SO_EXCLUSIVEADDRUSE` (never `0.0.0.0` or LAN interfaces). Double-launching reuses the single running instance via a Windows Named Mutex and user-SID-restricted Named Pipe. Every session starts with a single-use 30-second boot code (`/#boot=...`) cleared immediately from the URL and exchanged via `POST /api/auth/exchange` for an `HttpOnly; SameSite=Strict` session cookie plus an in-memory-only CSRF token (`X-MA-Token`). All routes enforce exact `Host`, `Origin`, and `Sec-Fetch-Site` checks, strict CSP (per-request nonce on `/guide.html`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `4 MiB` request limits, and `10s` socket timeouts.
- **Isolated UI browser profile:** When launched in App Window mode, Edge/Chrome uses `%LOCALAPPDATA%\Multi-Antigravity\ui-profile` with extensions disabled.
- **Zero telemetry:** No analytics, no remote CDNs, no external font requests, and no automatic update pings.
- **Antigravity updates:** Future Antigravity releases may change internal binaries or authentication markers (including `AntigravityHubAuthProvider` behavior on desktop). **Compatibility Guard** checks `language_server.exe` markers before launching and warns if anything changes — test Sign In on one secondary profile first after major updates.

---

## Repository Structure

```text
Multi-Antigravity/
├── Run-Multi-Antigravity.bat   # Standard-user launcher (real Python 3.10+ check)
├── Run-As-Admin.bat            # Optional discrete DACL permission-repair helper
├── ag_platform_win.py          # Windows OS adapter (Shell, Win32, junctions, UAC)
├── ag_core.py                  # Registry v2, IDs, isolation, shortcuts, Compatibility Guard
├── ag_backup.py                # Backup, Verify, Restore, Safe Chat Transfer & Merge engine
├── ag_server.py                # Hardened 127.0.0.1 HTTP/JSON/SSE local server
├── ag_cli.py                   # CLI & rename-safe --launch-id shortcut runner
├── ui/
│   ├── index.html              # Control center shell
│   ├── styles/                 # Liquid Glass tokens, surfaces, and RTL/LTR layout CSS
│   ├── js/                     # api.js, i18n.js, components.js, app.js
│   └── locales/                # en.json, fr.json, ar.json
├── guide.html                  # Standalone single-file trilingual offline user guide
├── README.md                   # English documentation
├── README.fr.md                # French documentation
├── README.ar.md                # Arabic documentation
├── LICENSE                     # PolyForm Noncommercial License 1.0.0
└── .gitignore                  # Runtime data, backups, DBs, shortcuts, and secret exclusions
```

---

## Reset to First Run & Clear App Cache

Multi-Antigravity stores its **first-run flag** and app state strictly in these local locations:

- `data\settings.json` — stores `"onboarding_done"` (`true` / `false`), language, theme, chosen storage location, reminder interval, and preferences.
- `data\registry.json` *(plus `.bak` and `.lock`)* — stores your profile list when using **Beside This App (Portable)** storage *(otherwise saved inside `<Desktop>\Multi-Antigravity-Data\` or your custom folder)*.
- `data\logs\` — app manager log (`manager.log`).
- `%LOCALAPPDATA%\Multi-Antigravity\ui-profile\` — isolated Edge/Chrome `--app=` browser window cache and UI preferences.
- `%LOCALAPPDATA%\Multi-Antigravity\logs\` — fallback server log when launched via `pythonw.exe`.

### In-App Reset (Recommended)

Open **Settings & Storage → Reset & Clear Cache** to choose one of 3 safe reset levels:

1. **Re-show First-Run Wizard:** Flips `"onboarding_done"` back to `false` while keeping your settings, profiles, and UI cache.
2. **Reset Settings & Clear UI Cache:** Removes `data\settings.json` and `%LOCALAPPDATA%\Multi-Antigravity\ui-profile\`.
3. **Full App-State Reset (incl. Logs):** Also clears `data\logs\` and `%LOCALAPPDATA%\Multi-Antigravity\logs\`.

- **App Window vs Tab Mode:** In `--app=` window mode, Multi-Antigravity closes its isolated app window automatically so locked UI cache files can be cleaned. In browser **Tab** mode, it **never** closes your normal Chrome/Edge window — it prompts you to close the tab and reopen [Run-Multi-Antigravity.bat](Run-Multi-Antigravity.bat).
- **What is never touched:** `profiles\`, `registry.json`, backups, shortcuts, and your Antigravity accounts are never modified or deleted.

### Manual Fallback (Close First)

If the app will not open, close Multi-Antigravity first, then choose the reset you want:

1. **Show the first-run wizard again (keep all settings & profiles):** Open `data\settings.json` and change `"onboarding_done": true` to `"onboarding_done": false`.
2. **Reset app settings & clear UI cache (keep your profiles safe):** Delete `data\settings.json` and delete `%LOCALAPPDATA%\Multi-Antigravity\ui-profile\`. On the next launch, the first-run wizard opens cleanly. Keep `data\registry.json` and your `profiles\` folder (or reconnect your existing folder inside the wizard / **Settings & Storage**).
3. **Full app-state wipe (only if you intentionally want to remove app logs & settings):** Also clear `data\logs\` and `%LOCALAPPDATA%\Multi-Antigravity\logs\`. **Warning:** Do not delete `data\profiles\` (or your Desktop/Custom storage folder) unless you explicitly want to delete those profile folders.

---

## If You Delete & Re-Download the App (Recovery)

| Location / File | What Happens If You Delete the App Folder | How to Recover |
|---|---|---|
| **Legacy folder** (`%USERPROFILE%\AntigravityProfiles\`) | Survives untouched | Auto-detected on launch for non-destructive import (shortcut creation skipped by default). |
| **Desktop / Custom folder** (`<Desktop>\Multi-Antigravity-Data\` or custom path) | Survives untouched | Open **Settings & Storage → Switch Storage Folder** and choose **Connect existing folder** (or reconnect during onboarding). |
| **Portable `data\` / default `Backups\`** (`<app_dir>\data\`, `<app_dir>\Backups\`) | **Lost** if deleted together with the app folder | Back up or copy `data\` and `Backups\` (or set a custom external **Backup Root**) before deleting or replacing the app folder. |
| **`data\settings.json` deleted only** | Profiles & `registry.json` are not deleted | App only reverts to **Beside This App (Portable)** until you reconnect your existing Desktop or Custom folder. |

---

## Known Limitations & Scope

- **Windows 10 / 11 only for `v1.0.0`:** OS calls are isolated in `ag_platform_win.py` to support macOS/Linux adapters later, but `v1.0.0` targets Windows only.
- **Closed-target requirement:** **Back Up**, **Restore**, and **Transfer Chats** require the affected profile (or Main Antigravity) to be completely closed. **Restore** and **Move** have no force bypass.
- **NTFS required for shared extensions:** **Share Main Extensions** uses NTFS directory junctions (`mklink /J`). On `exFAT` or `FAT32` drives, it is disabled automatically in favor of **Separate Extensions**.
- **Desktop authentication updates:** `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` targets the CLI/`language_server` path, while desktop `AntigravityHubAuthProvider` behavior may evolve in future Antigravity builds. Always review **Doctor & Help** after major Antigravity updates.
- **Cross-machine URI rewriting:** Same-PC transfers never rewrite workspace paths. URI rewriting in `config/projects/*.json` and `workspace_uris` applies only when explicit source and target home paths differ (backup/CLI restore onto another machine).
- **Non-commercial license:** Commercial use requires separate permission from the author.

---

## License & Attribution

Multi-Antigravity is **source-available, non-commercial** software licensed under the **[PolyForm Noncommercial License 1.0.0](LICENSE)** (it is **not** an OSI-approved license). Personal use, research, hobby projects, educational institutions, charities, and non-commercial organizations are permitted under its terms.

```text
Required Notice: Copyright (c) 2026 Sizar-Dev (https://github.com/Sizar-Dev)
```

Official license text: <https://polyformproject.org/licenses/noncommercial/1.0.0>
