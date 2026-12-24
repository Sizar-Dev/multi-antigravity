@echo off
setlocal EnableExtensions DisableDelayedExpansion

REM Multi-Antigravity — Optional Discrete DACL Permission Repair Helper
REM Required Notice: Copyright (c) 2026 Sizar-Dev (https://github.com/Sizar-Dev)
REM Licensed under the PolyForm Noncommercial License 1.0.0.
REM
REM IMPORTANT: This helper ONLY repairs folder permissions on the app data folder.
REM Use Run-Multi-Antigravity.bat for normal launch.
REM It NEVER runs the Multi-Antigravity UI or Google Antigravity as Administrator.

cd /d "%~dp0"
set "APP_DIR=%~dp0"
if "%APP_DIR:~-1%"=="\" set "APP_DIR=%APP_DIR:~0,-1%"

echo ============================================================================
echo   Multi-Antigravity — Folder Permission Repair Helper (DACL ONLY)
echo ============================================================================
echo.
echo   WARNING:
echo   - This script is ONLY a data-folder permission repair helper.
echo   - It ONLY restores standard-user permissions on:
echo       "%APP_DIR%\data"
echo   - It does NOT run Multi-Antigravity UI or Antigravity.exe as Admin.
echo   - Use Run-Multi-Antigravity.bat for normal launch (no Admin rights needed).
echo.

REM Locate a real Python 3.10+ interpreter (skip WindowsApps 0-byte stubs)
set "PY_EXE="
set "PY_ARGS="
call :FindReal "python.exe" ""
if not defined PY_EXE call :FindReal "py.exe" "-3"
if not defined PY_EXE (
    for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do (
        call :CheckCandidate "%%~fD\python.exe" ""
        if defined PY_EXE goto :GotPython
    )
)
if not defined PY_EXE (
    for /d %%D in ("%ProgramFiles%\Python3*") do (
        call :CheckCandidate "%%~fD\python.exe" ""
        if defined PY_EXE goto :GotPython
    )
)
:GotPython
if not defined PY_EXE (
    echo [ERROR] Real Python 3.10+ executable was not found.
    echo         Install Python 3 from https://www.python.org/downloads/
    echo.
    pause
    exit /b 1
)

REM Allow caller to pass --target-user-sid S-1-5-... explicitly
set "TARGET_SID="
if /i "%~1"=="--target-user-sid" set "TARGET_SID=%~2"

REM Check if current session is already elevated
net session >nul 2>&1
if errorlevel 1 goto :Elevate
goto :RunElevated

:Elevate
REM Capture the STANDARD USER SID BEFORE triggering UAC elevation!
if defined TARGET_SID goto :HaveTargetSid
for /f "usebackq delims=" %%S in (`powershell.exe -NoProfile -Command "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value"`) do set "TARGET_SID=%%S"
:HaveTargetSid
if not defined TARGET_SID (
    echo [ERROR] Could not resolve your Windows user SID before elevating.
    pause
    exit /b 1
)
echo Standard user SID captured before elevation: %TARGET_SID%
echo.
choice /C YN /M "Request UAC prompt to repair data folder permissions only?"
if errorlevel 2 goto :Cancelled
echo Launching discrete repair helper: ag_cli.py --admin-repair ...
powershell.exe -NoProfile -Command "$ErrorActionPreference='Stop'; $q=[string][char]34; $bs=[string][char]92; $pre=@(); if ($env:PY_ARGS) { $pre += $env:PY_ARGS }; $argsList = $pre + @((Join-Path $env:APP_DIR 'ag_cli.py'), '--admin-repair', '--app-dir', $env:APP_DIR, '--target-user-sid', $env:TARGET_SID); $quoted = ($argsList | ForEach-Object { $s=[string]$_; if ($s.IndexOf(' ') -ge 0 -or $s.IndexOf([char]9) -ge 0 -or $s.IndexOf($q) -ge 0) { $s = $s.Replace($q, $bs + $q); if ($s.EndsWith($bs)) { $s = [regex]::Replace($s, '(\\*)$', '$1$1') }; $q + $s + $q } else { $s } }) -join ' '; $p = Start-Process -FilePath $env:PY_EXE -ArgumentList $quoted -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
set "EXIT_CODE=%errorlevel%"
echo.
if "%EXIT_CODE%"=="0" (
    echo [OK] Permission repair completed. Use Run-Multi-Antigravity.bat for normal launch.
) else (
    echo [WARN] Repair helper exited with code %EXIT_CODE%.
)
pause
exit /b %EXIT_CODE%

:Cancelled
echo Cancelled. No changes were made.
exit /b 0

:RunElevated
REM Already running elevated: confirm target standard user SID explicitly
if defined TARGET_SID goto :HaveElevatedSid
for /f "usebackq delims=" %%S in (`powershell.exe -NoProfile -Command "[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value"`) do set "CUR_SID=%%S"
echo This window is already running elevated.
echo Current account SID: %CUR_SID%
set /p "TARGET_SID=Enter target standard user SID [press Enter for %CUR_SID%]: "
if not defined TARGET_SID set "TARGET_SID=%CUR_SID%"
:HaveElevatedSid

echo Running discrete repair: ag_cli.py --admin-repair --app-dir "%APP_DIR%" --target-user-sid "%TARGET_SID%"
"%PY_EXE%" %PY_ARGS% "%APP_DIR%\ag_cli.py" --admin-repair --app-dir "%APP_DIR%" --target-user-sid "%TARGET_SID%"
set "EXIT_CODE=%errorlevel%"
echo.
if "%EXIT_CODE%"=="0" (
    echo [OK] Permission repair completed. Close this elevated window and use Run-Multi-Antigravity.bat.
) else (
    echo [ERROR] Permission repair failed (exit code %EXIT_CODE%).
)
pause
exit /b %EXIT_CODE%

:FindReal
set "_NAME=%~1"
set "_ARGS=%~2"
for /f "usebackq delims=" %%P in (`where "%_NAME%" 2^>nul`) do (
    call :CheckCandidate "%%~fP" "%_ARGS%"
    if defined PY_EXE exit /b 0
)
exit /b 0

:CheckCandidate
set "_CAND=%~1"
set "_CARGS=%~2"
if not exist "%_CAND%" exit /b 0
echo "%_CAND%" | findstr /i /c:"\Microsoft\WindowsApps\" >nul && exit /b 0
for %%F in ("%_CAND%") do set "_FSIZE=%%~zF"
if not defined _FSIZE exit /b 0
if "%_FSIZE%"=="0" exit /b 0
"%_CAND%" %_CARGS% -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if errorlevel 1 exit /b 0
set "PY_EXE=%_CAND%"
set "PY_ARGS=%_CARGS%"
exit /b 0
