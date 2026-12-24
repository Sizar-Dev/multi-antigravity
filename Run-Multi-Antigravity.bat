@echo off
setlocal EnableExtensions EnableDelayedExpansion

REM Multi-Antigravity — Standard-User Launcher
REM Required Notice: Copyright (c) 2026 Sizar-Dev (https://github.com/Sizar-Dev)
REM Licensed under the PolyForm Noncommercial License 1.0.0.
REM
REM NEVER runs elevated; launches ag_server.py strictly as the current standard user.

cd /d "%~dp0"
set "APP_DIR=%~dp0"
if "%APP_DIR:~-1%"=="\" set "APP_DIR=%APP_DIR:~0,-1%"

set "PY_EXE="
set "PY_ARGS="

REM 1. Prefer real pythonw.exe on PATH (reject Microsoft Store WindowsApps 0-byte stubs)
call :FindReal "pythonw.exe" ""
if defined PY_EXE goto :Launch

REM 2. Next try real pyw.exe -3 on PATH
call :FindReal "pyw.exe" "-3"
if defined PY_EXE goto :Launch

REM 3. Probe standard per-user / system Python 3 install directories
for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do (
    call :CheckCandidate "%%~fD\pythonw.exe" ""
    if defined PY_EXE goto :Launch
)
for /d %%D in ("%ProgramFiles%\Python3*") do (
    call :CheckCandidate "%%~fD\pythonw.exe" ""
    if defined PY_EXE goto :Launch
)
for /d %%D in ("%ProgramFiles(x86)%\Python3*") do (
    call :CheckCandidate "%%~fD\pythonw.exe" ""
    if defined PY_EXE goto :Launch
)

REM 4. Fallback to real python.exe or py.exe -3
call :FindReal "python.exe" ""
if defined PY_EXE goto :Launch
call :FindReal "py.exe" "-3"
if defined PY_EXE goto :Launch

echo.
echo [ERROR] Python 3.10 or newer was not found on this PC.
echo         Microsoft Store WindowsApps execution alias stubs are skipped automatically.
echo.
echo Please install Python 3 from: https://www.python.org/downloads/
echo During setup, check "Add python.exe to PATH".
echo.
pause
exit /b 1

:Launch
start "" "%PY_EXE%" %PY_ARGS% "%APP_DIR%\ag_server.py" %*
exit /b 0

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
for %%F in ("%_CAND%") do (
    set "_FSIZE=%%~zF"
    set "_FDIR=%%~dpF"
    set "_FNAME=%%~nxF"
)
if not defined _FSIZE exit /b 0
if "%_FSIZE%"=="0" exit /b 0
set "_PROBE=%_CAND%"
if /i "%_FNAME%"=="pythonw.exe" if exist "%_FDIR%python.exe" set "_PROBE=%_FDIR%python.exe"
if /i "%_FNAME%"=="pyw.exe" if exist "%_FDIR%py.exe" set "_PROBE=%_FDIR%py.exe"
if /i "%_PROBE%"=="%_CAND%" (
    if /i "%_FNAME%"=="pythonw.exe" (
        start "" /wait "%_PROBE%" %_CARGS% -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"
    ) else if /i "%_FNAME%"=="pyw.exe" (
        start "" /wait "%_PROBE%" %_CARGS% -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"
    ) else (
        "%_PROBE%" %_CARGS% -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
    )
) else (
    "%_PROBE%" %_CARGS% -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
)
if errorlevel 1 exit /b 0
set "PY_EXE=%_CAND%"
set "PY_ARGS=%_CARGS%"
exit /b 0
