@echo off
chcp 65001 >nul
cd /d "%~dp0"

set "PY_CMD="
where python >nul 2>nul
if %errorlevel%==0 (
  python -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>nul
  if %errorlevel%==0 set "PY_CMD=python"
)

if not defined PY_CMD (
  where py >nul 2>nul
  if %errorlevel%==0 (
    py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)" >nul 2>nul
    if %errorlevel%==0 set "PY_CMD=py -3"
  )
)

if not defined PY_CMD (
  echo [ERROR] Python 3.10+ not found. Please install Python 3.10 or newer.
  pause
  exit /b 1
)

echo Starting Net-Desensitizer...
%PY_CMD% run.py %*
pause
