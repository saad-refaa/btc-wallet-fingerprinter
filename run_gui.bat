@echo off
setlocal enabledelayedexpansion
title BTC-Forensics-Engine v3.4 :: LUCIFER FORENSICS
cd /d "%~dp0"

set "PY="

rem Prefer the project's repaired virtual environment.
if exist "venv\Scripts\python.exe" (
  "venv\Scripts\python.exe" -c "import tkinter,ecdsa,requests,tabulate" >nul 2>nul
  if not errorlevel 1 set "PY=venv\Scripts\python.exe"
)
if defined PY goto run

rem Canonical system interpreter known to have tkinter + ecdsa on this box
if not exist "C:\Users\ENG Saad\AppData\Local\Programs\Python\Python313\python.exe" goto probe
"C:\Users\ENG Saad\AppData\Local\Programs\Python\Python313\python.exe" -c "import tkinter,ecdsa" >nul 2>nul
if not errorlevel 1 set "PY=C:\Users\ENG Saad\AppData\Local\Programs\Python\Python313\python.exe"

:probe
if defined PY goto run

rem Anything on PATH that actually runs and has the deps
for %%P in (python py) do (
  %%P -c "import tkinter,ecdsa" >nul 2>nul
  if not errorlevel 1 (
    set "PY=%%P"
    goto run
  )
)

:run
if not defined PY (
  echo [!] No Python with tkinter + ecdsa found on this machine.
  pause
  exit /b 1
)

echo [*] Interpreter: !PY!
echo [*] Launching BTC-Forensics-Engine GUI ...
"%PY%" gui.py %*
pause