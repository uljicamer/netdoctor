@echo off
REM Builds a portable NetDoctor.exe (no Python needed on the target PC).
REM Run this once on any Windows PC that has Python installed.
setlocal
cd /d "%~dp0"

where python >nul 2>nul || (echo Python not found. Install it from python.org and tick "Add to PATH". & pause & exit /b 1)

echo [1/3] Installing PyInstaller...
python -m pip install --upgrade pyinstaller || (echo pip failed. & pause & exit /b 1)

echo [2/3] Building NetDoctor.exe...
python -m PyInstaller --onefile --clean --noconfirm --name NetDoctor ^
  --add-data "static;static" netdoctor.py || (echo Build failed. & pause & exit /b 1)

echo [3/3] Assembling USB folder...
if exist usb rmdir /s /q usb
mkdir usb\NetDoctor
copy /y dist\NetDoctor.exe usb\NetDoctor\ >nul
copy /y README.md usb\NetDoctor\ >nul
(
echo @echo off
echo REM Starts NetDoctor with admin rights ^(needed for nmap SYN/UDP/OS scans^)
echo powershell -NoProfile -Command "Start-Process -FilePath '%%~dp0NetDoctor.exe' -Verb RunAs"
) > "usb\NetDoctor\Run as admin.bat"

echo.
echo Done. Copy the folder  usb\NetDoctor  to your USB stick.
echo Optional: put a portable nmap in  usb\NetDoctor\nmap\  (see README).
pause
