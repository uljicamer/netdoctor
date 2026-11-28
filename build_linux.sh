#!/usr/bin/env bash
# Builds a portable ./usb/NetDoctor/netdoctor binary (no Python needed on the target PC).
# Build on the OLDEST distro you plan to run it on: the binary needs a glibc at least as old as the builder's.
set -e
cd "$(dirname "$0")"
python3 -m pip install --user --upgrade pyinstaller 2>/dev/null || python3 -m pip install --break-system-packages --upgrade pyinstaller
python3 -m PyInstaller --onefile --clean --noconfirm --name netdoctor --add-data "static:static" netdoctor.py
rm -rf usb && mkdir -p usb/NetDoctor
cp dist/netdoctor README.md usb/NetDoctor/
chmod +x usb/NetDoctor/netdoctor
echo "Done -> usb/NetDoctor/  (run: ./netdoctor   or   sudo ./netdoctor)"
