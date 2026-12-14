#!/bin/bash
# Installs Certificate Viewer for the current user on Ubuntu / Debian.
set -e
cd "$(dirname "$0")"

echo "== Installing dependencies (needs sudo) =="
sudo apt-get update -qq
sudo apt-get install -y python3-cryptography python3-pykcs11 pcscd \
  && (sudo apt-get install -y python3-pyqt6 || sudo apt-get install -y python3-pyqt5)

echo "== Installing the app =="
install -Dm755 certviewer.py "$HOME/.local/bin/certviewer"
mkdir -p "$HOME/.local/share/applications"
cat > "$HOME/.local/share/applications/certviewer.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=Certificate Viewer
Comment=View certificates on smart cards, certificate files and signed PDFs
Exec=$HOME/.local/bin/certviewer %F
Icon=application-certificate
Terminal=false
Categories=Utility;Security;
MimeType=application/pkix-cert;application/x-x509-ca-cert;application/x-pem-file;application/pkcs7-mime;application/x-pkcs7-certificates;application/x-pkcs12;
DESK
update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true

echo
echo "Done. Start it from the app menu (\"Certificate Viewer\") or run:  certviewer"
