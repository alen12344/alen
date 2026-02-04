#!/usr/bin/env bash
set -euo pipefail

echo "[+] Installing ALEN (authorized use only)"
echo "[+] Repo: https://github.com/alen12344/alen"

# System dependencies (Kali/Debian)
sudo apt update
sudo apt install -y git python3 python3-venv nmap

# Optional tools (recommended for more features)
# sudo apt install -y zaproxy
# nuclei: install from ProjectDiscovery, then: nuclei -update-templates

python3 -m pip install --upgrade pip

# Install/upgrade ALEN from GitHub
python3 -m pip install --upgrade "git+https://github.com/alen12344/alen.git"

echo
echo "[✓] ALEN installed/updated"
echo "Run:"
echo "  alen --menu --i-have-authorization"
