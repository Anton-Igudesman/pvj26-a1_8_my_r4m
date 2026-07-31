#!/usr/bin/env bash
# enroll-helper.sh - Quick offline Wazuh agent installer

MANAGER_IP="${1:-192.168.1.100}" # Default or pass as 1st argument
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ "$EUID" -ne 0 ]; then
  echo "[-] Please run as root."
  exit 1
fi

echo "[*] Target Wazuh Manager IP: ${MANAGER_IP}"

# Detect OS / Package Manager
if command -v dpkg &> /dev/null; then
  PKG=$(ls "${SCRIPT_DIR}/agents/linux/"*.deb 2>/dev/null | head -n 1)
  echo "[+] Installing Debian/Ubuntu package: ${PKG}"
  WAZUH_MANAGER="${MANAGER_IP}" dpkg -i "${PKG}"
elif command -v rpm &> /dev/null; then
  PKG=$(ls "${SCRIPT_DIR}/agents/linux/"*.rpm 2>/dev/null | head -n 1)
  echo "[+] Installing RHEL/CentOS package: ${PKG}"
  WAZUH_MANAGER="${MANAGER_IP}" rpm -i "${PKG}"
else
  echo "[-] Unsupported package manager!"
  exit 1
fi

# Enable and Start Agent Service
echo "[*] Starting Wazuh Agent service..."
systemctl daemon-reload 2>/dev/null || true
systemctl enable wazuh-agent
systemctl restart wazuh-agent

echo "[+] Agent enrollment attempt complete. Verify status on Manager."