#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KIT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "=========================================="
echo "      WAZUH FIELD KIT: PREFLIGHT CHECK    "
echo "=========================================="

ERRORS=0

# Helper function
check_pass() { echo -e "[\e[32mPASS\e[0m] $1"; }
check_fail() { echo -e "[\e[31mFAIL\e[0m] $1"; ERRORS=$((ERRORS + 1)); }

# 1. Check Root / Sudo privileges
if [ "$EUID" -ne 0 ]; then
    check_fail "Script must be run as root or with sudo."
else
    check_pass "Execution privileges (root)."
fi

# 2. Check Docker Engine daemon
if command -v docker &>/dev/null; then
    if docker info &>/dev/null; then
        check_pass "Docker daemon is running and responsive."
    else
        check_fail "Docker daemon is not running. Start it with: systemctl start docker"
    fi
else
    check_fail "Docker engine is not installed on this system."
fi

# 3. Check for Docker Compose (Bundled or System)
if [ -x "$KIT_DIR/bin/docker-compose" ]; then
    check_pass "Bundled standalone Docker Compose binary detected ($KIT_DIR/bin/docker-compose)."
elif docker compose version &>/dev/null; then
    check_pass "System Docker Compose plugin detected."
elif command -v docker-compose &>/dev/null; then
    check_pass "System docker-compose binary detected."
else
    check_fail "No Docker Compose found! Please place 'docker-compose' binary in '$KIT_DIR/bin/'"
fi

# 4. Check vm.max_map_count (OpenSearch requirement >= 262144)
CURRENT_MAP_COUNT=$(sysctl -n vm.max_map_count 2>/dev/null || echo 0)
if [ "$CURRENT_MAP_COUNT" -lt 262144 ]; then
    echo "[!] Increasing vm.max_map_count to 262144 for OpenSearch Indexer..."
    sysctl -w vm.max_map_count=262144 >/dev/null || check_fail "Failed to set vm.max_map_count=262144"
    check_pass "vm.max_map_count configured correctly."
else
    check_pass "vm.max_map_count memory limits ($CURRENT_MAP_COUNT)."
fi

# 5. Check Available RAM (Indexer + Manager require at least 4GB recommended)
TOTAL_RAM_MB=$(free -m | awk '/^Mem:/{print $2}')
if [ "$TOTAL_RAM_MB" -lt 3500 ]; then
    echo "[!] WARNING: System has less than 4GB RAM ($TOTAL_RAM_MB MB). Indexer might struggle."
else
    check_pass "System Memory ($TOTAL_RAM_MB MB RAM available)."
fi

# 6. Check Critical Directory & Configuration Files
REQUIRED_FILES=(
    "$KIT_DIR/compose/docker-compose.yml"
    "$KIT_DIR/compose/config/wazuh_indexer_certs/root-ca.pem"
    "$KIT_DIR/compose/config/wazuh_indexer_certs/admin.pem"
    "$KIT_DIR/compose/config/wazuh_indexer_certs/admin-key.pem"
    "$KIT_DIR/compose/config/wazuh_indexer_certs/wazuh.indexer.pem"
    "$KIT_DIR/compose/config/wazuh_indexer_certs/wazuh.indexer-key.pem"
)

for file in "${REQUIRED_FILES[@]}"; do
    if [ -f "$file" ]; then
        check_pass "Found required file: $(basename "$file")"
    else
        check_fail "Missing critical file: $file"
    fi
done

echo "=========================================="
if [ "$ERRORS" -gt 0 ]; then
    echo -e "[\e[31mFATAL\e[0m] $ERRORS preflight check(s) failed. Correct errors before running deployment."
    exit 1
else
    echo -e "[\e[32mREADY\e[0m] Preflight passed! Target host is ready for 02-deploy.sh"
    exit 0
fi
