#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KIT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Prepend kit's bundled bin directory to PATH so local static binaries take precedence
export PATH="${KIT_DIR}/bin:${PATH}"

# 1. Run Preflight First
bash "$SCRIPT_DIR/00-preflight.sh" || exit 1

# 2. Verify Integrity
echo "[*] Verifying file checksums..."
cd "$KIT_DIR"
if command -v sha256sum &> /dev/null; then
    grep -v " checksums.txt$" checksums.txt | sha256sum -c - || {
        echo "[!] SHA256 mismatch detected! Exiting."
        exit 1
    }
fi

# 3. Determine Compose Binary
COMPOSE_BIN=""
if [ -x "$KIT_DIR/bin/docker-compose" ]; then
    COMPOSE_BIN="$KIT_DIR/bin/docker-compose"
elif docker compose version &>/dev/null; then
    COMPOSE_BIN="docker compose"
elif command -v docker-compose &>/dev/null; then
    COMPOSE_BIN="docker-compose"
fi

# 4. Launch Stack
cd "$KIT_DIR/compose"
echo "[*] Launching Wazuh Stack with: $COMPOSE_BIN ..."
$COMPOSE_BIN up -d

# 5. Automated Security Admin Initialization
echo "[*] Waiting 15s for Indexer port to stabilize..."
sleep 15

echo "[*] Running securityadmin.sh to build .opendistro_security index..."
SEC_SUCCESS=false

for attempt in 1 2 3; do
    if docker exec -e OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk wazuh.indexer \
      bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh \
      -cd /usr/share/wazuh-indexer/opensearch-security/ \
      -nhnv \
      -icl \
      -cacert /usr/share/wazuh-indexer/certs/root-ca.pem \
      -cert /usr/share/wazuh-indexer/certs/admin.pem \
      -key /usr/share/wazuh-indexer/certs/admin-key.pem \
      -h 127.0.0.1; then
        SEC_SUCCESS=true
        break
    else
        echo "[!] Security initialization attempt $attempt failed. Retrying in 10s..."
        sleep 10
    fi
done
