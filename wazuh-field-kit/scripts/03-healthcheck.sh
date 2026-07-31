#!/usr/bin/env bash
set -euo pipefail

echo "[*] Polling Wazuh services status..."

for i in {1..30}; do
    INDEXER_STATUS=$(docker inspect --format='{{json .State.Health.Status}}' compose-wazuh.indexer-1 2>/dev/null || echo '"starting"')
    MANAGER_STATUS=$(docker inspect --format='{{json .State.Health.Status}}' compose-wazuh.manager-1 2>/dev/null || echo '"starting"')
    
    echo "Attempt $i: Indexer = $INDEXER_STATUS | Manager = $MANAGER_STATUS"
    
    if [ "$INDEXER_STATUS" == '"healthy"' ] && [ "$MANAGER_STATUS" == '"healthy"' ]; then
        echo "[+] Core Wazuh Stack is fully HEALTHY and operational!"
        exit 0
    fi
    sleep 5
done

echo "[!] Timeout reached waiting for services to report healthy state."
docker compose logs --tail=20
