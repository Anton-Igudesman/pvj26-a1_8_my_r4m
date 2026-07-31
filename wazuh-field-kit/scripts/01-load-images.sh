#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE_DIR="${SCRIPT_DIR}/../images"

echo "[*] Loading offline Docker images from ${IMAGE_DIR}..."

for tarball in "${IMAGE_DIR}"/*.tar.gz "${IMAGE_DIR}"/*.tar; do
    if [ -f "$tarball" ]; then
        echo "[+] Loading image: $tarball"
        docker load -i "$tarball"
    fi
done

echo "[+] Images loaded successfully."
docker images
