#!/usr/bin/env bash
# build.sh - one-shot: generate key (if needed), build hardened kernel, extract .debs.
set -euo pipefail
cd "$(dirname "$0")"

KERNEL_VERSION="${1:-6.6.30}"
IMG="ctf-kernel:${KERNEL_VERSION}"

# 1) signing key
if [ ! -f module-signing/ctf_signing_key.pem ]; then
  echo "[*] No signing key yet — generating one..."
  ( cd module-signing && ./generate-keys.sh )
fi
cp -f module-signing/ctf_signing_key.pem ./ctf_signing_key.pem

# 2) build (needs network to pull the kernel tarball from kernel.org)
echo "[*] Building hardened kernel $KERNEL_VERSION (this takes a while)..."
docker build --build-arg KERNEL_VERSION="$KERNEL_VERSION" -t "$IMG" .

# 3) extract .debs
echo "[*] Extracting packages to ./out ..."
cid=$(docker create "$IMG")
rm -rf out && docker cp "$cid":/out ./out
docker rm "$cid" >/dev/null

# 4) don't leave the secret key lying in the build context
rm -f ./ctf_signing_key.pem

echo "[+] Done. Packages:"
ls -lh out
echo
echo "Install on the target box:"
echo "  sudo dpkg -i out/linux-image-*.deb out/linux-headers-*.deb"
echo "  sudo reboot"
echo "Keep module-signing/ctf_signing_key.pem safe — you need it to sign any"
echo "extra modules you want this kernel to load."
