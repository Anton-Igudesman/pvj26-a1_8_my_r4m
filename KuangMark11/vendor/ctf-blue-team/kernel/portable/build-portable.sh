#!/usr/bin/env bash
# build-portable.sh - build the hardened + built-in-drivers kernel ONCE and
# produce a distro-agnostic tarball in ./out/.
set -euo pipefail
cd "$(dirname "$0")"

KERNEL_VERSION="${1:-6.6.30}"
IMG="ctf-kernel-portable:${KERNEL_VERSION}"

# Need hardened.config next to this Dockerfile (copy from ../)
cp -f ../hardened.config ./hardened.config

# Signing key (reuse the one from ../module-signing)
if [ ! -f ../module-signing/ctf_signing_key.pem ]; then
  echo "[*] Generating signing key..."
  ( cd ../module-signing && ./generate-keys.sh )
fi
cp -f ../module-signing/ctf_signing_key.pem ./ctf_signing_key.pem

echo "[*] Building portable hardened kernel $KERNEL_VERSION ..."
docker build -f Dockerfile.portable --build-arg KERNEL_VERSION="$KERNEL_VERSION" -t "$IMG" .

echo "[*] Extracting tarball -> ./out"
mkdir -p out
cid=$(docker create "$IMG")
tmpext=$(mktemp -d)
docker cp "$cid":/out "$tmpext/out"
docker rm "$cid" >/dev/null
cp -f "$tmpext"/out/ctf-kernel-*.tar.* out/
rm -rf "$tmpext"

# don't leave the secret key in the build context
rm -f ./ctf_signing_key.pem ./hardened.config

echo "[+] Done:"
ls -lh out
echo
echo "Push to a target (any distro) and install:"
echo "  scp out/ctf-kernel-*.tar.zst install-kernel.sh root@TARGET:/root/"
echo "  ssh root@TARGET 'bash /root/install-kernel.sh /root/ctf-kernel-*.tar.zst'"
