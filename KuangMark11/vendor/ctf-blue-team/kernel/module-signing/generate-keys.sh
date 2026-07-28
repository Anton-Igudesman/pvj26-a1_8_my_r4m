#!/usr/bin/env bash
# generate-keys.sh - create the CTF module-signing keypair (cert + private key).
# Output: ctf_signing_key.pem (combined PEM) and ctf_signing_cert.der (for MOK).
set -euo pipefail
cd "$(dirname "$0")"

OUT_PEM="ctf_signing_key.pem"
OUT_DER="ctf_signing_cert.der"

if [ -f "$OUT_PEM" ]; then
  echo "$OUT_PEM already exists — refusing to overwrite. Delete it first if you really want a new key."
  exit 1
fi

echo "[*] Generating 4096-bit signing key (valid 100 years)..."
openssl req -new -nodes -utf8 -sha512 -days 36500 -batch -x509 \
  -config x509.genkey -outform PEM \
  -out "$OUT_PEM" -keyout "$OUT_PEM"

echo "[*] Exporting DER certificate (for UEFI MOK enrollment)..."
openssl x509 -in "$OUT_PEM" -outform DER -out "$OUT_DER"

chmod 600 "$OUT_PEM"
echo
echo "[+] Done:"
echo "    $OUT_PEM  -> give to the kernel build (CONFIG_MODULE_SIG_KEY). KEEP SECRET."
echo "    $OUT_DER  -> enroll on Secure Boot systems:  mokutil --import $OUT_DER"
echo
echo "    Fingerprint:"
openssl x509 -in "$OUT_PEM" -noout -fingerprint -sha256 | sed 's/^/      /'
