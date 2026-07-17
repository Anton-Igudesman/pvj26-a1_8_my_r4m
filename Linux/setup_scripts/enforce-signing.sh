#!/usr/bin/env bash
#
# enforce-signing.sh - two ways to make a running system only load OUR modules.
#
# PATH 1 (best, permanent): boot the kernel you built from ../Dockerfile. It has
#   CONFIG_MODULE_SIG_FORCE=y with our key baked in — unsigned/foreign modules
#   simply cannot load. Nothing to do at runtime.
#
# PATH 2 (existing distro kernel): if the running kernel already supports module
#   signing (most distro kernels do) you can:
#     a) enroll our cert so the kernel trusts it (Secure Boot: MOK; else it must
#        be in the built-in keyring — distro kernels usually only trust the
#        distro key, so re-signing works but enforcement needs Secure Boot),
#     b) turn on enforcement with the module.sig_enforce=1 boot parameter.
#
# Subcommands:
#   ./enforce-signing.sh sign   <module.ko>     # sign one module with our key
#   ./enforce-signing.sh sign-all               # sign every installed .ko
#   ./enforce-signing.sh mok                    # enroll cert for Secure Boot
#   ./enforce-signing.sh enforce                # add sig_enforce to boot params
#
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
KEY="$HERE/ctf_signing_key.pem"
DER="$HERE/ctf_signing_cert.der"
HASH=sha512

find_signfile() {
  for c in \
    "/usr/src/linux-headers-$(uname -r)/scripts/sign-file" \
    "/lib/modules/$(uname -r)/build/scripts/sign-file" \
    "$(command -v kmodsign 2>/dev/null)"; do
    [ -x "$c" ] && { echo "$c"; return 0; }
  done
  echo ""; return 1
}

sign_one() {
  local mod="$1" sf; sf="$(find_signfile)"
  [ -n "$sf" ] || { echo "sign-file not found — install linux-headers-$(uname -r)"; exit 1; }
  [ -f "$KEY" ] || { echo "missing $KEY — run generate-keys.sh first"; exit 1; }
  # sign-file <hash> <priv+cert.pem> <cert.pem> <module.ko>
  "$sf" "$HASH" "$KEY" "$KEY" "$mod"
  echo "  signed: $mod"
}

case "${1:-}" in
  sign)
    [ -n "${2:-}" ] || { echo "usage: $0 sign <module.ko>"; exit 1; }
    sign_one "$2" ;;
  sign-all)
    echo "[*] Signing every .ko under /lib/modules/$(uname -r) ..."
    find "/lib/modules/$(uname -r)" -name '*.ko' -print0 | while IFS= read -r -d '' m; do sign_one "$m"; done
    depmod -a
    echo "[+] Done. (Compressed .ko.xz/.ko.zst must be decompressed, signed, recompressed.)"
    ;;
  mok)
    command -v mokutil >/dev/null || { echo "mokutil not installed (Secure Boot tooling)"; exit 1; }
    [ -f "$DER" ] || { echo "missing $DER — run generate-keys.sh"; exit 1; }
    echo "[*] Importing cert into MOK. You'll set a one-time password, then confirm"
    echo "    enrollment in the blue MOK Manager screen on next reboot."
    mokutil --import "$DER"
    echo "[+] Reboot to complete enrollment."
    ;;
  enforce)
    echo "[*] Adding module.sig_enforce=1 to kernel command line (GRUB)."
    if [ -f /etc/default/grub ]; then
      cp -a /etc/default/grub /etc/default/grub.bak.$(date +%s)
      if grep -q 'module.sig_enforce' /etc/default/grub; then
        echo "  already present."
      else
        sed -i 's/\(GRUB_CMDLINE_LINUX="[^"]*\)"/\1 module.sig_enforce=1 lockdown=confidentiality"/' /etc/default/grub
      fi
      update-grub 2>/dev/null || grub2-mkconfig -o /boot/grub2/grub.cfg 2>/dev/null || echo "  regenerate grub cfg manually"
      echo "[+] Reboot to enforce. WARNING: any module not signed by a trusted key will fail to load."
    else
      echo "  /etc/default/grub not found; add 'module.sig_enforce=1' to your bootloader manually."
    fi
    ;;
  *)
    sed -n '2,32p' "$0"; exit 1 ;;
esac
