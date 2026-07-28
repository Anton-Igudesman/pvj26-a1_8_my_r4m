#!/usr/bin/env bash
#
# install-kernel.sh - install a portable ctf-kernel-*.tar.zst on WHATEVER distro
# this box is running. Detects Arch / Debian / Fedora (and friends), lays down
# the kernel + pre-signed modules, regenerates the initramfs with the right tool,
# and updates the bootloader.
#
# It installs ALONGSIDE the existing kernel (new version string), so if the new
# kernel fails to boot you just pick the old one from the boot menu. It does NOT
# reboot and does NOT remove your current kernel. That's your safety net — keep it.
#
#   sudo ./install-kernel.sh /path/to/ctf-kernel-6.6.30-ctfhardened.tar.zst
#
set -euo pipefail
TARBALL="${1:-}"
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
[ -f "$TARBALL" ] || { echo "usage: $0 <ctf-kernel-*.tar.(zst|gz)>"; exit 1; }
say(){ printf '\e[36m[*]\e[0m %s\n' "$1"; }
warn(){ printf '\e[33m[!]\e[0m %s\n' "$1"; }

# --- unpack to a staging dir ------------------------------------------------
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
say "Unpacking $TARBALL"
case "$TARBALL" in
  *.zst) tar --use-compress-program=unzstd -xf "$TARBALL" -C "$TMP" ;;
  *.gz)  tar -xzf "$TARBALL" -C "$TMP" ;;
  *)     tar -xf "$TARBALL" -C "$TMP" ;;
esac
KREL="$(cat "$TMP/VERSION")"
[ -n "$KREL" ] || { echo "no VERSION in tarball"; exit 1; }
say "Kernel release = $KREL"

# --- detect distro ----------------------------------------------------------
ID=""; ID_LIKE=""
[ -r /etc/os-release ] && . /etc/os-release
DISTRO="${ID:-unknown}"; LIKE="${ID_LIKE:-}"
say "Target distro: ${PRETTY_NAME:-$DISTRO} (ID=$DISTRO, ID_LIKE=$LIKE)"

# --- lay down kernel image, System.map, config ------------------------------
say "Installing /boot files"
cp -v "$TMP/boot/vmlinuz-$KREL"    "/boot/vmlinuz-$KREL"
cp -v "$TMP/boot/System.map-$KREL" "/boot/System.map-$KREL" 2>/dev/null || true
cp -v "$TMP/boot/config-$KREL"     "/boot/config-$KREL"     2>/dev/null || true

# --- lay down modules (already signed at build time) ------------------------
say "Installing modules -> /lib/modules/$KREL"
rm -rf "/lib/modules/$KREL"
cp -a "$TMP/lib/modules/$KREL" "/lib/modules/$KREL"
depmod -a "$KREL"

# --- regenerate initramfs with the distro's tool ----------------------------
# With built-in storage/fs drivers this is a safety net, not strictly required,
# but we still generate one so LVM/encrypted/edge cases work.
INITRD="/boot/initramfs-$KREL.img"
gen_initramfs() {
  if command -v mkinitcpio >/dev/null 2>&1; then           # Arch & derivatives
    say "initramfs via mkinitcpio"
    mkinitcpio -k "$KREL" -g "$INITRD"
  elif command -v dracut >/dev/null 2>&1; then             # Fedora/RHEL/SUSE
    say "initramfs via dracut"
    dracut --force --kver "$KREL" "$INITRD"
  elif command -v update-initramfs >/dev/null 2>&1; then   # Debian/Ubuntu
    say "initramfs via update-initramfs"
    update-initramfs -c -k "$KREL"
    # Debian names it initrd.img-$KREL; normalize a copy for grub detection
    [ -f "/boot/initrd.img-$KREL" ] && INITRD="/boot/initrd.img-$KREL"
  else
    warn "No initramfs generator found. Relying on BUILT-IN drivers to mount root."
    warn "If this box uses LVM/encrypted root, DO NOT reboot into it — build an initramfs first."
    INITRD=""
  fi
}
gen_initramfs || warn "initramfs generation reported an error — review above before rebooting."

# --- update the bootloader (add entry; keep old kernel as fallback) ---------
update_boot() {
  if command -v update-grub >/dev/null 2>&1; then                     # Debian/Ubuntu
    say "bootloader: update-grub"; update-grub; return 0
  fi
  if command -v grub-mkconfig >/dev/null 2>&1; then                   # Arch etc.
    for cfg in /boot/grub/grub.cfg /boot/grub2/grub.cfg; do
      if [ -d "$(dirname "$cfg")" ]; then say "bootloader: grub-mkconfig -> $cfg"; grub-mkconfig -o "$cfg"; return 0; fi
    done
    say "bootloader: grub-mkconfig -> /boot/grub/grub.cfg"; mkdir -p /boot/grub; grub-mkconfig -o /boot/grub/grub.cfg; return 0
  fi
  if command -v grub2-mkconfig >/dev/null 2>&1; then                  # Fedora/RHEL
    local cfg=/boot/grub2/grub.cfg
    [ -d /boot/efi/EFI ] && cfg="$(find /boot/efi/EFI -name grub.cfg 2>/dev/null | head -1)"
    [ -n "$cfg" ] || cfg=/boot/grub2/grub.cfg
    say "bootloader: grub2-mkconfig -> $cfg"; grub2-mkconfig -o "$cfg"; return 0
  fi
  if command -v kernel-install >/dev/null 2>&1; then                  # systemd-boot / BLS
    say "bootloader: kernel-install (systemd)"
    kernel-install add "$KREL" "/boot/vmlinuz-$KREL" ${INITRD:+"$INITRD"}; return 0
  fi
  if command -v bootctl >/dev/null 2>&1 && [ -d /boot/loader/entries -o -d /efi/loader/entries ]; then
    local ent=/boot/loader/entries; [ -d /efi/loader/entries ] && ent=/efi/loader/entries
    say "bootloader: writing systemd-boot loader entry"
    local root_spec; root_spec=$(awk '$2=="/"{print $1}' /proc/mounts | head -1)
    cat > "$ent/ctf-$KREL.conf" <<EOF
title CTF Hardened $KREL
linux /vmlinuz-$KREL
${INITRD:+initrd /$(basename "$INITRD")}
options root=$root_spec rw
EOF
    return 0
  fi
  warn "Could not detect a bootloader. Add a menu entry for /boot/vmlinuz-$KREL manually."
  return 1
}
update_boot || true

cat <<EOF

$(printf '\e[32m[+]\e[0m') Installed kernel $KREL alongside your existing one.
    - Reboot and SELECT the new entry (or set it default once you trust it).
    - Your OLD kernel is still in the menu — use it if the new one won't boot.
    - Modules are pre-signed with your key; with MODULE_SIG_FORCE only they load.
    Verify after reboot:
      uname -r                                  # -> $KREL
      cat /sys/kernel/security/lockdown         # -> [confidentiality]
      dmesg | grep -i 'module verification'
EOF
