#!/usr/bin/env bash
#
# install.sh - TIER 1: make a box self-harden at every boot. No fdisk, no
# initramfs surgery, near-zero brick risk. Run once per fresh box (fast), or
# bake the result into your golden image / kernel package.
#
#   sudo ./install.sh /path/to/ctf-blue-team --team-subnet 10.0.0.0/24 \
#        --key-file team.pub [--alt-port 2222]
#
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
TOOLKIT_SRC="${1:-$(dirname "$HERE")}"   # default: parent (the ctf-blue-team dir)
shift || true
TEAM_SUBNET=""; PUBKEY=""; ALT_PORT="2222"
while [ $# -gt 0 ]; do
  case "$1" in
    --team-subnet) TEAM_SUBNET="$2"; shift ;;
    --key) PUBKEY="$2"; shift ;;
    --key-file) PUBKEY="$(cat "$2")"; shift ;;
    --alt-port) ALT_PORT="$2"; shift ;;
    *) echo "unknown arg $1"; exit 1 ;;
  esac; shift
done
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
[ -d "$TOOLKIT_SRC/detect" ] || { echo "toolkit not found at $TOOLKIT_SRC"; exit 1; }

GOLD=/usr/lib/ctf-toolkit          # immutable master copy (self-heal source)
echo "[*] Installing immutable toolkit copy -> $GOLD"
rm -rf "$GOLD"; mkdir -p "$GOLD"
cp -a "$TOOLKIT_SRC/." "$GOLD/"
find "$GOLD" -name '*.sh' -exec chmod +x {} +

echo "[*] Installing selfharden.sh -> /usr/local/sbin"
install -m 0755 "$HERE/selfharden.sh" /usr/local/sbin/selfharden.sh

echo "[*] Writing config -> /etc/ctf/selfharden.conf"
mkdir -p /etc/ctf
cat > /etc/ctf/selfharden.conf <<EOF
# CTF self-harden config
TEAM_SUBNET="${TEAM_SUBNET}"
PUBKEY="${PUBKEY}"
ALT_PORT="${ALT_PORT}"
DO_PURGE=0     # set to 1 to also run the destructive lockdown+immutable step at boot
EOF
chmod 600 /etc/ctf/selfharden.conf

echo "[*] Installing + enabling systemd unit"
install -m 0644 "$HERE/ctf-selfharden.service" /etc/systemd/system/ctf-selfharden.service
systemctl daemon-reload
systemctl enable ctf-selfharden.service

echo "[*] Making the toolkit + unit + wrapper immutable (red team can't quietly delete them)"
chattr -R +i "$GOLD" 2>/dev/null || true
chattr +i /usr/local/sbin/selfharden.sh /etc/systemd/system/ctf-selfharden.service 2>/dev/null || true

echo
echo "[+] Done. It will run on next boot. To run it now without rebooting:"
echo "      sudo systemctl start ctf-selfharden.service ; journalctl -u ctf-selfharden -e"
echo "    Log: /var/log/ctf-selfharden.log"
[ -z "$TEAM_SUBNET" ] && echo "    NOTE: no --team-subnet set; firewall step will be skipped until you edit the conf (chattr -i it first)."
