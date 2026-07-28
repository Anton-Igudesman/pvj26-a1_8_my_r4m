#!/usr/bin/env bash
#
# make-baseline.sh - snapshot known-good state, then diff against it later.
#
#   sudo ./make-baseline.sh save   /root/baseline     # do this at t=0
#   sudo ./make-baseline.sh diff   /root/baseline     # do this whenever
#
# Cheap, dependency-free file-integrity + config drift detector. Complements
# aide/tripwire; good enough to catch red-team edits during a match.
set -uo pipefail
export LC_ALL=C

MODE="${1:-}"; DIR="${2:-/root/baseline}"
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }

collect() {
  local out="$1"; mkdir -p "$out"
  # Hashes of everything that matters for integrity
  find /bin /sbin /usr/bin /usr/sbin /lib /usr/lib /etc /boot -xdev -type f 2>/dev/null \
    | sort | xargs -d '\n' sha256sum 2>/dev/null > "$out/hashes.txt"
  cp -a /etc/passwd "$out/passwd" 2>/dev/null
  cp -a /etc/shadow "$out/shadow" 2>/dev/null
  cp -a /etc/group  "$out/group"  2>/dev/null
  cp -a /etc/sudoers "$out/sudoers" 2>/dev/null
  cp -a /etc/crontab "$out/crontab" 2>/dev/null
  { for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
      [ -r "$f" ] && { echo "== $f =="; cat "$f"; }; done; } > "$out/authorized_keys.txt" 2>/dev/null
  find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | sort > "$out/suid.txt"
  (command -v ss >/dev/null && ss -tulpnH || netstat -tulpn) 2>/dev/null | sort > "$out/listeners.txt"
  lsmod 2>/dev/null | awk 'NR>1{print $1}' | sort > "$out/modules.txt"
  (command -v systemctl >/dev/null && systemctl list-unit-files --no-legend) 2>/dev/null \
    | sort > "$out/units.txt"
  echo "Baseline written to $out ($(date -u +%FT%TZ))"
}

case "$MODE" in
  save) collect "$DIR" ;;
  diff)
    [ -d "$DIR" ] || { echo "no baseline at $DIR — run 'save' first"; exit 1; }
    TMP=$(mktemp -d); collect "$TMP" >/dev/null
    echo "### Integrity / config drift vs $DIR"
    for f in hashes.txt passwd shadow group sudoers crontab authorized_keys.txt suid.txt listeners.txt modules.txt units.txt; do
      if [ -e "$DIR/$f" ] && [ -e "$TMP/$f" ]; then
        d=$(diff -u "$DIR/$f" "$TMP/$f" 2>/dev/null)
        [ -n "$d" ] && { echo; echo "=== CHANGED: $f ==="; echo "$d"; }
      fi
    done
    rm -rf "$TMP"
    echo; echo "(no output above a header == no drift detected in that item)"
    ;;
  *) echo "usage: $0 {save|diff} [dir]"; exit 1 ;;
esac
