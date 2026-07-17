#!/usr/bin/env bash
#
# lockdown.sh - claim the box, purge common backdoors, then lock the filesystem.
#
# DRY-RUN BY DEFAULT. Nothing is changed unless you pass --apply.
# Everything removed/overwritten is backed up under /root/ctf-backup-<ts> first.
#
# Usage:
#   sudo ./lockdown.sh --key "ssh-ed25519 AAAA... you@team"          # dry run
#   sudo ./lockdown.sh --key "ssh-ed25519 AAAA... you@team" --apply  # do it
#   sudo ./lockdown.sh --key-file ./team.pub --apply --readonly immutable
#
# --readonly modes:
#   none       (default) do not touch mounts/attrs
#   immutable  chattr +i critical files (reversible, safe, recommended)
#   remount    remount / read-only (AGGRESSIVE — can break running services)
#
set -uo pipefail
export LC_ALL=C

APPLY=0; PUBKEY=""; RO_MODE="none"; ADMIN_USER="bluadmin"
TS=$(date -u +%Y%m%dT%H%M%SZ); BK="/root/ctf-backup-$TS"

while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --key) PUBKEY="$2"; shift ;;
    --key-file) PUBKEY="$(cat "$2")"; shift ;;
    --readonly) RO_MODE="$2"; shift ;;
    --admin-user) ADMIN_USER="$2"; shift ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1"; exit 1 ;;
  esac; shift
done

[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
[ -n "$PUBKEY" ] || { echo "provide your public key with --key or --key-file"; exit 1; }

say()  { printf '\e[36m[*]\e[0m %s\n' "$1"; }
do_() { # log an action; only execute when --apply
  printf '\e[33m  -> %s\e[0m\n' "$*"
  [ "$APPLY" -eq 1 ] && eval "$@"
}
backup() { [ -e "$1" ] && { mkdir -p "$BK$(dirname "$1")"; cp -a "$1" "$BK$1" 2>/dev/null; }; }

[ "$APPLY" -eq 1 ] && say "APPLY mode — changes WILL be made. Backups -> $BK" \
                    || say "DRY RUN — no changes. Re-run with --apply to execute."
[ "$APPLY" -eq 1 ] && mkdir -p "$BK"

# --- 1. Establish OUR access first (before we start breaking things) --------
say "1. Install team SSH key for root and a dedicated admin user"
backup /root/.ssh/authorized_keys
do_ "mkdir -p /root/.ssh && chmod 700 /root/.ssh"
do_ "grep -qF '$PUBKEY' /root/.ssh/authorized_keys 2>/dev/null || printf '%s\n' '$PUBKEY' >> /root/.ssh/authorized_keys"
do_ "chmod 600 /root/.ssh/authorized_keys"
# dedicated non-root admin as a second path
if ! id "$ADMIN_USER" >/dev/null 2>&1; then
  do_ "useradd -m -s /bin/bash '$ADMIN_USER'"
  do_ "usermod -aG sudo '$ADMIN_USER' 2>/dev/null || usermod -aG wheel '$ADMIN_USER' 2>/dev/null || true"
fi
do_ "mkdir -p /home/$ADMIN_USER/.ssh && chmod 700 /home/$ADMIN_USER/.ssh"
do_ "printf '%s\n' '$PUBKEY' > /home/$ADMIN_USER/.ssh/authorized_keys"
do_ "chmod 600 /home/$ADMIN_USER/.ssh/authorized_keys && chown -R $ADMIN_USER:$ADMIN_USER /home/$ADMIN_USER/.ssh"

# --- 2. Kill the loader hijack ----------------------------------------------
say "2. Remove /etc/ld.so.preload and LD_* injections"
if [ -e /etc/ld.so.preload ]; then backup /etc/ld.so.preload; do_ "rm -f /etc/ld.so.preload"; fi
for f in /etc/environment /etc/profile /etc/bash.bashrc /etc/profile.d/*; do
  [ -f "$f" ] || continue
  if grep -qE 'LD_PRELOAD|LD_AUDIT' "$f" 2>/dev/null; then
    backup "$f"; do_ "sed -i -E '/LD_PRELOAD|LD_AUDIT/d' '$f'"
  fi
done

# --- 3. Reset sshd to a hardened baseline -----------------------------------
say "3. Drop a hardened sshd_config (backs up the old one)"
backup /etc/ssh/sshd_config
HARDENED_SSHD=$(cat <<EOF
# Hardened by lockdown.sh $TS
Protocol 2
PermitRootLogin prohibit-password
PubkeyAuthentication yes
PasswordAuthentication no
PermitEmptyPasswords no
ChallengeResponseAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
PermitUserEnvironment no
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
ClientAliveInterval 120
ClientAliveCountMax 2
MaxAuthTries 3
LoginGraceTime 20
AuthorizedKeysFile .ssh/authorized_keys
EOF
)
if [ "$APPLY" -eq 1 ]; then
  # neutralize drop-in overrides that could re-enable passwords, keep a backup dir
  [ -d /etc/ssh/sshd_config.d ] && cp -a /etc/ssh/sshd_config.d "$BK/etc/ssh/sshd_config.d" 2>/dev/null
  printf '%s\n' "$HARDENED_SSHD" > /etc/ssh/sshd_config
  # also drop a high-priority include so any leftover drop-ins can't loosen us
  mkdir -p /etc/ssh/sshd_config.d
  printf 'PasswordAuthentication no\nPermitRootLogin prohibit-password\n' > /etc/ssh/sshd_config.d/00-ctf-lockdown.conf
  sshd -t && (systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || service ssh restart) \
        || echo "  !! sshd config test failed — NOT restarting; check manually"
else
  echo "  -> would write hardened /etc/ssh/sshd_config and restart sshd"
fi

# --- 4. Purge suspicious authorized_keys (KEEPING ours) ---------------------
say "4. Strip authorized_keys entries that are not ours (backed up)"
for ak in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
  [ -f "$ak" ] || continue
  backup "$ak"
  if [ "$APPLY" -eq 1 ]; then
    grep -F "$PUBKEY" "$ak" > "$ak.new" 2>/dev/null || true
    # if ours wasn't there, at least don't blank the file for the admin/root we manage
    [ -s "$ak.new" ] && mv "$ak.new" "$ak" || rm -f "$ak.new"
    chmod 600 "$ak"
  else
    echo "  -> would keep only our key in $ak (backup at $BK$ak)"
  fi
done

# --- 5. Remove obvious cron/systemd beacons (backed up, conservative) -------
say "5. Quarantine cron/systemd units that look like beacons"
for f in /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/*; do
  [ -f "$f" ] || continue
  if grep -qsE 'curl|wget|nc |/dev/tcp|base64 -d|/tmp/|/dev/shm/' "$f"; then
    backup "$f"; do_ "rm -f '$f'"
  fi
done
if command -v systemctl >/dev/null 2>&1; then
  grep -RIlsE 'ExecStart.*(nc |/dev/tcp|bash -i|base64 -d|/tmp/|/dev/shm/)' \
    /etc/systemd/system /run/systemd/system 2>/dev/null | while read -r u; do
      backup "$u"
      name=$(basename "$u")
      do_ "systemctl disable --now '$name' 2>/dev/null || true"
      do_ "rm -f '$u'"
    done
  do_ "systemctl daemon-reload"
fi

# --- 6. Lock the filesystem -------------------------------------------------
say "6. Filesystem lockdown (mode: $RO_MODE)"
CRIT_FILES="/etc/passwd /etc/shadow /etc/group /etc/sudoers /etc/ssh/sshd_config \
/etc/ld.so.preload /root/.ssh/authorized_keys /etc/crontab /etc/pam.d/sshd /etc/pam.d/common-auth"
case "$RO_MODE" in
  immutable)
    say "   chattr +i on critical files (reversible with chattr -i)"
    for f in $CRIT_FILES; do [ -e "$f" ] && do_ "chattr +i '$f' 2>/dev/null || true"; done
    # also immutable-lock our authorized_keys so red team can't strip our access
    do_ "chattr +i /home/$ADMIN_USER/.ssh/authorized_keys 2>/dev/null || true"
    echo "  Note: to edit later:  chattr -i <file> ; edit ; chattr +i <file>"
    ;;
  remount)
    say "   Remounting / read-only. THIS CAN BREAK SERVICES that need to write /."
    echo "   Recommended prep: ensure /var, /tmp, /run are separate or tmpfs-backed."
    do_ "sync"
    do_ "mount -o remount,ro / || echo '   !! remount ro failed (files open for write). Use immutable mode instead.'"
    echo "  Revert with:  mount -o remount,rw /"
    ;;
  none) echo "   (skipped — pass --readonly immutable  or  --readonly remount)";;
  *) echo "   unknown --readonly mode: $RO_MODE";;
esac

say "DONE. Backups: $BK"
[ "$APPLY" -eq 0 ] && say "That was a DRY RUN. Add --apply to execute."
