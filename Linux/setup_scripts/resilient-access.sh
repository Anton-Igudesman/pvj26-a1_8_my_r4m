#!/usr/bin/env bash
#
# resilient-access.sh - keep the blue team able to log in even if red team
# strips keys, changes sshd, or kills the service.
#
# It builds THREE independent, self-defending access paths:
#   A) A "golden" copy of sshd_config + your authorized_keys stored read-only,
#      plus a watchdog timer that restores them every minute if tampered.
#   B) A second sshd instance on an alternate port (survives edits to the main one).
#   C) (optional) An autossh reverse tunnel out to a jump host YOU control,
#      so you can reach the box even if inbound is firewalled off.
#
# This is defensive persistence for a box you legitimately administer.
#
# Usage:
#   sudo ./resilient-access.sh --key-file team.pub --alt-port 2222 --apply
#   sudo ./resilient-access.sh --key-file team.pub --tunnel user@jump.team:2223 --apply
#
set -uo pipefail
export LC_ALL=C
APPLY=0; PUBKEY=""; ALT_PORT=""; TUNNEL=""
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --key) PUBKEY="$2"; shift ;;
    --key-file) PUBKEY="$(cat "$2")"; shift ;;
    --alt-port) ALT_PORT="$2"; shift ;;
    --tunnel) TUNNEL="$2"; shift ;;   # user@host:remoteport
    *) echo "unknown arg $1"; exit 1 ;;
  esac; shift
done
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
[ -n "$PUBKEY" ] || { echo "need --key/--key-file"; exit 1; }
run() { printf '\e[33m -> %s\e[0m\n' "$*"; [ "$APPLY" -eq 1 ] && eval "$@"; }
[ "$APPLY" -eq 1 ] && echo "APPLY mode" || echo "DRY RUN (add --apply)"

GOLD=/var/lib/ctf-gold
say(){ printf '\e[36m[*]\e[0m %s\n' "$1"; }

# --- A) golden copy + self-healing watchdog ---------------------------------
say "A) Golden config + watchdog restorer"
run "mkdir -p $GOLD"
# Store the authoritative authorized_keys and a minimal hardened sshd snippet
if [ "$APPLY" -eq 1 ]; then
  printf '%s\n' "$PUBKEY" > "$GOLD/authorized_keys"
  cat > "$GOLD/sshd_hardened.conf" <<EOF
PubkeyAuthentication yes
PasswordAuthentication no
PermitRootLogin prohibit-password
PermitEmptyPasswords no
AuthorizedKeysFile .ssh/authorized_keys
EOF
  chmod 600 "$GOLD/authorized_keys" "$GOLD/sshd_hardened.conf"
  chattr +i "$GOLD/authorized_keys" "$GOLD/sshd_hardened.conf" 2>/dev/null || true
fi

# The restorer script: re-asserts our key + config, restarts sshd if needed.
if [ "$APPLY" -eq 1 ]; then
  cat > /usr/local/sbin/ctf-restore-access.sh <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
GOLD=/var/lib/ctf-gold
changed=0
# 1) ensure our key is present for root
mkdir -p /root/.ssh; chmod 700 /root/.ssh
if ! grep -qFf "$GOLD/authorized_keys" /root/.ssh/authorized_keys 2>/dev/null; then
  chattr -i /root/.ssh/authorized_keys 2>/dev/null || true
  cat "$GOLD/authorized_keys" >> /root/.ssh/authorized_keys
  sort -u /root/.ssh/authorized_keys -o /root/.ssh/authorized_keys
  chmod 600 /root/.ssh/authorized_keys
  changed=1
fi
# 2) ensure sshd isn't loosened
if ! grep -q '^PasswordAuthentication no' /etc/ssh/sshd_config 2>/dev/null; then
  chattr -i /etc/ssh/sshd_config 2>/dev/null || true
  cp "$GOLD/sshd_hardened.conf" /etc/ssh/sshd_config.d/00-ctf-restore.conf 2>/dev/null \
    || cat "$GOLD/sshd_hardened.conf" >> /etc/ssh/sshd_config
  changed=1
fi
# 3) make sure sshd is running
if ! pgrep -x sshd >/dev/null 2>&1; then
  systemctl start ssh 2>/dev/null || systemctl start sshd 2>/dev/null || service ssh start
  changed=1
fi
[ "$changed" = 1 ] && logger -t ctf-restore "restored blue-team access"
exit 0
EOF
  chmod 700 /usr/local/sbin/ctf-restore-access.sh
  chattr +i /usr/local/sbin/ctf-restore-access.sh 2>/dev/null || true

  # systemd service + timer (every minute). Fallback to cron if no systemd.
  if command -v systemctl >/dev/null 2>&1; then
    cat > /etc/systemd/system/ctf-restore.service <<EOF
[Unit]
Description=CTF blue-team access restorer
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ctf-restore-access.sh
EOF
    cat > /etc/systemd/system/ctf-restore.timer <<EOF
[Unit]
Description=Run CTF access restorer every minute
[Timer]
OnBootSec=30
OnUnitActiveSec=60
AccuracySec=10
[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now ctf-restore.timer
    chattr +i /etc/systemd/system/ctf-restore.service /etc/systemd/system/ctf-restore.timer 2>/dev/null || true
  else
    ( crontab -l 2>/dev/null; echo "* * * * * /usr/local/sbin/ctf-restore-access.sh" ) | crontab -
  fi
else
  echo "  -> would install /usr/local/sbin/ctf-restore-access.sh + ctf-restore.timer (runs every 60s)"
fi

# --- B) second sshd on an alternate port ------------------------------------
if [ -n "$ALT_PORT" ]; then
  say "B) Second sshd instance on port $ALT_PORT (independent of the main one)"
  if [ "$APPLY" -eq 1 ]; then
    install -d /etc/ssh/ctf-alt
    cat > /etc/ssh/ctf-alt/sshd_config <<EOF
Port $ALT_PORT
PidFile /run/sshd-ctf-alt.pid
PubkeyAuthentication yes
PasswordAuthentication no
PermitRootLogin prohibit-password
AuthorizedKeysFile /var/lib/ctf-gold/authorized_keys
HostKey /etc/ssh/ssh_host_ed25519_key
EOF
    cat > /etc/systemd/system/sshd-ctf-alt.service <<EOF
[Unit]
Description=CTF alternate sshd (port $ALT_PORT)
After=network.target
[Service]
ExecStart=/usr/sbin/sshd -D -f /etc/ssh/ctf-alt/sshd_config
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload && systemctl enable --now sshd-ctf-alt.service
    chattr +i /etc/ssh/ctf-alt/sshd_config /etc/systemd/system/sshd-ctf-alt.service 2>/dev/null || true
    echo "  Remember to allow tcp/$ALT_PORT from your team subnet in the firewall."
  else
    echo "  -> would run a second always-restarting sshd on tcp/$ALT_PORT using the golden keyfile"
  fi
fi

# --- C) optional reverse tunnel break-glass ---------------------------------
if [ -n "$TUNNEL" ]; then
  say "C) autossh reverse tunnel to $TUNNEL (break-glass; needs a jump host YOU control)"
  user_host="${TUNNEL%:*}"; rport="${TUNNEL##*:}"
  if [ "$APPLY" -eq 1 ]; then
    command -v autossh >/dev/null 2>&1 || { apt-get install -y autossh 2>/dev/null || yum install -y autossh 2>/dev/null || echo "  !! install autossh manually"; }
    # This forwards jump-host:$rport -> this box:22, so you SSH into the jump host
    # and hop back in even if inbound to this box is blocked. Uses key auth only.
    cat > /etc/systemd/system/ctf-revtun.service <<EOF
[Unit]
Description=CTF reverse tunnel break-glass
After=network-online.target
[Service]
Environment=AUTOSSH_GATETIME=0
ExecStart=/usr/bin/autossh -M 0 -N -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \\
  -o ExitOnForwardFailure=yes -o StrictHostKeyChecking=accept-new \\
  -R ${rport}:localhost:22 ${user_host}
Restart=always
RestartSec=10
[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload && systemctl enable --now ctf-revtun.service
    echo "  Then from the jump host:  ssh -p $rport root@localhost"
  else
    echo "  -> would install an autossh service forwarding jump:$rport -> thisbox:22"
    echo "     (set up key auth from this box to $user_host first)"
  fi
fi

say "DONE."
[ "$APPLY" -eq 0 ] && say "DRY RUN — re-run with --apply."
