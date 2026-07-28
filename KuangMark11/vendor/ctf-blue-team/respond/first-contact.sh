#!/usr/bin/env bash
#
# first-contact.sh - the ONE thing you run on each Linux box the moment you get
# it. Assumes the box is ALREADY compromised (PvJ boxes usually are). Runs the
# toolkit in the ORDER that stops beacons without killing your scored services.
#
# Order matters and is deliberate:
#   1. Grab our own access (key) - so we can never be locked out.
#   2. Firewall FIRST, scored-service-aware - default-deny management, but KEEP
#      the scored ports open so Scorebot uptime checks still pass.
#   3. Read-only scan - log what's here.
#   4. Purge persistence (lockdown.sh) - ld.so.preload, cron, foreign keys, etc.
#   5. Harden sysctl/accounts/services (harden.sh --no-firewall - we own the fw).
#   6. Resilient access (watchdog + alt sshd).
#   7. Print the manual steps that CAN'T be safely automated (change creds, kill
#      confirmed beacon procs).
#
# DRY-RUN by default. Add --apply to act.
#
#   sudo ./first-contact.sh \
#        --key-file team.pub \
#        --team-subnet 10.10.0.0/24 \
#        --service-ports "53/tcp,53/udp,80/tcp,443/tcp,25/tcp" \
#        --apply
#
set -uo pipefail
export LC_ALL=C
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(dirname "$HERE")"
APPLY=0; PUBKEY=""; TEAM_SUBNET=""; SVC_PORTS=""; SSH_PORT=22; ALT_PORT=2222; SCOREBOT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --key) PUBKEY="$2"; shift ;;
    --key-file) PUBKEY="$(cat "$2")"; shift ;;
    --team-subnet) TEAM_SUBNET="$2"; shift ;;
    --service-ports) SVC_PORTS="$2"; shift ;;   # comma list like 53/tcp,53/udp,80/tcp
    --ssh-port) SSH_PORT="$2"; shift ;;
    --alt-port) ALT_PORT="$2"; shift ;;
    --scorebot-subnet) SCOREBOT="$2"; shift ;;  # optional: restrict scored ports to checker
    *) echo "unknown arg $1"; exit 1 ;;
  esac; shift
done
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
[ -n "$PUBKEY" ] || { echo "need --key/--key-file"; exit 1; }
say(){ printf '\e[36m[*]\e[0m %s\n' "$1"; }
run(){ printf '\e[33m -> %s\e[0m\n' "$*"; [ "$APPLY" -eq 1 ] && eval "$@"; }
[ "$APPLY" -eq 1 ] && say "APPLY mode" || say "DRY RUN (add --apply)"
printf '%s\n' "$PUBKEY" > /run/ctf.pub 2>/dev/null || { echo "$PUBKEY" > /tmp/ctf.pub; }
KEYFILE=/run/ctf.pub; [ -f "$KEYFILE" ] || KEYFILE=/tmp/ctf.pub

# ---- 1. our access (fast, non-destructive) --------------------------------
say "1/7 Ensuring our SSH key on root"
run "mkdir -p /root/.ssh && chmod 700 /root/.ssh"
run "grep -qF '$PUBKEY' /root/.ssh/authorized_keys 2>/dev/null || printf '%s\n' '$PUBKEY' >> /root/.ssh/authorized_keys"
run "chmod 600 /root/.ssh/authorized_keys"

# ---- 2. firewall FIRST, keeping scored ports open -------------------------
say "2/7 Firewall: deny by default, allow SSH from team, KEEP scored ports open"
[ -n "$TEAM_SUBNET" ] || say "  WARNING: no --team-subnet; SSH will be allowed from anywhere"
[ -n "$SVC_PORTS" ]  || say "  WARNING: no --service-ports; nothing scored will be opened (uptime risk!)"
SVC_SRC_TCP=""; # build nft rules for scored ports
build_nft() {
  local rules="table inet ctf {
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iif lo accept
    ip protocol icmp accept
    $( [ -n "$TEAM_SUBNET" ] && echo "ip saddr $TEAM_SUBNET tcp dport $SSH_PORT accept" || echo "tcp dport $SSH_PORT accept" )"
  local IFS=,; for p in $SVC_PORTS; do
    local port="${p%%/*}" proto="${p##*/}"; [ "$proto" = "$p" ] && proto=tcp
    if [ -n "$SCOREBOT" ]; then
      rules="$rules
    ip saddr $SCOREBOT $proto dport $port accept"
    else
      rules="$rules
    $proto dport $port accept"
    fi
  done
  rules="$rules
  }
}"
  printf '%s\n' "$rules"
}
if command -v nft >/dev/null 2>&1; then
  NFT="$(build_nft)"
  if [ "$APPLY" -eq 1 ]; then printf '%s\n' "$NFT" > /etc/nftables-ctf.conf; nft -f /etc/nftables-ctf.conf && say "  nft rules applied";
  else echo "$NFT" | sed 's/^/     /'; fi
elif command -v ufw >/dev/null 2>&1; then
  run "ufw --force reset"; run "ufw default deny incoming"; run "ufw default allow outgoing"
  if [ -n "$TEAM_SUBNET" ]; then run "ufw allow from $TEAM_SUBNET to any port $SSH_PORT proto tcp"; else run "ufw allow $SSH_PORT/tcp"; fi
  IFS=,; for p in $SVC_PORTS; do port="${p%%/*}"; proto="${p##*/}"; [ "$proto" = "$p" ] && proto=tcp
    if [ -n "$SCOREBOT" ]; then run "ufw allow from $SCOREBOT to any port $port proto $proto"; else run "ufw allow $port/$proto"; fi
  done; unset IFS
  run "ufw --force enable"
else
  say "  no nft/ufw; set iptables manually: deny inbound, allow SSH from team + scored ports"
fi
say "  NOTE: outbound is still ALLOWED so services work — but so can beacons phone home."
say "        Once services are confirmed up, consider tightening egress (see step 7)."

# ---- 3. read-only scan -----------------------------------------------------
say "3/7 Backdoor scan -> /root/first-contact-scan.log"
if [ -x "$ROOT/detect/backdoor-scan.sh" ]; then
  [ "$APPLY" -eq 1 ] && "$ROOT/detect/backdoor-scan.sh" | tee /root/first-contact-scan.log >/dev/null \
    || echo "     (dry run) would run detect/backdoor-scan.sh"
fi

# ---- 4. purge persistence --------------------------------------------------
say "4/7 Purge persistence (ld.so.preload, cron/systemd beacons, foreign keys, hardened sshd)"
if [ -x "$ROOT/respond/lockdown.sh" ]; then
  if [ "$APPLY" -eq 1 ]; then "$ROOT/respond/lockdown.sh" --key-file "$KEYFILE" --apply
  else echo "     (dry run) would run respond/lockdown.sh --key-file <key> --apply"; fi
fi

# ---- 5. harden (NO firewall — we own it above) -----------------------------
say "5/7 Harden sysctl/accounts/services (firewall left to step 2)"
if [ -x "$ROOT/harden/harden.sh" ]; then
  if [ "$APPLY" -eq 1 ]; then "$ROOT/harden/harden.sh" --apply --no-firewall ${TEAM_SUBNET:+--team-subnet "$TEAM_SUBNET"}
  else echo "     (dry run) would run harden/harden.sh --apply --no-firewall"; fi
fi

# ---- 6. resilient access ---------------------------------------------------
say "6/7 Resilient access (watchdog + alt sshd on $ALT_PORT)"
if [ -x "$ROOT/respond/resilient-access.sh" ]; then
  if [ "$APPLY" -eq 1 ]; then "$ROOT/respond/resilient-access.sh" --key-file "$KEYFILE" --alt-port "$ALT_PORT" --apply
  else echo "     (dry run) would run respond/resilient-access.sh --alt-port $ALT_PORT --apply"; fi
fi
rm -f /run/ctf.pub /tmp/ctf.pub 2>/dev/null

# ---- 7. manual steps that must NOT be blindly automated --------------------
say "7/7 DO THESE BY HAND NOW (can't be safely automated):"
cat <<'EOF'
   [ ] Change EVERY credential: root + all users + service/app/db passwords.
       Red already has whatever the box shipped with.
         passwd ; passwd <user> ; (rotate DB/app creds in their configs)
   [ ] Review /root/first-contact-scan.log and kill CONFIRMED beacon processes:
         ps -eo pid,user,args | grep -E 'nc .*-e|/dev/tcp|bash -i|socat.*exec'
         kill -9 <pid>        # only when you're sure it's not a scored service
   [ ] Confirm scored services are UP from the outside (don't lose uptime):
         ss -tulpn | grep -E ':(53|80|443|25)\b'
   [ ] Only reboot into the hardened kernel during a lull — it costs uptime.
       With the self-harden service baked in, it re-cleans before network on boot.
   [ ] (Optional, strong) Tighten EGRESS to kill beacon call-home once you know
       what each service legitimately needs to reach.
EOF
say "first-contact complete."
[ "$APPLY" -eq 0 ] && say "That was a DRY RUN. Re-run with --apply."
