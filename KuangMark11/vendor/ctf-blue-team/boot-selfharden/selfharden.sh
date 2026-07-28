#!/usr/bin/env bash
#
# selfharden.sh - runs at every boot (via ctf-selfharden.service).
# Self-heals the toolkit from a read-only copy, then scans + hardens the box.
#
# Reads config from /etc/ctf/selfharden.conf:
#   TEAM_SUBNET=10.0.0.0/24
#   PUBKEY="ssh-ed25519 AAAA... you@team"
#   ALT_PORT=2222
#   DO_PURGE=0        # 1 = also run lockdown.sh --apply (destructive). Default off.
#
set -uo pipefail
export LC_ALL=C

CONF=/etc/ctf/selfharden.conf
# Read-only "golden" copy of the whole toolkit, laid down by install.sh or the
# initramfs. Red team can nuke /usr/local/bin copies; we restore from here.
GOLD_TOOLKIT=/usr/lib/ctf-toolkit
LIVE_TOOLKIT=/usr/local/lib/ctf-toolkit
LOG=/var/log/ctf-selfharden.log

log(){ printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" | tee -a "$LOG" >&2; }

[ "$(id -u)" -eq 0 ] || { log "not root, aborting"; exit 1; }
mkdir -p "$(dirname "$LOG")"
log "==== self-harden boot run ===="

# 1) Self-heal: restore the toolkit from the immutable golden copy every boot.
if [ -d "$GOLD_TOOLKIT" ]; then
  rm -rf "$LIVE_TOOLKIT" 2>/dev/null
  cp -a "$GOLD_TOOLKIT" "$LIVE_TOOLKIT"
  chmod -R u+rwX,go-w "$LIVE_TOOLKIT"
  find "$LIVE_TOOLKIT" -name '*.sh' -exec chmod +x {} +
  log "restored toolkit from $GOLD_TOOLKIT"
else
  log "no golden toolkit at $GOLD_TOOLKIT; using whatever is at $LIVE_TOOLKIT"
fi

[ -r "$CONF" ] && . "$CONF" || log "WARNING: no $CONF; using defaults / limited actions"
TEAM_SUBNET="${TEAM_SUBNET:-}"; PUBKEY="${PUBKEY:-}"; ALT_PORT="${ALT_PORT:-2222}"; DO_PURGE="${DO_PURGE:-0}"

D="$LIVE_TOOLKIT"

# 2) Read-only scan first, always. Findings go to the log for you to review.
if [ -x "$D/detect/backdoor-scan.sh" ]; then
  log "running backdoor scan -> $LOG"
  "$D/detect/backdoor-scan.sh" >>"$LOG" 2>&1 || true
fi

# 3) Harden (firewall/sysctl/accounts). Needs TEAM_SUBNET to avoid locking you out.
if [ -x "$D/harden/harden.sh" ] && [ -n "$TEAM_SUBNET" ]; then
  log "hardening (team subnet $TEAM_SUBNET)"
  "$D/harden/harden.sh" --apply --team-subnet "$TEAM_SUBNET" >>"$LOG" 2>&1 || true
else
  log "skipping harden.sh (set TEAM_SUBNET in $CONF to enable)"
fi

# 4) Re-assert resilient access (watchdog + alt sshd) so we can always get back in.
if [ -x "$D/respond/resilient-access.sh" ] && [ -n "$PUBKEY" ]; then
  log "asserting resilient access (alt port $ALT_PORT)"
  printf '%s\n' "$PUBKEY" > /run/ctf.pub
  "$D/respond/resilient-access.sh" --key-file /run/ctf.pub --alt-port "$ALT_PORT" --apply >>"$LOG" 2>&1 || true
  rm -f /run/ctf.pub
else
  log "skipping resilient-access (set PUBKEY in $CONF to enable)"
fi

# 5) OPTIONAL destructive purge (off by default). Only if you explicitly opt in.
if [ "$DO_PURGE" = "1" ] && [ -x "$D/respond/lockdown.sh" ] && [ -n "$PUBKEY" ]; then
  log "DO_PURGE=1 -> running lockdown.sh --apply --readonly immutable"
  printf '%s\n' "$PUBKEY" > /run/ctf.pub
  "$D/respond/lockdown.sh" --key-file /run/ctf.pub --apply --readonly immutable >>"$LOG" 2>&1 || true
  rm -f /run/ctf.pub
fi

log "==== self-harden run complete ===="
exit 0
