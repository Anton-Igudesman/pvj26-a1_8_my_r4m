#!/bin/bash
# ==============================================================================
#  bind_baseline_monitor.sh  —  PvJ / BSides LV 2026  (Blue Team)
#  Automates the "re-baseline loop" the kit README only describes by hand.
#  host_intrusion_detect.sh is a point-in-time hunt; this snapshots the state an
#  attacker MODIFIES to persist or to break DNS, then diffs it every few minutes
#  so a NEW key / account / sudo rule / zone edit / listener change pages you.
#
#  Watched state:
#    * named effective config      (named-checkconf -p)
#    * zone files                  (sha256 under the BIND dirs)
#    * rndc key files              (sha256 — new/rotated control key = takeover)
#    * DNS/rndc listeners          (53 & 953 bind addresses)
#    * /etc/passwd /etc/group      (new accounts, uid-0, shell changes)
#    * /etc/shadow                 (sha256 only — never stores hashes in clear)
#    * sudoers + sudoers.d         (new NOPASSWD / ALL rules)
#    * authorized_keys (all homes) (new SSH keys)
#    * cron + systemd units        (new persistence)
#
#  IT IS READ-ONLY toward the system. It writes ONLY inside its own --state dir.
#  It never edits config, never restarts named, never blocks anything. It tells
#  YOU what changed; you decide (per the kit rule: confirm hostile AND that
#  removing it won't drop a scored service before acting).
#
#  Gamerules alignment: pure local observation of your own host. No targeting,
#  no traffic to anyone, no firewall/Scorebot impact. Nothing here can violate
#  rules 6 or 10 — it only reads files and computes hashes.
#
#  Usage:
#    sudo ./bind_baseline_monitor.sh --init                 # capture known-good
#    sudo ./bind_baseline_monitor.sh                        # one diff vs baseline
#    sudo ./bind_baseline_monitor.sh --interval 120 --logfile /root/pvj_drift.log
#    sudo ./bind_baseline_monitor.sh --update <item>        # accept a change you made
#  Exit: 0 = no drift, 2 = drift detected
# ==============================================================================

STATE="/root/pvj_baseline"
INTERVAL=0
LOGFILE=""
MODE="diff"                 # diff | init
UPDATE_ITEM=""

while [ $# -gt 0 ]; do
    case "$1" in
        --init) MODE="init"; shift ;;
        --state) STATE="$2"; shift 2 ;;
        --interval) INTERVAL="$2"; shift 2 ;;
        --logfile) LOGFILE="$2"; shift 2 ;;
        --update) UPDATE_ITEM="$2"; shift 2 ;;
        -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Unknown arg: $1"; exit 1 ;;
    esac
done

if [ -t 1 ]; then R=$'\e[31m'; Y=$'\e[33m'; G=$'\e[32m'; B=$'\e[36m'; Z=$'\e[0m'; else R=; Y=; G=; B=; Z=; fi
DRIFTN=0
drift(){ echo "  ${R}[DRIFT]${Z} $*"; DRIFTN=$((DRIFTN+1)); }
ok(){    echo "  ${G}[ OK ]${Z} $*"; }
info(){  echo "  ${B}[info]${Z} $*"; }
sec(){   echo; echo "${B}[+] $*${Z}"; echo "----------------------------------------"; }
log(){   [ -n "$LOGFILE" ] && echo "$(date '+%F %T')  $*" >> "$LOGFILE"; }

BASE="$STATE/base"; CUR="$STATE/cur"
mkdir -p "$BASE" "$CUR" 2>/dev/null
HASH=$(command -v sha256sum || echo "shasum -a 256")

homedirs(){ awk -F: '($3==0)||($3>=1000 && $3<65534){print $6}' /etc/passwd 2>/dev/null | sort -u; }

# capture ITEM -> stdout (identical logic for init and diff => no false drift)
capture(){
    case "$1" in
      config)
        if command -v named-checkconf >/dev/null 2>&1; then named-checkconf -p 2>/dev/null; fi ;;
      zonehashes)
        for d in /etc/bind /var/named /var/lib/bind /var/cache/bind; do
            [ -d "$d" ] && find "$d" -type f \( -name '*.zone' -o -name 'db.*' -o -name '*.db' -o -name '*.signed' \) 2>/dev/null
        done | sort -u | while read -r f; do $HASH "$f" 2>/dev/null; done ;;
      rndckeys)
        for k in /etc/bind/rndc.key /etc/rndc.key /etc/bind/rndc.conf /etc/rndc.conf; do
            [ -f "$k" ] && $HASH "$k" 2>/dev/null
        done ;;
      listeners)
        # strip the volatile pid=NNN so a legitimate reload isn't flagged; keep addr:port + proc name
        ss -tulnp 2>/dev/null | awk '/:53 |:53$|:953/{print}' | sed -E 's/pid=[0-9]+/pid=X/g; s/,fd=[0-9]+//g' | sort ;;
      passwd)  awk -F: '{print $1":"$3":"$4":"$7}' /etc/passwd 2>/dev/null | sort ;;
      group)   sort /etc/group 2>/dev/null ;;
      shadow)  $HASH /etc/shadow 2>/dev/null | awk '{print $1}' ;;   # hash only, no secrets stored
      sudoers)
        { cat /etc/sudoers 2>/dev/null; for f in /etc/sudoers.d/*; do [ -f "$f" ] && { echo "# $f"; cat "$f"; }; done; } \
            | grep -vE '^\s*($|#)' | sort ;;
      authkeys)
        for h in $(homedirs); do
            ak="$h/.ssh/authorized_keys"
            [ -f "$ak" ] && awk -v H="$h" '!/^\s*($|#)/{print H": "$1" "$2}' "$ak" 2>/dev/null
        done | sort ;;
      cron)
        { for d in /var/spool/cron /var/spool/cron/crontabs /etc/cron.d /etc/cron.hourly \
                   /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
            [ -d "$d" ] && find "$d" -type f 2>/dev/null | sort | while read -r f; do $HASH "$f" 2>/dev/null; done
          done
          crontab -l 2>/dev/null | grep -vE '^\s*($|#)'; } ;;
      systemd)
        { systemctl list-unit-files --type=service --state=enabled 2>/dev/null | awk '{print $1,$2}'
          for d in /etc/systemd/system /run/systemd/system /usr/local/lib/systemd/system; do
            [ -d "$d" ] && find "$d" -name '*.service' 2>/dev/null | sort | while read -r f; do $HASH "$f" 2>/dev/null; done
          done; } ;;
    esac
}

ITEMS="config zonehashes rndckeys listeners passwd group shadow sudoers authkeys cron systemd"

echo "========================================"
echo "   BIND / HOST BASELINE MONITOR (RO)     "
echo "   state=$STATE  mode=$MODE  $(date '+%F %T')"
echo "========================================"

if [ "$MODE" = "init" ]; then
    for it in $ITEMS; do capture "$it" > "$BASE/$it" 2>/dev/null; info "captured $it ($(wc -l < "$BASE/$it" 2>/dev/null | tr -d ' ') lines)"; done
    log "baseline initialized at $STATE"
    echo; ok "baseline captured. Re-run without --init to diff. Use --interval N to watch."
    exit 0
fi

if [ -n "$UPDATE_ITEM" ]; then
    capture "$UPDATE_ITEM" > "$BASE/$UPDATE_ITEM" 2>/dev/null
    ok "baseline for '$UPDATE_ITEM' refreshed to current state."
    exit 0
fi

do_diff(){
    DRIFTN=0
    [ -d "$BASE" ] && [ -n "$(ls -A "$BASE" 2>/dev/null)" ] || { echo "No baseline. Run --init first."; exit 1; }
    for it in $ITEMS; do
        capture "$it" > "$CUR/$it" 2>/dev/null
        if [ ! -f "$BASE/$it" ]; then info "$it: no baseline captured (skipped)"; continue; fi
        if diff -q "$BASE/$it" "$CUR/$it" >/dev/null 2>&1; then
            ok "$it unchanged"
        else
            drift "$it changed since baseline:"
            diff "$BASE/$it" "$CUR/$it" 2>/dev/null | grep -E '^[<>]' | sed 's/^</      REMOVED: /; s/^>/      ADDED:   /' | head -n 20
            log "DRIFT $it"
        fi
    done
}

if [ "$INTERVAL" -gt 0 ]; then
    while true; do
        sec "DIFF PASS $(date '+%T')"
        do_diff
        echo "  ${B}drift items this pass: ${DRIFTN}${Z}"
        sleep "$INTERVAL"
    done
else
    do_diff
    echo
    echo "========================================"
    echo " DRIFT ITEMS: ${R}${DRIFTN}${Z}   (verify each; an ADDED key/account/rule = likely attacker persistence)"
    echo " If a change was YOURS, bless it:  $0 --update <item>"
    echo "========================================"
    [ "$DRIFTN" -gt 0 ] && exit 2 || exit 0
fi
