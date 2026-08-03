#!/bin/bash
# ==============================================================================
#  bind_watchdog.sh  —  PvJ / BSides LV 2026  (Blue Team)
#  Keep DNS ALIVE for scorebot. Probes named every few seconds; if it stops
#  answering (e.g. attacker fires the TKEY one-packet crash, CVE-2015-5477),
#  it validates the config and brings named back in seconds.
#
#  Usage:
#    sudo ./bind_watchdog.sh                 # auto-recover, 5s interval
#    sudo ./bind_watchdog.sh --dry-run       # alert only, never restart
#    sudo ./bind_watchdog.sh --interval 3 --logfile /root/pvj_watchdog.log
#    sudo ./bind_watchdog.sh --probe example.ctf --type SOA   # custom liveness probe
#
#  Recovery is intentional and aligned with "DNS down = losing points". It runs
#  named-checkconf before starting so a broken config never loops. Cooldown +
#  max-per-window prevent a restart storm.
# ==============================================================================

INTERVAL=5
PROBE="version.bind"; PTYPE="CHAOS_TXT"      # default: CHAOS version.bind (auth answers even w/o zones)
DRYRUN=0
LOGFILE=""
COOLDOWN=15          # min seconds between recovery attempts
MAXWIN=6             # max recoveries per 5-minute window before we just alert
CONF=""

while [ $# -gt 0 ]; do
    case "$1" in
        --interval) INTERVAL="$2"; shift 2 ;;
        --probe) PROBE="$2"; shift 2 ;;
        --type) PTYPE="$2"; shift 2 ;;
        --dry-run) DRYRUN=1; shift ;;
        --logfile) LOGFILE="$2"; shift 2 ;;
        --conf) CONF="$2"; shift 2 ;;
        -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Unknown arg: $1"; exit 1 ;;
    esac
done

log(){ msg="$(date '+%F %T')  $*"; echo "$msg"; [ -n "$LOGFILE" ] && echo "$msg" >> "$LOGFILE"; }

# liveness probe: any DNS response (even REFUSED) means named is alive
alive(){
    local out
    if [ "$PTYPE" = "CHAOS_TXT" ]; then
        out=$(dig +time=2 +tries=1 CH TXT "$PROBE" @127.0.0.1 2>/dev/null)
    else
        out=$(dig +time=2 +tries=1 "$PTYPE" "$PROBE" @127.0.0.1 2>/dev/null)
    fi
    printf '%s' "$out" | grep -q 'status:'   # got a header => named responded
}

start_named(){
    # never start on a broken config (would just crash-loop)
    if command -v named-checkconf >/dev/null 2>&1; then
        if ! named-checkconf ${CONF:+"$CONF"} >/dev/null 2>&1; then
            log "!! named-checkconf FAILED — refusing to start on broken config. Fix config first."
            return 1
        fi
    fi
    # try known service units, then a direct daemon start as last resort
    for svc in named bind9 named-chroot; do
        if systemctl list-unit-files 2>/dev/null | grep -q "^${svc}\.service"; then
            log "recovering via: systemctl restart ${svc}"
            systemctl restart "$svc" >/dev/null 2>&1 && return 0
        fi
    done
    if command -v named >/dev/null 2>&1; then
        log "recovering via: named ${CONF:+-c $CONF} (direct)"
        named ${CONF:+-c "$CONF"} >/dev/null 2>&1 && return 0
    fi
    log "!! no known method to start named succeeded"
    return 1
}

echo "========================================"
echo "        BIND WATCHDOG  (uptime guard)     "
echo "  probe=$PROBE/$PTYPE  interval=${INTERVAL}s  dry-run=$DRYRUN"
echo "========================================"
log "watchdog started (pid $$)"

declare -a RECENT=()
last_recover=0

while true; do
    if alive; then
        :
    else
        now=$(date +%s)
        log "ALERT: named is NOT answering on 127.0.0.1 (probe ${PROBE}/${PTYPE})"
        if [ "$DRYRUN" -eq 1 ]; then
            log "dry-run: would recover now (no action taken)"
        else
            # cooldown
            if [ $((now - last_recover)) -lt "$COOLDOWN" ]; then
                log "within cooldown (${COOLDOWN}s) — waiting before next recovery"
            else
                # crash-storm guard: count recoveries in the last 300s
                RECENT+=("$now"); keep=(); cnt=0
                for t in "${RECENT[@]}"; do
                    if [ $((now - t)) -le 300 ]; then keep+=("$t"); cnt=$((cnt+1)); fi
                done
                RECENT=("${keep[@]}")
                if [ "$cnt" -gt "$MAXWIN" ]; then
                    log "!! $cnt recoveries in 5 min — likely persistent attack (e.g. TKEY flood)."
                    log "!! MITIGATE THE ROOT CAUSE: firewall inbound TKEY / offending source, then watchdog will stabilize."
                else
                    if start_named; then last_recover=$(date +%s);
                        sleep 1; alive && log "recovered: named is answering again" || log "start issued but still not answering — check logs"
                    fi
                fi
            fi
        fi
    fi
    sleep "$INTERVAL"
done
