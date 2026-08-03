#!/bin/bash
# ==============================================================================
#  named_log_monitor.sh  —  PvJ / BSides LV 2026  (Blue Team)
#  The watchdog reacts AFTER named dies. This watches named's own log stream and
#  raises the alarm the moment an attack signature appears — the assertion/REQUIRE
#  crash of the pre-ACL TKEY (CVE-2015-5477) / TSIG (CVE-2020-8617) killers, an
#  rndc control-channel command, dynamic-update attempts, GSS-TSIG activity, or a
#  reconfigure you didn't run. Early warning + a forensic line to hand to Gold.
#
#  IT IS READ-ONLY. It only tails logs / the journal. It never edits config,
#  never restarts named, never blocks or targets anything. Purely observational,
#  so it cannot run afoul of gamerules 6 (firewall) or 10 (prohibited actions).
#
#  Source auto-detect order: systemd journal (named/bind9) -> common log files.
#
#  Usage:
#    sudo ./named_log_monitor.sh                       # follow live, tag hits
#    sudo ./named_log_monitor.sh --once --since '1 hour ago'   # triage backlog
#    sudo ./named_log_monitor.sh --log /var/log/named/named.log
#    sudo ./named_log_monitor.sh --logfile /root/pvj_namedwatch.log
# ==============================================================================

LOG=""
FOLLOW=1
SINCE="10 min ago"
LOGFILE=""

while [ $# -gt 0 ]; do
    case "$1" in
        --log) LOG="$2"; shift 2 ;;
        --once) FOLLOW=0; shift ;;
        --since) SINCE="$2"; shift 2 ;;
        --logfile) LOGFILE="$2"; shift 2 ;;
        -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Unknown arg: $1"; exit 1 ;;
    esac
done

if [ -t 1 ]; then R=$'\e[31m'; Y=$'\e[33m'; G=$'\e[32m'; B=$'\e[36m'; Z=$'\e[0m'; else R=; Y=; G=; B=; Z=; fi
log(){ [ -n "$LOGFILE" ] && echo "$*" >> "$LOGFILE"; }

# Signature table: severity|regex|meaning. Ordered most-critical first.
CRIT_RX='assertion failure|REQUIRE\(|INSIST\(|fatal error|exiting \(due to fatal|shutting down|out of memory|glibc detected|core dumped'
TKEY_RX='TKEY|tkey|GSS-TSIG|gss-tsig|SPNEGO|spnego'
TSIG_RX='TSIG|tsig|BADTIME|clocks? (are )?unsynchron|bad signature|request has invalid signature'
CTRL_RX='received control channel command|command channel|rndc'
UPDATE_RX='update .*denied|client @?[0-9].* update|attempt to update|updating zone|journal rollforward'
XFER_RX='transfer of .* from|zone transfer|AXFR|axfr|IXFR'
RECDENY_RX='query .*denied|recursion denied|client .* view .* recursion'
RELOAD_RX='reloading configuration|loading configuration|running|all zones loaded|zone .* loaded serial|reconfiguring'

classify(){ # reads a line on stdin arg $1
    local line="$1"
    if echo "$line" | grep -qE "$CRIT_RX"; then
        echo "  ${R}[CRIT ]${Z} $line"; log "CRIT  $line"
    elif echo "$line" | grep -qE "$TKEY_RX"; then
        echo "  ${R}[TKEY ]${Z} $line   ${Y}<- pre-ACL crash/RCE surface (CVE-2015-5477 / 2020-8625). Firewall qtype 249.${Z}"; log "TKEY  $line"
    elif echo "$line" | grep -qE "$TSIG_RX"; then
        echo "  ${R}[TSIG ]${Z} $line   ${Y}<- TSIG/BADTIME crash surface (CVE-2020-8617).${Z}"; log "TSIG  $line"
    elif echo "$line" | grep -qE "$CTRL_RX"; then
        echo "  ${Y}[RNDC ]${Z} $line   ${Y}<- control-channel activity; confirm it was you. Lock 953 to localhost.${Z}"; log "RNDC  $line"
    elif echo "$line" | grep -qE "$UPDATE_RX"; then
        echo "  ${Y}[UPDT ]${Z} $line   ${Y}<- dynamic UPDATE; should be 'denied' unless you run DDNS (CVE-2022-3094).${Z}"; log "UPDT  $line"
    elif echo "$line" | grep -qE "$XFER_RX"; then
        echo "  ${Y}[XFER ]${Z} $line   ${Y}<- zone transfer attempt; confirm requester is a real secondary.${Z}"; log "XFER  $line"
    elif echo "$line" | grep -qE "$RELOAD_RX"; then
        echo "  ${B}[CONF ]${Z} $line   ${B}<- config (re)load; confirm you triggered it.${Z}"; log "CONF  $line"
    elif echo "$line" | grep -qE "$RECDENY_RX"; then
        echo "  ${B}[rdeny]${Z} $line"
    fi
}

ALLRX="$CRIT_RX|$TKEY_RX|$TSIG_RX|$CTRL_RX|$UPDATE_RX|$XFER_RX|$RELOAD_RX|$RECDENY_RX"

echo "========================================"
echo "     NAMED LOG MONITOR  (read-only)      "
echo "     follow=$FOLLOW  $(date '+%F %T')"
echo "========================================"
echo "  Tags: ${R}CRIT/TKEY/TSIG${Z}=act now  ${Y}RNDC/UPDT/XFER${Z}=verify  ${B}CONF/rdeny${Z}=context"
echo "----------------------------------------"

feed(){  # emits raw log lines to stdout (journal or files)
    if [ -n "$LOG" ]; then
        [ "$FOLLOW" -eq 1 ] && tail -n 200 -F "$LOG" 2>/dev/null || cat "$LOG" 2>/dev/null
    elif command -v journalctl >/dev/null 2>&1 && journalctl -u named -u bind9 -n1 >/dev/null 2>&1; then
        if [ "$FOLLOW" -eq 1 ]; then journalctl -u named -u bind9 -f -n 200 --no-pager 2>/dev/null
        else journalctl -u named -u bind9 --since "$SINCE" --no-pager 2>/dev/null; fi
    else
        local found=""
        for f in /var/log/named/named.log /var/log/named/query.log /var/log/named.log \
                 /var/log/syslog /var/log/messages /var/log/daemon.log; do
            [ -f "$f" ] && { found="$f"; break; }
        done
        [ -z "$found" ] && { echo "  (no named log source found; pass --log FILE or enable logging)"; return 1; }
        echo "  ${B}[info]${Z} source: $found" >&2
        if [ "$FOLLOW" -eq 1 ]; then tail -n 200 -F "$found" 2>/dev/null | grep --line-buffered -Ei 'named|bind'
        else grep -Ei 'named|bind' "$found" 2>/dev/null; fi
    fi
}

# main loop: filter to signature lines, classify each
feed | grep --line-buffered -EI "$ALLRX" 2>/dev/null | while IFS= read -r line; do
    classify "$line"
done

if [ "$FOLLOW" -eq 0 ]; then
    echo "----------------------------------------"
    echo "  triage scan complete. Re-run without --once to follow live."
fi
