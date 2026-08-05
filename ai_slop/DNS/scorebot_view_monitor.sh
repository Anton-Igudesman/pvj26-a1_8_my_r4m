#!/bin/bash
# ==============================================================================
#  scorebot_view_monitor.sh  —  PvJ / BSides LV 2026  (Blue Team)
#  Fills the #1 monitoring gap: the watchdog only asks 127.0.0.1 "are you alive?"
#  Scorebot instead resolves your REAL zone over the network and checks the
#  ANSWER is correct. named can be "up" on loopback while scorebot sees nothing
#  (wrong bind address, host firewall, REFUSED/SERVFAIL for the scored zone) or
#  sees a TAMPERED record (attacker edited a zone via file or dynamic UPDATE).
#
#  This monitor reproduces scorebot's view: it queries the scored zone(s) on the
#  box's REAL service IP, over UDP *and* TCP, checks NOERROR + authoritative,
#  and diffs the answer set against a saved baseline so record tampering pages
#  you immediately.
#
#  IT IS READ-ONLY.  It only sends ordinary DNS queries to YOUR OWN server and
#  writes a baseline file. It never edits config, never restarts named, never
#  touches the firewall, never queries anything outside your scope.
#
#  Gamerules alignment:
#    * Only targets your own authoritative DNS. A scope guard REFUSES to query a
#      non-private / internet-routable address unless you pass --allow-external
#      (rules 4 & 10: no out-of-scope / internet-routable targeting).
#    * Sends a handful of normal queries per interval — nowhere near a flood, so
#      it cannot be construed as DoS (rule 10). Default interval is generous.
#    * Takes no defensive *action* (no blocking, no IP blacklist) so it cannot
#      break a Scorebot check (rules 6 & 10). It only tells YOU to act.
#
#  Usage:
#    # one-shot correctness check against auto-detected service IP + zones:
#    sudo ./scorebot_view_monitor.sh --once
#    # save the current good answers as the baseline, then watch every 30s:
#    sudo ./scorebot_view_monitor.sh --baseline
#    sudo ./scorebot_view_monitor.sh --interval 30 --logfile /root/pvj_scoreview.log
#    # check specific scored records from your Blue handout:
#    sudo ./scorebot_view_monitor.sh --names /root/scored_names.txt --once
#    # query the box from another in-scope host's perspective:
#    sudo ./scorebot_view_monitor.sh --server 10.20.30.53 --once
#
#  --names FILE format (one per line):   <fqdn> <TYPE>      e.g.   www.team3.ctf A
#  Exit: 0 = all checks OK, 2 = at least one DOWN/DRIFT finding (for cron/alerts)
# ==============================================================================

INTERVAL=0                # 0 = single pass; >0 = loop every N seconds
SERVER=""                 # target DNS IP; auto-detected if empty
NAMESFILE=""              # optional explicit "<fqdn> <TYPE>" list (scored records)
STATE="/root/pvj_scoreview"
LOGFILE=""
DO_BASELINE=0             # 1 = (re)write baseline from current answers
ALLOW_EXTERNAL=0          # 1 = permit querying a non-private target (off by default)
ONCE=0

while [ $# -gt 0 ]; do
    case "$1" in
        --interval) INTERVAL="$2"; shift 2 ;;
        --server) SERVER="$2"; shift 2 ;;
        --names) NAMESFILE="$2"; shift 2 ;;
        --state) STATE="$2"; shift 2 ;;
        --logfile) LOGFILE="$2"; shift 2 ;;
        --baseline) DO_BASELINE=1; shift ;;
        --allow-external) ALLOW_EXTERNAL=1; shift ;;
        --once) ONCE=1; shift ;;
        -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Unknown arg: $1"; exit 1 ;;
    esac
done

if [ -t 1 ]; then R=$'\e[31m'; Y=$'\e[33m'; G=$'\e[32m'; B=$'\e[36m'; Z=$'\e[0m'; else R=; Y=; G=; B=; Z=; fi
FIND=0
down(){ echo "  ${R}[DOWN]${Z} $*"; FIND=$((FIND+1)); }
drift(){ echo "  ${R}[DRIFT]${Z} $*"; FIND=$((FIND+1)); }
warn(){ echo "  ${Y}[WARN]${Z} $*"; }
ok(){   echo "  ${G}[ OK ]${Z} $*"; }
info(){ echo "  ${B}[info]${Z} $*"; }
sec(){  echo; echo "${B}[+] $*${Z}"; echo "----------------------------------------"; }
log(){  [ -n "$LOGFILE" ] && echo "$(date '+%F %T')  $*" >> "$LOGFILE"; }

command -v dig >/dev/null 2>&1 || { echo "dig (dnsutils/bind-tools) is required"; exit 1; }
[ "$DO_BASELINE" -eq 1 ] && mkdir -p "$STATE" 2>/dev/null   # only need to write when saving a baseline

# --- Is an address inside our allowed (private / loopback / link-local) scope? -
is_private(){
    case "$1" in
        127.*|10.*|192.168.*|169.254.*|::1|fe80:*) return 0 ;;
        172.1[6-9].*|172.2[0-9].*|172.3[0-1].*) return 0 ;;
        *) return 1 ;;
    esac
}

# --- Discover the box's real service IP (what a network client hits) ----------
detect_server(){
    local ip
    ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
    [ -z "$ip" ] && ip=$(hostname -I 2>/dev/null | awk '{print $1}')
    [ -z "$ip" ] && ip=$(ip -4 addr show scope global 2>/dev/null | awk '/inet /{print $2}' | cut -d/ -f1 | head -n1)
    printf '%s' "$ip"
}

# --- Discover authoritative master/primary zones from the live config ---------
discover_zones(){
    command -v named-checkconf >/dev/null 2>&1 || return 0
    named-checkconf -p 2>/dev/null | awk '
        /zone[[:space:]]+"/{ z=$0; sub(/^[^"]*"/,"",z); sub(/".*/,"",z); zone=z; intype="" }
        /type[[:space:]]+(master|primary)/{ if(zone!="") print zone }
    ' | grep -vE '^(localhost|127\.|0\.|255\.|.*\.arpa|.*localhost)$' | sort -u | head -n 40
}

# normalized answer for a name/type: strip volatile TTL, sort rdata, lowercase
answer_of(){ # $1=type $2=name $3=server $4=proto(udp|tcp)
    local tcpflag=""; [ "$4" = "tcp" ] && tcpflag="+tcp"
    dig +time=2 +tries=1 $tcpflag "$1" "$2" @"$3" +noall +answer 2>/dev/null \
        | awk '{ $2=""; sub(/  */," "); print }' | sort | tr 'A-Z' 'a-z' | tr '\n' ';'
}
status_of(){ # $1=type $2=name $3=server $4=proto -> "STATUS aa=0/1"
    local tcpflag=""; [ "$4" = "tcp" ] && tcpflag="+tcp"
    local out st aa
    out=$(dig +time=2 +tries=1 $tcpflag "$1" "$2" @"$3" 2>/dev/null)
    printf '%s' "$out" | grep -q 'status:' || { echo "NORESPONSE aa=0"; return; }
    st=$(printf '%s' "$out" | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -n1)
    printf '%s' "$out" | grep -q 'flags:[^;]* aa' && aa=1 || aa=0
    echo "${st:-UNKNOWN} aa=$aa"
}

# --- Build the check list: explicit --names, else discovered zones (SOA+NS) ----
build_checks(){
    CHECKS=()
    if [ -n "$NAMESFILE" ] && [ -f "$NAMESFILE" ]; then
        while read -r nm ty _; do
            [ -z "$nm" ] && continue; case "$nm" in \#*) continue;; esac
            CHECKS+=("${ty:-A} $nm")
        done < "$NAMESFILE"
    fi
    local z
    for z in $(discover_zones); do
        CHECKS+=("SOA $z"); CHECKS+=("NS $z")
    done
}

run_pass(){
    local basefile="$STATE/answers.base"
    local tmpbase; tmpbase=$(mktemp)   # scratch: keeps the check read-only unless --baseline
    build_checks
    if [ "${#CHECKS[@]}" -eq 0 ]; then
        warn "no scored names discovered or supplied. Pass --names <file> with your handout records."
        return
    fi

    sec "SCOREBOT-VIEW CHECK  (server=$SERVER, ${#CHECKS[@]} checks, udp+tcp)"
    local entry ty nm proto st ans key line down_any=0
    for entry in "${CHECKS[@]}"; do
        ty=${entry%% *}; nm=${entry#* }
        for proto in udp tcp; do
            st=$(status_of "$ty" "$nm" "$SERVER" "$proto")
            ans=$(answer_of "$ty" "$nm" "$SERVER" "$proto")
            key="$nm|$ty|$proto"
            echo "$key = ${st} :: ${ans}" >> "$tmpbase"
            case "$st" in
                NOERROR*)
                    if [ -z "$ans" ] && [ "$ty" != "SOA" ]; then
                        warn "$nm $ty/$proto: NOERROR but empty answer (verify record exists)"
                    fi ;;
                NORESPONSE*)
                    down "$nm $ty/$proto: NO RESPONSE from $SERVER — scorebot would see this as DOWN"
                    log "DOWN $key no-response"; down_any=1; continue ;;
                *)
                    down "$nm $ty/$proto: status ${st% *} (scorebot check fails on this)"
                    log "DOWN $key ${st}"; down_any=1; continue ;;
            esac

            # correctness / tamper diff against baseline
            if [ -f "$basefile" ]; then
                base_line=$(grep -F "$key = " "$basefile" | head -n1)
                base_ans=${base_line#*:: }
                if [ -n "$base_line" ] && [ "$base_ans" != "$ans" ]; then
                    drift "$nm $ty/$proto CHANGED vs baseline"
                    echo "        was: ${base_ans:-<empty>}"
                    echo "        now: ${ans:-<empty>}"
                    log "DRIFT $key was=[$base_ans] now=[$ans]"
                else
                    ok "$nm $ty/$proto matches baseline"
                fi
            else
                ok "$nm $ty/$proto = ${st% *}${ans:+ (}${ans}${ans:+)}"
            fi
        done
    done

    if [ "$DO_BASELINE" -eq 1 ]; then
        mkdir -p "$STATE" 2>/dev/null
        cp "$tmpbase" "$basefile"
        info "baseline written: $basefile (${#CHECKS[@]} names). Future runs diff against it."
        log "baseline-written $basefile"
    elif [ ! -f "$basefile" ] && [ "$down_any" -eq 0 ]; then
        info "no baseline yet — re-run with --baseline once you've CONFIRMED answers are correct."
    fi
    rm -f "$tmpbase"
}

# --- Resolve + scope-guard the target ----------------------------------------
[ -z "$SERVER" ] && SERVER=$(detect_server)
[ -z "$SERVER" ] && { echo "could not determine a service IP; pass --server <ip>"; exit 1; }
if ! is_private "$SERVER" && [ "$ALLOW_EXTERNAL" -eq 0 ]; then
    echo "${R}Refusing to query non-private target '$SERVER'.${Z}"
    echo "In-scope targets are your own DNS on the private game network. If this IP"
    echo "really is your in-scope server, re-run with --allow-external."
    exit 1
fi

echo "========================================"
echo "     SCOREBOT-VIEW DNS MONITOR (RO)      "
echo "     target=$SERVER  baseline=$([ -f "$STATE/answers.base" ] && echo yes || echo no)"
echo "========================================"
log "scoreview started target=$SERVER interval=$INTERVAL baseline_write=$DO_BASELINE"

if [ "$INTERVAL" -gt 0 ] && [ "$ONCE" -eq 0 ]; then
    DO_BASELINE_FIRST=$DO_BASELINE
    while true; do
        FIND=0
        run_pass
        DO_BASELINE=0   # only (re)write baseline on the first pass if requested
        echo; echo "  ${B}[$(date '+%T')]${Z} findings this pass: ${FIND}"
        sleep "$INTERVAL"
    done
else
    run_pass
    echo
    echo "========================================"
    echo " FINDINGS: ${R}${FIND}${Z}  (DOWN=scorebot sees an outage, DRIFT=record tampered)"
    echo "========================================"
    [ "$FIND" -gt 0 ] && exit 2 || exit 0
fi
