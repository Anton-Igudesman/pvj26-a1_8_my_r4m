#!/bin/bash
# ==============================================================================
#  dns_c2_detect.sh  —  PvJ / BSides LV 2026  (Blue Team)
#  Detect DNS used as a command-and-control / exfiltration channel:
#  oversized packets, long/high-entropy labels, TXT/NULL/ANY skew, and beacon
#  domains with many unique subdomains. READ-ONLY analysis (no changes).
#
#  Inputs (pick one; auto-detects a BIND query log if none given):
#     --log FILE      a BIND query log (zero added load; preferred)
#     --pcap FILE     a .pcap/.pcapng (parsed with tshark)
#     --capture N     sniff port 53 for N seconds (needs root + tshark/tcpdump)
#
#  To turn on BIND query logging safely (no restart):   rndc querylog on
#  (writes to your configured 'queries' channel; turn off later: rndc querylog off)
# ==============================================================================

LMAX=52          # a single label longer than this is suspicious (max legal 63)
NMAX=180         # a full qname longer than this is suspicious (max legal 255)
EMIN=3.5         # Shannon entropy (bits/char) above this = likely encoded data
UNIQ=20          # this many unique subdomains under one parent = tunnel candidate
TXTPCT=10        # TXT/NULL share above this % of traffic = investigate

LOG=""; PCAP=""; CAPSEC=""
while [ $# -gt 0 ]; do
    case "$1" in
        --log) LOG="$2"; shift 2 ;;
        --pcap) PCAP="$2"; shift 2 ;;
        --capture) CAPSEC="$2"; shift 2 ;;
        -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Unknown arg: $1"; exit 1 ;;
    esac
done

if [ -t 1 ]; then R=$'\e[31m'; Y=$'\e[33m'; G=$'\e[32m'; B=$'\e[36m'; Z=$'\e[0m'; else R=; Y=; G=; B=; Z=; fi
sec(){ echo; echo "${B}[+] $*${Z}"; echo "----------------------------------------"; }
info(){ echo "  ${B}[info]${Z} $*"; }
warn(){ echo "  ${Y}[WARN]${Z} $*"; }

TMP=$(mktemp);  STREAM=$(mktemp)                 # STREAM = "SRC QNAME QTYPE"
CAPPCAP=""
cleanup(){ rm -f "$TMP" "$STREAM"; [ -n "$CAPPCAP" ] && rm -f "$CAPPCAP"; }
trap cleanup EXIT

echo "========================================"
echo "     DNS C2 / TUNNELING DETECTOR         "
echo "     $(date '+%F %T')                     "
echo "========================================"

# --- Acquire data into STREAM (SRC QNAME QTYPE) -------------------------------
qtype_name(){ # map numeric tshark qtype -> text
    awk '{n=$3; t=n; if(n==1)t="A"; else if(n==28)t="AAAA"; else if(n==5)t="CNAME";
          else if(n==15)t="MX"; else if(n==2)t="NS"; else if(n==6)t="SOA";
          else if(n==12)t="PTR"; else if(n==16)t="TXT"; else if(n==10)t="NULL";
          else if(n==255)t="ANY"; else if(n==33)t="SRV"; else if(n==48)t="DNSKEY";
          else if(n==43)t="DS"; else if(n==99)t="SPF"; print $1, $2, t}'
}

if [ -z "$LOG" ] && [ -z "$PCAP" ] && [ -z "$CAPSEC" ]; then
    for l in /var/log/named/query.log /var/log/named/queries.log /var/log/bind/query.log \
             /var/log/named.log /var/log/syslog /var/log/messages; do
        [ -f "$l" ] && grep -qm1 'query:' "$l" 2>/dev/null && { LOG="$l"; break; }
    done
    [ -n "$LOG" ] && info "auto-detected query log: $LOG" || \
        { warn "No query log found. Enable it (rndc querylog on) or use --pcap/--capture."; }
fi

if [ -n "$LOG" ]; then
    info "source: BIND query log ($LOG)"
    # BIND line:  ... client [<@0x..>] SRC#port (qname): query: qname CLASS TYPE ...
    awk '/query:/{
            src="?";
            for(i=1;i<=NF;i++){ if($i ~ /#[0-9]+$/){ ip=$i; sub(/#[0-9]+$/,"",ip); sub(/^@0x[0-9a-f]+$/,"",ip); if(ip!="")src=ip } }
            for(i=1;i<=NF;i++){ if($i=="query:"){ print src, tolower($(i+1)), toupper($(i+3)); break } }
         }' "$LOG" > "$STREAM"

elif [ -n "$CAPSEC" ]; then
    CAPPCAP=$(mktemp --suffix=.pcap)
    if command -v tshark >/dev/null 2>&1; then
        info "capturing port 53 for ${CAPSEC}s with tshark..."
        tshark -q -a duration:"$CAPSEC" -f "port 53" -w "$CAPPCAP" >/dev/null 2>&1
        PCAP="$CAPPCAP"
    elif command -v tcpdump >/dev/null 2>&1; then
        info "capturing port 53 for ${CAPSEC}s with tcpdump..."
        tcpdump -n -G "$CAPSEC" -W 1 -w "$CAPPCAP" 'port 53' >/dev/null 2>&1
        PCAP="$CAPPCAP"
    else
        warn "neither tshark nor tcpdump available — cannot capture."; exit 1
    fi
fi

if [ -n "$PCAP" ] && [ -s "$PCAP" ]; then
    if command -v tshark >/dev/null 2>&1; then
        info "source: pcap via tshark ($PCAP)"
        tshark -r "$PCAP" -Y "dns.flags.response==0" -T fields \
               -e ip.src -e dns.qry.name -e dns.qry.type 2>/dev/null | \
               awk -F'\t' 'NF>=2 && $2!=""{print $1, tolower($2), $3}' | qtype_name > "$STREAM"
    else
        warn "pcap given but tshark not installed; cannot parse."; exit 1
    fi
fi

TOTAL=$(wc -l < "$STREAM" 2>/dev/null | tr -d ' ')
if [ "${TOTAL:-0}" -eq 0 ]; then
    warn "No DNS queries collected. Enable query logging (rndc querylog on) or capture live, then re-run."
    exit 0
fi
info "analyzed $TOTAL queries"

# --- 1. Record-type skew (TXT / NULL / ANY / CNAME are the exfil carriers) ----
sec "QUERY-TYPE DISTRIBUTION"
awk -v t="$TOTAL" -v P="$TXTPCT" -v Y="$Y" -v R="$R" -v Z="$Z" '
    {c[$3]++}
    END{ for(k in c){ pct=100*c[k]/t;
           tag=""; if((k=="TXT"||k=="NULL"||k=="ANY") && pct>=P) tag=R" <-- high, classic C2/exfil"Z;
           else if(k=="TXT"||k=="NULL"||k=="ANY") tag=Y" (carrier type)"Z;
           printf "   %6d  %5.1f%%  %-6s%s\n", c[k], pct, k, tag } }' "$STREAM" | sort -rn -k1

# --- 2. Individual suspicious queries (length / entropy / carrier type) --------
sec "SUSPICIOUS INDIVIDUAL QUERIES (dedup)"
awk -v LMAX="$LMAX" -v NMAX="$NMAX" -v EMIN="$EMIN" '
    function entropy(s,   i,freq,n,p,h,c){ n=length(s); if(n==0)return 0;
        for(i=1;i<=n;i++)freq[substr(s,i,1)]++; h=0;
        for(c in freq){p=freq[c]/n; h-=p*log(p)/log(2)}; return h }
    {
        src=$1; qn=$2; qt=$3; if(qn==""||qn=="?")next;
        nlab=split(qn,L,"."); maxlab=0; ent=0;
        for(i=1;i<=nlab;i++){ ll=length(L[i]); if(ll>maxlab)maxlab=ll;
            if(ll>=8){e=entropy(L[i]); if(e>ent)ent=e} }
        qlen=length(qn); reason="";
        if(qlen>NMAX) reason=reason "len:" qlen " ";
        if(maxlab>LMAX) reason=reason "label:" maxlab " ";
        if(ent>EMIN && maxlab>=16) reason=reason sprintf("entropy:%.2f ",ent);
        if(qt=="TXT"||qt=="NULL"||qt=="ANY") reason=reason qt " ";
        if(reason!=""){ if(!(qn in seen)){ seen[qn]=1;
            printf "%s\t%s\t%s\t%s\n", src, qt, reason, (length(qn)>90?substr(qn,1,90)"...":qn) } }
    }' "$STREAM" | sort -u > "$TMP"
if [ -s "$TMP" ]; then
    printf "   %-15s %-5s %-26s %s\n" "SRC" "TYPE" "WHY" "QNAME"
    sort -t"$(printf '\t')" -k3 "$TMP" | head -n 30 | \
        awk -F'\t' '{printf "   %-15s %-5s %-26s %s\n",$1,$2,$3,$4}'
    SC=$(wc -l < "$TMP" | tr -d ' '); echo "   ${R}$SC suspicious unique qnames flagged${Z} (showing up to 30)"
else
    echo "   none crossed the length/entropy/carrier thresholds"
fi

# --- 3. Beacon domains: many unique subdomains under one parent ---------------
sec "TUNNEL / BEACON CANDIDATES (unique subdomains per parent domain)"
awk '{ n=split($2,L,"."); par=(n>=2? L[n-1]"."L[n] : $2);
       key=par SUBSEP $2; if(!(key in s)){s[key]=1; u[par]++}; c[par]++ }
     END{ for(p in u) print u[p], c[p], p }' "$STREAM" | \
    sort -rn | awk -v U="$UNIQ" -v R="$R" -v Z="$Z" '
        NR==1{printf "   %-8s %-8s %s\n","UNIQSUB","QUERIES","PARENT"}
        { tag=($1>=U? R" <-- likely tunnel"Z : ""); printf "   %-8s %-8s %s%s\n",$1,$2,$3,tag }' | head -n 20

# --- 4. Top source IPs by suspicious query count ------------------------------
sec "TOP SOURCES OF SUSPICIOUS QUERIES"
if [ -s "$TMP" ]; then
    cut -f1 "$TMP" | sort | uniq -c | sort -rn | head -n 15 | sed 's/^/   /'
else
    echo "   (none)"
fi

# --- 5. Oversized packets / responses (only when we have a pcap) --------------
if [ -n "$PCAP" ] && command -v tshark >/dev/null 2>&1; then
    sec "OVERSIZED DNS PACKETS (payload > 512 bytes = tunneling/large exfil)"
    tshark -r "$PCAP" -Y "dns && udp.length>512" -T fields \
           -e ip.src -e ip.dst -e udp.length -e dns.qry.name 2>/dev/null | \
        sort -t"$(printf '\t')" -k3 -rn | head -n 20 | \
        awk -F'\t' 'BEGIN{print "   SRC->DST  UDPLEN  NAME"} {printf "   %s -> %s  %s  %s\n",$1,$2,$3,$4}'
    NBIG=$(tshark -r "$PCAP" -Y "dns && udp.length>512" 2>/dev/null | wc -l | tr -d ' ')
    echo "   ${R}${NBIG}${Z} oversized DNS packets seen (UDP payload > 512)."
else
    sec "OVERSIZED DNS PACKETS"
    info "size analysis needs a capture: re-run with --capture 60 or --pcap FILE (tshark required)."
fi

echo
echo "========================================"
echo " Interpreting results:"
echo "  - A parent domain with many unique random subdomains = active tunnel; sink it"
echo "    (RPZ or a static authoritative zone) and firewall egress 53 to real forwarders."
echo "  - High TXT/NULL/ANY share or high-entropy labels = encoded C2/exfil payloads."
echo "  - 'recursion no' / tight allow-recursion kills most outbound tunneling at once."
echo "  - Do NOT block port 53 globally — scorebot must still resolve your zones."
echo "========================================"
