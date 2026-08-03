#!/bin/bash
# ==============================================================================
#  bind_hardening_audit.sh  —  PvJ / BSides LV 2026  (Blue Team)
#  READ-ONLY audit of a live, outdated BIND9 install. Flags the highest-impact
#  insecure settings and prints paste-ready, reload-safe fixes.
#  It NEVER edits config, NEVER restarts named, NEVER binds a port.
#
#  Usage:  sudo ./bind_hardening_audit.sh [--conf /path/to/named.conf]
#  Exit:   0 = no CRIT findings, 2 = at least one CRIT finding
# ==============================================================================

CONF=""
while [ $# -gt 0 ]; do
    case "$1" in
        --conf) CONF="$2"; shift 2 ;;
        -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Unknown arg: $1"; exit 1 ;;
    esac
done

# --- Colors / tags (match Audit.sh house style) -------------------------------
if [ -t 1 ]; then R=$'\e[31m'; Y=$'\e[33m'; G=$'\e[32m'; B=$'\e[36m'; Z=$'\e[0m'; else R=; Y=; G=; B=; Z=; fi
CRIT=0; WARN=0
crit(){ echo "  ${R}[CRIT]${Z} $*"; CRIT=$((CRIT+1)); }
warn(){ echo "  ${Y}[WARN]${Z} $*"; WARN=$((WARN+1)); }
ok(){   echo "  ${G}[ OK ]${Z} $*"; }
info(){ echo "  ${B}[info]${Z} $*"; }
sec(){  echo; echo "${B}[+] $*${Z}"; echo "----------------------------------------"; }

echo "========================================"
echo "     BIND9 HARDENING AUDIT (READ-ONLY)   "
echo "     $(date '+%Y-%m-%d %H:%M:%S')        "
echo "========================================"

# --- 0. Version & build -------------------------------------------------------
sec "BIND VERSION & BUILD"
if command -v named >/dev/null 2>&1; then
    VER=$(named -v 2>/dev/null); info "named -v : ${VER:-unknown}"
    named -V 2>/dev/null | sed 's/^/        /' | head -n 12
else
    warn "named binary not in PATH (check package or run as the bind user)"
fi

# --- 1. Locate & load the effective config ------------------------------------
sec "CONFIG DISCOVERY"
if [ -z "$CONF" ]; then
    for c in /etc/bind/named.conf /etc/named.conf /usr/local/etc/named.conf \
             /etc/bind/named.conf.options; do
        [ -f "$c" ] && { CONF="$c"; break; }
    done
fi
[ -n "$CONF" ] && info "Using config: $CONF" || warn "No named.conf found in common paths (pass --conf)."

# Prefer the fully-expanded, validated config (includes resolved). Fall back to raw.
CONF_TEXT=""
if command -v named-checkconf >/dev/null 2>&1; then
    if [ -n "$CONF" ]; then CONF_TEXT=$(named-checkconf -p "$CONF" 2>/dev/null); fi
    [ -z "$CONF_TEXT" ] && CONF_TEXT=$(named-checkconf -p 2>/dev/null)
    if named-checkconf ${CONF:+"$CONF"} >/dev/null 2>&1; then ok "named-checkconf: config parses cleanly"
    else warn "named-checkconf reports errors — fix before any reload (run: named-checkconf)"; fi
fi
[ -z "$CONF_TEXT" ] && [ -n "$CONF" ] && CONF_TEXT=$(cat "$CONF" 2>/dev/null)
# strip comments to a lowercase haystack for matching
# flatten to one space-separated line so multi-line named-checkconf blocks still match
HAY=$(printf '%s\n' "$CONF_TEXT" | sed -E 's://.*$::; s/#.*$//' | tr '\n' ' ' | tr -s '[:space:]' ' ' | tr '[:upper:]' '[:lower:]')
has(){ printf '%s' "$HAY" | grep -Eq "$1"; }

# --- 2. Version disclosure ----------------------------------------------------
sec "VERSION DISCLOSURE (fingerprinting)"
LEAK=$(dig +short +time=2 +tries=1 chaos txt version.bind @127.0.0.1 2>/dev/null | tr -d '"')
if [ -n "$LEAK" ] && ! printf '%s' "$LEAK" | grep -qiE 'not disclosed|blocked|refused|contact'; then
    crit "version.bind leaks real build to the world: $LEAK  ->  options { version \"not disclosed\"; };"
elif has 'version[[:space:]]+"'; then ok "version string overridden in config"
else info "version.bind query returned nothing/hidden (good, or named not answering CHAOS)"
fi
has 'hostname[[:space:]]+none' || warn "Consider: hostname none; server-id none;  (reduce info leak)"

# --- 3. Recursion (amplification + poisoning) ---------------------------------
sec "RECURSION EXPOSURE"
if has 'recursion[[:space:]]+no'; then ok "recursion disabled"
elif has 'allow-recursion'; then warn "recursion on but restricted by allow-recursion — verify the ACL is tight"
else crit "recursion appears ENABLED for everyone (BIND default) -> reflector + poisoning. Set: recursion no;  OR  allow-recursion { trusted; };"
fi
if has 'query-source[^;]*port[[:space:]]+[0-9]'; then
    crit "fixed query-source port defeats source-port randomization (Kaminsky/CVE-2008-1447). Remove the 'port N' clause."
else ok "no fixed query-source port"
fi

# --- 4. Zone transfer (AXFR data leak) ----------------------------------------
sec "ZONE TRANSFER / AXFR"
if has 'allow-transfer[[:space:]]*\{[[:space:]]*"?any'; then crit "allow-transfer { any; } -> anyone can dump your zones. Set allow-transfer { none; } and whitelist real secondaries per-zone."
elif has 'allow-transfer[[:space:]]*\{[[:space:]]*"?none'; then ok "global allow-transfer none"
elif has 'allow-transfer'; then warn "allow-transfer set to a custom ACL — verify it lists only real secondaries"
else warn "no global allow-transfer -> default may permit transfers. Add allow-transfer { none; } to options."
fi
# Live test: try AXFR of each master/primary zone against localhost
ZONES=$(printf '%s\n' "$CONF_TEXT" | awk '/zone[[:space:]]+"/{for(i=1;i<=NF;i++) if($i ~ /"/){gsub(/"/,"",$i); print $i; break}}' | grep -vE '^(\.|localhost|127|0|255|.*arpa)$' | sort -u | head -n 25)
if [ -n "$ZONES" ] && command -v dig >/dev/null 2>&1; then
    while IFS= read -r z; do
        [ -z "$z" ] && continue
        OUT=$(dig +time=2 +tries=1 axfr "$z" @127.0.0.1 2>/dev/null)
        if printf '%s' "$OUT" | grep -qiE 'transfer failed|failed:|communications error|refused|; connection'; then ok "AXFR refused for $z"
        elif printf '%s' "$OUT" | grep -qiE '[[:space:]]SOA[[:space:]]'; then
            RC=$(printf '%s' "$OUT" | grep -cE '[[:space:]]IN[[:space:]]'); crit "AXFR OPEN for $z ($RC records dumped) -> lock allow-transfer now"
        else info "AXFR test for $z inconclusive"
        fi
    done <<< "$ZONES"
else info "No local master zones parsed to live-test (or dig missing)"
fi

# --- 5. Dynamic update injection ----------------------------------------------
sec "DYNAMIC UPDATE (allow-update)"
if has 'allow-update[[:space:]]*\{[[:space:]]*"?any'; then crit "allow-update { any; } -> attacker can rewrite zones + CVE-2022-3094 memory DoS. Set allow-update { none; }."
elif has 'allow-update'; then warn "allow-update present — confirm it is 'none' or a tight key-based ACL"
else ok "no permissive allow-update found"
fi

# --- 6. GSS-TSIG RCE/crash surface (CVE-2020-8625 / CVE-2021-25216) -----------
sec "GSS-TSIG SURFACE"
if has 'tkey-gssapi-(keytab|credential)'; then crit "tkey-gssapi-* configured -> exposes SPNEGO overflow (CVE-2020-8625/2021-25216, RCE on 32-bit). Remove these options unless you truly use GSS dynamic update."
else ok "no tkey-gssapi-* options (SPNEGO overflow path not exposed)"
fi

# --- 7. rndc control channel --------------------------------------------------
sec "RNDC CONTROL CHANNEL (port 953)"
CTRL=$(ss -tlnp 2>/dev/null | grep ':953' )
if [ -n "$CTRL" ]; then
    if printf '%s' "$CTRL" | grep -qE '127\.0\.0\.1:953|\[::1\]:953'; then ok "rndc bound to loopback only"
    else crit "rndc control channel listening on a non-loopback address -> remote control of named. Bind inet 127.0.0.1 and firewall 953.  ($(printf '%s' "$CTRL" | awk '{print $4}' | tr '\n' ' '))"
    fi
else info "no listener on 953 detected (rndc may be off, or ss lacks privilege)"
fi
if has 'controls[[:space:]]*\{[[:space:]]*\}'; then warn "empty controls{} — default control channel behavior; pin it to 127.0.0.1 explicitly"; fi

# --- 8. Rate limiting & response minimization (amplification) -----------------
sec "AMPLIFICATION CONTROLS"
has 'rate-limit' && ok "response rate-limiting (RRL) configured" || warn "no RRL -> spoofed-source flood makes you a reflector. Add rate-limit { responses-per-second 15; slip 2; };"
has 'minimal-responses[[:space:]]+(yes|no-auth|no-auth-recursive)' && ok "minimal-responses enabled" || warn "set minimal-responses yes; (smaller answers = lower amplification)"

# --- 9. Feature-flag DoS toggles ----------------------------------------------
sec "RISKY FEATURE FLAGS"
has 'stale-answer-enable[[:space:]]+yes' && warn "stale-answer-enable yes -> CVE-2022-3924 race. Prefer 'no' on an old build." || ok "stale-answer not force-enabled"
has 'synth-from-dnssec[[:space:]]+yes' && warn "synth-from-dnssec yes -> CVE-2023-2829 crash path. Consider 'no'." || ok "synth-from-dnssec not force-enabled"
has 'deny-answer-aliases' && warn "deny-answer-aliases in use -> CVE-2018-5740 assertion path. Disable if not essential." || ok "deny-answer-aliases not in use"

# --- 10. Process privilege / containment --------------------------------------
sec "NAMED PROCESS PRIVILEGE"
PS=$(ps -o user= -C named 2>/dev/null | sort -u | tr '\n' ' ')
if [ -z "$PS" ]; then info "named process not seen via ps (check service state)"
elif printf '%s' "$PS" | grep -qw root; then crit "named is running as ROOT ($PS) -> any RCE = full box. Run as the 'bind'/'named' user."
else ok "named runs as unprivileged user: $PS"
fi
if command -v aa-status >/dev/null 2>&1 && aa-status 2>/dev/null | grep -qi named; then ok "AppArmor profile present for named"
else info "no AppArmor confinement detected for named (chroot/AppArmor limits blast radius)"; fi
pgrep -x named >/dev/null 2>&1 && ls -ld /var/named/chroot /etc/bind/chroot 2>/dev/null | grep -q . && ok "chroot directory present" || true

# --- 11. Listener exposure ----------------------------------------------------
sec "LISTENER EXPOSURE (must keep 53 open for scorebot)"
ss -tulnp 2>/dev/null | awk 'NR==1 || /:53 |:53$|:953/' | sed 's/^/    /'
info "53/udp + 53/tcp SHOULD be world-reachable (scorebot). 953 should NOT be."

# --- Summary ------------------------------------------------------------------
echo
echo "========================================"
echo " RESULT:  ${R}${CRIT} CRIT${Z}   ${Y}${WARN} WARN${Z}"
echo "========================================"
cat <<'REMED'

 PASTE-READY, RELOAD-SAFE REMEDIATION (validate first, never restart):
   1) cp <named.conf> <named.conf>.bak.$(date +%s)
   2) edit options { } to include:
        version "not disclosed"; hostname none; server-id none;
        recursion no;                 // or allow-recursion { trusted; };
        allow-transfer { none; };  allow-update { none; };
        minimal-responses yes;  rate-limit { responses-per-second 15; slip 2; };
        // delete any tkey-gssapi-* and any fixed query-source port
      controls { inet 127.0.0.1 port 953 allow { localhost; } keys { "rndc-key"; }; };
   3) named-checkconf   &&   rndc reconfig     # validate, then HOT reload
   Firewall: keep 53 open; drop inbound TKEY (qtype 249); restrict 953 to localhost.
REMED
[ "$CRIT" -gt 0 ] && exit 2 || exit 0
