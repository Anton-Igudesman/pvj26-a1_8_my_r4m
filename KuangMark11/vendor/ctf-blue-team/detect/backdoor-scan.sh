#!/usr/bin/env bash
#
# backdoor-scan.sh - Read-only blue-team backdoor / persistence hunter.
#
# This script NEVER modifies the system. It only reads and reports.
# Run it early, save the output, run it again later and diff to spot
# what the red team changed.
#
# Usage:
#   sudo ./backdoor-scan.sh                 # human-readable report
#   sudo ./backdoor-scan.sh | tee scan-$(date +%s).log
#   sudo BASELINE=/root/baseline ./backdoor-scan.sh   # compare vs baseline dir
#
# Exit code is always 0 so it plays nicely in pipelines; findings are in the text.

# NOTE: intentionally NOT using `set -e` — we want to keep scanning past errors.
set -uo pipefail
export LC_ALL=C

# ---- output helpers ---------------------------------------------------------
if [ -t 1 ]; then
  RED=$'\e[31m'; YEL=$'\e[33m'; GRN=$'\e[32m'; CYN=$'\e[36m'; BLD=$'\e[1m'; RST=$'\e[0m'
else
  RED=""; YEL=""; GRN=""; CYN=""; BLD=""; RST=""
fi
FINDINGS=0
section() { printf '\n%s==== %s ====%s\n' "$BLD$CYN" "$1" "$RST"; }
alert()   { printf '%s[!]%s %s\n' "$RED" "$RST" "$1"; FINDINGS=$((FINDINGS+1)); }
warn()    { printf '%s[?]%s %s\n' "$YEL" "$RST" "$1"; }
ok()      { printf '%s[+]%s %s\n' "$GRN" "$RST" "$1"; }
info()    { printf '    %s\n' "$1"; }

[ "$(id -u)" -eq 0 ] || warn "Not running as root — some checks will be incomplete. Re-run with sudo."

printf '%s CTF Blue Team backdoor scan  |  host=%s  time=%s %s\n' \
  "$BLD" "$(hostname 2>/dev/null)" "$(date -u +%FT%TZ)" "$RST"

# ---- 1. LD_PRELOAD / dynamic loader hijacks --------------------------------
section "LD_PRELOAD / loader hijacks"
if [ -e /etc/ld.so.preload ]; then
  alert "/etc/ld.so.preload EXISTS (classic userland-rootkit hook):"
  sed 's/^/       /' /etc/ld.so.preload
else
  ok "/etc/ld.so.preload absent"
fi
# ld.so.conf pointing at odd paths
grep -RIhs -E '/(tmp|dev|var/tmp|home|run)/' /etc/ld.so.conf /etc/ld.so.conf.d/ 2>/dev/null \
  | while read -r l; do alert "Suspicious library path in ld.so.conf*: $l"; done
# LD_* in global env / profile
for f in /etc/environment /etc/profile /etc/bash.bashrc /etc/bashrc; do
  [ -r "$f" ] || continue
  grep -HnE 'LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT' "$f" 2>/dev/null \
    | while read -r l; do alert "LD_* export in $l"; done
done
for f in /etc/profile.d/*; do
  [ -r "$f" ] || continue
  grep -HnE 'LD_PRELOAD|LD_AUDIT' "$f" 2>/dev/null \
    | while read -r l; do alert "LD_* export in profile.d: $l"; done
done
# Per-process injected preloads
if [ "$(id -u)" -eq 0 ]; then
  for e in /proc/[0-9]*/environ; do
    # cat (not shell redirect) so a vanishing process is swallowed by 2>/dev/null
    env_data=$(cat "$e" 2>/dev/null | tr '\0' '\n') || continue
    line=$(printf '%s\n' "$env_data" | grep '^LD_PRELOAD=' || true)
    if [ -n "$line" ]; then
      pid=$(basename "$(dirname "$e")")
      alert "PID $pid has LD_PRELOAD in its environment: $line"
    fi
  done
fi

# ---- 2. Kernel modules / rootkits ------------------------------------------
section "Kernel modules & rootkit indicators"
info "Kernel: $(uname -a)"
# Tainted kernel?
if [ -r /proc/sys/kernel/tainted ]; then
  t=$(cat /proc/sys/kernel/tainted)
  if [ "$t" != "0" ]; then warn "Kernel taint flag = $t (out-of-tree/forced module loaded). Decode: cat /proc/sys/kernel/tainted"; fi
fi
# Modules loaded but with no backing file on disk (hidden/injected)
if command -v lsmod >/dev/null 2>&1; then
  lsmod | awk 'NR>1{print $1}' | while read -r m; do
    if ! modinfo "$m" >/dev/null 2>&1; then
      alert "Loaded module '$m' has NO modinfo/backing file (possible injected rootkit)"
    fi
  done
fi
# /proc/modules vs sysfs mismatch (hidden modules)
if [ -d /sys/module ] && [ -r /proc/modules ]; then
  comm -23 <(ls /sys/module 2>/dev/null | sort -u) \
           <(awk '{print $1}' /proc/modules | sort -u) 2>/dev/null \
    | grep -vE '^(kernel)$' >/dev/null 2>&1 || true
fi
# Lockdown state
[ -r /sys/kernel/security/lockdown ] && info "Kernel lockdown: $(cat /sys/kernel/security/lockdown)"
# Common LKM rootkit names
lsmod 2>/dev/null | grep -iE 'diamorphine|reptile|azazel|suterusu|kbeast|adore|rootkit' \
  && alert "Module name matches a known rootkit family (see above)"
# Third-party scanners if present
for t in rkhunter chkrootkit; do
  command -v "$t" >/dev/null 2>&1 && info "Tip: '$t' is installed — run it for a second opinion."
done

# ---- 3. Accounts & credentials ---------------------------------------------
section "Accounts, sudo & credentials"
# UID 0 accounts other than root
awk -F: '($3==0 && $1!="root"){print}' /etc/passwd | while read -r l; do
  alert "Non-root account with UID 0: $l"
done
# Empty-password accounts
if [ -r /etc/shadow ]; then
  awk -F: '($2==""){print $1}' /etc/shadow | while read -r u; do
    alert "Account '$u' has an EMPTY password"
  done
  # Accounts with a hash whose login shell is real (candidate red-team users)
  awk -F: '($2 ~ /^\$/){print $1}' /etc/shadow > /tmp/.bs_haspw 2>/dev/null
fi
# Unexpected login shells for system accounts
awk -F: '($3<1000 && $3!=0 && $7 ~ /(bash|sh|zsh)$/){print}' /etc/passwd | while read -r l; do
  warn "System account (UID<1000) with an interactive shell: $l"
done
# sudoers NOPASSWD backdoors
for f in /etc/sudoers /etc/sudoers.d/*; do
  [ -r "$f" ] || continue
  grep -HnE 'NOPASSWD|!authenticate|ALL\s*=\s*\(ALL' "$f" 2>/dev/null | grep -v '^\s*#' \
    | while read -r l; do warn "sudoers grant to review: $l"; done
done
# PAM backdoors (nullok, injected modules, odd .so paths)
grep -RIn --include='*' -E 'nullok|pam_permit\.so|pam_exec\.so|/tmp/|/dev/shm/' /etc/pam.d/ 2>/dev/null \
  | while read -r l; do warn "PAM line to review: $l"; done

# ---- 4. SSH: keys, config, agents ------------------------------------------
section "SSH keys & sshd config"
# authorized_keys everywhere
while IFS=: read -r user _ uid _ _ home _; do
  [ -d "$home" ] || continue
  for ak in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
    [ -r "$ak" ] || continue
    n=$(grep -cvE '^\s*(#|$)' "$ak" 2>/dev/null)
    [ "${n:-0}" -gt 0 ] && warn "$user ($uid): $n authorized key(s) in $ak — VERIFY EACH:"
    grep -vE '^\s*(#|$)' "$ak" 2>/dev/null | sed 's/^/        /'
  done
done < /etc/passwd
# system-wide authorized keys location
grep -RhsE 'AuthorizedKeysFile|AuthorizedKeysCommand' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null \
  | while read -r l; do warn "sshd key source: $l"; done
# Dangerous sshd directives
grep -RhsnE '^\s*(PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords|ForceCommand|PermitUserEnvironment|Match)\b' \
  /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null \
  | while read -r l; do
      case "$l" in
        *PermitEmptyPasswords*yes*|*PermitRootLogin*yes*|*PermitUserEnvironment*yes*|*ForceCommand*)
          alert "Risky sshd directive: $l" ;;
        *) info "sshd: $l" ;;
      esac
    done
# authorized_keys with command= / from= injections (often a beacon)
grep -RIl 'command=' /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys 2>/dev/null \
  | while read -r f; do alert "authorized_keys with forced command= in $f (possible callback)"; done

# ---- 5. Cron / at / systemd timers -----------------------------------------
section "Scheduled task persistence"
for d in /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
  [ -e "$d" ] || continue
  grep -RIlsE 'curl|wget|nc |ncat|/dev/tcp|base64|python.*-c|bash -i|/tmp/|/dev/shm/' "$d" 2>/dev/null \
    | while read -r f; do alert "Suspicious cron content in $f"; done
done
for c in /var/spool/cron /var/spool/cron/crontabs; do
  [ -d "$c" ] || continue
  for f in "$c"/*; do
    [ -r "$f" ] || continue
    grep -qsE 'curl|wget|nc |/dev/tcp|base64|/tmp/|/dev/shm/' "$f" && alert "Suspicious user crontab: $f"
  done
done
command -v atq >/dev/null 2>&1 && { q=$(atq 2>/dev/null); [ -n "$q" ] && warn "at jobs queued:"$'\n'"$q"; }
# systemd timers + services with reverse-shell-looking ExecStart
if command -v systemctl >/dev/null 2>&1; then
  systemctl list-timers --all --no-legend 2>/dev/null | sed 's/^/    timer: /' | head -n 40
  grep -RIlsE 'ExecStart.*(nc |ncat|/dev/tcp|bash -i|python.*socket|base64 -d|/tmp/|/dev/shm/)' \
    /etc/systemd/system /run/systemd/system /lib/systemd/system 2>/dev/null \
    | while read -r f; do alert "systemd unit with reverse-shell-looking ExecStart: $f"; done
fi

# ---- 6. Shell rc files & aliases -------------------------------------------
section "Shell rc / alias backdoors"
for f in /etc/profile /etc/bash.bashrc /etc/bashrc /root/.bashrc /root/.bash_profile /root/.profile \
         /home/*/.bashrc /home/*/.bash_profile /home/*/.profile /etc/profile.d/*; do
  [ -r "$f" ] || continue
  grep -HnE 'alias (ls|ps|netstat|ss|top|cat|sudo|find)=|/dev/tcp|nc -e|bash -i|base64 -d|curl .*\| ?(sh|bash)|wget .*\| ?(sh|bash)' "$f" 2>/dev/null \
    | while read -r l; do alert "Suspicious rc/alias: $l"; done
done

# ---- 7. Boot / init persistence --------------------------------------------
section "Boot & init persistence"
for f in /etc/rc.local /etc/rc.d/rc.local /etc/init.d/* ; do
  [ -r "$f" ] || continue
  grep -qsE 'curl|wget|nc |/dev/tcp|base64 -d|/tmp/|/dev/shm/' "$f" && alert "Suspicious init/rc content: $f"
done
# udev rule persistence
grep -RIlsE 'RUN\+=.*(sh|bash|nc|python|/tmp/)' /etc/udev/rules.d /lib/udev/rules.d 2>/dev/null \
  | while read -r f; do alert "Suspicious udev RUN rule: $f"; done

# ---- 8. SUID/SGID, capabilities, world-writable ----------------------------
section "SUID/SGID / capabilities / world-writable"
info "SUID/SGID binaries (diff this against a known-good baseline):"
find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | sort | sed 's/^/    /'
if command -v getcap >/dev/null 2>&1; then
  info "File capabilities:"
  getcap -r / 2>/dev/null | sed 's/^/    /'
fi
info "World-writable files in system dirs (should be nearly empty):"
find /etc /bin /sbin /usr/bin /usr/sbin /lib /usr/lib -xdev -perm -0002 -type f 2>/dev/null | sed 's/^/    /'

# ---- 9. Network: listeners & odd rules -------------------------------------
section "Network listeners & firewall"
if command -v ss >/dev/null 2>&1; then
  info "Listening sockets:"; ss -tulpnH 2>/dev/null | sed 's/^/    /'
elif command -v netstat >/dev/null 2>&1; then
  netstat -tulpn 2>/dev/null | sed 's/^/    /'
fi
# Established outbound that looks like a beacon (best-effort)
ss -tnpH state established 2>/dev/null | grep -E ':(4444|1337|9001|9002|53|443|8080)\b' \
  | sed 's/^/    outbound: /'
# nftables/iptables redirects
command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -iE 'dnat|redirect' | sed 's/^/    nft: /'
command -v iptables >/dev/null 2>&1 && iptables -t nat -S 2>/dev/null | grep -iE 'DNAT|REDIRECT' | sed 's/^/    ipt: /'

# ---- 10. Suspicious processes ----------------------------------------------
section "Suspicious running processes"
if [ "$(id -u)" -eq 0 ]; then
  # Processes whose executable was deleted (memory-only / replaced binary)
  for p in /proc/[0-9]*; do
    exe=$(readlink "$p/exe" 2>/dev/null) || continue
    case "$exe" in
      *"(deleted)") alert "PID $(basename "$p") runs a DELETED binary: $exe" ;;
      /tmp/*|/dev/shm/*|/var/tmp/*|/run/*) alert "PID $(basename "$p") runs from a writable temp dir: $exe" ;;
    esac
  done
fi
# Reverse-shell-looking command lines
ps -eo pid,user,args 2>/dev/null \
  | grep -E 'nc .*-e|/dev/tcp/|bash -i|sh -i|python.*socket|socat .*exec|perl .*Socket' \
  | grep -v grep | sed 's/^/    /' | while read -r l; do alert "Reverse-shell-looking process:$l"; done

# ---- 11. Immutable / hidden files ------------------------------------------
section "Immutable & recently-changed files"
if command -v lsattr >/dev/null 2>&1; then
  info "Immutable (+i) files under /etc /bin /sbin /usr (red team hides & protects backdoors this way):"
  lsattr -R /etc /bin /sbin /usr/bin /usr/sbin 2>/dev/null | grep -E '^-*i' | sed 's/^/    /'
fi
info "System files modified in the last 2 days (potential tampering):"
find /etc /bin /sbin /usr/bin /usr/sbin /lib -xdev -type f -mtime -2 2>/dev/null | sed 's/^/    /' | head -n 60

# ---- 12. Web shells (if a web root exists) ---------------------------------
section "Web shell heuristics"
for wr in /var/www /srv/www /usr/share/nginx/html /var/www/html; do
  [ -d "$wr" ] || continue
  grep -RIlsE '(eval|assert|system|exec|passthru|shell_exec|base64_decode)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)' "$wr" 2>/dev/null \
    | while read -r f; do alert "Possible PHP web shell: $f"; done
done

# ---- baseline diff ---------------------------------------------------------
if [ -n "${BASELINE:-}" ] && [ -d "$BASELINE" ]; then
  section "Baseline comparison ($BASELINE)"
  info "Run make-baseline (see SOP) at t=0, then diff key manifests here."
fi

# ---- summary ---------------------------------------------------------------
section "SUMMARY"
if [ "$FINDINGS" -eq 0 ]; then
  ok "No high-signal findings — still eyeball the [?] lines and the listings above."
else
  printf '%s%d high-signal finding(s) flagged above with [!] — investigate each.%s\n' "$RED$BLD" "$FINDINGS" "$RST"
fi
exit 0
