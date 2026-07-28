#!/usr/bin/env bash
#
# harden.sh - baseline host hardening for a blue-team CTF box.
# DRY-RUN by default; pass --apply to change the system.
#
#   sudo ./harden.sh                                   # show what it would do
#   sudo ./harden.sh --apply --team-subnet 10.0.0.0/24 # do it, allow SSH from team
#
set -uo pipefail
export LC_ALL=C
APPLY=0; TEAM_SUBNET=""; SSH_PORT=22; DO_FIREWALL=1
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --team-subnet) TEAM_SUBNET="$2"; shift ;;
    --ssh-port) SSH_PORT="$2"; shift ;;
    --no-firewall) DO_FIREWALL=0 ;;   # skip firewall (e.g. scored box managed by first-contact.sh)
    *) echo "unknown arg $1"; exit 1 ;;
  esac; shift
done
[ "$(id -u)" -eq 0 ] || { echo "run as root"; exit 1; }
run() { printf '\e[33m -> %s\e[0m\n' "$*"; [ "$APPLY" -eq 1 ] && eval "$@"; }
say(){ printf '\e[36m[*]\e[0m %s\n' "$1"; }
[ "$APPLY" -eq 1 ] && say "APPLY mode" || say "DRY RUN (add --apply)"

# --- 1. sysctl hardening (KSPP / CIS flavored) ------------------------------
say "1. Kernel/network sysctl hardening -> /etc/sysctl.d/99-ctf-harden.conf"
SYSCTL='
# --- CTF blue-team sysctl hardening ---
kernel.kptr_restrict=2
kernel.dmesg_restrict=1
kernel.printk=3 3 3 3
kernel.unprivileged_bpf_disabled=1
net.core.bpf_jit_harden=2
kernel.yama.ptrace_scope=2
kernel.kexec_load_disabled=1
kernel.sysrq=0
kernel.perf_event_paranoid=3
kernel.randomize_va_space=2
kernel.unprivileged_userns_clone=0
fs.protected_symlinks=1
fs.protected_hardlinks=1
fs.protected_fifos=2
fs.protected_regular=2
fs.suid_dumpable=0
# network
net.ipv4.conf.all.rp_filter=1
net.ipv4.conf.default.rp_filter=1
net.ipv4.conf.all.accept_redirects=0
net.ipv4.conf.default.accept_redirects=0
net.ipv6.conf.all.accept_redirects=0
net.ipv4.conf.all.send_redirects=0
net.ipv4.conf.default.send_redirects=0
net.ipv4.conf.all.accept_source_route=0
net.ipv4.conf.all.log_martians=1
net.ipv4.icmp_echo_ignore_broadcasts=1
net.ipv4.tcp_syncookies=1
net.ipv4.ip_forward=0
'
if [ "$APPLY" -eq 1 ]; then
  printf '%s\n' "$SYSCTL" > /etc/sysctl.d/99-ctf-harden.conf
  sysctl --system >/dev/null 2>&1 || true
else
  echo "$SYSCTL" | sed 's/^/     /'
fi

# --- 2. Firewall baseline (default-deny, allow SSH from team) ---------------
if [ "$DO_FIREWALL" -eq 0 ]; then
  say "2. Firewall SKIPPED (--no-firewall). Manage it separately (scored ports must stay open)."
else
say "2. Firewall (default-deny inbound, allow established + SSH from team)"
if [ -n "$TEAM_SUBNET" ]; then SSH_SRC="from $TEAM_SUBNET"; else SSH_SRC="(WARNING: no --team-subnet given; allowing SSH from anywhere)"; fi
if command -v ufw >/dev/null 2>&1; then
  run "ufw --force reset"
  run "ufw default deny incoming"
  run "ufw default allow outgoing"
  if [ -n "$TEAM_SUBNET" ]; then run "ufw allow from $TEAM_SUBNET to any port $SSH_PORT proto tcp";
  else run "ufw allow $SSH_PORT/tcp"; fi
  run "ufw --force enable"
elif command -v nft >/dev/null 2>&1; then
  RULES="table inet ctf {
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iif lo accept
    ip protocol icmp accept
    $( [ -n "$TEAM_SUBNET" ] && echo "ip saddr $TEAM_SUBNET tcp dport $SSH_PORT accept" || echo "tcp dport $SSH_PORT accept" )
  }
}"
  if [ "$APPLY" -eq 1 ]; then printf '%s\n' "$RULES" > /etc/nftables-ctf.conf; nft -f /etc/nftables-ctf.conf; else echo "$RULES" | sed 's/^/     /'; fi
else
  echo "     No ufw/nft found; install one or use iptables manually. SSH allow: $SSH_SRC"
fi
fi  # end DO_FIREWALL

# --- 3. Lock down accounts --------------------------------------------------
say "3. Account hygiene: lock unused system accounts, expire empty passwords"
# Lock interactive shells on system accounts (UID<1000, not root)
awk -F: '($3<1000 && $3!=0 && $7 ~ /(bash|sh|zsh)$/){print $1}' /etc/passwd | while read -r u; do
  run "usermod -s /usr/sbin/nologin '$u'"
done
# Force password change / lock accounts with empty passwords
if [ -r /etc/shadow ]; then
  awk -F: '($2==""){print $1}' /etc/shadow | while read -r u; do
    run "passwd -l '$u'"
  done
fi
echo "     (review /etc/passwd manually — lock any account you don't recognize with: passwd -l USER)"

# --- 4. Disable risky / unneeded services -----------------------------------
say "4. Disable commonly-abused services if present"
for svc in telnet.socket rsh.socket rlogin.socket rexec.socket tftp xinetd \
           vsftpd nfs-server rpcbind avahi-daemon cups; do
  if systemctl list-unit-files 2>/dev/null | grep -q "^$svc"; then
    run "systemctl disable --now '$svc' 2>/dev/null || true"
  fi
done

# --- 5. Audit logging -------------------------------------------------------
say "5. auditd rules for tamper detection (if auditd present)"
if command -v auditctl >/dev/null 2>&1; then
  AUDIT='
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/sudoers -p wa -k priv
-w /etc/sudoers.d/ -p wa -k priv
-w /etc/ssh/sshd_config -p wa -k sshd
-w /root/.ssh/ -p wa -k rootkeys
-w /etc/ld.so.preload -p wa -k preload
-w /etc/crontab -p wa -k cron
-w /etc/cron.d/ -p wa -k cron
-a always,exit -F arch=b64 -S init_module -S finit_module -S delete_module -k modules
-a always,exit -F arch=b64 -S execve -F euid=0 -k rootcmd
'
  if [ "$APPLY" -eq 1 ]; then printf '%s\n' "$AUDIT" > /etc/audit/rules.d/99-ctf.rules; augenrules --load 2>/dev/null || service auditd restart 2>/dev/null || true
  else echo "$AUDIT" | sed 's/^/     /'; fi
else
  echo "     auditd not installed (apt install auditd / yum install audit). Rules skipped."
fi

# --- 6. Login banners + password policy -------------------------------------
say "6. fail2ban (if available) to slow brute force"
if command -v fail2ban-client >/dev/null 2>&1; then
  run "systemctl enable --now fail2ban"
else
  echo "     fail2ban not installed; optional."
fi

say "DONE."
[ "$APPLY" -eq 0 ] && say "DRY RUN — re-run with --apply --team-subnet <cidr>."
