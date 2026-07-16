#!/bin/bash

echo "========================================"
echo "      LINUX SYSTEM AUDIT REPORT         "
echo "========================================"

# 1. Open Ports and Listening Services
# Requires 'iproute2' (ss) or 'net-tools' (netstat)
echo -e "\n[+] OPEN PORTS & LISTENING SERVICES"
echo "----------------------------------------"
if command -v ss &> /dev/null; then
    # -l (listening), -t (tcp), -u (udp), -p (process/owner), -n (numeric)
    ss -tunlp | awk 'NR==1 || /LISTEN/'
else
    netstat -tunlp
fi

# 2. Running Services and Owners
# Uses systemctl (systemd) which is standard on PopOS/Debian
echo -e "\n[+] RUNNING SERVICES & OWNERS"
echo "----------------------------------------"
ps -eo user,pid,comm,%mem,%cpu --sort=-%mem | head -n 20
# For systemd-specific status:
# systemctl list-units --type=service --state=running

# 3. Current Cron Jobs
# Checks the current user's crontab and the system-wide directory
echo -e "\n[+] CRON JOBS (Current User & System)"
echo "----------------------------------------"
echo "User: $(whoami)"
crontab -l 2>/dev/null || echo "No crontab for $(whoami)"
echo -e "\nSystem-wide (/etc/cron.d):"
ls /etc/cron.d /etc/cron.daily /etc/cron.hourly 2>/dev/null

# 4. Startup on Boot (Systemd Enabled Services)
echo -e "\n[+] SERVICES ENABLED ON BOOT"
echo "----------------------------------------"
echo -e "\n|     SERVICES                     | STATE | PRESET |"

systemctl list-unit-files --type=service --state=enabled | grep enabled

echo -e "\n========================================"

# 5. Active and Detached Tmux/Screen Sessions
echo -e "\n[+] ACTIVE & DETACHED TERMINAL MULTIPLEXERS (TMUX/SCREEN)"
echo "----------------------------------------"

# Check for Tmux sessions across the whole system
echo "Tmux Sessions:"
if command -v tmux &> /dev/null; then
    # Query the tmux server directly if running
    tmux ls 2>/dev/null || echo "No active tmux server or sessions found."
else
    # Fallback: Look for tmux processes in the process tree if the binary isn't local to root
    pgrep -a tmux || echo "tmux binary not installed."
fi

# Check for Screen sessions
echo -e "\nScreen Sessions:"
if command -v screen &> /dev/null; then
    # -ls lists sockets/sessions
    screen -ls | grep -E "tached|Socket" || echo "No active screen sessions found."
else
    pgrep -a screen || echo "screen binary not installed."
fi

# Deep Audit: Find multiplexer sockets in /run and /tmp (Detects hidden/user sessions)
echo -e "\nMultiplexer Socket Directories:"
echo "Tmux sockets found in /run/tmux or /tmp/tmux-*:"
find /run/tmux /tmp/tmux-* -type s 2>/dev/null || echo "None"

echo "Screen sockets found in /run/screen or /var/run/screen:"
find /run/screen /var/run/screen /tmp/screens 2>/dev/null | grep -v "Permission denied" || echo "None"