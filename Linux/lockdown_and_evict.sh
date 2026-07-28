#!/usr/bin/env bash
set -euo pipefail

echo "=================================================="
echo "         INCIDENT RESPONSE: EVICTION SCRIPT        "
echo "=================================================="

# --- 1. CAPTURE & VERIFY CLIENT IP ---
MY_IP=$(echo "${SSH_CLIENT:-}" | awk '{print $1}')

if [ -z "$MY_IP" ]; then
    echo "[-] ERROR: \$SSH_CLIENT is empty or not set."
    echo "[-] Are you running this directly from an SSH session?"
    echo "[-] Aborting to prevent accidental lockout!"
    exit 1
fi

echo "[+] Your active client IP is: $MY_IP"
echo ""

# --- 2. AUDIT: LIST ACTIVE CONNECTIONS (BEFORE) ---
echo "[+] Pre-eviction network sockets (ACTIVE TUNNELS/CONNECTIONS):"
echo "--------------------------------------------------"
sudo ss -tulpn
echo "--------------------------------------------------"
echo ""

# --- 3. FIREWALL LOCKDOWN ---
echo "[+] Applying IPTables rules..."
# Flush existing rules
sudo iptables -F

# Allow loopback traffic
sudo iptables -A INPUT -i lo -j ACCEPT

# Allow established connections (keeps your current SSH pipeline stable)
sudo iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Whitelist ONLY your IP on port 22
sudo iptables -A INPUT -p tcp --dport 22 -s "$MY_IP" -j ACCEPT

# Drop all other incoming SSH traffic
sudo iptables -A INPUT -p tcp --dport 22 -j DROP

echo "[+] Firewall locked down to $MY_IP."
echo ""

# --- 4. SSH SESSION EVICTION ---
# Find your current SSH connection's main SSHD parent PID
MY_SSHD_PID=$(ps -o ppid= -p $PPID | tr -d ' ')

echo "[+] Your SSHD worker PID: $MY_SSHD_PID"
echo "[+] Terminating all other SSHD child processes..."

# Kill all sshd worker processes EXCEPT your own session chain
for pid in $(pgrep -f "sshd: "); do
    if [ "$pid" -ne "$MY_SSHD_PID" ] && [ "$pid" -ne "$PPID" ]; then
        echo "   -> Terminating rogue/other SSH session PID: $pid"
        sudo kill -9 "$pid" 2>/dev/null || true
    fi
done

echo ""
echo "[+] Eviction complete!"
echo ""

# --- 5. AUDIT: LIST ACTIVE CONNECTIONS (AFTER) ---
echo "[+] Post-eviction network sockets:"
echo "--------------------------------------------------"
sudo ss -tulpn
echo "--------------------------------------------------"
echo "=================================================="
echo "[!] Server isolated. Ready for audit.sh"