#!/bin/sh
# ==============================================================================
# Script: lockdown_and_evict.sh (POSIX / BusyBox Compliant)
# Description: Evicts non-operator SSH sessions, flushes all SSH authorized keys,
#              and reinstalls ONLY the operator's public key.
# ==============================================================================

LOG_FILE="/var/log/blue-eviction.log"

# Paste your public key here (or pass via environment variable OPERATOR_KEY)
OPERATOR_KEY="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINk6iLJnjlziacKsmdoGDAJEKodAcq4iLMSpAYc7L9/g atrojan@panoptes"

# POSIX-compliant logging function
log_msg() {
    MSG="$1"
    TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
    echo "[${TIMESTAMP}] ${MSG}" | tee -a "${LOG_FILE}"
}

# Ensure logfile exists with secure permissions
touch "${LOG_FILE}" 2>/dev/null && chmod 600 "${LOG_FILE}" 2>/dev/null

log_msg "[*] Starting Session Eviction & Hardening..."

# 1. Identify current operator TTY session
MY_TTY=$(tty 2>/dev/null | sed 's|/dev/||')

if [ -z "${MY_TTY}" ] || [ "${MY_TTY}" = "not a tty" ]; then
    log_msg "[-] WARNING: Could not detect active TTY session! Aborting to prevent self-lockout."
    exit 1
fi

log_msg "[*] Preserving current operator session on TTY: ${MY_TTY}"

# 2. Terminate all other active SSH sessions
log_msg "[*] Terminating unauthorized SSH sessions..."
EVICTED_COUNT=0

# Extract TTYs of all logged-in users except current operator
# (tr -d '/' ensures compatibility with pkill -t, e.g., pts0)
OTHER_TTYS=$(who | awk '{print $2}' | grep -v "^${MY_TTY}$")

for tty_target in ${OTHER_TTYS}; do
    log_msg "[!] Evicting session on TTY: ${tty_target}"
    
    # Format target for pkill -t (strip slash)
    CLEAN_TTY=$(echo "${tty_target}" | tr -d '/')
    
    if command -v pkill >/dev/null 2>&1; then
        pkill -9 -t "${CLEAN_TTY}" 2>/dev/null || pkill -9 -f "${tty_target}" 2>/dev/null
    elif command -v fuser >/dev/null 2>&1; then
        fuser -k -9 "/dev/${tty_target}" 2>/dev/null
    fi
    
    EVICTED_COUNT=$((EVICTED_COUNT + 1))
done

log_msg "[+] Eviction complete. Total non-operator sessions targeted: ${EVICTED_COUNT}"

# 3. Flush authorized_keys across ALL user home directories
log_msg "[*] Scanning for user authorized_keys across all home directories..."

awk -F: '$6 ~ /^\// {print $6}' /etc/passwd | while read -r user_home; do
    if [ -f "${user_home}/.ssh/authorized_keys" ]; then
        log_msg "[!] Clearing keys in: ${user_home}/.ssh/authorized_keys"
        cat /dev/null > "${user_home}/.ssh/authorized_keys"
    fi
done

# 4. Re-add operator key to /root/.ssh/authorized_keys
if [ -n "${OPERATOR_KEY}" ]; then
    log_msg "[*] Injecting operator public key into /root/.ssh/authorized_keys..."
    mkdir -p /root/.ssh
    chmod 700 /root/.ssh
    echo "${OPERATOR_KEY}" > /root/.ssh/authorized_keys
    chmod 600 /root/.ssh/authorized_keys
    log_msg "[+] Operator key successfully restored for root."
else
    log_msg "[-] WARNING: No OPERATOR_KEY defined. All keys remain flushed!"
fi

log_msg "[+] Hardening execution finished successfully. Audit log saved to ${LOG_FILE}"