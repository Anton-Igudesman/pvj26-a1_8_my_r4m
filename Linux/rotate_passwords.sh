#!/bin/sh
# ==============================================================================
# Script Name: rotate_passwords.sh
# Purpose     : Universal (POSIX / Dash / BusyBox / Bash) Password Rotation.
#               Rotates root & users (UID >= 1000), prints Base64 payload,
#               holds screen for copying, and scrubs terminal/history.
# ==============================================================================

set -eu

# Ensure script is run with root privileges
if [ "$(id -u)" -ne 0 ]; then
    echo "[-] Error: This script must be run as root." >&2
    exit 1
fi

# Universal function to generate random password string via dd + tr
generate_password() {
    if [ -c /dev/urandom ]; then
        # dd reads exactly 128 bytes from urandom so tr never hangs waiting on infinite input
        dd if=/dev/urandom bs=128 count=1 2>/dev/null | tr -dc 'A-Za-z0-9!@#$%^&*()_+' | cut -c 1-20
    else
        echo "[-] Error: /dev/urandom is not available." >&2
        exit 1
    fi
}

echo "[+] Generating new passwords and updating accounts..."

RAW_LOG=""

# Create a temporary file to hold user list (POSIX substitute for process substitution)
TMP_USERS=$(mktemp 2>/dev/null || echo "/tmp/users_rotate.tmp")
trap 'rm -f "$TMP_USERS"' EXIT INT TERM     # Cleans up temp file on exit or interrupt

awk -F: '($3 >= 1000 && $1 != "nobody") || $1 == "root" {print $1}' /etc/passwd > "$TMP_USERS"

# Process user list in main shell context
while read -r user; do
    [ -z "$user" ] && continue
    newpass=$(generate_password)
    echo "$user:$newpass" | chpasswd
    RAW_LOG="${RAW_LOG}${user}:${newpass}
"
done < "$TMP_USERS"

rm -f "$TMP_USERS"

echo "[+] Rotation complete. Base64 Payload:"
echo "==================== BEGIN BASE64 PAYLOAD ===================="

printf "%s" "$RAW_LOG" | base64

echo "===================== END BASE64 PAYLOAD ====================="
echo

# Interactive prompt to hold screen
printf "%s" "[?] Copy the payload above. Press [ENTER] once copied to wipe history & screen..."
read -r _

# Clear variables from script memory
RAW_LOG=""
newpass=""

# Clean up bash & zsh history files for root & active user
history -c 2>/dev/null || true
HISTFILE=/dev/null
rm -f /root/.bash_history /root/.zsh_history 2>/dev/null || true
if [ -n "${SUDO_USER:-}" ]; then
    rm -f "/home/$SUDO_USER/.bash_history" "/home/$SUDO_USER/.zsh_history" 2>/dev/null || true
fi

# Clear terminal screen and scrollback buffer
printf '\033[2J\033[3J\033[H'

echo "[+] Session history wiped and terminal screen scrubbed."