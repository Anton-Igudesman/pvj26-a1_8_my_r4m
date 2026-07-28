#!/bin/sh

#   Still needs some Tweaking to allow alerts.
#   Alerts to any new hosts on the Network, or any hosts that have dropped off the network.

# --- CONFIGURATION ---
SUBNET="192.168.1.0/24"
WAIT_TIME=180

# Safe temp files using the process ID to prevent predictive hijacking
SWEEP1_FILE="/tmp/.sys_cache_a.$$"
SWEEP2_FILE="/tmp/.sys_cache_b.$$"

# Helper function to completely unlock a file for rewriting
unlock_file() {
    if [ -f "$1" ]; then
        # Remove immutable attribute if chattr exists
        command -v chattr >/dev/null 2>&1 && chattr -i "$1" 2>/dev/null
        # Set write permissions back
        chmod 600 "$1" 2>/dev/null
    fi
}

# Helper function to lock a file down completely from Red Team tampering
lock_file() {
    if [ -f "$1" ]; then
        # Set strict read-only permissions
        chmod 400 "$1" 2>/dev/null
        # Set immutable flag so even root can't edit/delete it without changing it back
        command -v chattr >/dev/null 2>&1 && chattr +i "$1" 2>/dev/null
    fi
}

# Emergency cleanup function if you Ctrl+C out of the script
cleanup() {
    echo -e "\n[!] Stopping sweep monitor. Cleaning up secured files..."
    unlock_file "$SWEEP1_FILE"
    unlock_file "$SWEEP2_FILE"
    rm -f "$SWEEP1_FILE" "$SWEEP2_FILE" 2>/dev/null
    exit 0
}

trap cleanup EXIT INT TERM

perform_sweep() {
    if command -v fping >/dev/null 2>&1; then
        fping -a -g "$SUBNET" 2>/dev/null
        return
    fi

    prefix=$(echo "$SUBNET" | cut -d. -f1-3)
    i=1
    while [ "$i" -le 254 ]; do
        ping -c 1 -W 1 "$prefix.$i" >/dev/null 2>&1 && echo "$prefix.$i" &
        i=$((i + 1))
    done
    wait
}

# --- INITIAL STATE ENTRY ---
echo "=== Starting Continuous Network Monitor ==="
echo "Target Subnet: $SUBNET"
echo "Monitoring state initialized. Press Ctrl+C to stop."

# Establish the baseline first
perform_sweep > "$SWEEP1_FILE"
lock_file "$SWEEP1_FILE"

# --- MAIN PERSISTENT LOOP ---
while true; do
    sleep "$WAIT_TIME"
    
    # Unlock target file B to populate new data
    unlock_file "$SWEEP2_FILE"
    perform_sweep > "$SWEEP2_FILE"
    lock_file "$SWEEP2_FILE"

    # Count entries cleanly
    len1=$(wc -l < "$SWEEP1_FILE" | tr -d ' ')
    len2=$(wc -l < "$SWEEP2_FILE" | tr -d ' ')

    # Flag to track if any changes occurred this loop cycle
    changes_detected=0
    
    # Check for dropped hosts
    dropped_output=""
    while read -r ip1; do
        if ! grep -q "^$ip1$" "$SWEEP2_FILE"; then
            dropped_output="$dropped_output\n  [-] GONE: $ip1"
            changes_detected=1
        fi
    done < "$SWEEP1_FILE"

    # Check for new hosts
    appeared_output=""
    while read -r ip2; do
        if ! grep -q "^$ip2$" "$SWEEP1_FILE"; then
            appeared_output="$appeared_output\n  [+] NEW:  $ip2"
            changes_detected=1
        fi
    done < "$SWEEP2_FILE"

    # Only print out if the layout of the network actually adjusted
    if [ "$changes_detected" -eq 1 ]; then
        echo "------------------------------------------------"
        echo "ALERT: Network Change Detected at $(date '+%Y-%m-%d %H:%M:%S')"
        echo "Host Totals: (Previous: $len1 | Current: $len2)"
        [ ! -z "$dropped_output" ] && echo -e "$dropped_output"
        [ ! -z "$appeared_output" ] && echo -e "$appeared_output"
        echo "------------------------------------------------"
    fi

    # Rotate Cache: Current state becomes the new baseline state
    unlock_file "$SWEEP1_FILE"
    unlock_file "$SWEEP2_FILE"
    cat "$SWEEP2_FILE" > "$SWEEP1_FILE"
    lock_file "$SWEEP1_FILE"
    lock_file "$SWEEP2_FILE"
done
