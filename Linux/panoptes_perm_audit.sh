#!/usr/bin/env bash
# Panoptes First-Pass Permissions Hardening & Audit Tool
# Usage: ./panoptes_perm_hardening.sh [audit|fix-safe|review]

set -euo pipefail

MODE="${1:-audit}"
LOG_DIR="/var/log/panoptes_perm_audit"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
LOG_FILE="${LOG_DIR}/perm_audit_${TIMESTAMP}.log"

mkdir -p "$LOG_DIR"

TOTAL_STEPS=4
CURRENT_STEP=0

# Safely print progress directly to the controlling terminal if available
show_progress() {
    local task_name="$1"
    CURRENT_STEP=$((CURRENT_STEP + 1))
    local percent=$(( CURRENT_STEP * 100 / TOTAL_STEPS ))
    local completed=$(( percent / 2 ))
    local remaining=$(( 50 - completed ))

    local bar_completed=$(printf "%${completed}s" | tr ' ' '#')
    local bar_remaining=$(printf "%${remaining}s" | tr ' ' '-')

    if [[ -c /dev/tty ]]; then
        printf "\r[%s%s] %3d%% - %s" "$bar_completed" "$bar_remaining" "$percent" "$task_name" > /dev/tty
        if [[ "$CURRENT_STEP" -ge "$TOTAL_STEPS" ]]; then
            printf "\n" > /dev/tty
        fi
    else
        echo "[$percent%] $task_name" >> "$LOG_FILE"
    fi
}

log_action() {
    local msg="$1"
    echo -e "[$(date +'%Y-%m-%d %H:%M:%S')] [$MODE] $msg" >> "$LOG_FILE"
}

set_perm() {
    local path="$1"
    local owner="$2"
    local target_mode="$3"

    if [[ -e "$path" ]]; then
        local current_owner current_mode_raw current_mode
        current_owner=$(stat -c "%U:%G" "$path" 2>/dev/null || echo "unknown")
        
        # Format mode to 4 octal digits (e.g., 644 -> 0644) so string matching works
        current_mode_raw=$(stat -c "%a" "$path" 2>/dev/null || echo "0")
        current_mode=$(printf "%04d" "$current_mode_raw")
        
        # Normalize target mode as well
        local normalized_target_mode
        normalized_target_mode=$(printf "%04d" "$((10#$target_mode))" 2>/dev/null || echo "$target_mode")

        if [[ "$current_owner" != "$owner" || "$current_mode" != "$normalized_target_mode" ]]; then
            log_action "TARGET: $path | CURRENT: $current_owner ($current_mode) | DESIRED: $owner ($normalized_target_mode) \033[1;31m[WARNING!]\033[0m"
            if [[ "$MODE" == "fix-safe" ]]; then
                chown "$owner" "$path" 2>/dev/null || true
                chmod "$target_mode" "$path" 2>/dev/null || true
                log_action "APPLIED: Updated $path to $owner ($target_mode) \033[1;32m[OK]\033[0m"
            fi
        else
            log_action "TARGET: $path | CURRENT: $current_owner ($current_mode) \033[1;32m[OK]\033[0m"
        fi
    fi
}

echo "=== Starting Panoptes Permission Audit/Fix ($MODE Mode) ===" >&2
log_action "Execution initialized in $MODE mode."

# -------------------------------------------------------------------
# STEP 1: Audit & Fix Standard Base Identity Files
# -------------------------------------------------------------------
show_progress "Auditing system identity & authentication configs..."
{
    log_action "--- Evaluating Base System Files ---"
    set_perm "/etc/passwd" "root:root" "0644"
    set_perm "/etc/group" "root:root" "0644"
    
    if grep -q "^shadow:" /etc/group 2>/dev/null; then
        set_perm "/etc/shadow" "root:shadow" "0640"
        set_perm "/etc/gshadow" "root:shadow" "0640"
    else
        set_perm "/etc/shadow" "root:root" "0600"
        set_perm "/etc/gshadow" "root:root" "0600"
    fi

    set_perm "/etc/sudoers" "root:root" "0440"
    if [[ -d "/etc/sudoers.d" ]]; then
        find /etc/sudoers.d -type f 2>/dev/null | while read -r f; do
            set_perm "$f" "root:root" "0440"
        done
    fi

    set_perm "/etc/ssh/sshd_config" "root:root" "0600"
    set_perm "/etc/krb5.keytab" "root:root" "0600"
}

# -------------------------------------------------------------------
# STEP 2: Audit Root & User SSH Directories (Hardened Loop)
# -------------------------------------------------------------------
show_progress "Auditing root & home SSH key permissions..."
{
    log_action "--- Evaluating SSH Key & Directory Hygiene ---"
    
    set_perm "/root" "root:root" "0700"
    set_perm "/root/.ssh" "root:root" "0700"
    set_perm "/root/.ssh/authorized_keys" "root:root" "0600"

    if [[ -d "/root/.ssh" ]]; then
        find /root/.ssh -maxdepth 2 -type f \( -name "id_*" -o -name "*.pem" \) 2>/dev/null | while read -r key; do
            [[ "$key" != *.pub ]] && set_perm "$key" "root:root" "0600"
        done
    fi

    # User Home Directories - Safely read /etc/passwd instead of globbing
    awk -F: '$3 >= 1000 && $6 ~ /^\/home/ {print $1 ":" $6}' /etc/passwd | while IFS=: read -r local_user user_home; do
        if [[ -d "$user_home" && -d "$user_home/.ssh" ]]; then
            local_group=$(id -gn "$local_user" 2>/dev/null || echo "$local_user")
            
            set_perm "$user_home/.ssh" "${local_user}:${local_group}" "0700"
            set_perm "$user_home/.ssh/authorized_keys" "${local_user}:${local_group}" "0600"
            
            find "$user_home/.ssh" -maxdepth 2 -type f \( -name "id_*" -o -name "*.pem" \) 2>/dev/null | while read -r key; do
                [[ "$key" != *.pub ]] && set_perm "$key" "${local_user}:${local_group}" "0600"
            done
        fi
    done
}

# -------------------------------------------------------------------
# STEP 3: Flag High-Risk Anomalies (World-Writable & Sticky Bit)
# -------------------------------------------------------------------
show_progress "Scanning for world-writable anomalies & missing sticky bits..."
{
    log_action "--- Review: World-Writable Files Outside Volatile Dirs ---"
    find / -xdev -type f -perm -0002 ! -path "/proc/*" ! -path "/sys/*" ! -path "/tmp/*" ! -path "/var/tmp/*" ! -path "/dev/shm/*" 2>/dev/null | while read -r ww_file; do
        log_action "ANOMALY (World-Writable File): $ww_file \033[1;31m[WARNING!]\033[0m"
    done || true

    log_action "--- Review: World-Writable Directories Lacking Sticky Bit ---"
    find / -xdev -type d -perm -0002 ! -perm -1000 2>/dev/null | while read -r ww_dir; do
        log_action "ANOMALY (Unstickied WW Directory): $ww_dir \033[1;31m[WARNING!]\033[0m"
    done || true
}

# -------------------------------------------------------------------
# STEP 4: SUID/SGID Binary Inventory Review
# -------------------------------------------------------------------
show_progress "Auditing SUID/SGID privileged binaries..."
{
    log_action "--- Review: Active SUID/SGID Binary Baseline ---"
    find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | while read -r suid_bin; do
        owner_info=$(ls -l "$suid_bin" 2>/dev/null || echo "")
        log_action "SUID/SGID BINARY: $owner_info \033[1;32m[OK]\033[0m"
    done || true
}

echo "=== Permission Audit Complete! Log saved to: $LOG_FILE ===" >&2

# Automatically view the log file using less with color code support (-R)
if [[ -c /dev/tty ]]; then
    less -R "$LOG_FILE" < /dev/tty
fi
