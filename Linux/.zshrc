# ==============================================================================
# Function: sshrun
# Description: Executes a local shell script on a remote SSH host via STDIN 
#              without uploading it, passes optional arguments, and logs all 
#              stdout/stderr locally to ~/.sshrun_logs/ with timestamp headers.
# Installation: Append this code anywhere in your ~/.zshrc file (typically near 
#               the bottom under custom functions/aliases). Run 'source ~/.zshrc' 
#               or open a new terminal window to activate.
# ==============================================================================

sshrun() {
    if [ "$#" -lt 2 ]; then
        echo "Usage: sshrun user@host /path/to/script.sh [args...]"
        return 1
    fi

    # Preserves pipe exit status in Zsh
    setopt LOCAL_OPTIONS PIPEFAIL

    local target="$1"
    local script="$2"
    shift 2

    # Extract target host/IP (removes 'user@' prefix if present)
    local remote_ip="${target#*@}"

    # Setup local log directory and filename timestamp
    local log_dir="$HOME/.sshrun_logs"
    mkdir -p "$log_dir"
    
    local timestamp=$(date +"%Y-%m-%d_%H-%M-%S")
    local script_name=$(basename "$script")
    local log_file="${log_dir}/${timestamp}_${remote_ip}_${script_name}.log"

    echo "[+] Executing $script_name on $target..."
    echo "[+] Log: $log_file"
    echo "--------------------------------------------------"

    # Execute, stream to terminal AND log to local file using tee
    {
        echo "=== SSH RUN EXECUTION LOG ==="
        echo "Timestamp : $(date)"
        echo "Target    : $target (IP/Host: $remote_ip)"
        echo "Script    : $script"
        echo "Args      : $*"
        echo "=========================================="
        echo ""

        ssh "$target" 'bash -s' -- "$@" < "$script"
        local exit_code=$?

        echo ""
        echo "=========================================="
        echo "Finished with exit code: $exit_code"
        return $exit_code
    } 2>&1 | tee "$log_file"
}